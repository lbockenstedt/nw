"""SSH / CLI transport for the nw drivers (asyncssh).

Lazy-imports asyncssh so the module imports without it installed. One
interactive PTY session per device: connect, disable paging, enter enable mode
where the vendor requires it, then run the vendor ``show`` commands and parse
the text output into the API row shapes.

The per-vendor parsers are pure functions (no asyncssh, no device) so they're
unit-tested directly with canned CLI text. The session mechanics are
best-effort real IO — a parse failure on a line skips that line, never the
whole poll.
"""
# asyncio for timeouts and the async SSH session.
import asyncio
# Standard-library logging for transport messages.
import logging
# os reads the SSH debug env knob.
import os
# re for prompt/pager detection and output parsing.
import re
# Type hints.
from typing import Any, Dict, List

# heartbeat signals progress to the fleet idle-guard during long sessions.
import heartbeat

# Small VT100 emulator that answers terminal queries from the device.
from .vtscreen import TerminalScreen
# Records a per-device connection profile after a good connect.
from . import device_profile

# Named logger for CLI transport messages.
logger = logging.getLogger("NwCli")


class CliError(Exception):
    """Raised on SSH connection/auth failures or command timeouts."""


# Per-family paging-disable command + prompt regex.
_PAGING_CMD = {
    "aos_switch": "no page",
    "ex_switch":  "set cli screen-length 0",
    "cx_switch":  "no page",
    # ArubaOS gateway/controller: `no page` disables the pager (confirmed on the
    # live device). If paging is ever still on, the `--More--` fallback in
    # _read_until_prompt advances + strips it so output isn't truncated.
    "gateway":    "no page",
}
# Pager continuation marker (belt-and-suspenders if paging is still on).
_PAGER_RE = re.compile(r"--\s*More\s*--", re.IGNORECASE)
# AOS-S (ArubaOS-Switch) prints a "Press any key to continue" gate after the
# login banner, BEFORE the CLI prompt. If the client never answers it the
# session stalls at the banner until the switch closes it — which surfaces
# downstream as an opaque "Channel not open for sending" on the first command.
# Detect it and answer with a CR so the session reaches the real prompt.
_CONTINUE_RE = re.compile(r"press any key to continue", re.IGNORECASE)
# AOS-S (and other full-screen VT100 CLIs) auto-detect the terminal size after
# login by parking the cursor far off-screen (e.g. ESC[1920;1920H) and issuing a
# DSR — "Device Status Report", ESC[6n — a cursor-POSITION request. A real
# terminal answers ESC[<row>;<col>R; the switch BLOCKS on that answer before it
# renders the CLI prompt. asyncssh doesn't emulate a terminal, so unanswered the
# switch sits mute after the banner and the prompt read stalls its whole budget
# (device shows "unreachable" even though the login succeeded).
#
# We answer these queries GENERICALLY via a small VT100 emulator (``vtscreen``):
# it tracks the real cursor as the stream is processed and replies to a DSR with
# the ACTUAL (clamped) cursor position, and to a Primary DA (ESC[c) with a
# terminal id — no per-device hard-coded reply. ``_QUERY_RE`` matches the query
# bytes so they can be scrubbed from the captured output (they're control
# queries, not device output). ``_DSR_REPLY`` is the reply for a cursor parked at
# the bottom-right of an 80x24 screen (the common auto-size probe) — retained as
# a named constant for tests / documentation; the live reply is computed.
_DSR_RE = re.compile(r"\x1b\[6n")
_DSR_REPLY = "\x1b[24;80R"
# Terminal queries the device may issue and block on: DSR (ESC[<n>n) and Primary
# DA (ESC[<n>c). Matched so we can strip them from the captured output after the
# emulator has answered them.
_QUERY_RE = re.compile(r"\x1b\[[0-9]*n|\x1b\[[0-9]*c")
# Strip ANSI/VT100 control sequences (CSI ... final-byte) so prompt detection
# and parsed output aren't defeated by a switch that cursor-positions its prompt
# (ESC[24;1HDIST-SW# ) or wraps output in scroll-region / clear-screen escapes.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Prompt ends in '#' (enabled) or '>' (user) for AOS-S/gateway; Junos ends in
# '>' or '#'. Match a line ending in a prompt char after optional whitespace.
_PROMPT_RE = re.compile(r"[>#]\s*$")
# Tail windows so per-chunk detection cost is O(chunk), never O(total output):
# pager markers are short ("--  More  --"-ish), so 64 chars of overlap catches
# one split across a chunk boundary; prompt lines are short, so 512 chars is
# ample to isolate the text after the last newline (the prompt regex is
# end-anchored, so a bounded tail gives identical results).
_PAGER_OVERLAP = 64
_PROMPT_TAIL = 512


class CliSession:
    """One interactive SSH session against a device. Use as an async context
    manager, or call connect()/close() directly."""

    def __init__(self, device: Dict[str, Any], command_timeout: float = 15.0):
        """Read connection details from the device dict; no network I/O yet."""
        # Tolerate a missing device dict.
        d = device or {}
        # Address, SSH port, credentials, enable secret, device family and id.
        self.host = str(d.get("address") or "").strip()
        self.port = int(d.get("port") or 22)
        self.username = str(d.get("username") or "").strip()
        self.password = str(d.get("password") or "")
        self.password_only = d.get("_password_only") is True
        self.password_verified = False
        self.authentication = "unknown"
        self.enable_secret = str(d.get("enable_secret") or "")
        self.object_type = str(d.get("object_type") or "").strip()
        self.device_id = str(d.get("id") or "")
        # Without an address and username there is nothing to log in with.
        if not self.host or not self.username:
            raise CliError("device address/username not configured")
        # Per-command timeout; connection objects are created in connect().
        self.command_timeout = command_timeout
        self._conn = None
        self._proc = None
        self._term = None      # shadow VT100 emulator for generic query replies
        self._gates: set = set()   # login gates observed this connect (profile)
        self._last_prompt = ""     # most recently detected prompt line (profile)
        self._banner = ""      # login banner / first output (captured for debug)

    async def __aenter__(self):
        """Connect when entering ``async with``."""
        await self.connect()
        return self

    async def __aexit__(self, *exc):
        """Close the session when leaving ``async with``."""
        await self.close()

    # Default explanation when the device drops the session right after login.
    _SESSION_CLOSED_HINT = (
        "device closed the SSH session right after login — the account may "
        "lack CLI/exec privilege, the device may require different "
        "credentials, or it may not grant an interactive PTY")

    def _channel_closed(self) -> bool:
        """True if the device has already torn the interactive channel down
        (e.g. an exit status arrived during the banner read). Best-effort:
        any attribute error means we can't tell, so assume still open."""
        # No process: treat as closed.
        proc = self._proc
        if proc is None:
            return True
        # An exit status or signal means the remote side has finished.
        try:
            if proc.exit_status is not None or proc.exit_signal is not None:
                return True
        except Exception as e:
            # Attribute missing: cannot tell.
            logger.debug("cli %s: exit_status check attribute error: %s", self.host, e)
        # A channel that is closing is also closed for our purposes.
        try:
            chan = proc.channel
            if chan is not None and chan.is_closing():
                return True
        except Exception as e:
            # Attribute missing: cannot tell.
            logger.debug("cli %s: channel.is_closing check attribute error: %s", self.host, e)
        # No sign of closure: assume open.
        return False

    async def connect(self) -> None:
        """Open SSH, get an 80x24 PTY, pass the login banner, disable paging, enable if needed.

        Raises CliError on any failure and always closes a half-open session."""
        # asyncssh imported lazily so the module loads without it installed.
        import asyncssh
        # Opt-in wire-level debug: set LM_NW_SSH_DEBUG=1 (or 2 for packet dumps)
        # on the spoke to turn on asyncssh's own protocol logging, so an auth /
        # channel-open / channel-close failure is visible in the spoke log.
        _dbg = os.environ.get("LM_NW_SSH_DEBUG", "").strip()
        # Debug logging is best-effort.
        if _dbg:
            try:
                logging.getLogger("asyncssh").setLevel(logging.DEBUG)
                asyncssh.set_log_level(logging.DEBUG)
                asyncssh.set_debug_level(2 if _dbg == "2" else 1)
            except Exception:  # noqa: BLE001 — best-effort debug toggle
                # Unsupported asyncssh version: ignore.
                pass
        # TCP connect plus authentication, capped at 15 seconds overall.
        known_hosts_path = os.environ.get("LM_NW_KNOWN_HOSTS") or getattr(self, "known_hosts", None)
        if not known_hosts_path:
            logger.debug("SSH connecting to %s without pinned known_hosts (LM_NW_KNOWN_HOSTS not set)", self.host)
        self.password_verified = False
        self.authentication = "unknown"
        try:
            # Evidence requires an actual password challenge, never a successful none/interactive login.
            from credential_check import password_auth_options
            auth = password_auth_options() if self.password_only else {}
            try:
                self._conn = await asyncio.wait_for(
                    asyncssh.connect(self.host, port=self.port, username=self.username,
                                     password=self.password, known_hosts=known_hosts_path,
                                     login_timeout=10, **auth),
                    timeout=15.0)
                self.password_verified = self.password_only and bool(known_hosts_path) and not _dbg
                self.authentication = "password" if self.password_only else "unknown"
            except Exception as exc:
                if not (self.password_only and isinstance(exc, getattr(asyncssh, "PermissionDenied", ()))):
                    raise
                # Preserve key-based discovery without a second password attempt or password evidence.
                self._conn = await asyncio.wait_for(
                    asyncssh.connect(self.host, port=self.port, username=self.username,
                                     password=None, password_auth=False, kbdint_auth=False,
                                     preferred_auth="publickey", known_hosts=known_hosts_path,
                                     login_timeout=10),
                    timeout=15.0)
                self.authentication = "non_password"
        except (asyncio.TimeoutError, TimeoutError) as e:
            # TimeoutError often has no text, leaving operators with a blank error.
            raise CliError(
                f"SSH connect to {self.host}:{self.port}: timed out during TCP "
                "connection or authentication (15s overall limit, 10s login limit); "
                "check reachability, SSH service and authentication response time"
            ) from e
        except Exception as e:
            # Preserve the cause and identify even exceptions with empty messages.
            detail = str(e).strip() or "no error details supplied"
            raise CliError(
                f"SSH connect to {self.host}:{self.port}: {type(e).__name__}: {detail}"
            ) from e
        heartbeat.beat()  # progress: TCP+auth done
        # Request a REAL terminal size (80x24), not asyncssh's default 0x0 PTY.
        # openssh always negotiates a concrete window size; some AOS-S switches
        # won't render/paginate their post-login banner into a 0x0 terminal and
        # sit mute — which stalls the banner read past the fleet idle-guard and
        # makes a perfectly reachable switch (e.g. DIST-SW) show "unreachable".
        self._proc = await self._conn.create_process(term_type="vt100",
                                                      term_size=(80, 24),
                                                      encoding="utf-8")
        heartbeat.beat()  # progress: interactive PTY open
        # Reset per-connect profile data.
        self._gates = set()      # fresh gate observations for this connect
        self._last_prompt = ""
        try:
            # Nudge with a bare CR before reading the banner. AOS-S prints a
            # multi-line copyright / RESTRICTED-RIGHTS legend after login and
            # only renders the CLI prompt once it receives an Enter, so a
            # prompt-anchored read would otherwise stall the FULL timeout on
            # every connect — wasting ~12s per session and failing the 3s fleet
            # reachability probe (the device shows "unreachable" even though its
            # datums fetch fine). Use "\r" (CR) — the byte a real terminal sends
            # on Enter over a PTY; "\n" (LF) is NOT what the switch's line
            # discipline expects and can be ignored. A CR is harmless on devices
            # that already show a prompt (it just reprints it) and answers any
            # "Press any key to continue" gate. Best-effort: a closed channel is
            # caught below.
            # Send the first CR; ignore a closed channel.
            try:
                self._proc.stdin.write("\r")
            except Exception:  # noqa: BLE001 — channel may already be closed
                # Channel already gone: the check below reports it.
                pass
            # Bounded re-nudge: some AOS-S switches only emit the banner/prompt
            # after an Enter, and the pre-read CR above can be lost if it lands
            # before the shell is ready. Re-send a CR on each idle second until
            # the first byte arrives (capped so a truly mute device still fails
            # via the read timeout / fleet idle-guard rather than looping).
            self._nudges_left = 6

            def _renudge():
                """Idle callback: send another CR while the banner is still silent (max 6 times)."""
                # Out of nudges: let the read timeout decide.
                if self._nudges_left <= 0:
                    return
                # Use up one nudge.
                self._nudges_left -= 1
                # DEBUG-only re-nudge trace: the CR-nudge banner handshake is
                # locked in for AOS-S, so this is no longer worth an INFO line on
                # every connect — kept at debug for opt-in troubleshooting.
                logger.debug("cli %s: banner still silent, re-nudge #%d (CR)",
                             self.host, 6 - self._nudges_left)
                # A closed channel just logs at debug.
                try:
                    self._proc.stdin.write("\r")
                except Exception as e:  # noqa: BLE001 — channel may already be closed
                    logger.debug("cli %s: re-nudge write failed: %r", self.host, e)

            # Read the banner/first output, re-nudging when idle.
            self._banner = await self._read_until_prompt(on_idle=_renudge)  # banner / first output
            # Log a banner tail only at debug level.
            if self._banner.strip():
                # The raw login banner / VT100 session content is only useful
                # while bringing up a new device transport; now that the AOS-S
                # handshake is locked in, keep it at debug so it no longer dumps
                # SSH connection content into the normal (INFO) spoke log.
                logger.debug("cli %s: login banner/first output (%d bytes): %r",
                             self.host, len(self._banner), self._banner[-500:])
            # A device that accepts the login but tears the session down right
            # after — restricted role, no CLI-exec privilege, no PTY, or (AOS-S)
            # "maximum number of sessions are active" — shows up as an already-
            # closed channel here, or as a bare "Channel not open for sending"
            # on the first write. Detect it and raise a banner-enriched,
            # actionable error instead of the opaque asyncssh text.
            if self._channel_closed():
                raise CliError(self._session_closed_error())
            # Turn off paging so long show output arrives in one piece.
            paging = _PAGING_CMD.get(self.object_type)
            if paging:
                await self._send(paging)
                await self._read_until_prompt()
            # AOS-S with an enable secret: enter enable mode before running commands.
            if self.enable_secret and self.object_type == "aos_switch":
                await self._send("enable")
                await self._read_until_prompt()
                await self._send(self.enable_secret)
                await self._read_until_prompt()
            # Connect succeeded — record what it took to reach this device
            # (prompt, paging command, login gates seen, a fingerprint of the
            # login banner) so we have a durable, per-device connection profile
            # and can flag when it changes (e.g. a T&C banner is added later).
            # Best-effort: profiling must never break a good connect.
            try:
                device_profile.record(
                    address=self.host, device_id=self.device_id,
                    object_type=self.object_type, prompt=self._last_prompt,
                    paging_cmd=_PAGING_CMD.get(self.object_type, "") or "",
                    gates=sorted(self._gates), banner=self._banner)
            except Exception:  # noqa: BLE001 — never fail connect on profiling
                pass
        except BaseException:
            # CRITICAL: connect() runs inside __aenter__; if it raises here,
            # __aexit__ (hence close()) never fires — so without this the
            # authenticated asyncssh connection, and the device's session/vty
            # slot, would LEAK. On small-session-cap switches (AOS-S) leaked
            # sessions pile up until the device refuses ALL logins ("maximum
            # number of sessions are active"), locking out polling AND humans.
            # Always tear the half-open session down before propagating.
            await self.close()
            raise

    def _session_closed_error(self, exc=None) -> str:
        """Actionable message for a session the device tore down right after
        login, enriched with a tail of the banner/first output it sent (so the
        poll error — cached + shown in the UI — carries a debuggable clue).
        Special-cases the AOS-S session-pool-exhausted disconnect."""
        # Banner text gives the clue to why the session closed.
        banner = (self._banner or "").strip()
        # AOS-S session pool full: say so and how to fix it.
        if re.search(r"maximum number of sessions", banner, re.IGNORECASE):
            msg = ('device refused the login: its SSH/console session pool is '
                   'full ("maximum number of sessions are active") — free stale '
                   'sessions or raise the cap on the device (AOS-S: '
                   '"show ip ssh" to list, "ip ssh" / "console" session limits '
                   'to raise)')
        else:
            # Generic explanation.
            msg = self._SESSION_CLOSED_HINT
        # Append a banner tail when we have one.
        if banner:
            msg += f"; device sent before closing: {banner[-300:]!r}"
        # Append the underlying exception text when given.
        if exc is not None:
            msg += f" ({exc})"
        # Full message.
        return msg

    async def close(self) -> None:
        # Best-effort clean logout so the device frees its vty/session slot
        # IMMEDIATELY rather than holding it until idle-timeout. On small-cap
        # switches (AOS-S) a TCP-drop-only close lingers and, across repeated
        # polls, exhausts the session pool. Guarded: a closed channel skips.
        # Send "exit" so the device releases the session slot right away.
        try:
            if self._proc is not None and not self._channel_closed():
                self._proc.stdin.write("exit\n")
        except Exception as e:
            # Channel already gone: nothing to do.
            logger.debug("cli %s: exit command write failed: %s", self.host, e)
        # Close the interactive process.
        try:
            if self._proc:
                self._proc.close()
        except Exception as e:
            # Already closed: ignore.
            logger.debug("cli %s: proc.close failed: %s", self.host, e)
        # Close the SSH connection and wait until it is down.
        try:
            if self._conn:
                self._conn.close()
                await self._conn.wait_closed()
        except Exception as e:
            # Already closed: ignore.
            logger.debug("cli %s: conn.close failed: %s", self.host, e)

    def _flush_term_replies(self) -> bool:
        """Write any host-bound replies the shadow emulator queued in answer to
        a device terminal query (DSR cursor-position report, DA). Returns True if
        anything was written. Best-effort: a closed channel is ignored."""
        # No emulator yet: nothing queued.
        term = getattr(self, "_term", None)
        if term is None:
            return False
        # Collect any queued replies.
        data = term.pending_replies()
        if not data:
            return False
        # Send them back to the device.
        try:
            self._proc.stdin.write(data)
        except Exception:  # noqa: BLE001 — channel may already be closed
            # Channel closed: ignore.
            pass
        # Something was sent.
        return True

    async def _send(self, line: str) -> None:
        """Write one command line to the device; raise CliError if the channel is closed."""
        # Send the command and signal progress.
        try:
            # Translate a closed-channel error into an actionable CliError.
            self._proc.stdin.write(line + "\n")
            heartbeat.beat()  # progress: command sent
        except (BrokenPipeError, ConnectionError, OSError) as e:
            # asyncssh raises BrokenPipeError("Channel not open for sending")
            # once the peer has closed the channel. Translate it into an
            # operator-actionable message (same root cause as the connect-time
            # check, but for a mid-session teardown).
            raise CliError(self._session_closed_error(exc=e))

    async def _read_until_prompt(self, timeout: float = 12.0, on_idle=None) -> str:
        """Drain stdout until a prompt-looking line appears (or timeout).

        ``on_idle`` (optional) is called once per second of silence (an inner
        read that returned no bytes) BEFORE any output has arrived. The banner
        read uses it to re-send a CR: some AOS-S switches render the login
        banner + prompt only after they receive an Enter, and a single pre-read
        nudge can be lost if it lands before the shell is ready — so the switch
        sits mute and the read stalls its whole budget (and, under the fleet
        idle-guard, gets cancelled). Re-nudging every idle second actively
        elicits the prompt; it stops once the first byte arrives.

        Linear cost: complete lines are drained into ``out`` every iteration,
        so ``buf`` only ever holds the trailing partial line + the newest
        chunk, and both detections examine bounded tails — the prompt check
        looks only at the last line (``_PROMPT_TAIL`` window), the pager check
        only at the newest chunk plus a ``_PAGER_OVERLAP`` overlap for a
        marker split across the boundary. A multi-thousand-line MAC/user
        table is never rescanned whole per 4KB read."""
        # Completed output segments.
        out: List[str] = []
        # Invariant: between iterations buf holds only the trailing partial
        # line (no newline) — complete lines are drained below.
        buf = ""
        # Shadow VT100 emulator: fed the raw stream so it can answer any
        # terminal query the device blocks on (DSR cursor-position, DA) with a
        # GENERIC, correct reply computed from the real cursor — replacing the
        # old hard-coded ESC[24;80R. The captured output stays the raw device
        # bytes (below); the emulator is used only for its query replies.
        term = TerminalScreen(cols=80, rows=24)
        self._term = term
        # Any read error ends the read with what we have.
        try:
            # Overall deadline for this read.
            loop = asyncio.get_event_loop()
            deadline = loop.time() + timeout
            # Read in up to 1-second slices so idle handling can run.
            while loop.time() < deadline:
                # Out of time.
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                # Read the next chunk, waiting at most one second.
                try:
                    chunk = await asyncio.wait_for(
                        self._proc.stdout.read(4096), timeout=min(remaining, 1.0))
                except asyncio.TimeoutError:
                    # A query may have arrived just before the device went quiet
                    # (it's now blocked waiting for our reply) — flush any the
                    # emulator queued so the session can proceed.
                    if self._flush_term_replies():
                        deadline = loop.time() + timeout
                        continue
                    # buf is the current (only) partial line; the end-anchored
                    # prompt regex on its ANSI-stripped tail == the old
                    # whole-last-line check, but tolerant of a cursor-positioned
                    # prompt.
                    if buf and _PROMPT_RE.search(_ANSI_RE.sub("", buf[-_PROMPT_TAIL:])):
                        self._last_prompt = _ANSI_RE.sub(
                            "", buf[-_PROMPT_TAIL:]).rstrip().rsplit("\n", 1)[-1]
                        break
                    # Nothing yet from the device — actively re-nudge (bounded,
                    # via on_idle) to elicit a switch that only renders its
                    # prompt after an Enter. Only before ANY output (out empty
                    # AND buf empty); once bytes flow we just keep reading.
                    if on_idle is not None and not out and not buf:
                        on_idle()
                    continue
                # EOF: the channel closed.
                if not chunk:
                    break
                heartbeat.beat()  # progress: bytes arrived from the device
                # Feed the shadow emulator so it can answer any terminal query
                # this chunk carried (DSR/DA) generically — see below.
                # Update the emulator's screen state with the new bytes.
                term.feed(chunk)
                # If paging is still on despite `no page`, advance the pager (send
                # a space) and strip the marker so output isn't truncated/polluted.
                # Scan only the newest chunk + a small overlap — older text was
                # already scanned (and scrubbed) when its own chunk arrived.
                # Look at the new chunk plus a short overlap from the previous text.
                keep = max(0, len(buf) - _PAGER_OVERLAP)
                window = buf[keep:] + chunk
                # Two stream-blocking gates need a key sent before more output
                # arrives: the "-- More --" pager AND the AOS-S login banner's
                # "Press any key to continue" (the JL-series 2540/2930 legend
                # blocks here and only renders the CLI prompt once a key is
                # pressed). Answer either the moment it actually appears in the
                # stream — a fixed pre-read nudge races the banner and is lost,
                # leaving the switch blocked so a prompt-anchored read stalls the
                # full timeout and the device shows "unreachable". Strip the
                # marker so it can't truncate/pollute parsed output, then keep
                # reading toward the prompt.
                # Terminal queries (DSR cursor-position ESC[6n, DA ESC[c) block
                # the switch until answered. The emulator computed the correct
                # reply from the REAL cursor as it processed this chunk above;
                # flush it, then strip the query bytes from the captured output
                # (they're control queries, not device output) and keep reading.
                # Checked FIRST because the DSR gates everything after the banner
                # on a full-screen AOS-S CLI.
                if _QUERY_RE.search(window):
                    self._flush_term_replies()
                    # Record which terminal probe(s) the device blocked on, for
                    # the connection profile.
                    if re.search(r"\x1b\[[0-9]*n", window):
                        self._gates.add("dsr_probe")
                    if re.search(r"\x1b\[[0-9]*c", window):
                        self._gates.add("da_probe")
                    buf = buf[:keep] + _QUERY_RE.sub("", window)
                    deadline = loop.time() + timeout  # keep reading toward the prompt
                elif _PAGER_RE.search(window) or _CONTINUE_RE.search(window):
                    # Press space to continue past the pager or the banner gate.
                    try:
                        self._proc.stdin.write(" ")
                    except Exception:
                        # Channel gone: the read will end on its own.
                        pass
                    # Record which gate was seen, for the connection profile.
                    if _CONTINUE_RE.search(window):
                        self._gates.add("press_any_key")
                    if _PAGER_RE.search(window):
                        self._gates.add("pager")
                    # Strip both markers and keep reading.
                    buf = buf[:keep] + _CONTINUE_RE.sub("", _PAGER_RE.sub("", window))
                    deadline = loop.time() + timeout  # keep reading further pages
                else:
                    # Ordinary output: append it.
                    buf += chunk
                # Prompt check on the LAST line only (same semantics as the old
                # splitlines()[-1].rstrip() over the whole buffer, but bounded).
                # ANSI-strip the candidate line so a cursor-positioned prompt
                # (ESC[24;1HDIST-SW# ) still matches the end-anchored regex.
                # Drop one trailing newline (and CR) to find the last line.
                tail = buf[-_PROMPT_TAIL:]
                if tail.endswith("\n"):
                    tail = tail[:-1]
                    if tail.endswith("\r"):
                        tail = tail[:-1]
                # The last line, without escape sequences.
                last_line = _ANSI_RE.sub("", tail[tail.rfind("\n") + 1:])
                # Prompt found: remember it and return all output.
                if last_line and _PROMPT_RE.search(last_line.rstrip()):
                    self._last_prompt = last_line.rstrip()
                    out.append(buf)
                    return "".join(out)
                # Drain complete lines; keep only the trailing partial line so
                # the next iteration's scans stay O(chunk). Any newline is at
                # index >= keep (the pre-chunk buf held none).
                # Find the last newline added by this chunk.
                nl = buf.rfind("\n", keep)
                if nl != -1:
                    out.append(buf[:nl + 1])
                    buf = buf[nl + 1:]
        except Exception as e:
            # Read errors are logged at debug; return what was collected.
            logger.debug("cli read %s: %s", self.host, e)
        # Timeout or EOF: return what we have.
        return "".join(out)

    async def run(self, command: str) -> str:
        """Run one show command, return its text output (echoed command line
        stripped)."""
        # Send the command and read up to the next prompt.
        await self._send(command)
        raw = await self._read_until_prompt(timeout=self.command_timeout)
        # Strip ANSI/VT100 control sequences first: a full-screen AOS-S CLI
        # wraps output in cursor-move / scroll-region / clear escapes that would
        # otherwise pollute the parsed serial/MAC/hostname datums.
        raw = _ANSI_RE.sub("", raw)
        # Strip the echoed command line (first line) if present.
        # Keep the text after the command echo.
        text = raw
        if command in text:
            _, _, text = text.partition(command)
            text = text.lstrip("\n")
        # Command output.
        return text

    async def config(self, commands: List[str], timeout: float = 20.0) -> str:
        """Enter config mode, run each command, exit (``end``). Returns the
        concatenated output. Used for the ArubaOS cert bind (crypto-local pki +
        web-server profile). ``web-server profile`` etc. enter sub-contexts;
        ``end`` at the finish pops all the way out regardless of nesting."""
        # Output from each step, joined at the end.
        out = []
        # Enter config mode.
        await self._send("configure terminal")
        out.append(await self._read_until_prompt(timeout=timeout))
        # Run each config command and collect its output.
        for c in commands:
            await self._send(c)
            out.append(await self._read_until_prompt(timeout=timeout))
        # Leave config mode completely.
        await self._send("end")
        out.append(await self._read_until_prompt(timeout=timeout))
        # All output.
        return "".join(out)

    async def scp_put_bytes(self, data: bytes, remote_path: str) -> None:
        """SCP-upload ``data`` to ``remote_path`` on the device over the SAME SSH
        connection (ArubaOS accepts a file into flash: via SCP). Writes a 0600
        temp file locally and streams it with asyncssh.scp."""
        # Imported lazily; only needed for the upload.
        import asyncssh, os, tempfile
        # Requires an open connection.
        if self._conn is None:
            raise CliError("not connected")
        # Temp file holding the data for asyncssh.scp.
        fd, tmp = tempfile.mkstemp(suffix=".pfx")
        try:
            # Write the bytes and restrict the file to the owner.
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o600)
            # Upload over the existing SSH connection, capped at 60 seconds.
            await asyncio.wait_for(asyncssh.scp(tmp, (self._conn, remote_path)),
                                   timeout=60.0)
        finally:
            # Always delete the local temp file.
            try:
                os.unlink(tmp)
            except OSError as e:
                # Already gone: ignore.
                logger.debug("cli %s: scp tempfile unlink error: %s", self.host, e)


# ── Pure parsers (testable) ──────────────────────────────────────────────────
# Any of the MAC formats switches print: Aruba, Cisco dotted, colon/dash, or bare hex.
_MAC_TOKEN = re.compile(
    r"[0-9a-fA-F]{6}-[0-9a-fA-F]{6}|"                          # Aruba aabbcc-ddeeff
    r"[0-9a-fA-F]{4}[-.:][0-9a-fA-F]{4}[-.:][0-9a-fA-F]{4}|"   # Cisco aabb.ccdd.eeff
    r"[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}|"                # aa:bb:cc:dd:ee:ff
    r"[0-9a-fA-F]{12}")                                        # bare 12 hex


def _is_null_mac(mac: str) -> bool:
    """True for an all-zero / incomplete MAC (e.g. ``000000-000000`` in an ARP
    table with no resolved hardware address)."""
    # Remove separators; only zeros (or nothing) left means a null MAC.
    return set(re.sub(r"[^0-9a-fA-F]", "", mac or "")) <= {"0"}
# Dotted-quad IPv4 address token.
_IP_TOKEN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def parse_arp_aos_s(text: str) -> List[dict]:
    """Aruba AOS-S ``show arp`` → ``[{ip, mac, interface}]``. Columns:
    ``IP | MAC(aabbcc-ddeeff) | Type(dynamic) | Port``. The Port is optional
    (an unresolved ``000000-000000`` entry has none); such null-MAC rows are
    dropped. Port is taken only when it's a real port token (not the Type word)."""
    # One row per ARP line.
    rows = []
    # Need an IP and a real MAC on the line.
    for line in (text or "").splitlines():
        ip = _IP_TOKEN.search(line)
        mac = _MAC_TOKEN.search(line)
        if not ip or not mac or _is_null_mac(mac.group(0)):
            continue
        # tail = [Type, Port?]. Port present only when the last token is port-like
        # (digit, module/slash form like A1 or 1/2, or a named trunk like Trk2)
        # — never the Type word ("dynamic").
        # Tokens after the MAC.
        tail = line[mac.end():].split()
        port = ""
        if len(tail) >= 2 and re.match(r"^[A-Za-z]*\d+(?:/\d+)*$", tail[-1]):
            port = tail[-1]
        # Add the ARP row with a lower-case MAC.
        rows.append({"ip": ip.group(0), "mac": mac.group(0).lower(),
                     "interface": str(port)})
    # All ARP rows.
    return rows


def parse_mac_aos_s(text: str) -> List[dict]:
    """Aruba AOS-S ``show mac-address`` → ``[{mac, vlan, interface}]``. Columns:
    ``MAC(aabbcc-ddeeff) | VLAN | Port`` — VLAN precedes Port."""
    # One row per MAC line.
    rows = []
    # Need a real MAC on the line.
    for line in (text or "").splitlines():
        mac = _MAC_TOKEN.search(line)
        if not mac or _is_null_mac(mac.group(0)):
            continue
        # After the MAC come VLAN then port.
        rest = line[mac.end():].split()
        vlan = rest[0] if rest else ""
        port = rest[1] if len(rest) > 1 else ""
        # Add the MAC-table row.
        rows.append({"mac": mac.group(0).lower(), "vlan": str(vlan),
                     "interface": str(port)})
    # All MAC rows.
    return rows


def parse_mac_aos_cx(text: str) -> List[dict]:
    """Aruba AOS-CX ``show mac-address-table`` → ``[{mac, vlan, interface}]``.
    Columns: ``MAC(xx:xx:..) | VLAN | Type | Port``. Type (dynamic/static/
    port-access-security) sits between VLAN and Port, so the AOS-S parser read
    ``dynamic`` as the port; here Port is the last token (1/1/51, lag1, ...)."""
    # MAC, VLAN, type, port columns.
    result = []
    pattern = r"^\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(\d+)\s+(\S+)\s+(\S+)\s*$"
    # Match each line against the column layout.
    for line in (text or "").splitlines():
        match = re.match(pattern, line)
        # Skip the all-zero MAC.
        if match:
            mac, vlan, _, interface = match.groups()
            if mac != "00:00:00:00:00:00":
                result.append({"mac": mac.lower(), "vlan": vlan, "interface": interface})
    # All MAC rows.
    return result


def parse_port_access_clients_aos_s(text: str) -> List[dict]:
    """Aruba AOS-S ``show port-access clients`` → ``[{ip, mac, vlan, interface}]``.
    Columns: ``Port | Client Name | MAC(aabbcc-ddeeff) | IP | User Role | Type |
    VLAN(list)``. IP may be ``n/a``; VLAN may be a comma-separated list or empty.
    Anchored on the hyphenated MAC (col 3); the port is column 1; the trailing
    comma-separated integers are the VLAN list."""
    # One row per client line.
    rows = []
    # Port, then a name, then the MAC and the IP.
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+(?:/\d+)*)\s+\S+\s+"
                     r"([0-9a-fA-F]{6}-[0-9a-fA-F]{6})\s+(\S+)", line)
        # Skip lines that do not match or have a null MAC.
        if not m or _is_null_mac(m.group(2)):
            continue
        # Pull out the columns; "n/a"-style IPs become empty.
        port, mac, ip = m.group(1), m.group(2), m.group(3)
        ip = "" if ip.lower() in ("n/a", "na", "-", "") else ip
        # VLAN list at the end of the line, with spaces removed.
        vm = re.search(r"((?:\d{1,4})(?:\s*,\s*\d{1,4})*)\s*$", line)
        vlan = re.sub(r"\s+", "", vm.group(1)) if vm else ""
        # Add the client row.
        rows.append({"ip": ip, "mac": mac.lower(), "vlan": vlan,
                     "interface": str(port)})
    # All client rows.
    return rows


def parse_interfaces_aos_s(text: str) -> List[dict]:
    """Aruba AOS-S `show interfaces brief` → [{name,ip,mac,vlan,status,speed}].
    Best-effort: name=port, status from Physical Status, speed from speed token;
    IP/MAC/VLAN not in this output (SNMP path gives the full interface detail)."""
    # One row per port line.
    rows = []
    for line in (text or "").splitlines():
        # Skip blanks and header/separator/error lines.
        s = line.strip()
        if not s or s.startswith(("Status", "  Port", "---", "Admin", "Invalid", "%")):
            continue
        # Need a port name plus at least two more columns.
        toks = s.split()
        if len(toks) < 3 or not toks[0][0].isalnum():
            continue
        # First token is the port name.
        name = toks[0]
        # Admin Status | Physical Status | Speed/Type ... columns vary; find
        # an explicit up/down token for status and a speed token.
        st = "down"
        for t in toks[1:]:
            if t.lower() in ("up", "down"):
                st = t.lower()
                break
        # First number-like token is the speed.
        speed = 0
        for t in toks[1:]:
            m = re.match(r"^(\d+)([GMK]?)", t)
            if m:
                speed = int(m.group(1))
                break
        # Add the interface row (no IP/MAC/VLAN in this output).
        rows.append({"name": name, "ip": "", "mac": "", "vlan": "",
                     "status": st, "speed": speed})
    # All interface rows.
    return rows


def parse_interfaces_aos_cx(text: str) -> List[dict]:
    """Aruba AOS-CX ``show interface brief`` → [{name,ip,mac,vlan,status,speed}].
    Columns: Port | Native VLAN | Mode | Type | Enabled | Status | Reason |
    Speed | Description. Speed is the first number after Status (Reason is
    free text); error lines (``Invalid input``) are ignored."""
    result = []
    # Look at each non-blank line.
    data_lines = (text or "").splitlines()
    for line in data_lines:
        line = line.strip()
        if not line:
            continue
        # Only rows whose first token is a known port/interface name.
        parts = line.split()
        if not re.fullmatch(r'\d+/\d+/\d+|lag\d+|vlan\d+|loopback\d+|mgmt|tunnel\d+', parts[0]):
            continue

        # Port name, then an optional numeric native VLAN.
        name = parts[0]
        vlan = ""
        if len(parts) > 1 and re.match(r'^\d+$', parts[1]):
            vlan = parts[1]
        # First up/down token is the status.
        status = "down"
        for part in parts:
            if part in ["up", "down"]:
                status = part
                break
        # Speed is the first plain number after the status token.
        speed = 0
        found_status = False
        for part in parts:
            if part == status:
                found_status = True
                continue
            if found_status and re.match(r'^\d+$', part):
                speed = int(part)
                break

        # Add the interface row.
        result.append({
            "name": name,
            "ip": "",
            "mac": "",
            "vlan": vlan,
            "status": status,
            "speed": speed
        })

    # All interface rows.
    return result


def parse_arp_junos(text: str) -> List[dict]:
    """Junos `show arp` → [{ip, mac, interface}].

    Junos output order is ``MAC  IP  interface`` (not IP-then-MAC like AOS-S),
    so the interface is the trailing token after the MAC that isn't the IP."""
    rows = []
    # Need an IP and a MAC on the line.
    for line in (text or "").splitlines():
        ip = _IP_TOKEN.search(line)
        mac = _MAC_TOKEN.search(line)
        if not ip or not mac:
            continue
        # Interface: the last token after the MAC that is not the IP.
        iface = ""
        for tok in reversed(line[mac.end():].split()):
            if tok != ip.group(0):
                iface = tok
                break
        # Add the ARP row.
        rows.append({"ip": ip.group(0), "mac": mac.group(0),
                     "interface": str(iface)})
    # All ARP rows.
    return rows


def parse_mac_junos(text: str) -> List[dict]:
    """Junos `show ethernet-switching table` → [{mac, vlan, interface}]."""
    rows = []
    # Need a MAC on the line.
    for line in (text or "").splitlines():
        mac = _MAC_TOKEN.search(line)
        if not mac:
            continue
        # After the MAC come VLAN then interface.
        rest = line[mac.end():].split()
        vlan = rest[0] if rest else ""
        iface = rest[1] if len(rest) > 1 else ""
        # Add the MAC-table row.
        rows.append({"mac": mac.group(0), "vlan": str(vlan),
                     "interface": str(iface)})
    # All MAC rows.
    return rows


def parse_interfaces_junos(text: str) -> List[dict]:
    """Junos `show interfaces descriptions` → [{name,ip,mac,vlan,status,speed}]."""
    rows = []
    # Skip blanks, headers and dashed separators.
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith(("Interface", "Admin")) or set(s) <= {"-"}:
            continue
        # Need at least a name and an admin status.
        toks = s.split()
        if len(toks) < 2:
            continue
        # Name, admin status and link status; the link status decides up/down.
        name = toks[0]
        admin, link = toks[1], (toks[2] if len(toks) > 2 else "")
        status = "up" if link.lower() == "up" else "down"
        # Add the interface row.
        rows.append({"name": name, "ip": "", "mac": "", "vlan": "",
                     "status": status, "speed": 0})
    # All interface rows.
    return rows


# ── ArubaOS gateway/controller parsers (NOT AOS-S — different CLI + commands) ──
# The gateway is an ArubaOS 8 mobility gateway/controller, not an AOS-S switch, so
# `show mac-address` / `show interfaces` (AOS-S) return nothing useful. Correct
# sources:
#   ARP/IP+MAC  ← `show user-table`          (connected clients: IP col1, MAC col2)
#   MAC table   ← `show user-table` augmented by `show datapath bridge table`
#                 (user-table = client MAC+IP; datapath adds bridged MACs + VLAN)
#   VLANs       ← `show vlan`                 (authoritative list, incl. empty VLANs)
#   Interfaces  ← `show port status`          (physical-port status/speed/mode)
# Parsers ported from ntc-templates (aruba_os) + real device output.

# ArubaOS device-fingerprint "Type" column vocabulary → client OS. Longest-first
# so "Windows Mobile" wins over "Windows". Matched only in the row tail (after the
# forward-mode token) to avoid a false hit in an SSID/name.
_OS_TYPES = ["Windows Mobile", "Windows Phone", "Windows", "macOS", "OS X",
             "iPhone", "iPad", "iPod", "iOS", "Android", "Chrome OS",
             "Chromebook", "Apple TV", "AppleTV", "tvOS", "watchOS", "Ubuntu",
             "Debian", "Fedora", "Linux", "Roku", "PlayStation", "Xbox",
             "Nintendo", "Kindle", "BlackBerry", "Symbian"]
# Whole-word, case-insensitive match against the OS list.
_OS_RE = re.compile(r"(?<![\w-])(" + "|".join(re.escape(t) for t in _OS_TYPES)
                    + r")(?![\w-])", re.IGNORECASE)
# Forward-mode token that precedes the Type column.
_FWD_MODE_RE = re.compile(r"\b(?:tunnel|bridge|decrypt-tunnel|split-tunnel)\b")


def parse_user_table_gateway(text: str) -> List[dict]:
    """ArubaOS ``show user-table`` → ``[{ip, mac, os, interface}]``. IP is always
    column 1 and MAC column 2 (later columns — Name/Auth/Host Name — are
    frequently EMPTY, so whitespace-column parsing misaligns; anchoring on IP+MAC
    is robust). ``os`` is the device-fingerprint "Type" column (macOS/iPhone/…),
    read from the row tail after the forward-mode token so an SSID/name can't
    false-match. ``interface`` carries the AP name / wired port when present."""
    rows = []
    # Rows start with the IP then the MAC.
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
                     r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", line)
        # Not a client row: skip.
        if not m:
            continue
        # OS from the "Type" column: search only the tail after forward-mode
        # (tunnel/bridge) where Type|Host Name|User Type live.
        fwd = _FWD_MODE_RE.search(line, m.end())
        tail = line[fwd.end():] if fwd else line[m.end():]
        om = _OS_RE.search(tail)
        # Use the canonical spelling from _OS_TYPES for the matched OS.
        os_val = ""
        if om:
            hit = om.group(1)
            os_val = next((t for t in _OS_TYPES if t.lower() == hit.lower()), hit)
        # Add the client row.
        rows.append({"ip": m.group(1), "mac": m.group(2).lower(),
                     "os": os_val, "interface": ""})
    # All client rows.
    return rows


# Retain the old name as an alias so callers/tests referencing parse_arp_gateway
# keep working — the gateway ARP source is now the user-table.
parse_arp_gateway = parse_user_table_gateway


def parse_datapath_bridge_gateway(text: str) -> List[dict]:
    """ArubaOS ``show datapath bridge table`` → ``[{mac, vlan, interface}]``.
    Columns vary by version (MAC, VLAN, Assigned-VLAN, Destination, Flags), so
    parse tolerantly: MAC token + first VLAN-like integer + a destination token
    (tunnel/local/port)."""
    rows = []
    # Need a MAC on the line.
    for line in (text or "").splitlines():
        mac = _MAC_TOKEN.search(line)
        if not mac:
            continue
        # VLAN: first number in 1-4094; destination: a port path or tunnel/local.
        rest = line[mac.end():].split()
        vlan = next((t for t in rest if t.isdigit() and 1 <= int(t) <= 4094), "")
        dest = next((t for t in rest if ("/" in t or t.lower() in ("tunnel", "local"))), "")
        # Add the bridge-table row.
        rows.append({"mac": mac.group(0).lower(), "vlan": str(vlan), "interface": str(dest)})
    # All bridge rows.
    return rows


# Alias: the gateway MAC-table source is the datapath bridge table.
parse_mac_gateway = parse_datapath_bridge_gateway


def parse_interfaces_gateway(text: str) -> List[dict]:
    """ArubaOS ``show ip interface brief`` → ``[{name, ip, mac, vlan, status,
    speed}]``. Ported from ntc-templates ``aruba_os_show_ip_interface_brief``:
    ``<iface (two tokens)>  <ip> / <netmask>  <admin>  <protocol>``."""
    rows = []
    # Two-token interface name, IP / netmask, admin, protocol.
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\S+\s\S+)\s+(\S+)\s+/\s+(\S+)\s+(\S+)\s+(\S+)\s*$", line)
        if not m:
            continue
        # Skip header and separator rows.
        name, ip, _netmask, _admin, proto = m.groups()
        if name.lower().startswith(("interface", "----")):  # header/separator
            continue
        # Add the interface row; "unassigned" means no IP.
        rows.append({"name": name.strip(),
                     "ip": "" if ip.lower() in ("unassigned", "n/a") else ip,
                     "mac": "", "vlan": "", "status": proto.lower(), "speed": 0})
    # All interface rows.
    return rows


def parse_port_status_gateway(text: str) -> List[dict]:
    """ArubaOS gateway ``show port status`` → ``[{name, ip, mac, vlan, status,
    speed, mode}]``. Columns: ``Slot-Port | PortType | AdminState | OperState |
    PoE | Trusted | SpanningTree | PortMode | Speed | Duplex | PortError``.

    Anchor on a ``slot/port`` first token; status = OperState (col 4); speed is
    parsed from the ``<n> Gbps|Mbps`` token → Mbps int (Auto → 0); mode = PortMode
    (Access/Trunk). No IP/MAC/VLAN in this output (those come from the user-table
    / bridge). Header/separator lines have no slot-port token so they drop."""
    rows = []
    # Only rows starting with a slot/port token.
    for line in (text or "").splitlines():
        toks = line.split()
        if len(toks) < 4 or not re.match(r"^\d+/\d+(?:/\d+)?$", toks[0]):
            continue
        # Operational state column becomes the status.
        oper = toks[3].lower()
        status = "up" if oper == "up" else ("down" if oper == "down" else oper)
        # Speed in Mbps from "<n> Gbps" or "<n> Mbps".
        sm = re.search(r"\b(\d+)\s*(Gbps|Mbps)\b", line, re.IGNORECASE)
        speed = (int(sm.group(1)) * (1000 if sm.group(2).lower().startswith("g")
                 else 1)) if sm else 0
        # Port mode (Access/Trunk) when present.
        mode = toks[7] if len(toks) > 7 else ""
        # Add the port row.
        rows.append({"name": toks[0], "ip": "", "mac": "", "vlan": "",
                     "status": status, "speed": speed, "mode": mode})
    # All port rows.
    return rows


def parse_vlans_gateway(text: str) -> List[dict]:
    """ArubaOS ``show vlan`` → ``[{vlan, name, ports}]`` — the authoritative VLAN
    list (includes empty VLANs, unlike a MAC/user-table rollup). Tolerant of the
    column layout (VLAN | Name | Ports | AAA Profile): anchor on a leading VLAN
    id 1-4094, take the next token as the name, and keep the remainder as ports/
    description. Header/separator lines have no leading integer so they drop."""
    rows = []
    # Rows start with a VLAN id followed by text.
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d{1,4})\s+(\S.*?)\s*$", line)
        if not m:
            continue
        # Only valid VLAN ids.
        vid = int(m.group(1))
        if not (1 <= vid <= 4094):
            continue
        # First word is the name; the rest is ports/description.
        rest = m.group(2).split()
        name = rest[0] if rest else ""
        ports = " ".join(rest[1:]) if len(rest) > 1 else ""
        # Add the VLAN row.
        rows.append({"vlan": str(vid), "name": name, "ports": ports})
    # All VLAN rows.
    return rows


def parse_lldp_neighbors(text: str) -> List[str]:
    """Best-effort extract neighbor management IPv4 addresses from an LLDP
    neighbor listing across the Aruba/Junos families. Different platforms format
    LLDP output very differently, so rather than column-parse, scan for any
    'management address' / 'mgmt' line carrying an IPv4, plus a fallback of any
    dotted-quad on a line mentioning 'address'. Deduped, order-preserving.
    Used by the scanner's optional LLDP crawl to enqueue neighbors."""
    # Unique IPs in first-seen order.
    ips: List[str] = []
    seen = set()
    # Dotted-quad IPv4 pattern.
    ipv4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    # Only lines that mention an address or management.
    for line in (text or "").splitlines():
        low = line.lower()
        if not ("address" in low or "mgmt" in low or "management" in low):
            continue
        # Every IPv4 on those lines.
        for m in ipv4.finditer(line):
            ip = m.group(1)
            # Reject out-of-range octets.
            octs = ip.split(".")
            if any(int(o) > 255 for o in octs):
                continue
            # Skip unspecified, broadcast and loopback addresses.
            if ip in ("0.0.0.0", "255.255.255.255") or ip.startswith("127."):
                continue
            # Keep the first occurrence only.
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
    # Neighbor management IPs.
    return ips


async def cli_get_lldp_neighbors(session: CliSession, object_type: str) -> List[str]:
    """Run the vendor LLDP-neighbor command and return neighbor management IPs.
    Best-effort — returns ``[]`` on any failure (a device without LLDP simply
    doesn't extend the crawl)."""
    # Pick the family's LLDP command.
    cmd = {"aos_switch": "show lldp info remote-device",
           "cx_switch": "show lldp neighbor-info detail",
           "ex_switch": "show lldp neighbors",
           "gateway": "show ap lldp neighbors"}.get(object_type, "show lldp neighbors")
    # Run it; any failure means no neighbors.
    try:
        text = await session.run(cmd)
    except Exception as e:
        logger.debug("cli %s: LLDP neighbor query failed: %s", getattr(session, "host", "unknown"), e)
        return []
    # Extract the management IPs.
    return parse_lldp_neighbors(text)


#: LLDP commands that return the DETAILED neighbour view, per family. The
#: crawl-only ``cli_get_lldp_neighbors`` above deliberately asks for the same
#: text but keeps only management IPs; topology needs the ports and chassis ids
#: that view throws away, so it is parsed separately rather than widened (the
#: scanner's crawl contract is "a list of IPs to enqueue").
_LLDP_DETAIL_CMDS = {
    "aos_switch": "show lldp info remote-device",
    "cx_switch": "show lldp neighbor-info detail",
    "ex_switch": "show lldp neighbors",
    "gateway": "show lldp neighbor",
}


# A whole token that is a MAC in colon/dash/space, Aruba or Cisco-dotted form.
_MAC_ANY = re.compile(r"^(?:[0-9a-fA-F]{2}[\s:.-]?){5}[0-9a-fA-F]{2}$|"
                      r"^[0-9a-fA-F]{6}-[0-9a-fA-F]{6}$|"
                      r"^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$")


#: LLDP system-capability codes (B-Bridge, R-Router, ...), e.g. "B:R" / "B,W".
_LLDP_CAPS = re.compile(r"^[BRWPCSTOAHDr](?:[:,][BRWPCSTOAHDr])*$")


def _lldp_col_role(name: str) -> str:
    """Map an LLDP table column header to the record field it holds ('' if unused)."""
    # Compare letters only, lower-case.
    n = re.sub(r"[^a-z]", "", name.lower())
    # Local port column.
    if "local" in n or n in ("port", "interface", "localinterface"):
        return "local_port"
    # Remote chassis id.
    if "chassis" in n:
        return "remote_chassis"
    # Remote port description.
    if "portdesc" in n:
        return "remote_descr"
    # Remote port id.
    if n in ("portid", "portinfo", "remoteport") or n.endswith("portid"):
        return "remote_port"
    # Remote system name.
    if "sysname" in n or "systemname" in n or n == "remotename" or n == "name":
        return "remote_name"
    # Remote management address.
    if "mgmt" in n or "management" in n:
        return "remote_mgmt_ip"
    # Column not used.
    return ""


def _parse_lldp_fixed_width(text: str, normalise_mac) -> List[dict]:
    """Parse a fixed-width LLDP table by column offsets; return [] if it does not fit."""
    # Find the header row: it mentions both chassis and port.
    lines = text.splitlines()
    hdr = None
    for i, line in enumerate(lines):
        low = line.lower()
        if "chassis" in low and ("port" in low) and not low.lstrip().startswith(("chassis", "port")) \
                or ("chassis" in low and low.count("|") == 1 and "port" in low):
            hdr = i
            break
    # No header: not this layout.
    if hdr is None:
        return []
    # Header text with pipes turned into spaces.
    header = lines[hdr].replace("|", " ")
    # A dashed underline row, if present, gives exact column positions.
    dash = None
    if hdr + 1 < len(lines) and set(lines[hdr + 1].strip()) <= set("-+| "):
        dash = lines[hdr + 1].replace("+", " ").replace("|", " ")
    # Column starts from the dash runs, else from header words.
    if dash and dash.strip():
        spans = [(m.start(), m.end()) for m in re.finditer(r"-+", dash)]
        starts = [a for a, _ in spans]
    else:
        starts = [m.start() for m in re.finditer(r"\S+(?:\s\S+)*(?=\s{2,}|$)", header)]
    # Too few columns for an LLDP table.
    if len(starts) < 3:
        return []
    # Column end positions (last column runs to end of line) and their roles.
    bounds = starts + [10 ** 6]
    roles = []
    for k, st in enumerate(starts):
        roles.append(_lldp_col_role(header[st:bounds[k + 1]].strip()))
    # Without a chassis column this is not an LLDP table.
    if "remote_chassis" not in roles:
        return []
    # One record per data row.
    records = []
    for line in lines[hdr + 1:]:
        # Skip blank and separator rows.
        if not line.strip() or set(line.strip()) <= set("-+| "):
            continue
        if line.strip().lower().startswith(("number of", "total ")):
            continue  # summary trailer, not a neighbour
        # Treat the first pipe as a space so columns line up with the header.
        row = line.replace("|", " ", 1)
        rec = {"local_port": "", "remote_chassis": "", "remote_port": "",
               "remote_name": "", "remote_mgmt_ip": "", "remote_descr": ""}
        # Slice each known column by its offsets.
        for k, st in enumerate(starts):
            if not roles[k]:
                continue
            val = row[st:bounds[k + 1]].strip()
            # Truncated values ("...") are kept as they are (no-op branch).
            if val and roles[k] not in ("remote_descr",) and val.endswith("..."):
                pass
            # Store non-empty values.
            if val:
                rec[roles[k]] = val
        # Rows without a remote chassis or port are not neighbours.
        if not rec["remote_chassis"] and not rec["remote_port"]:
            continue
        # Normalise MAC-looking ids to colon form.
        if _MAC_ANY.match(rec["remote_chassis"]):
            rec["remote_chassis"] = normalise_mac(rec["remote_chassis"])
        if _MAC_ANY.match(rec["remote_port"]):
            rec["remote_port"] = normalise_mac(rec["remote_port"])
        # Keep the neighbour record.
        records.append(rec)
    # All neighbour records.
    return records


def _is_lldp_kv_layout(text: str) -> bool:
    """True when the text is key/value LLDP detail (has a ``Port :`` header line)."""
    # Any line starting with "Port:" or "Local Port:" marks the layout.
    return any(re.match(r'^\s*(?:Local\s+)?Port\s*:', line, re.IGNORECASE)
               for line in (text or "").splitlines())


def _lldp_kv_all_zero(text: str) -> bool:
    """True only when every per-port block explicitly reports zero neighbours.

    The output is split on each ``Port :`` header. Every block must carry a
    ``Neighbor Entries`` line, and every such value must be exactly ``0``. A
    block with no counter, or a non-zero / annotated / unreadable value,
    disqualifies the whole answer (edges may have been lost), so it is False.
    """
    # Split into per-port blocks; text before the first header is ignored.
    blocks = re.split(r'^\s*(?:Local\s+)?Port\s*:.*$', text or "",
                      flags=re.IGNORECASE | re.MULTILINE)[1:]
    # No port header at all: not this layout.
    if not blocks:
        return False
    for block in blocks:
        # Every "Neighbor Entries" label in the block, matched loosely.
        values = re.findall(r'^\s*Neighbor\s+Entries\s*:(.*)$', block,
                            re.IGNORECASE | re.MULTILINE)
        # A counterless block, or any value other than a bare 0, disqualifies.
        if not values or not all(re.fullmatch(r'\s*0\s*', v) for v in values):
            return False
    return True


def _parse_lldp_kv(text: str, normalise_mac) -> tuple:
    """Key/value LLDP neighbour detail (AOS-CX ``show lldp neighbor-info
    detail``, AOS-S per-port detail). Returns ``(is_kv_layout, records)``.

    Real AOS-CX prefixes every remote field with ``Neighbor`` (``Neighbor
    Chassis-ID``, ``Neighbor Chassis-Name``, ``Neighbor Port-ID``,
    ``Neighbor Management-Address``); the prefix is stripped so the older
    ``Chassis-id`` / ``System Name`` spellings map to the same fields.

    AOS-CX prints one block per PORT, including ports with ``Neighbor
    Entries : 0``; those are dropped rather than becoming phantom edges.
    A port with several neighbours repeats the Chassis fields, which starts
    a new record on the same local port.
    """
    # The layout is key/value if any line starts with "Port:" or "Local Port:".
    lines = text.splitlines()
    # Not this layout.
    if not _is_lldp_kv_layout(text):
        return (False, [])

    # Finished records and the record being built.
    records = []
    rec = None

    def flush(record):
        """Keep a record unless it was marked empty or has no remote data."""
        # Port reported zero neighbours: drop.
        if record.get("_none"):
            return
        # Keep only records with some remote data.
        if any(record.get(k) for k in ["remote_chassis", "remote_port", "remote_name", "remote_mgmt_ip"]):
            record.pop("_none", None)
            records.append(record)

    # Read each "key : value" line.
    for line in lines:
        if not line.strip() or ':' not in line:
            continue
        # Split key and value; reduce the key to lower-case letters and digits.
        key, value = line.split(':', 1)
        value = value.strip()
        k = re.sub(r'[^a-z0-9]', '', key.lower())
        # Drop the "Neighbor" prefix so old and new spellings match.
        if k.startswith('neighbor') and k != 'neighborentries' and not k.startswith('neighborentries'):
            k = k[len('neighbor'):]

        # A new port block: finish the previous record and start a new one.
        if k == 'port' or k == 'localport':
            if rec:
                flush(rec)
            rec = {"local_port": value, "remote_chassis": "", "remote_port": "", "remote_name": "", "remote_mgmt_ip": "", "remote_descr": ""}
            continue

        # Ignore fields before the first port line.
        if not rec:
            continue
        # "Neighbor Entries: 0" marks the port as having no neighbour.
        if k == 'neighborentries':
            try:
                if int(value) == 0:
                    rec["_none"] = True
            except ValueError:
                # Not a number: ignore.
                pass
            continue
        # Chassis id: a repeat on the same port starts another neighbour record.
        if k == 'chassisid':
            if rec["remote_chassis"]:
                flush(rec)
                rec = {"local_port": rec["local_port"], "remote_chassis": "", "remote_port": "", "remote_name": "", "remote_mgmt_ip": "", "remote_descr": ""}
            rec["remote_chassis"] = normalise_mac(value)
        elif k == 'chassisname' or k == 'systemname':
            # System name: a repeat also starts another neighbour record.
            if rec["remote_name"]:
                flush(rec)
                rec = {"local_port": rec["local_port"], "remote_chassis": "", "remote_port": "", "remote_name": "", "remote_mgmt_ip": "", "remote_descr": ""}
            rec["remote_name"] = value
        elif k == 'chassisdescription' or k == 'systemdescription':
            # System description.
            rec["remote_descr"] = value
        elif k == 'portdesc' or k == 'portdescription':
            # Port description, used only if no system description was seen.
            if not rec["remote_descr"]:
                rec["remote_descr"] = value
        elif k == 'portid':
            # Remote port id.
            rec["remote_port"] = value
        elif k == 'managementaddress' or k == 'mgmtaddress' or k == 'managementaddressipv4':
            # First management address wins.
            if not rec["remote_mgmt_ip"] and value:
                rec["remote_mgmt_ip"] = value

    # Finish the last record.
    if rec:
        flush(rec)

    # Layout recognised, with its records.
    return (True, records)


def _parse_lldp_detail_raw(text: str, object_type: str = "") -> List[dict]:
    """Parse LLDP neighbour detail text in any supported layout into neighbour records."""
    # Nothing to parse.
    if not text or not text.strip():
        return []

    # MAC normalisation helper
    def normalise_mac(mac_str):
        """Colon-form lower-case MAC when the text holds 12 hex digits, else the trimmed text."""
        import re
        # Keep hex digits only.
        cleaned = re.sub(r'[^0-9a-fA-F]', '', mac_str)
        if len(cleaned) == 12:
            return ':'.join([cleaned[i:i+2].lower() for i in range(0, 12, 2)])
        # Not a MAC: return as given.
        return mac_str.strip()

    # Key/value blocks. Once the layout is recognised its answer is final,
    # even when empty: falling through let the column parsers tokenise lines
    # like "Neighbor Chassis-ID : 84:16:..." into edges with local_port ":"
    # and a MAC (or "x86_64") as the neighbour name -- a full-mesh junk map.
    try:
        is_kv, records = _parse_lldp_kv(text, normalise_mac)
        if is_kv:
            return records
    except Exception:
        logger.warning("lldp detail: key/value parser raised on %d bytes of "
                       "output; falling through to the other layouts",
                       len(text), exc_info=True)

    # Fixed-width tables (AOS-S, some CX/Junos layouts): slice by column
    # offsets instead of whitespace tokens. Tokenising breaks as soon as a
    # ChassisId or PortId is itself a spaced/dashed MAC ("c46237-05583c",
    # "38 63 bb 44 f7 d8"), which shifted every later field one column over.
    try:
        records = _parse_lldp_fixed_width(text, normalise_mac)
        if records:
            return records
    except Exception:
        logger.warning("lldp detail: fixed-width parser raised on %d bytes; "
                       "falling through", len(text), exc_info=True)

    # Try FORMAT A (AOS-S pipe-table)
    try:
        # Look for the "LocalPort ... ChassisId" header, then parse rows after it.
        lines = text.splitlines()
        header_found = False
        records = []
        for line in lines:
            if not header_found and "LocalPort" in line and "ChassisId" in line:
                header_found = True
                continue
            # Skip rows before the header, blanks and separators.
            if not header_found or not line.strip() or line.startswith("-"):
                continue
            # Local port on the left of the pipe, neighbour data on the right.
            parts = line.split("|", 1)
            if len(parts) < 2 or not parts[0].strip():
                continue
            local_port = parts[0].strip()
            right_side = parts[1]
            tokens = right_side.split()
            # Need at least the six chassis-id octets.
            if len(tokens) < 6:
                continue
            # Chassis id is six space-separated octets; then port, description, name.
            chassis_id = " ".join(tokens[:6])
            remote_chassis = normalise_mac(chassis_id)
            remote_port = tokens[6] if len(tokens) > 6 else ""
            remote_name = tokens[-1] if len(tokens) > 7 else ""
            remote_descr = " ".join(tokens[7:-1]) if len(tokens) > 8 else ""
            # Add the neighbour record.
            records.append({
                "local_port": local_port,
                "remote_chassis": remote_chassis,
                "remote_port": remote_port,
                "remote_name": remote_name,
                "remote_mgmt_ip": "",
                "remote_descr": remote_descr
            })
        # Use this layout only if it produced records.
        if records:
            return records
    except Exception:
        logger.warning("lldp detail: FORMAT A parser raised on %d bytes of "
                       "output; falling through to the generic layout",
                       len(text), exc_info=True)

    # Try generic column-table parser (FORMAT C and D)
    try:
        # Find the header row that mentions "chassis".
        lines = text.splitlines()
        header_line_index = -1
        for i, line in enumerate(lines):
            if "chassis" in line.lower():
                header_line_index = i
                break
        # No header: nothing to parse.
        if header_line_index == -1:
            return []
        # One record per row; seen avoids duplicate neighbours.
        header_tokens = lines[header_line_index].split()
        records = []
        seen = set()
        # Walk the rows after the header.
        for i in range(header_line_index + 1, len(lines)):
            line = lines[i]
            # Skip blanks and separators.
            if not line.strip() or line.startswith("-"):
                continue
            # Split into tokens.
            tokens = line.split()
            if not tokens:
                continue
            # A bad row is skipped, not fatal.
            try:
                # The chassis id is the first token with 12 hex digits.
                chassis_idx = -1
                for j, token in enumerate(tokens):
                    normalized = normalise_mac(token)
                    if normalized != token and len(re.sub(r'[^0-9a-fA-F]', '', token)) == 12:
                        chassis_idx = j
                        break
                    elif len(re.sub(r'[^0-9a-fA-F]', '', token)) == 12:
                        chassis_idx = j
                        break
                # No chassis id: not a neighbour row.
                if chassis_idx == -1:
                    continue
                # Port id normally follows the chassis id.
                remote_chassis = normalise_mac(tokens[chassis_idx])
                port_idx = chassis_idx + 1
                # AOS-8 gateways print a Capability column ("B:R") between
                # Chassis-ID and Port-ID; it is not the remote port.
                if port_idx < len(tokens) and _LLDP_CAPS.match(tokens[port_idx]):
                    port_idx += 1
                # Remote port, remote name (last token) and local port (first token).
                remote_port = tokens[port_idx] if port_idx < len(tokens) else ""
                remote_name = tokens[-1]
                local_port = tokens[0]
                # Prefer the token just before the chassis id as the local port.
                if chassis_idx > 0 and tokens[chassis_idx - 1] not in ["-", "ae0"]:
                    local_port = tokens[chassis_idx - 1]
                # Skip duplicates.
                record_key = (local_port, remote_chassis, remote_port)
                if record_key in seen:
                    continue
                # Record and keep this neighbour.
                seen.add(record_key)
                records.append({
                    "local_port": local_port,
                    "remote_chassis": remote_chassis,
                    "remote_port": remote_port,
                    "remote_name": remote_name,
                    "remote_mgmt_ip": "",
                    "remote_descr": ""
                })
            except Exception:
                # Unparseable row: skip.
                continue
        # Return what this layout found.
        if records:
            return records
    except Exception:
        logger.warning("lldp detail: generic column parser raised on %d bytes "
                       "of output", len(text), exc_info=True)

    # No layout matched.
    return []



def parse_lldp_detail(text: str, object_type: str = "") -> List[dict]:
    """Structured LLDP neighbours, de-duplicated.

    Dedup lives here rather than in each layout parser because there are three
    return paths inside the worker and a new vendor layout would silently skip
    it. A switch can legitimately report the same neighbour twice — once per
    LLDP TLV refresh in a paged capture, or once per member of a LAG — and a
    duplicated edge draws a duplicated link on the map.

    Keeps the first occurrence and lets later duplicates fill in fields the
    first one left blank, so a terse row followed by a detailed one yields one
    complete edge rather than two partial ones.

    Raises rather than swallowing: this used to wrap the parse in
    ``except Exception: return []``, which made a parser crash indistinguishable
    from "this device has no neighbours" — the caller turned both into a
    SUCCESS envelope with empty data, so a vendor firmware changing its output
    format became "zero edges, forever, silently". An empty list now means
    exactly one thing: the parse ran and found no neighbours.
    """
    # Parse with whichever layout matches.
    rows = _parse_lldp_detail_raw(text, object_type)
    # Unique records in order, plus an index by (local port, chassis, remote port).
    out: List[dict] = []
    index: Dict[tuple, dict] = {}
    # Merge each row into the result.
    for row in rows or []:
        # Ignore anything that is not a record.
        if not isinstance(row, dict):
            continue
        # Identity of one edge.
        key = (row.get("local_port", ""), row.get("remote_chassis", ""),
               row.get("remote_port", ""))
        # Duplicate: fill in blanks on the first copy and drop this one.
        if key in index:
            kept = index[key]
            for field, value in row.items():
                if value and not kept.get(field):
                    kept[field] = value
            continue
        # First time seen: keep it.
        index[key] = row
        out.append(row)
    # De-duplicated neighbours.
    return out


def _neighbor_name_key(name: str) -> str:
    """Canonicalise neighbour names for cross-protocol dedup keys only."""
    # Lower-cased, trimmed name.
    raw = (name or "").strip().lower()
    # Empty stays empty.
    if not raw:
        return ""
    # MAC/number-looking names are kept whole.
    if re.match(r"^[0-9a-f:.-]+$", raw, re.I):
        return raw
    # Hostnames: drop the domain part.
    return raw.split(".", 1)[0]


#: CDP detail commands. CDP is a fallback adjacency source for gear that
#: speaks it instead of (or as well as) LLDP; failures are never fatal.
_CDP_DETAIL_CMDS = {
    "aos_switch": "show cdp neighbors detail",
    "cx_switch": "show cdp neighbors detail",
}


def parse_cdp_detail(text: str) -> List[dict]:
    """Parse ``show cdp neighbors detail`` (Cisco-style key/value blocks)."""
    # Finished records and the block being read.
    out: List[dict] = []
    rec: Dict[str, str] = {}

    def flush():
        """Save the current block as a record if it has a device name, then reset it."""
        if rec.get("remote_name"):
            out.append({"local_port": rec.get("local_port", ""),
                        "remote_chassis": "",
                        "remote_port": rec.get("remote_port", ""),
                        "remote_name": rec.get("remote_name", ""),
                        "remote_mgmt_ip": rec.get("remote_mgmt_ip", ""),
                        "remote_descr": rec.get("remote_descr", "")})
        # Start the next block empty.
        rec.clear()

    # Read each line of the detail output.
    for line in (text or "").splitlines():
        st = line.strip()
        low = st.lower()
        # Skip separators and blanks.
        if st.startswith("---") or not st:
            continue
        # "Device ID:" starts a new neighbour block; short hostname unless it looks like a MAC.
        m = re.match(r"device[- ]id\s*:\s*(.+)", st, re.I)
        if m:
            flush()
            rec["remote_name"] = m.group(1).strip().split(".")[0] if not re.match(r"^[0-9a-f:.-]+$", m.group(1).strip(), re.I) else m.group(1).strip()
            continue
        # "Interface: X, Port ID: Y" gives local and remote ports.
        m = re.match(r"interface\s*:\s*([^,]+),?\s*(?:port id.*?:\s*(\S+))?", st, re.I)
        if m:
            rec["local_port"] = m.group(1).strip()
            if m.group(2):
                rec["remote_port"] = m.group(2).strip()
            continue
        # Separate "Port ID:" line, if not already set.
        m = re.match(r"port[- ]id.*?:\s*(.+)", st, re.I)
        if m and "remote_port" not in rec:
            rec["remote_port"] = m.group(1).strip()
            continue
        # First IPv4 management address.
        m = re.match(r"(?:ip(?:v4)? address|management address.*?|address)\s*:\s*(\d+\.\d+\.\d+\.\d+)", st, re.I)
        if m and not rec.get("remote_mgmt_ip"):
            rec["remote_mgmt_ip"] = m.group(1)
            continue
        # Platform line describes the neighbour.
        m = re.match(r"platform\s*:\s*([^,]+)", st, re.I)
        if m:
            rec["remote_descr"] = m.group(1).strip()
    # Save the last block.
    flush()
    return out


#: Substrings that mean "the device refused the command", not "no neighbours".
#: A device with LLDP disabled/unsupported answers this way, and that is a
#: legitimate empty result — but it must be told apart from a parse that
#: genuinely saw zero neighbours, so it is detected explicitly and logged.
_LLDP_REJECT_MARKERS = (
    "invalid input", "invalid command", "unknown command",
    "incomplete command", "% error", "not supported", "ambiguous input",
    "syntax error",
)


def _lldp_cmd_rejected(text: str) -> bool:
    """True when the CLI answered with a rejection rather than LLDP output."""
    # Case-insensitive search for any rejection marker.
    low = (text or "").lower()
    return any(m in low for m in _LLDP_REJECT_MARKERS)


async def cli_get_lldp_detail(session: CliSession, object_type: str) -> List[dict]:
    """Run the vendor LLDP-neighbour command and return structured link records.

    Unlike ``cli_get_lldp_neighbors`` (which reduces the same output to a list
    of management IPs for the scanner's crawl), this keeps the local port,
    remote chassis id, remote port and remote system name — the four fields a
    topology edge is made of.

    An empty list means ONE thing: the device was asked and reported no
    neighbours. It deliberately no longer means "we could not ask".

    A device with LLDP disabled, or whose CLI rejects the command, still
    contributes no edges rather than failing the topology build — that part of
    the original intent stands — but it is detected explicitly and logged, not
    inferred from an empty parse. Transport failures (timeout, dropped PTY,
    paging stall) now PROPAGATE, so ``_with_session`` renders them as an ERROR
    envelope exactly like arp/mac/interfaces. Previously every one of those
    states collapsed into ``[]`` → ``status: SUCCESS, data: []``, so the hub
    could not tell "this node genuinely has no edges, fill it in from MAC
    inference" from "we failed to ask".
    """
    # Family's LLDP detail command (generic fallback).
    cmd = _LLDP_DETAIL_CMDS.get(object_type, "show lldp neighbors")
    text = await session.run(cmd)
    # Command rejected: LLDP not available here, so no edges.
    if _lldp_cmd_rejected(text):
        logger.warning("cli lldp detail: %s rejected %r — treating as no LLDP "
                       "on this device (no edges contributed)", object_type, cmd)
        return []
    # Parse the output into neighbour records.
    rows = parse_lldp_detail(text, object_type)
    if not rows and text and text.strip() and not _lldp_kv_all_zero(text):
        # A recognised key/value layout with every port at "Neighbor Entries : 0"
        # is a legitimate "no neighbours" answer, not a gap (nw#309).
        # Non-empty output that matched no layout: a parser gap, not an answer.
        # Surfaced at warning so a vendor format change is visible instead of
        # quietly reducing the device to zero edges.
        logger.warning("cli lldp detail: %s returned %d bytes for %r that no "
                       "parser understood — 0 edges (possible parser gap)",
                       object_type, len(text), cmd)
    # Also ask CDP on families that support it, adding neighbours LLDP missed.
    cdp_cmd = _CDP_DETAIL_CMDS.get(object_type)
    if cdp_cmd:
        try:
            cdp_text = await session.run(cdp_cmd)
            # (local port, neighbour name) pairs already known from LLDP.
            if not _lldp_cmd_rejected(cdp_text):
                seen = {(r.get("local_port"), _neighbor_name_key(r.get("remote_name")))
                        for r in rows}
                # Parse CDP output; warn when non-empty output parsed to nothing.
                cdp_rows = parse_cdp_detail(cdp_text)
                if not cdp_rows and cdp_text and cdp_text.strip():
                    logger.warning("cli cdp detail: %s returned %d bytes for %r that no "
                                   "parser understood — 0 edges (possible parser gap)",
                                   object_type, len(cdp_text), cdp_cmd)
                # Add only new neighbours.
                for r in cdp_rows:
                    key = (r.get("local_port"), _neighbor_name_key(r.get("remote_name")))
                    if key not in seen:
                        rows.append(r)
                        seen.add(key)
        except Exception as e:
            # CDP is optional: log and continue with LLDP results.
            logger.info("cli cdp detail: %s %r failed (%s) — LLDP only",
                        object_type, cdp_cmd, e)
    # All neighbour records.
    return rows


# object_type → (arp, mac, interfaces) parser triple
PARSERS: Dict[str, Any] = {
    "aos_switch": (parse_arp_aos_s, parse_mac_aos_s, parse_interfaces_aos_s),
    "ex_switch":  (parse_arp_junos, parse_mac_junos, parse_interfaces_junos),
    "gateway":    (parse_arp_gateway, parse_mac_gateway, parse_port_status_gateway),
    # AOS-CX is REST-first; if CLI is forced, the AOS-S parsers are a close
    # enough fallback for Aruba's CLI family.
    "cx_switch":  (parse_arp_aos_s, parse_mac_aos_cx, parse_interfaces_aos_cx),
}

# object_type → VLAN parser. The ``show vlan`` layout is close enough across the
# Aruba/generic families that the tolerant gateway parser covers all of them.
VLAN_PARSERS: Dict[str, Any] = {
    "gateway": parse_vlans_gateway, "aos_switch": parse_vlans_gateway,
    "cx_switch": parse_vlans_gateway, "ex_switch": parse_vlans_gateway,
}


# ── High-level async gathers (the SshCliDriver calls these) ──────────────────
async def cli_get_device_info(session: CliSession, object_type: str) -> dict:
    """Run the vendor ``info`` show command and parse model/serial/firmware from
    its text (best-effort). Raises :class:`CliError` on command failure."""
    # Reuse the vendor "info" command via run(); model/firmware parsed from the
    # raw text best-effort.
    info_cmd = {"aos_switch": "show system",
                "ex_switch": "show version",
                "cx_switch": "show version",
                # ArubaOS gateway: `show version` carries the OS name + version
                # (wanted for NetBox platform / software_version).
                "gateway": "show version"}.get(object_type, "show version")
    try:
        # Run the info command; a failure is fatal for this gather.
        text = await session.run(info_cmd)
    except Exception as e:
        raise CliError(f"info command failed: {e}")
    # Firmware trains differ in which spelling they accept (`show system` vs
    # `show system-information` / `show system information` on AOS-S). A
    # rejected command still "succeeds" with an error banner, which left every
    # identity datum blank — try the alternates before giving up.
    if _cli_rejected(text):
        # Try the alternate spellings until one is accepted.
        for alt in _INFO_ALTERNATES.get(object_type, ()):
            # Skip the one we already tried.
            if alt == info_cmd:
                continue
            # A failing alternate is just skipped.
            try:
                alt_text = await session.run(alt)
            except Exception as e:  # noqa: BLE001
                logger.debug("cli_get_device_info: alternate command %r failed: %s", alt, e)
                continue
            # Accepted: use its output.
            if not _cli_rejected(alt_text):
                logger.info("cli_get_device_info: %r rejected, using %r", info_cmd, alt)
                text = alt_text
                break
        else:
            # None accepted: log and continue with the error text.
            logger.warning("cli_get_device_info: %s info command rejected: %s",
                           object_type, (text or "").strip()[:120])
    # The hardware identity (serial / base MAC / product) isn't in `show version`
    # on AOS-CX (`show system` has it) or ArubaOS gateways (`show inventory`).
    # Best-effort: a failure here only costs the identity datums.
    id_cmd = {"cx_switch": "show system", "gateway": "show inventory",
              # AOS-S `show system` has serial + base MAC but no model.
              "aos_switch": "show modules"}.get(object_type)
    # Run the identity command; discard rejected output.
    id_text = ""
    if id_cmd:
        try:
            id_text = await session.run(id_cmd) or ""
        except Exception as e:  # noqa: BLE001
            logger.debug("cli_get_device_info: %r failed: %s", id_cmd, e)
        if _cli_rejected(id_text):
            id_text = ""
    # Search both outputs together for the base MAC.
    full = f"{text or ''}\n{id_text}"
    mac = _base_mac_from(full)
    if not mac and object_type == "gateway":
        # Older ArubaOS inventories may omit 'HW MAC Addr'; the VLAN 1 SVI
        # carries the burned-in base MAC ("Interface address is …").
        try:
            vtext = await session.run("show interface vlan 1") or ""
            if not _cli_rejected(vtext):
                mac = _base_mac_from(vtext)
        except Exception as e:  # noqa: BLE001
            logger.debug("cli_get_device_info: vlan 1 mac fallback failed: %s", e)
    # OS name for NetBox (platform). Detect the family from the version banner;
    # fall back to a sensible default per object_type.
    _os_m = re.search(r"\b(ArubaOS-CX|ArubaOS|AOS-CX|AOS-S|JUNOS|Junos)\b", text or "", re.IGNORECASE)
    os_name = _os_m.group(1) if _os_m else {"gateway": "ArubaOS", "cx_switch": "ArubaOS-CX",
                                            "aos_switch": "AOS-S", "ex_switch": "Junos"}.get(object_type, "")
    # Configured hostname (system name) so the hub can reconcile the stored NW
    # Devices display name to what's actually set on the box: prefer the info
    # command's 'System Name' field, fall back to the live CLI prompt token.
    hostname = _hostname_from_text(full) or _hostname_from_prompt(
        getattr(session, "_last_prompt", ""))
    # Explicit model fields win over the SKU-token guess; the guess prefers the
    # version banner because `show inventory` lists sensor parts (e.g. LM75).
    model = (_model_from(id_text, guess=False) or _model_from(text, guess=False)
             or _first_hw_token(text) or _first_hw_token(id_text))
    explicit_model = bool(_model_from(id_text, guess=False) or _model_from(text, guess=False))
    serial = _serial_from(id_text) or _serial_from(text)
    if not (serial and mac and explicit_model):
        # Unparsed identity: log the raw output so the format can be taught.
        logger.info("cli_get_device_info: %s %s incomplete identity (serial=%r mac=%r "
                    "model=%r%s) — info %r:\n%s\n--- id %r:\n%s", object_type, hostname_hint(session),
                    serial, mac, model, "" if explicit_model else " guessed", info_cmd,
                    (text or "")[:1500], id_cmd, (id_text or "")[:2500])
    # Identity datums for the driver.
    return {"model": model,
            "serial": serial,
            "firmware": _firmware_from(text), "os": os_name, "hostname": hostname,
            "mac": mac, "interfaces_count": 0}


async def cli_get_arp(session: CliSession, object_type: str) -> List[dict]:
    """Run the vendor ARP show command and return ``[{ip, mac, interface}]``."""
    arp_cmd = {"aos_switch": "show arp", "ex_switch": "show arp",
               "cx_switch": "show arp",
               # ArubaOS gateway: the user-table holds the client IP↔MAC bindings
               # (there is no useful `show arp` for wireless clients).
               "gateway": "show user-table"}.get(object_type, "show arp")
    # Run the command and parse with the family's ARP parser (AOS-S fallback).
    text = await session.run(arp_cmd)
    return PARSERS.get(object_type, PARSERS["aos_switch"])[0](text)


async def cli_get_mac_table(session: CliSession, object_type: str) -> List[dict]:
    """Run the vendor MAC-table show command and return ``[{mac, vlan, interface}]``."""
    mac_cmd = {"aos_switch": "show mac-address", "ex_switch": "show ethernet-switching table",
               "cx_switch": "show mac-address-table",
               # ArubaOS gateway: `show mac-address` is a switch command; the
               # bridge/MAC table lives in the datapath.
               "gateway": "show datapath bridge table"}.get(
               object_type, "show mac-address")
    # Run the command and parse with the family's MAC parser (AOS-S fallback).
    text = await session.run(mac_cmd)
    return PARSERS.get(object_type, PARSERS["aos_switch"])[1](text)


def _err(message: str, data: Any = None) -> dict:
    """Standard ERROR envelope (mirrors nw_engine._err) for the cert-install
    helpers, which return an envelope rather than a parsed list."""
    # Error envelope, with optional data.
    out = {"status": "ERROR", "message": message}
    if data is not None:
        out["data"] = data
    return out


def _build_pkcs12(fullchain: str, privkey: str, name: str, password: str) -> bytes:
    """Bundle the LE fullchain + private key into a PKCS#12 (.pfx) — the format
    ArubaOS imports for a server cert (cert + key in one file). Uses the
    ``cryptography`` lib (an asyncssh dependency, so always present)."""
    # Imported lazily; only needed for the cert install.
    import re as _re
    from cryptography.hazmat.primitives.serialization import pkcs12, BestAvailableEncryption
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.x509 import load_pem_x509_certificate
    # Load the private key and every certificate block in the chain.
    key = load_pem_private_key(privkey.encode(), password=None)
    blocks = _re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                         fullchain, _re.DOTALL)
    certs = [load_pem_x509_certificate(b.encode()) for b in blocks]
    # A chain with no certificates cannot be installed.
    if not certs:
        raise CliError("no certificate found in fullchain")
    # First cert is the leaf; the rest are CA certs.
    leaf, cas = certs[0], (certs[1:] or None)
    return pkcs12.serialize_key_and_certificates(
        name=name.encode(), key=key, cert=leaf, cas=cas,
        encryption_algorithm=BestAvailableEncryption(password.encode()))


async def cli_install_cert_gateway(session: CliSession, fullchain: str, privkey: str,
                                   chain: str, domain: str) -> dict:
    """Install an LE server cert on an ArubaOS mobility gateway/controller over
    SSH. Workflow (ArubaOS 8): build a PKCS#12, SCP it into flash:, import it
    (``crypto pki-import pfx serverCert``), then bind it to the web server
    (``crypto-local pki SERVERCERT`` + ``web-server profile / switch-cert``) and
    save. Captures every command's output so a failure is diagnosable. Returns
    the standard ``{status, message}`` envelope."""
    import re as _re
    import secrets as _secrets
    # Safe file/cert name derived from the domain.
    name = _re.sub(r"[^A-Za-z0-9._-]", "_", domain) or "lm-cert"
    fname = f"{name}.pfx"
    # ArubaOS pfx passphrase must avoid ' $ & ( ) | \ " ; < > ? — hex is safe.
    passphrase = _secrets.token_hex(12)
    # Build the PKCS#12 bundle; fail early if that does not work.
    try:
        pfx = _build_pkcs12(fullchain, privkey, name, passphrase)
    except Exception as e:  # noqa: BLE001
        logger.debug("gateway: PKCS#12 build failed: %s", e, exc_info=True)
        return _err(f"gateway: PKCS#12 build failed: {e}")

    # Output of each step, for diagnosis.
    log = []
    try:
        # 1. Upload the .pfx into flash: over SCP (same SSH connection).
        await session.scp_put_bytes(pfx, f"flash/{fname}")
        log.append(f"uploaded flash/{fname} ({len(pfx)} bytes)")
        # 2. Import the server cert (exec/privileged mode).
        imp = await session.run(
            f"crypto pki-import pfx serverCert {name} {fname} {passphrase}")
        log.append("import: " + " ".join(imp.split())[:300])
        # 3. Bind: register the server cert + point the web server at it, save.
        cfg = await session.config([
            f"crypto-local pki SERVERCERT {name} {fname}",
            "web-server profile",
            f"switch-cert {name}",
        ])
        log.append("bind: " + " ".join(cfg.split())[:300])
        # Save the configuration.
        save = await session.run("write memory")
        log.append("save: " + " ".join(save.split())[:120])
    except CliError as e:
        logger.debug("gateway cert install CliError: %s", e, exc_info=True)
        # Return the log with the error so the failure point is visible.
        return _err(f"gateway cert install: {e}", {"log": log})
    except Exception as e:  # noqa: BLE001
        logger.debug("gateway cert install unexpected error: %s", e, exc_info=True)
        # Unexpected error: same envelope.
        return _err(f"gateway cert install: {e}", {"log": log})

    # Best-effort error detection in the captured output.
    joined = " ".join(log).lower()
    # Any error-looking word in the output means the install may have failed.
    for marker in ("error", "invalid", "% ", "failed", "cannot"):
        if marker in joined:
            return _err(f"gateway cert install may have failed (device said: "
                        f"{'; '.join(log)})", {"log": log})
    # All steps look clean.
    return {"status": "SUCCESS",
            "message": f"imported {name} + bound to web-server on {session.host}",
            "log": log}


async def cli_get_interfaces(session: CliSession, object_type: str) -> List[dict]:
    """Run the vendor interface show command and return
    ``[{name, ip, mac, vlan, status, speed}]`` (IP/MAC/VLAN best-effort)."""
    if_cmd = {"aos_switch": "show interfaces brief", "ex_switch": "show interfaces descriptions",
              "cx_switch": "show interface brief",
              # ArubaOS gateway: physical-port status via `show port status`.
              "gateway": "show port status"}.get(
              object_type, "show interfaces")
    # Run the command and parse with the family's interface parser (AOS-S fallback).
    text = await session.run(if_cmd)
    return PARSERS.get(object_type, PARSERS["aos_switch"])[2](text)


async def cli_get_vlans(session: CliSession, object_type: str) -> List[dict]:
    """Run the vendor VLAN show command and return ``[{vlan, name, ports}]`` —
    the authoritative VLAN list (``show vlan`` on the ArubaOS gateway)."""
    vlan_cmd = {"aos_switch": "show vlans", "ex_switch": "show vlans",
                "cx_switch": "show vlan",
                "gateway": "show vlan"}.get(object_type, "show vlan")
    # Run the command and parse with the family's VLAN parser.
    text = await session.run(vlan_cmd)
    return VLAN_PARSERS.get(object_type, parse_vlans_gateway)(text)


def hostname_hint(session) -> str:
    """Hostname from the session's last prompt, or "?" (for log messages)."""
    return _hostname_from_prompt(getattr(session, "_last_prompt", "")) or "?"


# Other spellings of the AOS-S system-info command, tried when the first is rejected.
_INFO_ALTERNATES = {
    "aos_switch": ("show system", "show system-information", "show system information"),
}

# CLI error banners that mean "command rejected".
_CLI_REJECT_RE = re.compile(
    r"(?im)^\s*(?:%\s*)?(?:invalid input|unknown command|incomplete command|"
    r"command not found|syntax error|parse error)")


def _cli_rejected(text: str) -> bool:
    """True when a show command came back as the CLI's error banner."""
    return bool(_CLI_REJECT_RE.search(text or ""))


def _first_hw_token(text: str) -> str:
    """First token that looks like a hardware model number, else ''."""
    m = re.search(r"\b([A-Z]{2,4}[-\s]?\d{2,4}[A-Z]*)\b", text or "")
    return m.group(1) if m else ""


def _hostname_from_text(text: str) -> str:
    """Best-effort configured hostname from an ``info`` show command — the
    'System Name'/'Hostname'/'Name' field AOS-S ``show system-information`` (and
    friends) print. Empty when no such line is present."""
    # First "System Name"/"Hostname"/"Name" field value.
    m = re.search(r"(?im)^\s*(?:system name|hostname|host name|name)\s*[:=]\s*(\S+)",
                  text or "")
    return m.group(1).strip() if m else ""


# ArubaOS prompt: "(host)" plus optional mode, node and "*" markers, then > or #.
_ARUBAOS_PROMPT_RE = re.compile(
    r"^\(([\w][\w.\-]{0,62})\)\s*(?:\([^)]*\)\s*)?\*?\s*(?:\[[^\]]*\]\s*)?\*?\s*[>#]\s*$")


def _hostname_from_prompt(prompt: str) -> str:
    """Cross-vendor hostname fallback: the CLI prompt token (the switch renders
    ``<hostname>#`` / ``<hostname>(config)#``). Strips ANSI, the trailing
    prompt char, and any ``(config…)`` mode suffix. Rejects a prompt with
    embedded whitespace (banner noise, not a clean hostname)."""
    # Strip escapes and spaces; nothing left means no hostname.
    p = _ANSI_RE.sub("", str(prompt or "")).strip()
    if not p:
        return ""
    # Use the last line only.
    p = p.splitlines()[-1].strip()
    # ArubaOS gateway/controller: "(host) #", "(host) *#", "(host) (config) #",
    # "(host) [mynode] #" — the hostname is the leading parenthesized token.
    m = _ARUBAOS_PROMPT_RE.match(p)
    if m:
        return m.group(1)
    p = re.sub(r"[>#]\s*$", "", p).strip()   # drop the prompt char
    p = re.sub(r"\(.*\)$", "", p).strip()    # drop a (config…) mode suffix
    # Empty or containing spaces: not a hostname.
    if not p or any(c.isspace() for c in p):
        return ""
    # Clean hostname.
    return p


# A serial value: alphanumeric start, at least four characters.
_SERIAL_VAL = r"([A-Za-z0-9][A-Za-z0-9\-]{3,})"
_SERIAL_RES = (
    # AOS-CX `show system`: "Chassis Serial Nbr : SG9ZKMR0F4"
    re.compile(r"(?i)chassis\s+serial(?:\s*(?:nbr|number|no\.?))?\s*[:=]\s*" + _SERIAL_VAL),
    # ArubaOS `show inventory`: "System Serial#  : CW0012345 (Date:...)"
    re.compile(r"(?i)system\s+serial\s*(?:#|nbr|number|no\.?)?\s*[:=]\s*" + _SERIAL_VAL),
    # AOS-S "Serial Number : SG..." and generic "Serial: X" / "S/N: X"
    re.compile(r"(?i)(?:\bserial(?:\s*(?:nbr|number|no\.?|#))?|\bs/n)\s*[:=#]\s*" + _SERIAL_VAL),
)


def _serial_from(text: str) -> str:
    """Chassis serial from an info/identity show command. Chassis/system serial
    lines win over per-module ones; never returns the ':' separator."""
    # Patterns are tried in priority order; first match wins.
    for rx in _SERIAL_RES:
        m = rx.search(text or "")
        if m:
            return m.group(1)
    # No serial found.
    return ""


def _model_from(text: str, guess: bool = True) -> str:
    """Product/model: AOS-CX 'Product Name : JL627A 8325…', ArubaOS
    '(MODEL: 7005-US)' / inventory 'SC Model# : Aruba7024-US', else (when
    ``guess``) the first SKU-looking token."""
    # AOS-CX "Product Name" field.
    m = re.search(r"(?im)^\s*product\s+name\s*:\s*(\S+)", text or "")
    if m:
        return m.group(1)
    # ArubaOS "(MODEL: ...)" banner.
    m = re.search(r"\(MODEL:\s*([^)\s]+)\)", text or "", re.IGNORECASE)
    if m:
        return m.group(1)
    # ArubaOS inventory "SC Model#" field.
    m = re.search(r"(?im)^\s*(?:sc\s+)?model\s*#\s*:\s*(\S+)", text or "")
    if m:
        return m.group(1)
    # AOS-S `show modules`: "Chassis: 2530-24G-PoEP J9773A   Serial Number: …"
    m = re.search(r"(?im)^\s*chassis\s*:.*?\b(J[A-Z]?\d{3,4}[A-Z])\b", text or "")
    if m:
        return m.group(1)
    # Fall back to a guess only when allowed.
    return _first_hw_token(text) if guess else ""


def _base_mac_from(text: str) -> str:
    """Best-effort chassis/base MAC from an ``info`` show command — the
    'Base MAC Addr' (AOS-S ``show system-information``), 'System MAC' /
    'MAC Address' (AOS-CX / gateway) field. Accepts Aruba dash form
    ``3863bb-a1b2c3``, colon, or dot form; normalized to lower colon-form
    ``38:63:bb:a1:b2:c3``. Empty when absent — helps operators positively ID
    the physical box alongside the serial number."""
    # A labelled base/system MAC field.
    m = re.search(
        r"(?im)(?:^|\s{2,})(?:(?:base|hw)\s*mac(?:\s*addr(?:ess)?)?|system\s*mac|mac\s*address)"
        r"\s*[:=]\s*([0-9A-Fa-f][0-9A-Fa-f:.\-]{10,})",
        text or "")
    # Fallback: "Interface address is <mac>" (gateway VLAN 1).
    if not m:
        m = re.search(r"(?i)interface\s+address\s+is\s+([0-9A-Fa-f][0-9A-Fa-f:.\-]{10,})",
                      text or "")
    # No MAC found.
    if not m:
        return ""
    # Normalise to colon form when it has 12 hex digits; otherwise return as found.
    hexes = re.sub(r"[^0-9a-f]", "", m.group(1).lower())
    if len(hexes) == 12:
        return ":".join(hexes[i:i + 2] for i in range(0, 12, 2))
    return m.group(1).strip()


def _firmware_from(text: str) -> str:
    """Firmware version: the first dotted number after a Version/SW/Firmware label."""
    m = re.search(r"(?:Version|SW|Firmware|Software)[^\n]*?(\d+\.\d+(?:\.\w+)*)",
                  text or "", re.IGNORECASE)
    return m.group(1) if m else ""
