"""Explicit, pinned Aruba local-account password reset with recovery evidence.

Only an existing account is changed. Unsaved or concurrent configuration edits
block persistence; raw configurations and password prompts never leave NW.
"""
import asyncio
import os
import re

_PROMPT = re.compile(r"(?:^|\n)[^\n]*#\s*$")
_ENTER = re.compile(r"Enter password:\s*$", re.IGNORECASE)
_CONFIRM = re.compile(r"Confirm password:\s*$", re.IGNORECASE)
_AOS_ENTER = re.compile(r"New password(?: for manager)?:\s*$", re.IGNORECASE)
_AOS_CONFIRM = re.compile(r"Please retype new password(?: for manager)?:\s*$", re.IGNORECASE)
_ERROR = re.compile(r"\b(?:invalid|error|denied|failed|not permitted)\b", re.IGNORECASE)
_CHANNEL_OPEN_TIMEOUT = 15


def _failed(text):
    """Ignore command echoes/prompts so a hostname such as ERROR-SW is not an error."""
    framing = re.compile(r"^[^\n]*#(?:\s*(?:no page|configure terminal|end|write memory|copy running-config startup-config))?\s*$")
    return bool(_ERROR.search("\n".join(line for line in text.splitlines() if not framing.fullmatch(line))))


class Channel:
    """Bounded interactive channel; passwords are sent only at verified prompts."""
    def __init__(self, process):
        """Keep one authenticated CLI channel."""
        from transports.vtscreen import TerminalScreen
        self.process = process
        self.terminal = TerminalScreen(cols=80, rows=24)

    async def expect(self, pattern):
        """Read a complete expected prompt, refusing an unexpected shell prompt."""
        text = ""
        async with asyncio.timeout(15):
            while len(text) <= 2 * 1024 * 1024:
                chunk = await self.process.stdout.read(4096)
                if not chunk:
                    raise ValueError("CLI channel closed")
                # AOS-S may wait for VT100 cursor replies before rendering its prompt.
                self.terminal.feed(chunk)
                replies = self.terminal.pending_replies()
                if replies:
                    self.process.stdin.write(replies)
                text += chunk
                text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
                if pattern.search(text):
                    return text
                if _PROMPT.search(text):
                    raise ValueError("Unexpected CLI prompt")
        raise ValueError("CLI output exceeds the size limit")

    async def command(self, command):
        """Send a fixed command or validated username, then require manager context."""
        self.process.stdin.write(command + "\n")
        return await self.expect(_PROMPT)

    async def password(self, username, value, family="cx_switch"):
        """Use vendor password prompts rather than embedding secrets in CLI syntax."""
        command = (f"password manager user-name {username}" if family == "aos_switch"
                   else f"user {username} password")
        self.process.stdin.write(command + "\n")
        await self.expect(_AOS_ENTER if family == "aos_switch" else _ENTER)
        self.process.stdin.write(value + "\n")
        await self.expect(_AOS_CONFIRM if family == "aos_switch" else _CONFIRM)
        self.process.stdin.write(value + "\n")
        reply = await self.expect(_PROMPT)
        if _failed(reply):
            raise ValueError("Switch rejected the password")


def _configuration(text, username, family="cx_switch"):
    """Normalize command framing and require exactly one existing account record."""
    lines = [line.rstrip() for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith(("!", ";"))
             and not re.fullmatch(r".*#\s*(?:show (?:running-config|startup-config|config))?\s*", line)
             and not line.startswith(("Current configuration", "Startup configuration", "Running configuration",
                                      "show running-config", "show startup-config", "show config"))]
    authentication = r"\s*aaa\s+authentication\s+(?:ssh\s+(?:login|enable)|login(?:\s+default)?)\s+"
    if any(re.match(authentication, line, re.IGNORECASE)
           and not re.fullmatch(authentication + r"local", line, re.IGNORECASE)
           for line in lines):
        raise ValueError("SSH reset requires local-only AAA authentication")
    if family == "aos_switch":
        if "include-credentials" not in [line.strip() for line in lines]:
            raise ValueError("AOS-S requires include-credentials already enabled in running and startup configuration")
        pattern = rf'^\s*password manager user-name (?:"{re.escape(username)}"|{re.escape(username)})\s+(?:sha1|sha256)\s+\S+'
    else:
        pattern = rf"^\s*user {re.escape(username)}\s+.*password ciphertext\s+\S+"
    matches = [i for i, line in enumerate(lines)
               if re.match(pattern, line)]
    if len(matches) != 1:
        raise ValueError("Existing local account configuration not identified")
    return lines, matches[0]


def _same_except_password(before, after, username, family="cx_switch"):
    """Never save an unrelated configuration change or alter the account's group."""
    old, old_index = _configuration(before, username, family)
    new, new_index = _configuration(after, username, family)
    if old_index != new_index:
        return False
    mask = (re.compile(r'(password manager user-name (?:"[^"]+"|\S+)\s+)(?:sha1|sha256)\s+\S+')
            if family == "aos_switch" else re.compile(r"(password ciphertext\s+)\S+"))
    old[old_index] = mask.sub(r"\1<password>", old[old_index])
    new[new_index] = mask.sub(r"\1<password>", new[new_index])
    return old == new


async def _connect(device, username, password, known_hosts):
    """Authenticate by password only against the explicitly pinned SSH identity."""
    import asyncssh
    from credential_check import password_auth_options
    return await asyncio.wait_for(asyncssh.connect(
        device["address"], port=int(device.get("port") or 22), username=username,
        password=password, known_hosts=known_hosts,
        login_timeout=10, **password_auth_options()), timeout=15)


async def _close(connection):
    """Close a credential-bearing channel with a bounded shutdown wait."""
    import asyncssh
    connection.close()
    try:
        await asyncio.wait_for(connection.wait_closed(), timeout=5)
    except (TimeoutError, OSError, asyncssh.Error):
        # The socket is closed; the caller still receives explicit outcome evidence.
        import logging
        logging.getLogger(__name__).warning("Password reset SSH shutdown acknowledgement failed")


async def _channel(connection):
    """Open a fresh manager prompt, including when an earlier password dialog stalled."""
    process = await asyncio.wait_for(
        connection.create_process(term_type="vt100", term_size=(80, 24), encoding="utf-8"),
        timeout=_CHANNEL_OPEN_TIMEOUT)
    cli = Channel(process)
    process.stdin.write("\n")
    await cli.expect(_PROMPT)
    if _failed(await cli.command("no page")):
        raise ValueError("Unrecognized Aruba CLI")
    return cli


async def reset(device, candidates, on_attempt=None):
    """Reset an existing Aruba account and verify a fresh login before recording success.

    Supports SSH-managed CX accounts and an explicitly named AOS-S manager.
    AOS-S requires include-credentials already enabled; never toggle that
    security/storage policy or change operator/AAA accounts implicitly.
    A clean saved baseline is
    required, and only a password-only diff may be persisted. The original
    authenticated session remains open to restore the old password on failure.
    """
    import asyncssh
    family = device.get("object_type")
    if family not in ("cx_switch", "aos_switch") or device.get("transport") not in (
            ("ssh", "auto", None, "") if family == "aos_switch" else ("ssh",)):
        return {"status": "ERROR", "message": "Password reset adapter supports SSH-managed AOS-CX/AOS-S only"}
    startup_command = "show config" if family == "aos_switch" else "show startup-config"
    save_command = "write memory" if family == "aos_switch" else "copy running-config startup-config"
    maximum = 64 if family == "aos_switch" else 32
    minimum_character = 33 if family == "aos_switch" else 32
    pin = os.environ.get("LM_NW_KNOWN_HOSTS")
    if not pin or os.environ.get("LM_NW_SSH_DEBUG", "").strip():
        return {"status": "ERROR", "message": "A pinned SSH host and disabled SSH debug logging are required"}
    if not isinstance(candidates, list) or len(candidates) != 2:
        return {"status": "ERROR", "message": "Stage a new password and preserve the previous version"}
    if any(not isinstance(c, dict) or not isinstance(c.get("credential"), dict)
           or isinstance(c.get("version"), bool) or not isinstance(c.get("version"), int)
           for c in candidates) or candidates[0]["version"] <= candidates[1]["version"]:
        return {"status": "ERROR", "message": "Invalid immutable credential versions"}
    latest, previous = candidates
    username = latest.get("credential", {}).get("username") or device.get("username")
    new = latest.get("credential", {}).get("password")
    old = previous.get("credential", {}).get("password")
    if (not isinstance(username, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", username)
            or (previous.get("credential", {}).get("username") or device.get("username")) != username
            or any(not isinstance(p, str) or not 1 <= len(p) <= maximum
                   or any(not minimum_character <= ord(c) <= 126 for c in p) for p in (new, old))
            or new == old or not isinstance(latest.get("version"), int)):
        return {"status": "ERROR", "message": "Preserve the local account; use supported distinct printable-ASCII passwords (AOS-S: no spaces)"}
    from credential_check import ssh_endpoint
    try:
        address, port = ssh_endpoint(device)
    except ValueError:
        return {"status": "ERROR", "message": "A valid SSH address and port are required",
                "reason_code": "invalid_endpoint"}
    device = {**device, "address": address, "port": port}
    connection, cli, changed, baseline, persisted = None, None, False, None, False
    already_current = False
    # Sentinel pattern: a return inside `except` sets the outcome; a second
    # cancellation in `finally` (e.g. during SSH cleanup) overwrites it only
    # when a password write already occurred, guaranteeing the caller never
    # sees success for an ambiguous state.
    try:
        # A repeated request never rewrites an already accepted latest password.
        if on_attempt is not None:
            on_attempt()
        try:
            connection = await _connect(device, username, new, pin)
        except asyncssh.PermissionDenied:
            connection = await _connect(device, username, old, pin)
        else:
            already_current = True
        cli = await _channel(connection)
        baseline = await cli.command("show running-config")
        startup = await cli.command(startup_command)
        if already_current:
            if _configuration(baseline, username, family)[0] != _configuration(startup, username, family)[0]:
                if not _same_except_password(startup, baseline, username, family):
                    raise ValueError("Unrelated unsaved configuration")
                # Finish only a password-only pending save; never rewrite the account.
                saved = await cli.command(save_command)
                if _failed(saved):
                    raise ValueError("Configuration persistence failed")
                startup = await cli.command(startup_command)
                if _configuration(baseline, username, family)[0] != _configuration(startup, username, family)[0]:
                    raise ValueError("Saved password configuration not verified")
            return {"status": "SUCCESS", "data": {"version": latest["version"], "changed": False}}
        if _configuration(baseline, username, family)[0] != _configuration(startup, username, family)[0]:
            raise ValueError("Unsaved configuration must be resolved before rotation")
        if _failed(await cli.command("configure terminal")):
            raise ValueError("Configuration privileges required")
        # Mark uncertainty before sending any password so interruptions require recovery.
        changed = True
        await cli.password(username, new, family)
        await cli.command("end")
        current = await cli.command("show running-config")
        if not _same_except_password(baseline, current, username, family):
            raise ValueError("Concurrent or unexpected configuration change")
        verified = await _connect(device, username, new, pin)
        await _close(verified)
        # Recheck immediately before saving to avoid sweeping up another editor's work.
        current = await cli.command("show running-config")
        if not _same_except_password(baseline, current, username, family):
            raise ValueError("Concurrent configuration change before persistence")
        persisted = True
        saved = await cli.command(save_command)
        if _failed(saved):
            raise ValueError("Configuration persistence failed")
        startup = await cli.command(startup_command)
        if _configuration(current, username, family)[0] != _configuration(startup, username, family)[0]:
            raise ValueError("Saved password configuration not verified")
        return {"status": "SUCCESS", "data": {"version": latest["version"], "changed": True}}
    except (ValueError, TimeoutError, OSError, asyncssh.Error, asyncio.CancelledError) as error:
        if isinstance(error, asyncio.CancelledError) and not changed:
            raise
        # A deadline must attempt bounded recovery, not abandon a changed password.
        if changed and cli is not None:
            try:
                # A fresh channel prevents recovery commands entering a stalled password prompt.
                cli.process.close()
                cli = await _channel(connection)
                if _failed(await cli.command("configure terminal")):
                    raise ValueError("Recovery configuration privileges required")
                await cli.password(username, old, family)
                await cli.command("end")
                restored = await cli.command("show running-config")
                if not _same_except_password(baseline, restored, username, family):
                    raise ValueError("Recovery requires manual review")
                if persisted:
                    saved = await cli.command(save_command)
                    if _failed(saved):
                        raise ValueError("Recovery could not be saved")
                    startup = await cli.command(startup_command)
                    if _configuration(restored, username, family)[0] != _configuration(startup, username, family)[0]:
                        raise ValueError("Recovery persistence not verified")
                verified = await _connect(device, username, old, pin)
                await _close(verified)
                return {"status": "ERROR", "message": "Reset failed; previous password restored and verified",
                        **({"reason_code": "cancelled_recovered"} if isinstance(error, asyncio.CancelledError) else {})}
            except (ValueError, TimeoutError, OSError, asyncssh.Error, asyncio.CancelledError) as recovery_error:
                return {"status": "ERROR", "message": "Reset outcome unknown; manual recovery required using retained vault versions",
                        **({"reason_code": "cancelled_uncertain"}
                           if isinstance(error, asyncio.CancelledError)
                           or isinstance(recovery_error, asyncio.CancelledError) else {})}
            except Exception as recovery_error:
                # An unenumerated failure during recovery of a changed password
                # still leaves the device state uncertain; the caller must receive
                # the explicit outcome envelope rather than a raw exception
                # (review follow-up to #416).
                import logging
                logging.getLogger(__name__).warning(
                    "Password reset recovery failed unexpectedly: %s", type(recovery_error).__name__)
                return {"status": "ERROR", "message": "Reset outcome unknown; manual recovery required using retained vault versions",
                        **({"reason_code": "cancelled_uncertain"} if isinstance(error, asyncio.CancelledError) else {})}
        reason = (str(error)
                  if isinstance(error, ValueError) and str(error) in {
                      "AOS-S requires include-credentials already enabled in running and startup configuration",
                      "SSH reset requires local-only AAA authentication",
                      "Existing local account configuration not identified"}
                  else "Reset refused or unavailable; check host pin, account, connectivity and saved configuration")
        code = ("authentication_refused" if isinstance(error, asyncssh.PermissionDenied)
                else "configuration_refused" if isinstance(error, ValueError) else "connection_failed")
        return {"status": "ERROR", "message": reason, "reason_code": code}
    finally:
        if connection is not None:
            try:
                await _close(connection)
            except asyncio.CancelledError:
                # Two-phase cancellation: the recovery block above may already have
                # returned cancelled_uncertain or cancelled_recovered. This finally
                # block can still fire because closing the connection re-raises the
                # task's cancellation. When that happens after a password write,
                # we overwrite the intermediate outcome with the conservative
                # cancelled_uncertain result to guarantee the caller never sees
                # success for an ambiguous state.
                if not changed:
                    raise
                return {"status": "ERROR", "reason_code": "cancelled_uncertain",
                        "message": "Reset outcome unknown; manual recovery required using retained vault versions"}
            except Exception:
                # An unexpected cleanup exception after a password write means the
                # device state is uncertain; return an appropriate error rather than
                # letting the cleanup exception mask the original outcome.
                if not changed:
                    raise
                return {"status": "ERROR", "reason_code": "cleanup_uncertain",
                        "message": "Reset outcome unknown; manual recovery required using retained vault versions"}
