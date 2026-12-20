"""Tests for the CLI transport: pure per-vendor parsers exercised with canned
show-command text, plus CliSession config validation. No asyncssh needed.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402
from transports import cli_io  # noqa: E402


# ── AOS-S `show arp` ──────────────────────────────────────────────────────────
def test_parse_arp_aos_s():
    text = """
  IP Address  MAC Address      Type    Port
  10.0.0.5    aa-bb-cc-dd-ee-ff dynamic 1
  10.0.0.6    001122334455     dynamic Trk2
"""
    rows = cli_io.parse_arp_aos_s(text)
    assert {"ip": "10.0.0.5", "mac": "aa-bb-cc-dd-ee-ff", "interface": "1"} in rows
    assert {"ip": "10.0.0.6", "mac": "001122334455", "interface": "Trk2"} in rows


# ── AOS-S `show mac-address` ──────────────────────────────────────────────────
def test_parse_mac_aos_s():
    text = """
  MAC Address   VLAN    Port
  aabbccddeeff  10      1
  001122334455  20      Trk2
"""
    rows = cli_io.parse_mac_aos_s(text)
    assert {"mac": "aabbccddeeff", "vlan": "10", "interface": "1"} in rows
    assert {"mac": "001122334455", "vlan": "20", "interface": "Trk2"} in rows


# ── AOS-S `show interfaces brief` ─────────────────────────────────────────────
def test_parse_interfaces_aos_s():
    text = """
  Port    Admin Status  Physical Status  Speed/Type
  1       Enabled       Up               1000
  2       Enabled       Down             100
"""
    rows = cli_io.parse_interfaces_aos_s(text)
    byname = {r["name"]: r for r in rows}
    assert byname["1"]["status"] == "up"
    assert byname["2"]["status"] == "down"


# ── Junos `show arp` + `show interfaces descriptions` ─────────────────────────
def test_parse_arp_junos():
    text = """
00:11:22:33:44:55  10.0.0.7  ge-0/0/1
aa:bb:cc:dd:ee:ff  10.0.0.8  ge-0/0/2
"""
    rows = cli_io.parse_arp_junos(text)
    assert {"ip": "10.0.0.7", "mac": "00:11:22:33:44:55",
            "interface": "ge-0/0/1"} in rows


def test_parse_interfaces_junos():
    text = """
Interface   Admin  Link
ge-0/0/0    up     up
ge-0/0/1    up     down
"""
    rows = cli_io.parse_interfaces_junos(text)
    byname = {r["name"]: r for r in rows}
    assert byname["ge-0/0/0"]["status"] == "up"
    assert byname["ge-0/0/1"]["status"] == "down"


# ── PARSERS registry triple ───────────────────────────────────────────────────
def test_parsers_registry_has_all_families():
    for ot in ("aos_switch", "cx_switch", "ex_switch", "gateway"):
        assert ot in cli_io.PARSERS
        arp, mac, ifc = cli_io.PARSERS[ot]
        assert all(callable(f) for f in (arp, mac, ifc))


# ── CliSession requires address + username ────────────────────────────────────
def test_cli_session_requires_username():
    try:
        cli_io.CliSession({"id": "d1", "address": "10.0.0.1"})
        assert False, "expected CliError"
    except cli_io.CliError as e:
        assert "username" in str(e)


def test_cli_session_requires_address():
    try:
        cli_io.CliSession({"id": "d1", "username": "admin"})
        assert False, "expected CliError"
    except cli_io.CliError as e:
        assert "address" in str(e)


# ── best-effort info-token extractors ─────────────────────────────────────────
def test_serial_and_firmware_extractors():
    text = "Aruba JL658A Serial: SG123ABCD Firmware Version 16.02.0023"
    assert cli_io._serial_from(text) == "SG123ABCD"
    assert "16.02.0023" == cli_io._firmware_from(text)


def test_hostname_from_text_system_name():
    # AOS-S `show system-information` prints a 'System Name' field.
    text = "System Information\n  System Name : DIST-SW\n  System Contact :"
    assert cli_io._hostname_from_text(text) == "DIST-SW"
    # 'Hostname'/'Host Name' spellings also match.
    assert cli_io._hostname_from_text("Hostname: core-sw01") == "core-sw01"
    # No such line → empty (caller falls back to the prompt token).
    assert cli_io._hostname_from_text("Model: 6300M\nVersion 10.09") == ""


def test_base_mac_from_extractors():
    # AOS-S `show system-information` prints 'Base MAC Addr' in Aruba dash form.
    aos = "  Software revision  : WC.16.10\n  Base MAC Addr      : 3863bb-a1b2c3\n"
    assert cli_io._base_mac_from(aos) == "38:63:bb:a1:b2:c3"
    # AOS-CX / gateway spellings + colon form also normalize.
    assert cli_io._base_mac_from("System MAC : 38:63:bb:a1:b2:c3") == "38:63:bb:a1:b2:c3"
    assert cli_io._base_mac_from("MAC Address: 3863.bba1.b2c3") == "38:63:bb:a1:b2:c3"
    # No such line → empty.
    assert cli_io._base_mac_from("System Name : DIST-SW") == ""


def test_hostname_from_prompt_token():
    assert cli_io._hostname_from_prompt("DIST-SW# ") == "DIST-SW"
    assert cli_io._hostname_from_prompt("DIST-SW> ") == "DIST-SW"
    # Config-mode suffix is stripped.
    assert cli_io._hostname_from_prompt("DIST-SW(config)# ") == "DIST-SW"
    assert cli_io._hostname_from_prompt("DIST-SW(config-if)# ") == "DIST-SW"
    # ANSI-decorated prompt + multi-line: last clean line wins.
    assert cli_io._hostname_from_prompt("\x1b[1;1Hbanner line\nCORE-1# ") == "CORE-1"
    # Whitespace/banner noise (no clean single token) → empty.
    assert cli_io._hostname_from_prompt("Press any key to continue") == ""
    assert cli_io._hostname_from_prompt("") == ""


def test_hostname_from_prompt_arubaos_gateway():
    # ArubaOS gateway/controller prompts wrap the hostname in parentheses.
    h = "MIPBE-SSPLM-N31-VPNC1"
    for p in (f"({h}) #", f"\r({h}) #", f"({h}) *#", f"({h}) (config) #",
              f"({h}) [mynode] #", f"({h}) *[mynode] #", f"({h}) >"):
        assert cli_io._hostname_from_prompt(p) == h, p
    assert cli_io._hostname_from_prompt("(not a prompt) text") == ""


# ── _read_until_prompt: linear tail-window reader (FIX B) ─────────────────────
import asyncio  # noqa: E402
import time  # noqa: E402


class _FakeStdout:
    def __init__(self, chunks, eof=False):
        self._chunks = list(chunks)
        self._eof = eof

    async def read(self, n):
        if self._chunks:
            return self._chunks.pop(0)
        if self._eof:
            return ""  # EOF
        raise RuntimeError("read past end of scripted output")


class _FakeStdin:
    def __init__(self):
        self.writes = []

    def write(self, s):
        self.writes.append(s)


class _FakeProc:
    def __init__(self, chunks, eof=False):
        self.stdout = _FakeStdout(chunks, eof=eof)
        self.stdin = _FakeStdin()


def _reader_session(chunks, eof=False):
    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._proc = _FakeProc(chunks, eof=eof)
    return s


def _chunked(text, size=4096):
    return [text[i:i + size] for i in range(0, len(text), size)]


def _read(s, timeout=5.0):
    return asyncio.get_event_loop().run_until_complete(
        s._read_until_prompt(timeout=timeout))


def test_read_large_output_intact_and_fast():
    # A multi-thousand-line MAC-table-sized response fed in 4KB chunks must come
    # back byte-identical (prompt detected on the last chunk) in linear time.
    lines = [f"  10.0.0.{i % 250}    aabbcc-dd{i:04x}  dynamic  {i % 48}"
             for i in range(5000)]
    text = "\n".join(lines) + "\nswitch# "
    s = _reader_session(_chunked(text))
    t0 = time.monotonic()
    res = _read(s)
    assert time.monotonic() - t0 < 2.0
    assert res == text


def test_read_pager_marker_split_across_chunk_boundary():
    # The overlap window must catch a "--  More  --" split across two chunks:
    # the pager gets advanced (space written) and the marker is stripped.
    part1 = "line one\nline two --  Mo"
    part2 = "re  --\nline three\nswitch# "
    s = _reader_session([part1, part2])
    res = _read(s)
    assert "More" not in res
    assert "line one\n" in res and "line three\n" in res
    assert res.endswith("switch# ")
    assert " " in s._proc.stdin.writes


def test_read_answers_aos_s_press_any_key_gate():
    # AOS-S (JL-series 2540/2930) prints a copyright legend ending in "Press any
    # key to continue" and BLOCKS until a key is sent; only then does the CLI
    # prompt render. _read_until_prompt must answer the gate (write a key), strip
    # the marker, and go on to detect the prompt — otherwise the device stalls
    # the full timeout and shows "unreachable" even though it is fully reachable.
    banner = ("Aruba JL354A 2540-24G-4SFP+ Switch\n"
              "  (C) Copyright 2026 Hewlett Packard Enterprise\n\n"
              "Press any key to continue")
    prompt = "\nDIST-SW# "
    s = _reader_session([banner, prompt])
    res = _read(s)
    assert " " in s._proc.stdin.writes             # gate answered with a key
    assert "Press any key to continue" not in res  # marker stripped from output
    assert res.endswith("DIST-SW# ")               # prompt reached after the gate


def test_read_answers_press_any_key_split_across_chunk_boundary():
    # The overlap window must also catch the continue gate split across chunks.
    part1 = "legend line\nPress any key to co"
    part2 = "ntinue\nDIST-SW# "
    s = _reader_session([part1, part2])
    res = _read(s)
    assert " " in s._proc.stdin.writes
    assert "Press any key" not in res
    assert res.endswith("DIST-SW# ")


def test_read_answers_dsr_cursor_position_request():
    # A full-screen AOS-S CLI auto-detects terminal size by parking the cursor
    # off-screen and issuing a DSR (ESC[6n). It BLOCKS on the reply before it
    # renders the CLI prompt; _read_until_prompt must answer with a cursor-
    # position report so the switch proceeds — otherwise it stalls the whole
    # timeout after the banner and shows "unreachable" despite a good login.
    banner = ("Your previous successful login (as manager) was on ...\n"
              " from 172.16.1.9\r\n\x1b[1920;1920H\x1b[6n")
    prompt = "\x1b[24;1HDIST-SW# "
    s = _reader_session([banner, prompt])
    res = _read(s)
    assert cli_io._DSR_REPLY in s._proc.stdin.writes  # answered the DSR query
    assert "\x1b[6n" not in res                        # DSR marker stripped
    assert res.rstrip().endswith("DIST-SW#")           # prompt reached


def test_read_prompt_detected_through_ansi_cursor_positioning():
    # A switch that cursor-positions its prompt (ESC[24;1H before "DIST-SW# ")
    # must still be detected — the prompt check ANSI-strips the candidate line.
    s = _reader_session(["\x1b[2J\x1b[24;1HDIST-SW# "])
    res = _read(s)
    assert res.endswith("DIST-SW# ")


def test_read_answers_dsr_split_across_chunk_boundary():
    # ESC[6n split across a chunk boundary is still caught by the overlap window.
    part1 = "banner text\r\n\x1b[1920;1920H\x1b"
    part2 = "[6nmore\n\x1b[24;1HDIST-SW# "
    s = _reader_session([part1, part2])
    res = _read(s)
    assert cli_io._DSR_REPLY in s._proc.stdin.writes
    assert "\x1b[6n" not in res
    assert res.rstrip().endswith("DIST-SW#")


def test_read_dsr_reply_is_generic_actual_cursor_position():
    # The reply is computed from the REAL cursor the device parked at, not a
    # hard-coded constant: a device that parks at row 10 col 20 before the DSR
    # gets ESC[10;20R (not ESC[24;80R). Proves the emulator-driven generalization.
    banner = "prep\r\n\x1b[10;20H\x1b[6n"
    prompt = "\x1b[24;1HSW# "
    s = _reader_session([banner, prompt])
    res = _read(s)
    assert "\x1b[10;20R" in s._proc.stdin.writes
    assert "\x1b[6n" not in res
    assert res.rstrip().endswith("SW#")


def test_read_answers_primary_da_query():
    # A device that asks "what terminal are you?" (Primary DA, ESC[c) and blocks
    # is answered generically with a terminal id; the query is stripped from the
    # captured output.
    banner = "hi\r\n\x1b[c"
    prompt = "\nSW# "
    s = _reader_session([banner, prompt])
    res = _read(s)
    from transports.vtscreen import DA_REPLY
    assert DA_REPLY in s._proc.stdin.writes
    assert "\x1b[c" not in res
    assert res.rstrip().endswith("SW#")


def test_read_prompt_on_complete_final_line():
    # A prompt followed by a newline (complete last line) must still terminate
    # the read immediately — the old splitlines()[-1] semantics.
    text = "some output\nswitch#\n"
    s = _reader_session(_chunked(text))
    res = _read(s)
    assert res == text


def test_read_crlf_output_intact():
    text = "l1\r\nl2\r\nswitch# "
    s = _reader_session(_chunked(text))
    res = _read(s)
    assert res == text


def test_read_eof_drops_trailing_partial_line():
    # EOF without a prompt: complete lines are returned, the dangling partial
    # line is dropped (unchanged legacy behavior).
    s = _reader_session(["a\nb\npartial"], eof=True)
    res = _read(s)
    assert res == "a\nb\n"


class _ClosedStdin:
    def write(self, s):
        # asyncssh raises exactly this once the peer closed the channel.
        raise BrokenPipeError("Channel not open for sending")


def test_send_on_closed_channel_raises_actionable_clierror():
    # A device that tears the session down right after login makes the first
    # command write fail with a bare BrokenPipeError. _send must translate it
    # into an operator-actionable CliError, not leak the opaque asyncssh text.
    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._proc = _FakeProc([])
    s._proc.stdin = _ClosedStdin()
    with pytest.raises(cli_io.CliError) as ei:
        asyncio.get_event_loop().run_until_complete(s._send("show version"))
    msg = str(ei.value)
    assert "CLI/exec privilege" in msg
    assert "Channel not open for sending" in msg

def test_session_closed_error_reports_session_pool_full():
    # When the AOS-S banner carries the "maximum number of sessions are active"
    # disconnect text, the enriched error must call that out specifically (so
    # the poll error tells the operator to free/raise sessions, not chase
    # credentials) and include a tail of what the device sent.
    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._banner = ("Sorry, the maximum number of sessions are active.  "
                 "Try again later.")
    msg = s._session_closed_error()
    assert "session pool is full" in msg
    assert "maximum number of sessions are active" in msg
    assert "device sent before closing" in msg


def test_session_closed_error_generic_without_banner():
    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._banner = ""
    msg = s._session_closed_error()
    assert "CLI/exec privilege" in msg
    assert "device sent before closing" not in msg


class _FakeConn:
    def __init__(self, proc):
        self._proc = proc
        self.closed = False

    async def create_process(self, **kw):
        return self._proc

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


@pytest.mark.parametrize("failure, expected", [
    (TimeoutError(), "timed out during TCP connection or authentication"),
    (ConnectionRefusedError(111, "Connection refused"), "Connection refused"),
    (PermissionError("Permission denied"), "Permission denied"),
    (Exception(), "Exception: no error details supplied"),
])
def test_connect_errors_include_actionable_cause(monkeypatch, failure, expected):
    """Connection failures retain their cause and never produce a blank suffix."""
    import types

    async def fake_connect(*args, **kwargs):
        """Fail before opening a session, without network I/O or real timers."""
        raise failure

    monkeypatch.setitem(sys.modules, "asyncssh", types.SimpleNamespace(connect=fake_connect))
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    session = cli_io.CliSession({
        "address": "switch.example", "port": 2222, "username": "operator",
        "password": "test-secret-not-for-logs",
    })
    with pytest.raises(cli_io.CliError) as caught:
        asyncio.get_event_loop().run_until_complete(session.connect())
    message = str(caught.value)
    assert "SSH connect to switch.example:2222:" in message
    assert expected in message
    assert session.password not in message
    assert caught.value.__cause__ is failure


def test_connect_failure_does_not_leak_connection():
    # THE session-exhaustion bug: connect() runs inside __aenter__, so if it
    # raises after the SSH connection is established, close() would never fire
    # and the device's vty slot would leak. Verify connect() tears the
    # connection down itself before propagating.
    proc = _FakeProc([""], eof=True)  # banner read hits EOF → channel closed
    proc.exit_status = 0              # _channel_closed() → True
    conn = _FakeConn(proc)

    async def _fake_connect(*a, **k):
        return conn

    import types
    stub = types.ModuleType("asyncssh")
    stub.connect = _fake_connect
    prev = sys.modules.get("asyncssh")
    sys.modules["asyncssh"] = stub  # connect() does a runtime `import asyncssh`
    try:
        s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
        with pytest.raises(cli_io.CliError):
            asyncio.get_event_loop().run_until_complete(s.connect())
    finally:
        if prev is not None:
            sys.modules["asyncssh"] = prev
        else:
            del sys.modules["asyncssh"]
    assert conn.closed is True, "connection leaked: close() not called on failure"


def test_connect_nudges_with_cr_before_banner_read():
    """AOS-S renders its CLI prompt only after an Enter (it prints a copyright
    legend first), so connect() must send a bare CR before the prompt-anchored
    banner read — otherwise the read stalls the full timeout and the 3s fleet
    reachability probe marks the device unreachable. Verify the nudge is the
    first thing written, and that a device presenting a prompt then connects."""
    proc = _FakeProc(["switch# "])  # prompt present after the nudge
    conn = _FakeConn(proc)

    async def _fake_connect(*a, **k):
        return conn

    import types
    stub = types.ModuleType("asyncssh")
    stub.connect = _fake_connect
    prev = sys.modules.get("asyncssh")
    sys.modules["asyncssh"] = stub
    try:
        s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
        asyncio.get_event_loop().run_until_complete(s.connect())
    finally:
        if prev is not None:
            sys.modules["asyncssh"] = prev
        else:
            del sys.modules["asyncssh"]
    assert proc.stdin.writes and proc.stdin.writes[0] == "\r", \
        "connect() must send a CR nudge before reading the banner"


@pytest.mark.parametrize("pin", [None, "/fixture/known_hosts"])
@pytest.mark.parametrize("debug", ["", "1"])
def test_password_only_scan_disables_keys_and_requires_pin_for_evidence(monkeypatch, pin, debug):
    """A successful ordinary session cannot mask a scan password with agent/key auth."""
    import types
    monkeypatch.setenv("LM_NW_SSH_DEBUG", debug)
    if pin:
        monkeypatch.setenv("LM_NW_KNOWN_HOSTS", pin)
    else:
        monkeypatch.delenv("LM_NW_KNOWN_HOSTS", raising=False)
    conn = _FakeConn(_FakeProc(["switch# "]))
    calls = []

    async def connect(*args, **kwargs):
        """Capture authentication options and provide a synthetic prompt."""
        calls.append(kwargs)
        return conn

    monkeypatch.setitem(sys.modules, "asyncssh", types.SimpleNamespace(connect=connect))
    session = cli_io.CliSession({"address": "switch.invalid", "username": "operator",
                                 "password": "synthetic-password", "_password_only": True})
    asyncio.get_event_loop().run_until_complete(session.connect())
    assert calls[0]["client_keys"] == [] and calls[0]["agent_path"] is None
    assert calls[0]["preferred_auth"] == "password"
    assert session.password_verified is (bool(pin) and not bool(debug))


@pytest.mark.parametrize("failure", ["authentication", "connection", "host_key"])
def test_scan_preserves_key_discovery_only_after_explicit_password_refusal(monkeypatch, failure):
    """A key-only fallback never retries the password or certifies password compliance."""
    import types

    class PermissionDenied(Exception):
        """Represent the authentication refusal emitted by asyncssh."""

    first_error = PermissionDenied() if failure == "authentication" else (
        OSError("test connection failure") if failure == "connection" else ValueError("test host key failure"))
    calls = []
    conn = _FakeConn(_FakeProc(["switch# "]))

    async def connect(*args, **kwargs):
        """Reject the first connection and return a session only on the guarded fallback."""
        calls.append(kwargs)
        if len(calls) == 1:
            raise first_error
        return conn

    monkeypatch.setitem(sys.modules, "asyncssh", types.SimpleNamespace(
        connect=connect, PermissionDenied=PermissionDenied))
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    session = cli_io.CliSession({"address": "switch.invalid", "username": "operator",
                                "password": "test-password", "_password_only": True})
    if failure == "authentication":
        asyncio.get_event_loop().run_until_complete(session.connect())
        assert len(calls) == 2 and calls[1]["password"] is None
        assert calls[1]["password_auth"] is False and calls[1]["kbdint_auth"] is False
        assert calls[1]["preferred_auth"] == "publickey"
        assert calls[1]["known_hosts"] == "/fixture/known_hosts"
    else:
        with pytest.raises(cli_io.CliError):
            asyncio.get_event_loop().run_until_complete(session.connect())
        assert len(calls) == 1
    assert session.password_verified is False


@pytest.mark.parametrize("method", ["password", "none", "keyboard-interactive", "publickey"])
def test_scan_evidence_requires_real_password_authentication(monkeypatch, tmp_path, method):
    """A real SSH handshake must not certify none or keyboard-interactive authentication."""
    import asyncssh
    client_key = asyncssh.generate_private_key("ssh-ed25519")

    class Server(asyncssh.SSHServer):
        """Offer exactly the authentication method selected for this device."""

        def begin_auth(self, username):
            """An unsecured device accepts the none method without a challenge."""
            return method != "none"

        def password_auth_supported(self):
            """Only the password device accepts the supplied password method."""
            return method == "password"

        def validate_password(self, username, password):
            """Check the synthetic password rather than accepting every login."""
            return username == "operator" and password == "synthetic-password"

        def public_key_auth_supported(self):
            """Allow only the generated key on the key-only fixture."""
            return method == "publickey"

        def validate_public_key(self, username, key):
            """Accept the fixture key, never the supplied password candidate."""
            return username == "operator" and key == client_key.convert_to_public()

        def kbdint_auth_supported(self):
            """Model a device which accepts only an interactive challenge."""
            return method == "keyboard-interactive"

        def get_kbdint_challenge(self, username, lang, submethods):
            """Offer a password-like prompt which cannot certify password authentication."""
            return "", "", "", [("Password: ", False)]

        def validate_kbdint_response(self, username, responses):
            """Accept the challenge response on the interactive-only device."""
            return responses == ["synthetic-password"]

    async def exercise():
        """Authenticate against a pinned local server through the production scan session."""
        # Use a real handshake but retain the existing fake terminal after authentication.
        key = asyncssh.generate_private_key("ssh-ed25519")
        server = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=[key])
        port = server.get_port()
        pin = tmp_path / "known_hosts"
        pin.write_text(f"[127.0.0.1]:{port} {key.export_public_key().decode()}")
        monkeypatch.setenv("LM_NW_KNOWN_HOSTS", str(pin))
        monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
        real_connect = asyncssh.connect
        calls = []

        async def connect(*args, **kwargs):
            """Return a fake terminal only after real authentication has succeeded."""
            calls.append(kwargs)
            if method == "publickey" and kwargs.get("password") is None:
                kwargs = {**kwargs, "client_keys": [client_key], "agent_path": None}
            async with real_connect(*args, **kwargs):
                return _FakeConn(_FakeProc(["switch# "]))

        monkeypatch.setattr(asyncssh, "connect", connect)
        session = cli_io.CliSession({"address": "127.0.0.1", "port": port, "username": "operator",
                                    "password": "synthetic-password", "_password_only": True})
        try:
            # Interactive-only authentication is refused on both the proof and discovery attempts.
            if method == "keyboard-interactive":
                with pytest.raises(cli_io.CliError):
                    await session.connect()
            else:
                await session.connect()
            assert session.password_verified is (method == "password")
            assert session.authentication == ("password" if method == "password" else
                                              "non_password" if method in ("none", "publickey") else "unknown")
            assert len(calls) == (1 if method == "password" else 2)
            if len(calls) == 2:
                assert calls[1]["password"] is None
        finally:
            server.close()
            await server.wait_closed()

    asyncio.get_event_loop().run_until_complete(exercise())


class _MuteUntilNudgedStdout:
    """Stays silent (raises the same TimeoutError an idle read raises) until the
    session has written >= ``need`` CRs, then yields the banner+prompt once.
    Models an AOS-S switch that renders its prompt only after enough Enters."""
    def __init__(self, stdin, need, banner):
        self._stdin = stdin
        self._need = need
        self._banner = banner
        self._sent = False

    async def read(self, n):
        if not self._sent and len(self._stdin.writes) >= self._need:
            self._sent = True
            return self._banner
        if self._sent:
            return ""  # EOF after the banner
        raise asyncio.TimeoutError  # simulate an idle (no-data) read second


def test_connect_renudges_until_mute_switch_answers():
    """A switch that swallows the first CR must still connect: connect() must
    re-nudge on each idle second until the banner/prompt finally arrives.
    Verify more than the single initial CR was sent and the prompt was reached."""
    proc = _FakeProc([])
    # Switch responds only after the initial nudge + at least 2 re-nudges.
    proc.stdout = _MuteUntilNudgedStdout(proc.stdin, need=3, banner="switch# ")
    conn = _FakeConn(proc)

    async def _fake_connect(*a, **k):
        return conn

    import types
    stub = types.ModuleType("asyncssh")
    stub.connect = _fake_connect
    prev = sys.modules.get("asyncssh")
    sys.modules["asyncssh"] = stub
    try:
        s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
        asyncio.get_event_loop().run_until_complete(s.connect())
    finally:
        if prev is not None:
            sys.modules["asyncssh"] = prev
        else:
            del sys.modules["asyncssh"]
    assert len(proc.stdin.writes) >= 3, \
        "connect() must re-nudge a mute switch, not rely on a single CR"
    assert "switch#" in s._banner


def test_read_renudge_stops_once_output_arrives():
    """on_idle must only fire BEFORE the first byte — once output flows it must
    not keep nudging (extra CRs would pollute the session)."""
    calls = {"n": 0}

    def _on_idle():
        calls["n"] += 1

    # First read yields the prompt immediately → no idle second before output.
    s = _reader_session(["switch# "])
    asyncio.get_event_loop().run_until_complete(
        s._read_until_prompt(on_idle=_on_idle))
    assert calls["n"] == 0


def test_connect_passes_known_hosts_from_env(monkeypatch):
    proc = _FakeProc(["switch# "])
    conn = _FakeConn(proc)
    captured = {}

    async def _fake_connect(*a, **k):
        captured.update(k)
        return conn

    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/etc/ssh/pinned_hosts")
    import types
    stub = types.ModuleType("asyncssh")
    stub.connect = _fake_connect
    monkeypatch.setitem(sys.modules, "asyncssh", stub)
    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    asyncio.get_event_loop().run_until_complete(s.connect())
    assert captured.get("known_hosts") == "/etc/ssh/pinned_hosts"



# ── AOS-CX `show mac-address-table` ──────────────────────────────────────────
def test_parse_mac_aos_cx_reads_port_not_type():
    text = """MAC age-time            : 300 seconds
Number of MAC addresses : 5

MAC Address          VLAN     Type                      Port
--------------------------------------------------------------
F4:03:43:6C:F5:40    100      dynamic                   1/1/51
00:50:56:96:04:32    1        dynamic                   lag1
b0:26:28:2d:52:91    100      port-access-security      1/1/2
00:00:00:00:00:00    1        dynamic                   1/1/3
SW1# """
    assert cli_io.parse_mac_aos_cx(text) == [
        {"mac": "f4:03:43:6c:f5:40", "vlan": "100", "interface": "1/1/51"},
        {"mac": "00:50:56:96:04:32", "vlan": "1", "interface": "lag1"},
        {"mac": "b0:26:28:2d:52:91", "vlan": "100", "interface": "1/1/2"},
    ]
    assert cli_io.PARSERS["cx_switch"][1] is cli_io.parse_mac_aos_cx



CX_IF_BRIEF = """--------------------------------------------------------------------------------------------------------
Port       Native  Mode   Type           Enabled Status  Reason                  Speed   Description
           VLAN                                                                  (Mb/s)
--------------------------------------------------------------------------------------------------------
1/1/1      100     trunk  25G-SFP28      yes     up                              25000   pxmx01
1/1/2      1       access 10G-SFP+       no      down    Administratively down   --      --
1/1/3      --      routed 10G-SFP+       yes     down    No XCVR installed       --      --
lag251     100     trunk  --             yes     up                              200000  TOR-AGG
vlan100    --      --     --             yes     up                              --      --
loopback0  --      --     --             yes     up                              --      --
mgmt       --      --     --             yes     up                              1000    --
Invalid input: interfaces
% Unknown command.

"""


def test_parse_interfaces_aos_cx_reads_the_cx_column_layout():
    rows = cli_io.parse_interfaces_aos_cx(CX_IF_BRIEF)
    assert [r["name"] for r in rows] == ["1/1/1", "1/1/2", "1/1/3", "lag251",
                                          "vlan100", "loopback0", "mgmt"]
    by = {r["name"]: r for r in rows}
    assert by["1/1/1"] == {"name": "1/1/1", "ip": "", "mac": "", "vlan": "100",
                           "status": "up", "speed": 25000}
    assert by["1/1/2"]["status"] == "down" and by["1/1/2"]["speed"] == 0
    assert by["lag251"]["speed"] == 200000 and by["mgmt"]["speed"] == 1000


def test_cx_uses_the_singular_interface_command_and_its_parser():
    # `show interfaces brief` is AOS-S syntax; CX answers "Invalid input" and
    # that line used to become an interface literally named "Invalid".
    assert cli_io.PARSERS["cx_switch"][2] is cli_io.parse_interfaces_aos_cx
    assert cli_io.parse_interfaces_aos_cx("Invalid input: interfaces") == []
    assert cli_io.parse_interfaces_aos_s("Invalid input: interfaces\n% Unknown command.") == []


def test_cx_show_system_identity():
    text = (
        "Hostname                        : MIPBE-SSPLM-N31-CRSW1\n"
        "System Description              : GL.10.13.1000\n"
        "Vendor                          : Aruba\n"
        "Product Name                    : JL627A 8325-32C 32p 100G Switch\n"
        "Chassis Serial Nbr              : SG9ZKMR0F4\n"
        "Base MAC Address                : 9020c2-c1d200\n"
        "ArubaOS-CX Version              : GL.10.13.1000\n")
    assert cli_io._serial_from(text) == "SG9ZKMR0F4"
    assert cli_io._model_from(text) == "JL627A"
    assert cli_io._base_mac_from(text) == "90:20:c2:c1:d2:00"


def test_gateway_show_inventory_identity():
    text = (
        "Supervisor Card slot        : 0\n"
        "System Serial#              : CW0012345 (Date:05/29/18)\n"
        "SC Assembly#                : 2010174A (Rev:02.00)\n"
        "SC Serial#                  : AE11111 (Date:05/29/18)\n")
    # The system serial wins over the per-module (SC) serial.
    assert cli_io._serial_from(text) == "CW0012345"
    ver = "ArubaOS (MODEL: Aruba7005-US), Version 8.10.0.6"
    assert cli_io._model_from(ver) == "Aruba7005-US"


def test_serial_from_never_returns_separator():
    assert cli_io._serial_from("Serial Number : SG123ABCD") == "SG123ABCD"
    assert cli_io._serial_from("no serial here") == ""


_AOSS_SHOW_SYSTEM = (
    "\n Status and Counters - General System Information\n\n"
    "  System Name        : OLKS-MGMTSW\n"
    "  Software revision  : YC.16.11.0030        Base MAC Addr      : 3821c7-fc8ee0\n"
    "  ROM Version        : YC.16.01.0003        Serial Number      : TW98JYH02M\n")


def test_aoss_two_column_show_system_identity():
    assert cli_io._serial_from(_AOSS_SHOW_SYSTEM) == "TW98JYH02M"
    assert cli_io._base_mac_from(_AOSS_SHOW_SYSTEM) == "38:21:c7:fc:8e:e0"
    mods = "  Chassis: 2530-24G-PoEP J9773A          Serial Number:   TW98JYH02M\n"
    assert cli_io._model_from(mods) == "J9773A"


def test_aoss_info_falls_back_when_command_rejected():
    class _S:
        _last_prompt = "OLKS-MGMTSW# "

        def __init__(self, replies):
            self.replies, self.ran = replies, []

        async def run(self, cmd):
            self.ran.append(cmd)
            return self.replies.get(cmd, "Invalid input: " + cmd.split()[-1])

    s = _S({"show system-information": _AOSS_SHOW_SYSTEM})
    info = asyncio.get_event_loop().run_until_complete(
        cli_io.cli_get_device_info(s, "aos_switch"))
    assert s.ran[:2] == ["show system", "show system-information"]
    assert info["serial"] == "TW98JYH02M" and info["mac"] == "38:21:c7:fc:8e:e0"
    assert info["hostname"] == "OLKS-MGMTSW"


_GW_INVENTORY = (
    "Supervisor Card slot          : 0\n"
    "System Serial#                : CZ0001505 (Date:06/22/15)\n"
    "SC Model#                     : Aruba7024-US\n"
    "HW MAC Addr                   : 00:0b:86:bc:49:87 to 00:0b:86:bc:49:a6\n"
    "Main Board Temperatures       :\n"
    "                : U88 - LM75 Near Exhaust    45 C (near exhaust)\n")


def _gw_session(replies):
    class _S:
        _last_prompt = "(GATEWAY) [mynode] #"

        def __init__(self):
            self.ran = []

        async def run(self, cmd):
            self.ran.append(cmd)
            return replies.get(cmd, "")
    return _S()


def test_gateway_inventory_mac_and_model_not_sensor_part():
    s = _gw_session({"show version": "ArubaOS Version 8.10.0.7",
                     "show inventory": _GW_INVENTORY})
    info = asyncio.get_event_loop().run_until_complete(
        cli_io.cli_get_device_info(s, "gateway"))
    assert info["mac"] == "00:0b:86:bc:49:87"
    assert info["model"] == "Aruba7024-US"
    assert info["serial"] == "CZ0001505"
    assert "show interface vlan 1" not in s.ran


def test_gateway_mac_falls_back_to_vlan1_svi():
    inv = _GW_INVENTORY.replace("HW MAC Addr", "Other")
    s = _gw_session({"show inventory": inv, "show interface vlan 1":
                     "VLAN1 is up\nHardware is CPU Interface, Interface address is "
                     "00:0B:86:BC:49:87 (bia 00:0B:86:BC:49:87)\n"})
    info = asyncio.get_event_loop().run_until_complete(
        cli_io.cli_get_device_info(s, "gateway"))
    assert info["mac"] == "00:0b:86:bc:49:87"


def test_channel_closed_handles_attribute_errors():
    class _BrokenProc:
        @property
        def exit_status(self):
            raise AttributeError("broken exit_status")

        @property
        def exit_signal(self):
            raise AttributeError("broken exit_signal")

        @property
        def channel(self):
            raise RuntimeError("channel attribute error")

    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._proc = _BrokenProc()
    # Must not raise and assume open (False)
    assert s._channel_closed() is False


def test_close_handles_component_exceptions():
    class _FailingStdin:
        def write(self, data):
            raise BrokenPipeError("pipe broken")

    class _FailingProc:
        def __init__(self):
            self.stdin = _FailingStdin()
            self.exit_status = None
            self.exit_signal = None
            self.channel = None

        def close(self):
            raise RuntimeError("proc close failed")

    class _FailingConn:
        def close(self):
            raise RuntimeError("conn close failed")

        async def wait_closed(self):
            raise RuntimeError("conn wait_closed failed")

    s = cli_io.CliSession({"address": "10.0.0.1", "username": "admin"})
    s._proc = _FailingProc()
    s._conn = _FailingConn()

    # close() must handle all component failures gracefully
    asyncio.get_event_loop().run_until_complete(s.close())


def test_cli_get_lldp_neighbors_handles_failure():
    class _FailingSession:
        host = "10.0.0.1"
        async def run(self, cmd):
            raise cli_io.CliError("command failed")

    res = asyncio.get_event_loop().run_until_complete(
        cli_io.cli_get_lldp_neighbors(_FailingSession(), "aos_switch"))
    assert res == []


def test_cli_install_cert_gateway_handles_build_error():
    class _DummySession:
        host = "10.0.0.1"

    # Invalid cert/key triggers build error envelope
    res = asyncio.get_event_loop().run_until_complete(
        cli_io.cli_install_cert_gateway(_DummySession(), "not-a-cert", "not-a-key", "", "test.local"))
    assert res["status"] == "ERROR"
    assert "PKCS#12 build failed" in res["message"]


