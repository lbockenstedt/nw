"""Password-only SSH checks fail closed and enforce the attempt budget."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

import credential_check
from nw_engine import NwEngine


def run(coroutine):
    """Run a bounded async check in the repository's synchronous test style."""
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop.run_until_complete(coroutine)


def candidates():
    """Newest and previous test-only credential versions."""
    return [{"version": 2, "credential": {"password": "new-test"}},
            {"version": 1, "credential": {"password": "old-test"}}]


def test_password_only_and_connection_closed(monkeypatch):
    """Successful authentication cannot come from SSH keys or an agent."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls, closed = [], []

    async def wait_closed():
        """Complete connection shutdown."""

    async def connect(address, **options):
        """Record exactly which authentication mechanisms were enabled."""
        calls.append(options)
        return SimpleNamespace(close=lambda: closed.append(True), wait_closed=wait_closed)

    monkeypatch.setattr(asyncssh, "connect", connect)
    result = run(credential_check.verify({"address": "switch.example", "username": "operator"}, candidates()))
    assert result == {"status": "SUCCESS", "data": {"version": 2}}
    assert len(calls) == 1 and closed == [True]
    assert calls[0]["preferred_auth"] == "password"
    assert calls[0]["client_keys"] == [] and calls[0]["agent_path"] is None
    assert calls[0]["password_auth"] is True and calls[0]["kbdint_auth"] is False
    assert calls[0]["disable_trivial_auth"] is True
    assert "new-test" not in str(result)


def test_only_explicit_auth_refusal_tries_previous(monkeypatch):
    """A timeout cannot trigger a second potentially locking login attempt."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls = []

    async def connect(*args, **kwargs):
        """Emulate a dead or silent management service."""
        calls.append(kwargs)
        raise TimeoutError()

    monkeypatch.setattr(asyncssh, "connect", connect)
    result = run(credential_check.verify({"address": "switch.example", "username": "operator"}, candidates()))
    assert result["status"] == "ERROR" and len(calls) == 1


def test_auth_refusal_allows_one_previous_attempt(monkeypatch):
    """Older password acceptance is explicit evidence, not a timeout guess."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls = []

    async def wait_closed():
        """Finish the successful connection."""

    async def connect(*args, **kwargs):
        """Reject the newest credential, then accept the previous version."""
        calls.append(kwargs)
        if len(calls) == 1:
            raise asyncssh.PermissionDenied("refused")
        return SimpleNamespace(close=lambda: None, wait_closed=wait_closed)

    monkeypatch.setattr(asyncssh, "connect", connect)
    result = run(credential_check.verify({"address": "switch.example", "username": "operator"}, candidates()))
    assert result == {"status": "SUCCESS", "data": {"version": 1}}
    assert len(calls) == 2


def test_host_pin_required(monkeypatch):
    """No credentials are sent without a pinned SSH host identity."""
    monkeypatch.delenv("LM_NW_KNOWN_HOSTS", raising=False)
    assert run(credential_check.verify({}, candidates()))["status"] == "ERROR"


@pytest.mark.parametrize("operation", ["verify", "reset", "audit"])
@pytest.mark.parametrize("debug,attempted", [("", True), (" \t ", True), ("1", False), (" 2 ", False)])
def test_compliance_debug_guard_matches_transport(monkeypatch, operation, debug, attempted):
    """Blank debug values are disabled; any enabled debug prevents password attempts."""
    import password_reset
    import pfsense_audit
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    monkeypatch.setenv("LM_NW_SSH_DEBUG", debug)
    calls = []

    async def connect(*args, **kwargs):
        """Stop after the authentication attempt begins."""
        raise TimeoutError()

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(password_reset, "_connect", connect)
    device = {"address": "switch.invalid", "username": "operator", "password": "old-test",
              "object_type": "cx_switch", "transport": "ssh"}
    def callback():
        """Record attempts after prerequisites pass."""
        calls.append(True)
    if operation == "verify":
        result = run(credential_check.verify(device, candidates(), on_attempt=callback))
    elif operation == "reset":
        result = run(password_reset.reset(device, candidates(), on_attempt=callback))
    else:
        result = run(pfsense_audit.collect(device, on_attempt=callback))
    assert result["status"] == "ERROR"
    assert bool(calls) is attempted


def test_engine_own_tenant_and_cooldown(monkeypatch):
    """Even a forged hub payload cannot check another tenant's device."""
    engine = NwEngine([{"id": "d1", "tenant_id": "t1"}])
    calls = []

    async def verify(device, values, on_attempt=None):
        """Return fake authentication evidence without network calls."""
        calls.append(device)
        if on_attempt is not None:
            on_attempt()
        return {"status": "SUCCESS", "data": {"version": 2}}

    monkeypatch.setattr(credential_check, "verify", verify)
    assert run(engine.verify_credential("d1", "t2", candidates()))["status"] == "ERROR"
    assert not calls
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "SUCCESS"
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "ERROR"
    assert len(calls) == 1


@pytest.mark.parametrize("operation", ["verify_credential", "reset_credential", "audit_firewall"])
@pytest.mark.parametrize("duplicate", ["foreign_first", "foreign_last", "same_tenant"])
def test_compliance_device_lookup_resolves_owner_and_refuses_ambiguity(monkeypatch, operation, duplicate):
    """A foreign duplicate cannot hide the owner; ambiguous own records never reach SSH."""
    import password_reset
    import pfsense_audit
    import nw_engine
    diagnostics = []
    monkeypatch.setattr(nw_engine.logger, "warning", lambda message: diagnostics.append(message))
    owned = {"id": "d1", "tenant_id": "t1", "object_type": "pfsense"}
    other = {**owned, "tenant_id": " T1 " if duplicate == "same_tenant" else "t2"}
    devices = [other, owned] if duplicate == "foreign_first" else [owned, other]
    engine, calls = NwEngine(devices), []

    async def result(device, *args, on_attempt=None):
        """Record only the explicitly authorized record."""
        calls.append(device)
        return {"status": "SUCCESS"}

    module, method = ((pfsense_audit, "collect") if operation == "audit_firewall" else
                      (password_reset, "reset") if operation == "reset_credential" else
                      (credential_check, "verify"))
    monkeypatch.setattr(module, method, result)
    args = () if operation == "audit_firewall" else (candidates(),)
    response = run(getattr(engine, operation)("d1", " T1 ", *args))
    if duplicate == "same_tenant":
        assert response["status"] == "ERROR" and not calls
        assert diagnostics == ["Ambiguous own-tenant Compliance device ID; refusing operation"]
        assert not engine._credential_checked_at and not engine._firewall_audited_at
    else:
        assert response["status"] == "SUCCESS" and calls == [owned]


@pytest.mark.parametrize("operation", ["verify", "reset_connect", "audit"])
@pytest.mark.parametrize("method", ["password", "none", "keyboard-interactive"])
def test_password_helpers_require_real_pinned_password_challenge(monkeypatch, tmp_path, operation, method):
    """All verifier, reset/recovery and firewall paths reject successful trivial authentication."""
    import password_reset
    import pfsense_audit
    from test_pfsense_audit import CONFIG

    class Server(asyncssh.SSHServer):
        """Offer only the chosen synthetic authentication method."""
        def begin_auth(self, username):
            """Model an unsecured server without an authentication challenge."""
            return method != "none"

        def password_auth_supported(self):
            """Offer only the explicit password method."""
            return method == "password"

        def validate_password(self, username, password):
            """Validate the fixture account and supplied secret."""
            return username == "operator" and password == "synthetic-password"

        def kbdint_auth_supported(self):
            """Offer interactive auth on the interactive-only fixture."""
            return method == "keyboard-interactive"

        def get_kbdint_challenge(self, username, lang, submethods):
            """Provide a password-like prompt which cannot certify password auth."""
            return "", "", "", [("Password: ", False)]

        def validate_kbdint_response(self, username, responses):
            """Accept only the synthetic challenge response."""
            return responses == ["synthetic-password"]

    async def process(proc):
        """Serve only the audit's fixed read commands."""
        if proc.command == pfsense_audit._COMMANDS["configuration"]:
            proc.stdout.write(CONFIG)
        proc.exit(0)

    async def exercise():
        """Pin a local server, execute the production helper and close every socket."""
        key = asyncssh.generate_private_key("ssh-ed25519")
        server = await asyncssh.create_server(Server, "127.0.0.1", 0,
                                              server_host_keys=[key], process_factory=process)
        pin = tmp_path / "known_hosts"
        pin.write_text(f"[127.0.0.1]:{server.get_port()} {key.export_public_key().decode()}")
        monkeypatch.setenv("LM_NW_KNOWN_HOSTS", str(pin))
        monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
        device = {"address": "127.0.0.1", "port": server.get_port(), "username": "operator",
                  "password": "synthetic-password"}
        try:
            if operation == "reset_connect":
                if method == "password":
                    connection = await password_reset._connect(device, "operator", device["password"], str(pin))
                    await password_reset._close(connection)
                else:
                    with pytest.raises(asyncssh.PermissionDenied):
                        await password_reset._connect(device, "operator", device["password"], str(pin))
            else:
                response = (await pfsense_audit.collect(device) if operation == "audit" else
                            await credential_check.verify(device, [{"version": 1, "credential": device}]))
                assert response["status"] == ("SUCCESS" if method == "password" else "ERROR")
                assert "synthetic-password" not in str(response) and "DO-NOT-RETURN" not in str(response)
        finally:
            server.close()
            await server.wait_closed()

    run(exercise())


@pytest.mark.parametrize("change", ["ascending", "duplicate", "boolean", "invalid_previous"])
def test_invalid_candidate_order_never_connects(monkeypatch, change):
    """Reject an invalid version sequence or malformed recovery credential before trying SSH."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    values, calls = candidates(), []
    if change == "ascending":
        values.reverse()
    elif change == "duplicate":
        values[1]["version"] = values[0]["version"]
    elif change == "boolean":
        values[0]["version"] = True
    else:
        values[1]["credential"]["password"] = ""
    async def connect(*args, **kwargs):
        """No invalid candidate list may reach the network."""
        calls.append(kwargs)
    monkeypatch.setattr(asyncssh, "connect", connect)
    assert run(credential_check.verify({"address": "switch.invalid", "username": "operator"}, values))["status"] == "ERROR"
    assert calls == []


def test_validation_failure_does_not_consume_engine_cooldown(monkeypatch):
    """Missing pins and malformed input can be corrected; a real refused login still consumes cooldown."""
    engine = NwEngine([{"id": "d1", "tenant_id": "t1", "address": "switch.invalid", "username": "operator"}])
    monkeypatch.delenv("LM_NW_KNOWN_HOSTS", raising=False)
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "ERROR"
    assert not engine._credential_checked_at
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    assert run(engine.verify_credential("d1", "t1", list(reversed(candidates()))))["status"] == "ERROR"
    assert not engine._credential_checked_at
    calls = []
    async def connect(*args, **kwargs):
        """A real connection attempt must consume the authentication budget."""
        calls.append(kwargs)
        raise asyncssh.PermissionDenied("refused")
    monkeypatch.setattr(asyncssh, "connect", connect)
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "ERROR"
    assert len(calls) == 2 and "d1" in engine._credential_checked_at
    assert "five minutes" in run(engine.verify_credential("d1", "t1", candidates()))["message"]
    assert len(calls) == 2


@pytest.mark.parametrize("operation", ["audit_firewall", "reset_credential"])
def test_audit_and_reset_missing_pin_do_not_consume_attempt_budget(monkeypatch, operation):
    """Fixing prerequisites is immediate; an actual refused SSH attempt starts cooldown."""
    import password_reset
    engine = NwEngine([{"id": "d1", "tenant_id": "t1", "address": "switch.invalid",
                       "username": "operator", "password": "old-test",
                       "object_type": "pfsense" if operation == "audit_firewall" else "cx_switch",
                       "transport": "ssh"}])
    args = () if operation == "audit_firewall" else (candidates(),)
    budget = engine._firewall_audited_at if operation == "audit_firewall" else engine._credential_checked_at
    monkeypatch.delenv("LM_NW_KNOWN_HOSTS", raising=False)
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    assert run(getattr(engine, operation)("d1", "t1", *args))["status"] == "ERROR"
    assert not budget
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls = []

    async def connect(*args, **kwargs):
        """Refuse the actual network attempt without contacting a device."""
        calls.append(args)
        raise asyncssh.PermissionDenied("refused")

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(password_reset, "_connect", connect)
    assert run(getattr(engine, operation)("d1", "t1", *args))["status"] == "ERROR"
    assert "d1" in budget and calls
    count = len(calls)
    assert "five minutes" in run(getattr(engine, operation)("d1", "t1", *args))["message"]
    assert len(calls) == count


@pytest.mark.parametrize("operation", ["verify_credential", "audit_firewall", "reset_credential"])
@pytest.mark.parametrize("port", ["invalid", True, 0, 65536])
def test_invalid_endpoint_never_consumes_any_operation_budget(monkeypatch, operation, port):
    """Malformed inventory is rejected before an SSH call or cooldown timestamp."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    engine = NwEngine([{"id": "d1", "tenant_id": "t1", "address": "switch.invalid",
                       "port": port, "username": "operator", "password": "old-test",
                       "object_type": "pfsense" if operation == "audit_firewall" else "cx_switch",
                       "transport": "ssh"}])
    calls = []

    async def connect(*args, **kwargs):
        """No invalid endpoint may reach the transport."""
        calls.append(args)

    monkeypatch.setattr(asyncssh, "connect", connect)
    args = () if operation == "audit_firewall" else (candidates(),)
    assert run(getattr(engine, operation)("d1", "t1", *args))["status"] == "ERROR"
    assert not calls and not engine._credential_checked_at and not engine._firewall_audited_at


@pytest.mark.parametrize("operation", ["verify_credential", "reset_credential", "audit_firewall"])
def test_own_tenant_normalization_and_shared_rejection(monkeypatch, operation):
    """All compliance operations normalize own-tenant identity without accepting shared devices."""
    import password_reset
    import pfsense_audit
    engine = NwEngine([{"id": "d1", "tenant_id": "t1", "object_type": "pfsense"},
                       {"id": "s1", "tenant_id": "shared", "object_type": "pfsense"}])
    engine.shared_tenant_id = "shared"
    calls = []
    async def operation_result(device, *args, on_attempt=None):
        """Record the explicitly authorized target and authentication-attempt boundary."""
        calls.append(device)
        if on_attempt is not None:
            on_attempt()
        return {"status": "SUCCESS"}
    module, method = ((pfsense_audit, "collect") if operation == "audit_firewall" else
                      (password_reset, "reset") if operation == "reset_credential" else
                      (credential_check, "verify"))
    monkeypatch.setattr(module, method, operation_result)
    args = () if operation == "audit_firewall" else (candidates(),)
    assert run(getattr(engine, operation)("d1", " T1 ", *args))["status"] == "SUCCESS"
    assert run(getattr(engine, operation)("s1", "t1", *args))["status"] == "ERROR"
    assert run(getattr(engine, operation)("d1", "t2", *args))["status"] == "ERROR"
    assert len(calls) == 1
