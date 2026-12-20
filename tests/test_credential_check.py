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
