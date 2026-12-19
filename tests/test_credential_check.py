"""Password-only SSH checks fail closed and enforce the attempt budget."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import asyncssh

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

    async def verify(device, values):
        """Return fake authentication evidence without network calls."""
        calls.append(device)
        return {"status": "SUCCESS", "data": {"version": 2}}

    monkeypatch.setattr(credential_check, "verify", verify)
    assert run(engine.verify_credential("d1", "t2", candidates()))["status"] == "ERROR"
    assert not calls
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "SUCCESS"
    assert run(engine.verify_credential("d1", "t1", candidates()))["status"] == "ERROR"
    assert len(calls) == 1
