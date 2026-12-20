"""Regression: disable_trivial_auth prevents SSH 'none' method from being accepted.

All three credential paths (credential_check, password_reset, pfsense_audit)
must pass disable_trivial_auth=True to asyncssh.connect so that a server
offering only the 'none' authentication method is rejected rather than
silently accepted without checking the supplied password.
"""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

import credential_check
import password_reset
import pfsense_audit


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


def test_credential_check_passes_disable_trivial_auth(monkeypatch):
    """credential_check.verify must pass disable_trivial_auth=True."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls = []

    async def wait_closed():
        """Complete connection shutdown."""

    async def connect(address, **options):
        """Record options and return a fake connection."""
        calls.append(options)
        return SimpleNamespace(close=lambda: None, wait_closed=wait_closed)

    monkeypatch.setattr(asyncssh, "connect", connect)
    result = run(credential_check.verify(
        {"address": "switch.example", "username": "operator"}, candidates()))
    assert result == {"status": "SUCCESS", "data": {"version": 2}}
    assert len(calls) == 1
    assert calls[0].get("disable_trivial_auth") is True


def test_password_reset_connect_passes_disable_trivial_auth(monkeypatch):
    """password_reset._connect must pass disable_trivial_auth=True."""
    calls = []

    async def connect(address, **options):
        """Record options and return a fake connection."""
        calls.append(options)
        return SimpleNamespace(close=lambda: None, wait_closed=lambda: asyncio.sleep(0))

    monkeypatch.setattr(asyncssh, "connect", connect)
    run(password_reset._connect(
        {"address": "switch.example", "port": 22}, "operator", "test-pw",
        "/test/known_hosts"))
    assert len(calls) == 1
    assert calls[0].get("disable_trivial_auth") is True


def test_pfsense_audit_collect_passes_disable_trivial_auth(monkeypatch):
    """pfsense_audit.collect must pass disable_trivial_auth=True."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    calls = []

    async def connect(address, **options):
        """Record options and return a fake connection."""
        calls.append(options)
        return SimpleNamespace(close=lambda: None, wait_closed=lambda: asyncio.sleep(0))

    async def command(connection, cmd):
        """Return minimal valid XML."""
        return "<pfsense><filter/></pfsense>"

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(pfsense_audit, "_command", command)
    device = {"address": "firewall.invalid", "username": "operator",
              "password": "synthetic"}
    run(pfsense_audit.collect(device))
    assert len(calls) == 1
    assert calls[0].get("disable_trivial_auth") is True


def test_all_three_paths_consistently_pass_disable_trivial_auth(monkeypatch):
    """All three modules pass the same auth hardening options."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/test/known_hosts")
    captured = []

    async def wait_closed():
        """Complete connection shutdown."""

    async def connect(address, **options):
        """Capture every call's options."""
        captured.append(options)
        return SimpleNamespace(close=lambda: None, wait_closed=wait_closed)

    monkeypatch.setattr(asyncssh, "connect", connect)

    # 1. credential_check.verify
    run(credential_check.verify(
        {"address": "switch.example", "username": "operator"}, candidates()))

    # 2. password_reset._connect
    run(password_reset._connect(
        {"address": "switch.example", "port": 22}, "operator", "test-pw",
        "/test/known_hosts"))

    # 3. pfsense_audit.collect
    async def command(connection, cmd):
        """Return minimal valid XML."""
        return "<pfsense><filter/></pfsense>"

    monkeypatch.setattr(pfsense_audit, "_command", command)
    run(pfsense_audit.collect(
        {"address": "firewall.invalid", "username": "operator",
         "password": "synthetic"}))

    assert len(captured) == 3
    for opts in captured:
        assert opts.get("disable_trivial_auth") is True
        assert opts.get("preferred_auth") == "password"
        assert opts.get("client_keys") == []
        assert opts.get("agent_path") is None
