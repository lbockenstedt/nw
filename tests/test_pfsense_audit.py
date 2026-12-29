"""pfSense read-only evidence, bounded parsing and tenant ownership."""
import json
import sys
from pathlib import Path

import asyncssh
import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from test_credential_check import run

import pfsense_audit as audit
from nw_engine import NwEngine

CONFIG = """<pfsense>
<system><user><name>admin</name><password>DO-NOT-RETURN</password></user>
<ssh><privatekey>DO-NOT-RETURN</privatekey></ssh></system>
<interfaces><wan><descr>Internet</descr></wan><lan><descr>Internal</descr></lan></interfaces>
<aliases>
<alias><name>WEB</name><type>port</type><address>80 443</address></alias>
<alias><name>MORE_WEB</name><type>port</type><address>WEB 8080:8090</address></alias>
<alias><name>REMOTE</name><type>urltable</type><address>https://example.invalid/list</address></alias>
</aliases>
<filter>
<rule><type>pass</type><interface>wan</interface><protocol>tcp</protocol>
<ipprotocol>inet</ipprotocol><log/><source><any/></source>
<destination><address>192.0.2.10</address><port>MORE_WEB</port></destination><descr>Web</descr></rule>
<rule><type>block</type><interface>wan,lan</interface><floating>yes</floating><quick>yes</quick>
<direction>out</direction><source><address>REMOTE</address><not/></source>
<destination><any/></destination><disabled/></rule>
<rule><type>pass</type><interface>lan</interface><source><network>lan</network></source><destination><any/></destination></rule>
</filter>
<nat><rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source>
<destination><any/><port>8443</port></destination><target>192.0.2.10</target><local-port>443</local-port></rule></nat>
</pfsense>"""


def test_parse_preserves_rule_semantics_and_excludes_secrets():
    """Rules, NAT and alias resolution remain evidence, not compliance verdicts."""
    result = audit.parse_configuration(CONFIG)
    first, second, third = result["rules"]
    assert first["destination"]["resolved_ports"] == ["80", "443", "8080:8090"]
    assert first["interface"] == "Internet" and first["logging"]
    assert second["floating"] and second["quick"] and second["disabled"]
    assert second["source"]["negate"] and second["resolution"] == "partial"
    assert third["resolution"] == "partial"
    assert result["allowed_rules"] == 2 and result["unresolved_rules"] == 2
    assert result["nat"][0]["target_port"] == "443"
    assert result["compliance"] == "not_assessed"
    assert "DO-NOT-RETURN" not in json.dumps(result)


@pytest.mark.parametrize("xml", [
    "<pfsense", "<other/>", "<pfsense><filter/></pfsense>",
    '<!DOCTYPE pfsense [<!ENTITY x "secret">]><pfsense><filter>&x;</filter></pfsense>',
    '<!DOCTYPE pfsense [<!ENTITY x "secret">]><pfsense/>'.encode("utf-16"),
    "x" * (audit._MAX_BYTES + 1),
])
def test_invalid_or_entity_xml_is_rejected(xml):
    """Malformed, unsupported, oversized and entity-bearing inputs fail closed."""
    with pytest.raises(ValueError):
        audit.parse_configuration(xml)


def test_cycles_and_expansion_are_bounded():
    """Nested aliases cannot loop or grow an unlimited result."""
    assert audit._resolve("A", {"A": ("port", ["B"]), "B": ("port", ["A"])}) == ([], False)
    values, complete = audit._resolve("A", {"A": ("port", [str(i) for i in range(300)])})
    assert len(values) == 256 and not complete
    rule = audit.ET.fromstring("<rule><source><address>missing_alias</address><port>missing_port_alias</port></source></rule>")
    assert not audit._endpoint(rule, "source", {})["resolved"]


def test_partial_runtime_and_failed_login_are_not_complete_audits(monkeypatch):
    """Unavailable runtime reads stay partial; authentication errors stay unknown."""
    from types import SimpleNamespace
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")

    async def closed():
        """Finish the synthetic connection."""

    async def connect(*args, **kwargs):
        """Return a connected fixture without real credentials."""
        return SimpleNamespace(close=lambda: None, wait_closed=closed)

    async def command(connection, cmd):
        """Read XML but refuse privileged runtime reads."""
        if cmd == audit._COMMANDS["configuration"]:
            return CONFIG
        raise ValueError("SHOULD-NOT-BE-LOGGED")

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(audit, "_command", command)
    device = {"address": "firewall.invalid", "username": "operator", "password": "synthetic"}
    result = run(audit.collect(device))
    assert result["status"] == "PARTIAL" and not result["data"]["runtime"]["filter"]["collected"]
    assert result["data"]["runtime"]["filter"] == {
        "collected": False, "attempted": True, "reason": "command_failed"}
    # Newer hubs see the sanitized reason code; legacy hubs still see command_failed
    assert "SHOULD-NOT-BE-LOGGED" not in str(result)

    async def denied(*args, **kwargs):
        """Reject the inventory credential."""
        raise asyncssh.PermissionDenied("SHOULD-NOT-BE-LOGGED")

    monkeypatch.setattr(asyncssh, "connect", denied)
    result = run(audit.collect(device))
    assert result["status"] == "ERROR" and "SHOULD-NOT-BE-LOGGED" not in str(result)


def test_pinned_ssh_uses_only_fixed_reads_and_returns_projected_data(monkeypatch):
    """A real local SSH fixture exercises the command/exit/stream lifecycle."""
    async def exercise():
        """Start a password-only fixture, collect evidence, then close all sockets."""
        commands = []

        class Server(asyncssh.SSHServer):
            """Accept only the synthetic inventory account."""
            def begin_auth(self, username):
                """Require authentication."""
                return True

            def password_auth_supported(self):
                """Enable password login only."""
                return True

            def validate_password(self, username, password):
                """Validate the fixture credential."""
                return username == "operator" and password == "synthetic-password"

        async def process(proc):
            """Serve fixed read outputs and refuse other commands."""
            commands.append(proc.command)
            if proc.command == audit._COMMANDS["configuration"]:
                proc.stdout.write(CONFIG)
                proc.exit(0)
            elif proc.command in (audit._COMMANDS["filter"], audit._COMMANDS["nat"]):
                proc.stdout.write("pass in proto tcp from any to any port = 443\n")
                proc.exit(0)
            else:
                proc.exit(1)

        # Supply a trusted fixture key directly; real deployments use known_hosts.
        original = asyncssh.connect
        options = []

        async def connect(host, **kwargs):
            """Trust the fixture's host key without weakening production collection."""
            options.append(kwargs.copy())
            kwargs["known_hosts"] = ([server_key], [], [])
            return await original(host, **kwargs)

        host_key = asyncssh.generate_private_key("ssh-ed25519")
        server_key = host_key.convert_to_public()
        server = await asyncssh.create_server(
            Server, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=process)
        monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
        monkeypatch.setattr(asyncssh, "connect", connect)
        try:
            result = await audit.collect({"address": "127.0.0.1", "port": server.get_port(),
                                          "username": "operator", "password": "synthetic-password"})
        finally:
            server.close()
            await server.wait_closed()
        assert result["status"] == "SUCCESS"
        assert commands == list(audit._COMMANDS.values())
        assert "DO-NOT-RETURN" not in json.dumps(result)
        assert options[0]["client_keys"] == [] and options[0]["agent_path"] is None
        assert options[0]["preferred_auth"] == "password"
    run(exercise())


def test_missing_host_pin_never_connects(monkeypatch):
    """No credential is sent before host trust is configured."""
    monkeypatch.delenv("LM_NW_KNOWN_HOSTS", raising=False)
    assert run(audit.collect({}))["status"] == "ERROR"


@pytest.mark.parametrize("field,value", [
    ("username", 1), ("username", True), ("username", ["operator"]), ("username", " "),
    ("password", 1), ("password", True), ("password", {"password": "private"}),
])
def test_malformed_inventory_credentials_never_attempt_ssh(monkeypatch, field, value):
    """Reject non-string credentials before opening SSH or consuming an attempt."""
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    calls, attempts = [], []

    async def connect(*args, **kwargs):
        """Malformed credentials cannot reach the transport."""
        calls.append(kwargs)

    monkeypatch.setattr(asyncssh, "connect", connect)
    device = {"address": "firewall.invalid", "username": "operator", "password": "synthetic"}
    result = run(audit.collect({**device, field: value}, on_attempt=lambda: attempts.append(True)))
    assert result["status"] == "ERROR" and not calls and not attempts


@pytest.mark.parametrize("error,queries", [
    (asyncssh.ConnectionLost, 1), (OSError, 1), (TimeoutError, 2), (ValueError, 2),
])
def test_runtime_connection_loss_skips_remaining_queries(monkeypatch, error, queries):
    """Lost sessions stop queries; command failures retain independent NAT collection."""
    from types import SimpleNamespace
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    calls = []

    async def closed():
        """Complete synthetic connection shutdown."""

    async def connect(*args, **kwargs):
        """Open one fake pinned session."""
        return SimpleNamespace(close=lambda: None, wait_closed=closed)

    async def command(connection, value):
        """Read configuration, then fail only the filter query."""
        if value == audit._COMMANDS["configuration"]:
            return CONFIG
        calls.append(value)
        if value == audit._COMMANDS["filter"]:
            raise error("private-runtime-output")
        return "nat rule\n"

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(audit, "_command", command)
    response = run(audit.collect({"address": "firewall.invalid", "username": "operator", "password": "synthetic"}))
    assert response["status"] == "PARTIAL" and response["data"]["rules"]
    assert len(calls) == queries and response["data"]["runtime"]["nat"]["collected"] is (queries == 2)
    assert response["data"]["runtime"]["filter"]["attempted"]
    assert response["data"]["runtime"]["filter"]["reason"] == (
        "timeout" if error is TimeoutError else "command_failed" if error is ValueError else "connection_lost")
    if queries == 1:
        assert response["data"]["runtime"]["nat"] == {
            "collected": False, "attempted": False, "reason": "skipped_after_disconnect"}
    assert "private-runtime-output" not in str(response)


@pytest.mark.parametrize("disconnected", [True, False])
def test_channel_open_error_stops_only_for_closed_transport(monkeypatch, disconnected):
    """A closed connection skips NAT; a channel-only refusal still tries it."""
    from types import SimpleNamespace
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    queries = []

    async def closed():
        """Complete synthetic connection shutdown."""

    async def connect(*args, **kwargs):
        """Provide a session with an observable closed state."""
        return SimpleNamespace(close=lambda: None, wait_closed=closed,
                               is_closed=lambda: disconnected)

    async def command(connection, value):
        """Reject the filter channel and serve an independent NAT query."""
        if value == audit._COMMANDS["configuration"]:
            return CONFIG
        queries.append(value)
        if value == audit._COMMANDS["filter"]:
            raise asyncssh.ChannelOpenError(1, "private-runtime-output")
        return "nat rule\n"

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(audit, "_command", command)
    result = run(audit.collect({"address": "firewall.invalid", "username": "operator", "password": "synthetic"}))
    assert result["status"] == "PARTIAL" and result["data"]["rules"]
    assert len(queries) == (1 if disconnected else 2)
    assert result["data"]["runtime"]["nat"]["collected"] is (not disconnected)
    assert result["data"]["runtime"]["filter"]["reason"] == (
        "connection_lost" if disconnected else "channel_unavailable")
    assert "private-runtime-output" not in str(result)


def test_channel_open_error_with_is_closed_raising_treats_as_disconnected(monkeypatch):
    """When is_closed() raises, the code falls back to connection_lost (fail-safe)."""
    from types import SimpleNamespace
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")
    monkeypatch.delenv("LM_NW_SSH_DEBUG", raising=False)
    queries = []

    async def closed():
        """Complete synthetic connection shutdown."""

    def broken_is_closed():
        """Simulate a transport that raises when queried for closed state."""
        raise RuntimeError("broken transport")

    async def connect(*args, **kwargs):
        """Provide a session whose is_closed() raises."""
        return SimpleNamespace(close=lambda: None, wait_closed=closed,
                               is_closed=broken_is_closed)

    async def command(connection, value):
        """Reject the filter channel; NAT must be skipped."""
        if value == audit._COMMANDS["configuration"]:
            return CONFIG
        queries.append(value)
        if value == audit._COMMANDS["filter"]:
            raise asyncssh.ChannelOpenError(1, "private-runtime-output")
        return "nat rule\n"

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(audit, "_command", command)
    result = run(audit.collect({"address": "firewall.invalid", "username": "operator", "password": "synthetic"}))
    assert result["status"] == "PARTIAL" and result["data"]["rules"]
    # is_closed() raising → closed=True → NAT skipped, same as disconnected=True
    assert len(queries) == 1
    assert result["data"]["runtime"]["nat"] == {
        "collected": False, "attempted": False, "reason": "skipped_after_disconnect"}
    assert result["data"]["runtime"]["filter"]["reason"] == "connection_lost"
    assert "private-runtime-output" not in str(result)


@pytest.mark.parametrize("error", [TimeoutError, OSError, asyncssh.ConnectionLost])
def test_runtime_failure_preserves_parsed_configuration(monkeypatch, error):
    """Failed runtime reads cannot discard already collected rules and NAT."""
    from types import SimpleNamespace
    monkeypatch.setenv("LM_NW_KNOWN_HOSTS", "/fixture/known_hosts")

    async def closed():
        """Close the synthetic pinned session."""

    connection = SimpleNamespace(close=lambda: None, wait_closed=closed)

    async def connect(*args, **kwargs):
        """Provide the connection without accessing a device."""
        return connection

    async def command(conn, cmd):
        """Return configuration, then fail both runtime queries."""
        if cmd == audit._COMMANDS["configuration"]:
            return CONFIG
        raise error("synthetic-runtime-failure")

    monkeypatch.setattr(asyncssh, "connect", connect)
    monkeypatch.setattr(audit, "_command", command)
    result = run(audit.collect({"address": "firewall.invalid", "username": "operator",
                                "password": "synthetic-password"}))
    assert result["status"] == "PARTIAL"
    assert result["data"]["rules"] and result["data"]["nat"]
    assert all(not row["collected"] for row in result["data"]["runtime"].values())
    assert "synthetic-runtime-failure" not in json.dumps(result)


def test_engine_rejects_foreign_shared_devices_and_limits_attempts(monkeypatch):
    """Read-only collection is still confined to explicitly owned inventory."""
    engine = NwEngine([{"id": "f1", "object_type": "pfsense", "tenant_id": "t1"}])
    calls = []

    async def collect(device, on_attempt=None):
        """Record audit attempts without external calls."""
        calls.append(device)
        if on_attempt is not None:
            on_attempt()
        return {"status": "SUCCESS", "data": {}}

    monkeypatch.setattr(audit, "collect", collect)
    assert run(engine.audit_firewall("f1", "t2"))["status"] == "ERROR"
    engine.shared_tenant_id = "t1"
    assert run(engine.audit_firewall("f1", "t2"))["status"] == "ERROR"
    assert not calls
    assert run(engine.audit_firewall("f1", "t1"))["status"] == "SUCCESS"
    assert run(engine.audit_firewall("f1", "t1"))["status"] == "ERROR"
    assert len(calls) == 1
