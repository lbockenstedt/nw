"""Read-only pfSense evidence collection; raw configurations never leave NW."""
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
import xml.etree.ElementTree as ET

_MAX_BYTES = 2 * 1024 * 1024
logger = logging.getLogger(__name__)
_COMMANDS = {
    "configuration": "/bin/cat /conf/config.xml",
    "filter": "/sbin/pfctl -a '*' -sr",
    "nat": "/sbin/pfctl -a '*' -sn",
}


def _text(node, path, default=""):
    """Extract a bounded field, never arbitrary XML subtrees."""
    value = (node.findtext(path) or default).strip()
    if len(value) > 1024:
        raise ValueError("configuration field exceeds the audit size limit")
    return value


def _flag(node, path):
    """pfSense boolean tags may be empty; explicit false values stay false."""
    value = node.find(path)
    return value is not None and (value.text or "").strip().lower() not in ("no", "false", "0")


def _resolve(value, aliases, seen=()):
    """Expand static nested aliases without guessing dynamic table contents."""
    if value not in aliases:
        return [value], True
    if value in seen or len(seen) >= 8:
        return [], False
    kind, content = aliases[value]
    if kind not in ("host", "network", "port"):
        return [], False
    expanded, complete = [], True
    for item in content:
        values, known = _resolve(item, aliases, (*seen, value))
        expanded.extend(values)
        complete = complete and known
        if len(expanded) > 256:
            return expanded[:256], False
    return expanded, complete and bool(content)


def _endpoint(rule, side, aliases):
    """Keep original addresses/ports beside bounded static alias expansions."""
    node = rule.find(side)
    if node is None:
        return {"address": "Unknown", "port": "Unknown", "negate": False,
                "resolved_addresses": [], "resolved_ports": [], "resolved": False}
    address = ("any" if node.find("any") is not None else
               _text(node, "address") or _text(node, "network") or "Unknown")
    port = _text(node, "port", "any")
    addresses, address_ok = _resolve(address, aliases)
    ports, port_ok = _resolve(port, aliases)
    for value in addresses:
        if value == "any":
            continue
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            address_ok = False
    for value in ports:
        if value == "any":
            continue
        bounds = re.split("[:-]", value)
        if (not 1 <= len(bounds) <= 2 or any(not v.isdecimal() or not 0 <= int(v) <= 65535 for v in bounds)
                or int(bounds[0]) > int(bounds[-1])):
            port_ok = False
    # Interface macros and dynamic aliases require runtime table resolution.
    dynamic = node.find("network") is not None or address == "Unknown"
    return {"address": address, "port": port, "negate": _flag(node, "not"),
            "resolved_addresses": addresses, "resolved_ports": ports,
            "resolved": address_ok and port_ok and not dynamic}


def parse_configuration(xml):
    """Project firewall, NAT and alias evidence, excluding credentials and keys.

    Configured rules are not an effective reachability simulation. Rule order,
    floating/quick behavior, negation and unresolved aliases remain explicit.
    DTDs/entities are refused before parsing untrusted, size-limited XML.
    """
    raw = xml.encode("utf-8") if isinstance(xml, str) else xml
    if not isinstance(raw, bytes) or len(raw) > _MAX_BYTES:
        raise ValueError("configuration exceeds the audit size limit")
    if b"\0" in raw or re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        raise ValueError("XML declarations/entities are not permitted")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        raise ValueError("invalid pfSense configuration XML") from None
    if root.tag != "pfsense" or root.find("interfaces") is None or root.find("filter") is None:
        raise ValueError("unsupported or incomplete pfSense configuration")
    aliases = {_text(a, "name"): (_text(a, "type"), _text(a, "address").split())
               for a in root.findall("aliases/alias") if _text(a, "name")}
    interfaces = {n.tag: _text(n, "descr", n.tag.upper()) for n in root.find("interfaces")}
    nodes = root.findall("filter/rule")
    nat_nodes = root.findall("nat/rule") + root.findall("nat/outbound/rule")
    if len(nodes) + len(nat_nodes) > 4096:
        raise ValueError("configuration exceeds the audit rule limit")
    rules, projected_size = [], 0
    for order, rule in enumerate(nodes, 1):
        source, destination = _endpoint(rule, "source", aliases), _endpoint(rule, "destination", aliases)
        iface = _text(rule, "interface", "Unknown")
        rules.append({
            "order": order, "description": _text(rule, "descr"),
            "interface": ", ".join(interfaces.get(i, i) for i in iface.split(",")),
            "action": _text(rule, "type", "Unknown"),
            "protocol": _text(rule, "protocol", "any"),
            "ip_version": _text(rule, "ipprotocol", "Unknown"),
            "direction": _text(rule, "direction", "in"),
            "floating": _flag(rule, "floating"), "quick": _flag(rule, "quick"),
            "disabled": _flag(rule, "disabled"), "logging": _flag(rule, "log"),
            "schedule": _text(rule, "sched"), "gateway": _text(rule, "gateway"),
            "source": source, "destination": destination,
            "resolution": "static" if source["resolved"] and destination["resolved"] else "partial",
        })
        projected_size += len(json.dumps(rules[-1]).encode())
        if projected_size > _MAX_BYTES:
            raise ValueError("expanded audit evidence exceeds the size limit")
    nat = []
    for order, rule in enumerate(nat_nodes, 1):
        nat.append({
            "order": order, "description": _text(rule, "descr"),
            "interface": _text(rule, "interface", "Unknown"),
            "protocol": _text(rule, "protocol", "any"), "disabled": _flag(rule, "disabled"),
            "source": _endpoint(rule, "source", aliases),
            "destination": _endpoint(rule, "destination", aliases),
            "target": _text(rule, "target", "Unknown"),
            "target_port": _text(rule, "local-port") or _text(rule, "natport") or "Unknown",
            "associated_rule": _text(rule, "associated-rule-id"),
        })
        projected_size += len(json.dumps(nat[-1]).encode())
        if projected_size > _MAX_BYTES:
            raise ValueError("expanded audit evidence exceeds the size limit")
    return {
        "rules": rules, "nat": nat, "compliance": "not_assessed",
        "allowed_rules": sum(r["action"] == "pass" and not r["disabled"] for r in rules),
        "unresolved_rules": sum(r["resolution"] != "static" for r in rules),
        "configuration_sha256": hashlib.sha256(raw).hexdigest(),
        "limitations": [
            "Configured permissions are not proof of a listening service or Internet reachability.",
            "Dynamic aliases, schedules, interface groups, automatic rules and packet-flow evaluation are not resolved.",
            "Outbound NAT may also be generated automatically; this report lists explicit configuration entries.",
            "No tenant compliance criteria have been applied.",
        ],
    }


class CommandExitError(ValueError):
    """Raised when an SSH command exits with a non-zero status."""


async def _read(reader, limit):
    """Bound stream memory before accepting remotely supplied output."""
    chunks, size = [], 0
    while True:
        chunk = await reader.read(8192)
        if not chunk:
            return "".join(chunks)
        size += len(chunk.encode("utf-8"))
        if size > limit:
            raise ValueError("SSH output exceeds the audit size limit")
        chunks.append(chunk)


async def _command(connection, command):
    """Run only a fixed read command, checking its exit status and full output."""
    process = await connection.create_process(command, encoding="utf-8")
    tasks = [asyncio.create_task(_read(process.stdout, _MAX_BYTES)),
             asyncio.create_task(_read(process.stderr, 65536)),
             asyncio.create_task(process.wait_closed())]
    try:
        output, _stderr, _ = await asyncio.wait_for(asyncio.gather(*tasks), timeout=15)
        if process.exit_status != 0:
            raise CommandExitError("SSH account cannot read required firewall evidence")
        return output
    finally:
        process.close()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def collect(device, on_attempt=None):
    """Use pinned, password-only SSH; return only projected JSON audit evidence."""
    import asyncssh
    from credential_check import password_auth_options, ssh_endpoint
    known_hosts = os.environ.get("LM_NW_KNOWN_HOSTS")
    if not known_hosts or os.environ.get("LM_NW_SSH_DEBUG", "").strip():
        return {"status": "ERROR", "message": "A pinned SSH host and disabled SSH debug logging are required"}
    if (not isinstance(device.get("username"), str) or not device["username"].strip()
            or not isinstance(device.get("password"), str) or not device["password"]):
        return {"status": "ERROR", "message": "A vault-backed SSH username and password are required"}
    connection = None
    try:
        address, port = ssh_endpoint(device)
        # No agent/key fallback can hide an invalid inventory credential.
        if on_attempt is not None:
            on_attempt()
        connection = await asyncio.wait_for(asyncssh.connect(
            address, port=port,
            username=device["username"], password=device["password"],
            known_hosts=known_hosts, login_timeout=10, **password_auth_options()), timeout=15)
        xml = await _command(connection, _COMMANDS["configuration"])
        result = await asyncio.to_thread(parse_configuration, xml)
        runtime = {name: {"collected": False, "attempted": False, "reason": "skipped_after_disconnect"}
                   for name in ("filter", "nat")}
        for name in ("filter", "nat"):
            runtime[name] = {"collected": False, "attempted": True}
            try:
                text = await _command(connection, _COMMANDS[name])
                runtime[name] = {"collected": True, "attempted": True, "lines": len(text.splitlines()),
                                 "sha256": hashlib.sha256(text.encode()).hexdigest()}
            except CommandExitError:
                runtime[name]["reason"] = "exit_nonzero"
            except ValueError as exc:
                _msg = str(exc)
                if "size limit" in _msg:
                    runtime[name]["reason"] = "output_exceeded"
                elif "decode" in _msg.lower():
                    runtime[name]["reason"] = "decode_error"
                else:
                    runtime[name]["reason"] = "command_failed"  # fallback for unrecognized codes
            except TimeoutError:
                runtime[name]["reason"] = "timeout"
            except (OSError, asyncssh.DisconnectError):
                runtime[name]["reason"] = "connection_lost"
                break
            except asyncssh.ChannelOpenError:
                try:
                    closed = connection.is_closed()
                except Exception:
                    closed = True
                if closed:
                    runtime[name]["reason"] = "connection_lost"
                    break
                runtime[name]["reason"] = "channel_unavailable"
            except asyncssh.Error:
                runtime[name]["reason"] = "ssh_error"
                continue
        result.update(collected_at=int(time.time()), runtime=runtime)
        partial = any(not evidence["collected"] for evidence in runtime.values())
        if partial:
            result["limitations"].append("Active rules/NAT could not be fully read; check SSH permissions and connectivity.")
        return {"status": "PARTIAL" if partial else "SUCCESS", "data": result,
                "errors": ["Active firewall evidence unavailable"] if partial else []}
    except (ValueError, TimeoutError, OSError, asyncssh.Error):
        # Remote stderr/configuration may contain secrets; never echo exceptions.
        return {"status": "ERROR", "message": "Firewall audit failed; check SSH credentials, host pin, permissions and configuration format"}
    finally:
        if connection is not None:
            connection.close()
            try:
                await asyncio.wait_for(connection.wait_closed(), timeout=5)
            except (TimeoutError, OSError, asyncssh.Error):
                logger.warning("Firewall audit SSH socket closed; shutdown acknowledgement failed")
