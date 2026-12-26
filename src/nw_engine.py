"""Network Devices engine + pluggable device drivers.

The engine holds the fleet of managed devices (pushed by the hub via
UPDATE_CONFIG) and, for each command, resolves the target device and delegates
to a **driver** chosen by the device's ``object_type`` and ``transport``.

Drivers implement real device IO across three transports:
  * ``SnmpDriver``    — SNMPv2c via pysnmp (standard MIBs; all four families).
  * ``SshCliDriver``  — SSH/CLI via asyncssh + per-vendor text parsers.
  * ``RestDriver``    — REST via httpx (AOS-CX RESTv1 + Aruba/HPE gateway REST).

The blocking/vendored libs live in ``transports/`` and are lazy-imported there
so this module imports cleanly without them installed. Every driver method
returns the standard result envelope ``{"status":"SUCCESS"|"ERROR",
"data":..., "message":...}``; a transport failure returns an ``ERROR`` envelope
(never raises) so one device's failure doesn't sink a batch. Credentials are
NEVER logged (the spoke masks them in handle_command before logging; the engine
only logs address + object_type + transport).

``poll(device_id)`` runs probe + device_info + interfaces + arp + mac_table in
one call (each independent — partial results on partial failure) for the
hub's POLL NOW path.
"""
# asyncio for concurrent device IO and subprocess ping.
import asyncio
# Standard-library logging.
import logging
# re for MAC normalisation and output parsing.
import re
# shutil finds the system ping binary.
import shutil
# sys.platform picks the right ping flags.
import sys
# time for latency measurement and probe caching.
import time
# copy for deep-copying cached envelopes to prevent caller mutation leaks.
import copy
# ipaddress for destination target validation.
import ipaddress
# Context-manager helper for driver sessions.
from contextlib import asynccontextmanager
# Type hints.
from typing import Any, Dict, List, Optional, Tuple

# heartbeat signals progress to the fleet idle-guard.
import heartbeat

# Named logger for engine messages.
logger = logging.getLogger("NwEngine")

# ── Vendor command reference (used by the CLI driver + logged for diagnostics)─
_VENDOR_COMMANDS: Dict[str, Dict[str, str]] = {
    "aos_switch": {  # Aruba AOS-Switch (ProCurve/Aruba)
        "mac":  "show mac-address",
        "arp":  "show arp",
        "info": "show system",
        "if":   "show interfaces brief",
    },
    "cx_switch": {   # Aruba AOS-CX (RESTv1)
        "mac":  "GET /rest/v1/system/mac-table",
        "arp":  "GET /rest/v1/system/arp",
        "info": "GET /rest/v1/system",
        "if":   "GET /rest/v1/interfaces",
    },
    "ex_switch": {   # Juniper EX (Junos CLI)
        "mac":  "show ethernet-switching table",
        "arp":  "show arp",
        "info": "show version",
        "if":   "show interfaces descriptions",
    },
    "gateway": {     # Aruba / HPE gateway (REST + CLI)
        "mac":  "GET /api/mac-table",
        "arp":  "GET /api/arp",
        "info": "GET /api/system/info",
        "if":   "GET /api/interfaces",
    },
    "ipmi": {        # Out-of-band BMCs: iLO, iDRAC, IPMI, AMT (SNMP MIB-II)
        "mac":  "",
        "arp":  "",
        "info": "SNMP sysDescr/sysName",
        "if":   "SNMP ifTable",
    },
}

# Per object_type default transport when the device says ``transport=auto`` or
# omits it. SNMP is a valid explicit transport for any family.
_DEFAULT_TRANSPORT: Dict[str, str] = {
    "aos_switch": "ssh",
    "cx_switch":  "rest",
    "ex_switch":  "ssh",
    "gateway":    "rest",
    "ipmi":       "snmp",
}

# Accepted transport values and device families.
_VALID_TRANSPORTS = ("ssh", "rest", "snmp", "auto")
_VALID_OBJECT_TYPES = tuple(_VENDOR_COMMANDS.keys())

# Credential field names — never logged. Mirrors spoke-level _SENSITIVE set.
_SENSITIVE = (
    "password", "enable_secret", "api_token", "snmp_community", "community",
    "secret", "hub_secret", "privkey", "private_key", "token",
    "api_key", "auth", "authorization", "bearer",
)


def _norm_mac(m: str) -> str:
    """Canonical lower-colon MAC ``aa:bb:cc:dd:ee:ff``; ``""`` for absent/unknown.

    Non-hex garbage is returned stripped-lower so two spellings still dedup
    upstream. Mirrors the hub-side ``norm_mac`` in access.py.
    """
    # Absent value.
    if not m:
        return ""
    # Lower-case; placeholder words mean "no MAC".
    s = str(m).strip().lower()
    if s in ("unknown", "none", "incomplete"):
        return ""
    # Twelve hex digits make a MAC in colon form.
    hexes = re.sub(r"[^0-9a-f]", "", s)
    if len(hexes) == 12:
        return ":".join(hexes[i:i + 2] for i in range(0, 12, 2))
    # Anything else: lower-cased as is.
    return s


def merge_endpoints(arp: Any, mac_table: Any,
                    interfaces: Any = None) -> List[Dict[str, Any]]:
    """Join the ARP/user-table (IP↔MAC) with the MAC/bridge table (MAC↔VLAN) on
    MAC → a de-duplicated endpoint list ``[{mac, ip, vlan, interface}]``.

    On an ArubaOS gateway this fuses ``show user-table`` (IP + MAC) with
    ``show datapath bridge table`` (MAC + VLAN + dest) so every connected client
    shows up once with its IP, MAC and VLAN — the "unique MAC/IP" view. Works for
    any device type: a MAC seen only in ARP (no bridge entry) or only in the MAC
    table (no IP yet) is still emitted, just with the missing field blank. VLAN
    from the MAC table wins; a MAC's interface is taken from whichever table has
    a non-empty value (MAC/bridge dest preferred).
    """
    # Endpoints keyed by normalised MAC.
    by_mac: Dict[str, Dict[str, Any]] = {}

    def _slot(mac: str) -> Dict[str, Any]:
        """Return or initialize an endpoint dictionary slot for a MAC address."""
        return by_mac.setdefault(mac, {"mac": mac, "ip": "", "vlan": "",
                                       "os": "", "interface": ""})

    # MAC/bridge table first: it sets VLAN and the preferred interface.
    for r in (mac_table or []):
        mac = _norm_mac(r.get("mac"))
        # Skip rows without a usable MAC.
        if not mac:
            continue
        s = _slot(mac)
        if r.get("vlan"):
            s["vlan"] = str(r["vlan"])
        if r.get("interface") and not s["interface"]:
            s["interface"] = str(r["interface"])

    # ARP/user table fills IP, OS and any still-missing fields.
    for r in (arp or []):
        mac = _norm_mac(r.get("mac"))
        # Skip rows without a usable MAC.
        if not mac:
            continue
        s = _slot(mac)
        if r.get("ip") and not s["ip"]:
            s["ip"] = str(r["ip"])
        if r.get("vlan") and not s["vlan"]:
            s["vlan"] = str(r["vlan"])
        if r.get("os") and not s["os"]:
            s["os"] = str(r["os"])
        if r.get("interface") and not s["interface"]:
            s["interface"] = str(r["interface"])

    # Sorted by VLAN, then IP, then MAC; blanks last.
    return sorted(by_mac.values(),
                  key=lambda e: (e["vlan"] or "~", e["ip"] or "~", e["mac"]))


def summarize_vlans(endpoints: Any, interfaces: Any = None) -> List[Dict[str, Any]]:
    """Roll the merged endpoints (+ any L3 interfaces) into a per-VLAN summary
    ``[{vlan, endpoints, macs, ips, gateway_ip}]`` for the VLANs tab."""
    # Summaries keyed by VLAN id.
    vlans: Dict[str, Dict[str, Any]] = {}

    def _slot(vlan: str) -> Dict[str, Any]:
        """Return or initialize a summary dictionary slot for a VLAN ID."""
        return vlans.setdefault(vlan, {"vlan": vlan, "endpoints": 0,
                                       "macs": 0, "ips": 0, "gateway_ip": ""})

    # Count endpoints, MACs and IPs per VLAN.
    for e in (endpoints or []):
        vlan_val = e.get("vlan")
        vlan = str(vlan_val).strip() if vlan_val is not None else ""
        # No VLAN: not counted.
        if not vlan:
            continue
        s = _slot(vlan)
        s["endpoints"] += 1
        if e.get("mac"):
            s["macs"] += 1
        if e.get("ip"):
            s["ips"] += 1

    # An SVI/L3 interface named like "vlan42" contributes the gateway IP.
    for i in (interfaces or []):
        name = str(i.get("name") or i.get("vlan") or "")
        m = re.search(r"(\d{1,4})", name)
        if m and i.get("ip"):
            s = _slot(m.group(1))
            if not s["gateway_ip"]:
                s["gateway_ip"] = str(i["ip"])

    # Numeric VLANs in order, non-numeric last.
    return sorted(vlans.values(), key=lambda v: (int(v["vlan"])
                  if v["vlan"].isdigit() else 9999, v["vlan"]))


def enrich_vlans(native_rows: Any, endpoints: Any,
                 interfaces: Any = None) -> List[Dict[str, Any]]:
    """Enrich the authoritative ``show vlan`` list with live counts. Each native
    VLAN ``{vlan, name, ports}`` is annotated with endpoint/mac/ip counts (from
    the fused user-table+bridge endpoints) and a gateway IP (from an SVI-named
    L3 interface). Keeps every VLAN from ``show vlan`` (incl. empty ones), which
    a purely endpoint-derived rollup would miss."""
    # Live counts by VLAN.
    counts = {v["vlan"]: v for v in summarize_vlans(endpoints, interfaces)}
    # Annotate each native VLAN row.
    out = []
    for r in (native_rows or []):
        vid_val = r.get("vlan")
        vid = str(vid_val).strip() if vid_val is not None else ""
        # Skip rows without a VLAN id.
        if not vid:
            continue
        # Counts for this VLAN (zeros when none).
        c = counts.get(vid, {})
        out.append({"vlan": vid, "name": r.get("name", ""),
                    "ports": r.get("ports", ""),
                    "endpoints": c.get("endpoints", 0), "macs": c.get("macs", 0),
                    "ips": c.get("ips", 0), "gateway_ip": c.get("gateway_ip", "")})
    # Enriched VLAN list.
    return out


def _sanitize_err_msg(msg: Any) -> str:
    """Mask credentials (token, password, secret, bearer, api_key, community) in error strings."""
    s = str(msg or "")
    # Mask HTTP Bearer token headers: Authorization: Bearer <token>
    s = re.sub(r"(bearer)\s+([^\s&,]+)", r"\1 ***", s, flags=re.IGNORECASE)
    # Mask key-value credentials in URL params, JSON, or exception strings without adding extra spaces
    s = re.sub(
        r"""((?:token|password|secret|bearer|community|api_key|privkey|private_key)["']?\s*[:=])\s*(?:["'][^"']*["']|[^\s&,]+)""",
        r"\1***",
        s,
        flags=re.IGNORECASE,
    )
    return s


def _err(message: str, data: Any = None) -> Dict[str, Any]:
    """Construct an error response envelope with message and optional data payload."""
    clean_msg = _sanitize_err_msg(message)
    return {"status": "ERROR", "data": data if data is not None else [],
            "message": clean_msg}


async def icmp_ping(host: str, timeout: float = 2.0, count: int = 1) -> Dict[str, Any]:
    """Unprivileged ICMP reachability check via the system ``ping`` binary.

    Returns ``{"reachable": bool|None, "latency_ms": float|None}``. Never
    raises. The three-state result is deliberate so the caller can tell a
    CONFIRMED down (``False``) apart from *couldn't tell* (``None``):
      * ``False`` — ping ran and the host did not answer (gate the poll).
      * ``None``  — no ``ping`` binary / spawn error / blank host (UNKNOWN:
                    fail OPEN, never gate the real poll on a probe we
                    couldn't run).
      * ``True``  — host answered; ``latency_ms`` parsed from the reply.

    ``ping`` runs unprivileged on Linux (net.ipv4.ping_group_range) and macOS,
    so no CAP_NET_RAW / root is needed on the spoke.
    """
    # No host: result unknown.
    if not host or not isinstance(host, str):
        return {"reachable": None, "latency_ms": None}
    host = host.strip()
    # Reject flag injection, whitespace, control characters, or non-hostname strings.
    if not host or host.startswith("-") or any(c.isspace() or ord(c) < 32 for c in host):
        return {"reachable": None, "latency_ms": None}
    # No ping binary: result unknown.
    ping_bin = shutil.which("ping")
    if not ping_bin:
        return {"reachable": None, "latency_ms": None}
    # Whole-second timeout, at least 1.
    to = int(max(1, round(timeout)))
    # -W is a per-reply wait in SECONDS on Linux/iputils but MILLISECONDS on
    # BSD/macOS; macOS uses -t for an overall deadline instead.
    # Note: "--" separates command options from positional target to prevent option injection.
    if sys.platform == "darwin":
        args = [ping_bin, "-c", str(count), "-t", str(to), "--", host]
    else:
        args = [ping_bin, "-c", str(count), "-W", str(to), "--", host]
    # Run ping, capped a little past its own timeout.
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(),
                                        timeout=to * count + 3)
    except asyncio.TimeoutError:
        # Overran: kill ping and treat the host as down.
        if proc is not None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        return {"reachable": False, "latency_ms": None}
    except Exception as e:  # noqa: BLE001 - spawn failure -> unknown, fail open
        # Could not start ping: result unknown.
        logger.debug("icmp_ping spawn failed for %s: %s", host, e)
        return {"reachable": None, "latency_ms": None}
    # Exit code 0 means the host answered.
    reachable = proc.returncode == 0
    # Round-trip time from the "time=X ms" part of the reply, if any.
    latency_ms = None
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms",
                  (out or b"").decode("utf-8", "replace"))
    if m:
        try:
            latency_ms = float(m.group(1))
        except ValueError:
            # Unparseable number.
            latency_ms = None
    # Three-state reachability plus latency.
    return {"reachable": reachable, "latency_ms": latency_ms}


class _SharedTransportSession:
    """One live transport session (SSH PTY / httpx client) shared by all the
    datum calls of a single poll or composite fetch, with a single reconnect
    credit: if the session dies mid-poll the next datum call reconnects once;
    after that, failures degrade to per-datum ERROR envelopes."""

    def __init__(self, factory):
        """Initialize SharedSession with a session factory callable."""
        # Session factory, current session, and whether the reconnect was used.
        self._factory = factory
        self.session = None
        self._reconnect_used = False

    async def open(self) -> None:
        """Create and connect a new underlying transport session."""
        # Build and connect a new session.
        s = self._factory()
        try:
            await s.connect()
        except Exception:
            # Connect failed: close the half-open session and re-raise.
            try:
                await s.close()
            except Exception:
                # Close errors are irrelevant here.
                pass
            raise
        # Connected: make it the active session.
        self.session = s

    async def reconnect_once(self) -> bool:
        """One-shot reconnect after a mid-poll session death. True when a fresh
        session is live; False when the credit is spent or the reconnect itself
        failed (callers then fall back to per-datum handling)."""
        # Only one reconnect per shared session.
        if self._reconnect_used:
            return False
        self._reconnect_used = True
        # Drop the dead session and open a fresh one.
        await self.close()
        try:
            await self.open()
            return True
        except Exception:
            # Reconnect failed.
            return False

    async def close(self) -> None:
        """Close the active underlying transport session safely."""
        # Take the session out first so it is closed only once.
        s, self.session = self.session, None
        if s is not None:
            try:
                await s.close()
            except Exception as e:
                # Close errors are logged for observability but ignored.
                logger.debug("Failed to close transport session cleanly: %s", e)


class NwDriver:
    """Abstract base for a per-device driver. Transport subclasses implement the
    IO; the base provides transport resolution + envelope helpers."""

    transport = "base"
    # Fleet-list reachability budget (see NwEngine.list_devices). A device
    # streams progress via heartbeat.beat() during its probe; the guard cancels
    # only after this many seconds of NO progress (not a fixed wall clock), so a
    # slow-but-working device stays reachable while a dead one still fails fast.
    # SNMP/REST probes emit no beats, so this degrades to a plain total timeout
    # for them — preserving their original fixed 3 s budget. ``fleet_hard_cap``
    # bounds total runtime as a safety net (None = rely on inner IO timeouts).
    fleet_idle_timeout = 3.0
    fleet_hard_cap: "Optional[float]" = None
    # Transports with a costly per-connection handshake (SSH banner/no-page/
    # enable, REST TLS+auth) set this True so poll/composite fetches open ONE
    # session per device and run their commands over it sequentially (some
    # devices also cap concurrent VTYs). SNMP stays False: sessions are cheap
    # and its datums may still run concurrently.
    shares_session = False

    def __init__(self, device: Dict[str, Any]):
        """Initialize driver instance with target device parameters and resolved transport."""
        # Device record and its key fields.
        self.device = device
        self.device_id = device.get("id", "")
        self.object_type = device.get("object_type", "")
        self.address = device.get("address", "")
        # Effective transport for this device; no shared session yet.
        self.transport = self._resolve_transport(device)
        self._shared: Optional[_SharedTransportSession] = None

    @asynccontextmanager
    async def session_scope(self):
        """Scope within which the datum methods reuse ONE transport session
        instead of opening a fresh one per call. No-op for transports whose
        sessions are cheap (``shares_session`` False); reentrant, so nested
        composite fetches reuse the outer scope's session. A failed connect
        degrades silently to the legacy per-call sessions so the per-datum
        ERROR-envelope contract is unchanged."""
        # Cheap transports, or already inside a scope: nothing to do.
        if not self.shares_session or self._shared is not None:
            yield
            return
        # Open one shared session for the scope.
        shared = _SharedTransportSession(self._session)
        try:
            await shared.open()
            self._shared = shared
        except Exception as e:
            # Connect failed: datum calls fall back to their own sessions.
            logger.debug("shared %s session %s: %s (per-call fallback)",
                         self.transport, self.address, e)
        # Run the scope body, then always drop and close the shared session.
        try:
            yield
        finally:
            self._shared = None
            await shared.close()

    async def _run_on_shared(self, fn):
        """Run one datum ``fn`` over the active shared session, reconnecting
        once if the session died mid-poll. Caller checks ``self._shared`` (and
        its ``.session``) first; raises on failure so the caller's existing
        except clauses build the usual ERROR envelope."""
        # Run on the shared session.
        shared = self._shared
        try:
            return await fn(shared.session, self.object_type)
        except Exception:
            # Session died: reconnect once and retry, else re-raise.
            if not await shared.reconnect_once():
                raise
            return await fn(shared.session, self.object_type)

    @staticmethod
    def _resolve_transport(device: Dict[str, Any]) -> str:
        """Determine effective transport ('ssh', 'rest', 'snmp') for the device."""
        # Requested transport, defaulting to auto; unknown values become auto.
        t = (device.get("transport") or "auto").strip().lower()
        if t not in _VALID_TRANSPORTS:
            t = "auto"
        # Auto: the family's default transport (SSH if unknown).
        if t == "auto":
            t = _DEFAULT_TRANSPORT.get(device.get("object_type", ""), "ssh")
        return t

    def _log(self, method: str, extra: str = "") -> None:
        """Log a standard formatted driver action message."""
        # "[family/transport] method on address" prefix.
        tag = f"[{self.object_type}/{self.transport}] {method} on {self.address}"
        logger.info(f"{tag} {extra}".rstrip())

    def _ok(self, data: Any, message: str = "") -> Dict[str, Any]:
        """Construct a successful status envelope."""
        return {"status": "SUCCESS", "data": data, "message": message}

    # ── Datum methods (transport subclasses override) ────────────────────────
    async def probe(self) -> Dict[str, Any]:
        """Probe device reachability and latency."""
        return _err("probe not implemented for this transport",
                    {"reachable": False, "latency_ms": 0})

    async def get_device_info(self) -> Dict[str, Any]:
        """Fetch device hardware model, serial, version, and hostname."""
        return _err("device info not implemented for this transport")

    async def get_mac_table(self) -> Dict[str, Any]:
        """Fetch forwarding database (MAC address table)."""
        return _err("mac table not implemented for this transport")

    async def get_arp(self) -> Dict[str, Any]:
        """Fetch ARP table IP-to-MAC bindings."""
        return _err("arp not implemented for this transport")

    async def get_lldp_neighbors(self) -> Dict[str, Any]:
        """Fetch structured LLDP neighbour records (topology edges)."""
        return _err("lldp not implemented for this transport")

    async def get_interfaces(self) -> Dict[str, Any]:
        """Fetch interface operational status, counters, and properties."""
        return _err("interfaces not implemented for this transport")

    async def get_vlans(self) -> Dict[str, Any]:
        """Fetch configured 802.1Q VLAN IDs and names."""
        # Native VLAN list (`show vlan`). Only the CLI driver implements it; other
        # transports degrade so the engine falls back to endpoint-derived VLANs.
        return _err("vlans not implemented for this transport")

    async def run_config(self, commands: List[str]) -> Dict[str, Any]:
        """Execute configuration commands against the target device."""
        # TODO(phase3): push CLI/REST config changes. Out of scope for the
        # polling work — returns a clear not-implemented envelope so a caller
        # doesn't mistake silence for success.
        self._log("config", f"commands={len(commands or [])}")
        return {"status": "ERROR",
                "applied": [],
                "errors": ["run_config not implemented for this transport"],
                "message": "config apply: not implemented"}


class SnmpDriver(NwDriver):
    """SNMPv2c driver (pysnmp). Standard MIBs work across all four families."""
    transport = "snmp"

    def _session(self):
        """New SNMP session for this device."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        return snmp_io.SnmpSession(self.device)

    async def probe(self) -> Dict[str, Any]:
        """GET sysUpTime to check reachability."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        # Any failure becomes an ERROR envelope marked unreachable.
        try:
            s = self._session()
            res = await snmp_io.snmp_probe(s)
            return self._ok(res)
        except Exception as e:
            return _err(f"snmp probe {self.address}: {e}",
                        {"reachable": False, "latency_ms": 0})

    async def get_device_info(self) -> Dict[str, Any]:
        """sysDescr/sysName/ENTITY-MIB identity."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        # Any failure becomes an ERROR envelope.
        try:
            s = self._session()
            info = await snmp_io.snmp_get_device_info(s)
            if self.object_type == "ipmi":
                await self._add_host_identity(s, info)
            return self._ok(info)
        except Exception as e:
            return _err(f"snmp device info {self.address}: {e}")

    async def _add_host_identity(self, session, info: Dict[str, Any]) -> None:
        """A management controller has no ENTITY-MIB, and its own model says
        nothing about the server's rack height: fill the host server's serial and
        model from the vendor MIBs, then from the controller's web page."""
        from transports import snmp_io
        from nw_scanner import bmc_web_identity
        for key, oids in (("serial", snmp_io.BMC_SERIAL_OIDS),
                          ("host_model", snmp_io.BMC_HOST_MODEL_OIDS)):
            for oid in oids:
                if info.get(key):
                    break
                try:
                    val = str(await snmp_io._to_thread(session.get, oid) or "").strip()
                except Exception:  # noqa: BLE001 — identity extras are best-effort
                    continue
                # An OID the controller lacks comes back as text, not an error.
                if val and not val.lower().startswith("no such"):
                    info[key] = val
        if not (info.get("serial") and info.get("host_model") and info.get("mac")):
            for k, v in (await bmc_web_identity(self.address)).items():
                info[k] = info.get(k) or v

    async def get_hw_health(self) -> Dict[str, Any]:
        """Server hardware health (power, memory, fans, temperatures, CPUs,
        storage) from the controller's HPE health MIBs; see transports/hw_health."""
        from transports import hw_health
        try:
            return self._ok(await hw_health.snmp_get_hw_health(self._session()))
        except Exception as e:
            return _err(f"snmp hw health {self.address}: {e}")

    async def get_interfaces(self) -> Dict[str, Any]:
        """Walk ifTable/ipAdEntTable into interface rows."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        # Any failure becomes an ERROR envelope.
        try:
            rows = await snmp_io.snmp_get_interfaces(self._session())
            # A controller that serves no ifTable still has its one management
            # port, reachable at the polled address.
            if not rows and self.object_type == "ipmi":
                rows = [{"name": "mgmt", "ip": self.address, "mac": "", "vlan": "",
                         "status": "up", "speed": 0}]
            return self._ok(rows)
        except Exception as e:
            return _err(f"snmp interfaces {self.address}: {e}")

    async def get_arp(self) -> Dict[str, Any]:
        """Walk ARP and ifDescr concurrently, without fetching the full ifTable."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        # Any failure becomes an ERROR envelope.
        try:
            s = self._session()
            # Only interface names are needed. Each walk owns its dispatcher,
            # so these independent reads can safely overlap on worker threads.
            descriptions, rows = await asyncio.gather(
                snmp_io._to_thread(s.walk, snmp_io.IF_PREFIX + snmp_io.IF_DESCR),
                snmp_io.snmp_get_arp(s),
            )
            names = {str(ifx): fields["name"] for ifx, fields in
                     snmp_io.parse_iftable(descriptions).items()}
            for row in rows:
                row["interface"] = names.get(row["interface"], row["interface"])
            return self._ok(rows)
        except Exception as e:
            # Walk failed.
            return _err(f"snmp arp {self.address}: {e}")

    async def get_mac_table(self) -> Dict[str, Any]:
        """Walk the bridge forwarding table, naming interfaces from ifTable."""
        # Imported lazily; pysnmp may be absent.
        from transports import snmp_io
        # Any failure becomes an ERROR envelope.
        try:
            # Map ifIndex to name so MAC rows carry a friendly interface.
            s = self._session()
            # Only the names are used, so walk ifDescr rather than the whole ifTable.
            iftable = snmp_io.parse_iftable(
                await snmp_io._to_thread(s.walk, snmp_io.IF_PREFIX + snmp_io.IF_DESCR))
            rows = await snmp_io.snmp_get_mac_table(s, ifaces=iftable)
            return self._ok(rows)
        except Exception as e:
            # Walk failed.
            return _err(f"snmp mac table {self.address}: {e}")

    async def get_lldp_neighbors(self) -> Dict[str, Any]:
        """Read topology edges from the vendor-neutral LLDP-MIB."""
        from transports import snmp_io
        try:
            rows = await snmp_io.snmp_get_lldp_neighbors(self._session())
            return self._ok(rows)
        except Exception as e:
            return _err(f"snmp lldp {self.address}: {e}")


class SshCliDriver(NwDriver):
    """SSH / CLI driver (asyncssh + per-vendor text parsers). One interactive
    PTY session per call — or ONE session for a whole poll/composite fetch when
    called inside :meth:`session_scope` (connect, disable paging, then run all
    the vendor show commands over it sequentially). ``enable_secret`` enters
    enable mode on AOS-S."""
    transport = "ssh"
    shares_session = True
    # SSH/CLI probes stream progress (banner, gates, command output) through
    # heartbeat.beat(), so the fleet guard extends past the base budget as long
    # as the switch keeps sending bytes. AOS-S can sit MUTE for several seconds
    # after the shell opens (it renders the banner/prompt only once its pre-read
    # Enter is accepted — cli_io re-nudges to elicit it), so allow up to 8s of
    # initial silence before giving up, capped at 30s total to keep the fleet
    # list bounded. A genuinely dead device still fails within the 8s window.
    fleet_idle_timeout = 8.0
    fleet_hard_cap = 30.0

    def _session(self):
        """New (unconnected) CLI session for this device."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return cli_io.CliSession(self.device)

    async def _with_session(self, fn) -> Dict[str, Any]:
        """Run ``fn(session, object_type)`` on the shared or a fresh session; wrap errors."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        # Errors become ERROR envelopes.
        try:
            # Inside a session scope: reuse the shared session.
            if self._shared is not None and self._shared.session is not None:
                return self._ok(await self._run_on_shared(fn))
            # Otherwise open a session just for this call.
            async with self._session() as s:
                rows = await fn(s, self.object_type)
                return self._ok(rows)
        except cli_io.CliError as e:
            # Connect/auth/command failure.
            return _err(f"cli {self.address}: {e}")
        except Exception as e:
            # Any other failure.
            return _err(f"cli {self.address}: {e}")

    async def probe(self) -> Dict[str, Any]:
        """Reachable if a CLI login plus one command succeeds; latency is the round trip."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        import time
        # Start the clock.
        t0 = time.monotonic()
        # Any failure marks the device unreachable.
        try:
            if self._shared is not None and self._shared.session is not None:
                # Shared-session poll: reachability == one command round-trip
                # (the connect already happened when the scope opened).
                await self._run_on_shared(
                    lambda s, _ot: s.run("show version"))
            else:
                # No shared session: open one just for the probe.
                async with self._session() as s:
                    # A successful connection + one command == reachable.
                    await s.run("show version")
            # Success: reachable, with elapsed milliseconds.
            return self._ok({"reachable": True,
                             "latency_ms": int((time.monotonic() - t0) * 1000)})
        except cli_io.CliError as e:
            # Connect/auth/command failure.
            return _err(f"cli probe {self.address}: {e}",
                        {"reachable": False, "latency_ms": 0})
        except Exception as e:
            # Any other failure.
            return _err(f"cli probe {self.address}: {e}",
                        {"reachable": False, "latency_ms": 0})

    async def get_device_info(self) -> Dict[str, Any]:
        """Model/serial/firmware/hostname via the vendor info command."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_device_info)

    async def get_arp(self) -> Dict[str, Any]:
        """ARP rows via the vendor show command."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_arp)

    async def get_mac_table(self) -> Dict[str, Any]:
        """MAC-table rows via the vendor show command."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_mac_table)

    async def get_lldp_neighbors(self) -> Dict[str, Any]:
        """Structured LLDP (plus CDP) neighbour records."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_lldp_detail)

    async def get_interfaces(self) -> Dict[str, Any]:
        """Interface rows via the vendor show command."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_interfaces)

    async def get_vlans(self) -> Dict[str, Any]:
        """Native VLAN list via ``show vlan``."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        return await self._with_session(cli_io.cli_get_vlans)

    async def install_cert(self, fullchain: str, privkey: str, chain: str,
                           domain: str) -> Dict[str, Any]:
        """Install an LE server cert over SSH. Implemented for the ArubaOS
        gateway/controller (PKCS#12 + SCP + crypto pki-import + web-server bind);
        other CLI object_types have no external-key import path."""
        # Imported lazily; asyncssh may be absent.
        from transports import cli_io
        # Only gateways have a CLI import path.
        if self.object_type != "gateway":
            return _err(f"CLI cert install not implemented for object_type "
                        f"'{self.object_type}'")
        # Open a session and run the install sequence.
        try:
            async with self._session() as s:
                return await cli_io.cli_install_cert_gateway(
                    s, fullchain, privkey, chain, domain)
        except cli_io.CliError as e:
            # Connect/auth/command failure.
            return _err(f"cli {self.address}: {e}")
        except Exception as e:  # noqa: BLE001
            # Any other failure.
            return _err(f"cli {self.address}: {e}")


class RestDriver(NwDriver):
    """REST driver (httpx). AOS-CX RESTv1 (basic auth) + Aruba/HPE gateway REST
    (bearer token). TLS verify controlled by ``LM_NW_VERIFY_TLS`` (default off).
    Inside :meth:`session_scope` (poll/composite fetches) one httpx client is
    reused for every GET instead of a fresh client (TLS handshake) per datum."""
    transport = "rest"
    shares_session = True

    def _session(self):
        """New (unconnected) REST session for this device."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        return rest_io.RestSession(self.device)

    async def _with_session(self, fn) -> Dict[str, Any]:
        """Run ``fn(session, object_type)`` on the shared or a fresh session; wrap errors."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        # Errors become ERROR envelopes.
        try:
            # Inside a session scope: reuse the shared client.
            if self._shared is not None and self._shared.session is not None:
                return self._ok(await self._run_on_shared(fn))
            # Otherwise open a client just for this call.
            async with self._session() as s:
                rows = await fn(s, self.object_type)
                return self._ok(rows)
        except rest_io.RestError as e:
            # HTTP/transport failure.
            logger.debug("rest %s error: %s", self.address, _sanitize_err_msg(e))
            return _err(f"rest {self.address}: {e}")
        except Exception as e:
            # Any other failure.
            logger.debug("rest %s unexpected failure: %s", self.address, _sanitize_err_msg(e))
            return _err(f"rest {self.address}: {e}")

    async def probe(self) -> Dict[str, Any]:
        """Reachable if the system-info GET succeeds; latency is the round trip."""
        # Start the clock.
        import time
        t0 = time.monotonic()
        # Any failure marks the device unreachable.
        try:
            # Use the shared client if there is one.
            if self._shared is not None and self._shared.session is not None:
                await self._run_on_shared(rest_get_device_info)
            else:
                # Otherwise open a client just for the probe.
                async with self._session() as s:
                    await rest_get_device_info(s, self.object_type)
            # Success: reachable, with elapsed milliseconds.
            return self._ok({"reachable": True,
                             "latency_ms": int((time.monotonic() - t0) * 1000)})
        except Exception as e:
            # Request failed: unreachable.
            logger.debug("rest probe %s failed: %s", self.address, _sanitize_err_msg(e))
            return _err(f"rest probe {self.address}: {e}",
                        {"reachable": False, "latency_ms": 0})

    async def get_device_info(self) -> Dict[str, Any]:
        """Model/serial/firmware via the vendor system endpoint."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        return await self._with_session(rest_io.rest_get_device_info)

    async def get_arp(self) -> Dict[str, Any]:
        """ARP rows via the vendor endpoint."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        return await self._with_session(rest_io.rest_get_arp)

    async def get_mac_table(self) -> Dict[str, Any]:
        """MAC-table rows via the vendor endpoint."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        return await self._with_session(rest_io.rest_get_mac_table)

    async def get_interfaces(self) -> Dict[str, Any]:
        """Interface rows via the vendor endpoint."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        return await self._with_session(rest_io.rest_get_interfaces)

    async def install_cert(self, fullchain: str, privkey: str, chain: str,
                           domain: str) -> Dict[str, Any]:
        """Install a CA-signed cert on this REST device (AOS-CX today) and bind
        it to the HTTPS server. Own try/except (not ``_with_session``) so the
        envelope carries a clear install message rather than a datum row
        count. The cert material + key are pushed inline (no SCP); see
        :func:`transports.rest_io.rest_install_cert` for the sequence."""
        # Imported lazily; httpx may be absent.
        from transports import rest_io
        # Any failure becomes an ERROR envelope.
        try:
            # Open a client and run the install sequence.
            async with self._session() as s:
                data = await rest_io.rest_install_cert(
                    s, self.object_type, fullchain, privkey, chain, domain)
            # Summarise and log what was installed.
            msg = (f"cert '{data.get('cert_name')}' installed on "
                   f"{self.address} ({data.get('service')})")
            self._log("install_cert",
                      f"cert={data.get('cert_name')} prefix={data.get('rest_prefix')}")
            return self._ok(data, message=msg)
        except rest_io.RestError as e:
            # HTTP/transport failure.
            logger.debug("rest install_cert %s error: %s", self.address, _sanitize_err_msg(e))
            return _err(f"rest install_cert {self.address}: {e}")
        except Exception as e:
            # Any other failure.
            logger.debug("rest install_cert %s unexpected failure: %s", self.address, _sanitize_err_msg(e))
            return _err(f"rest install_cert {self.address}: {e}")


# Forward ref for RestDriver.probe (defined above in the class body via the
# rest_io helper; keep a module-level alias for clarity).
async def rest_get_device_info(session, object_type):
    """Fetch device info over REST (thin wrapper around the rest_io helper)."""
    # Imported lazily; httpx may be absent.
    from transports import rest_io
    return await rest_io.rest_get_device_info(session, object_type)


# Driver class for each resolved transport.
_TRANSPORT_CLASSES = {
    "ssh": SshCliDriver,
    "rest": RestDriver,
    "snmp": SnmpDriver,
}


@asynccontextmanager
async def _null_scope():
    """No-op async scope for drivers without ``session_scope`` (test fakes)."""
    yield


def build_driver(device: Dict[str, Any]) -> Optional[NwDriver]:
    """Build the right driver for a device dict (or None for unknown type)."""
    # Unknown device family: no driver.
    object_type = (device.get("object_type") or "").strip().lower()
    if object_type not in _VALID_OBJECT_TYPES:
        logger.warning(f"Unknown object_type {object_type!r} for device "
                       f"{device.get('id')} — skipped")
        return None
    # Pick the class for the effective transport (SSH fallback).
    transport = NwDriver._resolve_transport(device)
    cls = _TRANSPORT_CLASSES.get(transport, SshCliDriver)
    return cls(device)


class NwEngine:
    """Core interaction layer for the managed network-device fleet.

    Holds the device list pushed by the hub (``set_devices``) and dispatches
    per-device commands to the appropriate driver. Stateless across commands
    apart from the cached fleet — each command resolves the device + builds a
    fresh driver (drivers are cheap; real connections are per-call).
    """

    def __init__(self, devices: Optional[List[Dict[str, Any]]] = None):
        """Store the initial fleet and set up the shared-tenant id and reachability cache."""
        # Fleet device list.
        self.devices: List[Dict[str, Any]] = list(devices or [])
        # The shared tenant id (set via UPDATE_CONFIG from the hub) — a device
        # whose ``tenant_id`` equals this is visible to ALL tenants (matches the
        # hub's shared-tenant-flag invariant). Empty when the hub hasn't pushed
        # it yet (legacy) → a ``tenant`` filter then matches only own-tenant.
        self.shared_tenant_id: str = ""
        # Per-device ICMP reachability cache, refreshed by the spoke's 5-min
        # jittered ping sweep (control_plane._nw_reachability_loop). Maps
        # device_id -> {"reachable": bool|None, "latency_ms": float|None,
        # "checked_at": monotonic}. Gates the expensive SNMP/SSH/API poll so a
        # box confirmed DOWN by a cheap ping isn't hammered with a full
        # transport poll (each sub-call would just time out).
        self.reachability: Dict[str, Dict[str, Any]] = {}
        # In-memory TTL cache for NW_GET_DEVICE_INFO (nw#293 / nw#294).
        # Key: (device_id, tenant, address) -> (monotonic_ts, envelope).
        self._device_info_cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = {}
        # In-flight deduplication future map: key -> asyncio.Future
        self._device_info_inflight: Dict[Tuple[str, str, str], asyncio.Future] = {}
        self._credential_check_lock = asyncio.Lock()
        self._credential_checked_at = {}
        self._firewall_audit_lock = asyncio.Lock()
        self._firewall_audited_at = {}

    async def audit_firewall(self, device_id, tenant):
        """Collect read-only pfSense evidence only from an own-tenant device."""
        from pfsense_audit import collect
        async with self._firewall_audit_lock:
            device = self._own_tenant_device(device_id, tenant)
            if device is None or device.get("object_type") != "pfsense":
                return _err("own-tenant pfSense device not found")
            now = time.monotonic()
            if now - self._firewall_audited_at.get(device_id, float("-inf")) < 300:
                return _err("wait five minutes between firewall audits")
            try:
                return await asyncio.wait_for(collect(copy.deepcopy(device), on_attempt=lambda:
                    self._firewall_audited_at.__setitem__(device_id, time.monotonic())), timeout=65)
            except TimeoutError:
                return _err("firewall audit timed out; evidence is unknown")

    async def verify_credential(self, device_id, tenant, candidates):
        """Verify an own-tenant device password with a five-minute cooldown."""
        from credential_check import verify
        async with self._credential_check_lock:
            device = self._own_tenant_device(device_id, tenant)
            if device is None:
                return _err("own-tenant device not found")
            now = time.monotonic()
            if now - self._credential_checked_at.get(device_id, float("-inf")) < 300:
                return _err("wait five minutes between credential checks")
            return await verify(copy.deepcopy(device), candidates, on_attempt=lambda:
                self._credential_checked_at.__setitem__(device_id, time.monotonic()))

    async def reset_credential(self, device_id, tenant, candidates):
        """Apply a supported own-tenant reset using the same login-attempt cooldown."""
        from password_reset import reset
        async with self._credential_check_lock:
            device = self._own_tenant_device(device_id, tenant)
            if device is None:
                return _err("own-tenant device not found")
            now = time.monotonic()
            if now - self._credential_checked_at.get(device_id, float("-inf")) < 300:
                return _err("wait five minutes between credential operations")
            try:
                return await asyncio.wait_for(reset(copy.deepcopy(device), candidates, on_attempt=lambda:
                    self._credential_checked_at.__setitem__(device_id, time.monotonic())), timeout=180)
            except TimeoutError:
                return _err("reset outcome unknown; manual recovery required using retained vault versions")

    def _cache_set_device_info(self, key: Tuple[str, str, str], res: Dict[str, Any]) -> None:
        """Store device_info in TTL cache, enforcing a hard 500-entry cap across all write paths."""
        if len(self._device_info_cache) >= 500:
            oldest_key = min(self._device_info_cache, key=lambda k: self._device_info_cache[k][0])
            self._device_info_cache.pop(oldest_key, None)
        self._device_info_cache[key] = (time.monotonic(), copy.deepcopy(res))

    def set_devices(self, devices: List[Dict[str, Any]],
                    shared_tenant_id: str = "") -> None:
        """Update active fleet device definitions and shared tenant ID."""
        # Replace the fleet and the shared tenant id.
        self.devices = list(devices or [])
        self.shared_tenant_id = shared_tenant_id or ""
        self._device_info_cache.clear()
        self._device_info_inflight.clear()
        # Count devices per family for the log line.
        types = {}
        for d in self.devices:
            ot = (d.get("object_type") or "unknown")
            types[ot] = types.get(ot, 0) + 1
        logger.info(f"NwEngine fleet updated: {len(self.devices)} device(s) "
                    f"by type={types}")

    def _tenant_matches(self, device: Dict[str, Any],
                        tenant: Optional[str]) -> bool:
        """True if ``device`` is visible to ``tenant``: own-tenant or the
        shared tenant. ``tenant`` None/empty → no filter (whole fleet, today's
        behavior — backward-compatible with a hub that doesn't pass a tenant)."""
        # No tenant filter: everything is visible.
        if not tenant:
            return True
        # Own tenant, or the shared tenant when one is set.
        dt = (device or {}).get("tenant_id", "")
        return dt == tenant or (bool(self.shared_tenant_id)
                                and dt == self.shared_tenant_id)

    def _own_tenant_device(self, device_id, tenant):
        """Resolve explicit own-tenant operations consistently, never through shared visibility."""
        if not isinstance(tenant, str) or not tenant.strip():
            return None
        matches = [device for device in self.devices if device.get("id") == device_id
                   and isinstance(device.get("tenant_id"), str)
                   and device["tenant_id"].strip().casefold() == tenant.strip().casefold()]
        if len(matches) > 1:
            logger.warning("Ambiguous own-tenant Compliance device ID; refusing operation")
        return matches[0] if len(matches) == 1 else None

    def _get_device(self, device_id: str,
                    tenant: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Find a device dictionary by ID and tenant visibility filter."""
        # First matching id visible to the tenant.
        for d in self.devices:
            if d.get("id") == device_id and self._tenant_matches(d, tenant):
                return d
        # Not found or not visible.
        return None

    def _driver_for(self, device_id: str,
                    tenant: Optional[str] = None) -> Optional[NwDriver]:
        """Construct a resolved NwDriver instance for the specified device ID."""
        # Look up the device; unknown means no driver.
        d = self._get_device(device_id, tenant)
        if not d:
            return None
        # Build a driver for its family and transport.
        return build_driver(d)

    # ── Logging: standard per-datum outcome trail ───────────────────────────
    @staticmethod
    def _log_datum(method: str, drv: "NwDriver", res: Dict[str, Any],
                    detail: Optional[str] = None) -> None:
        """Log a per-datum outcome in the standard module form: INFO on success
        (with a row count), ERROR on failure. The ERROR line carries the word
        "error" so it surfaces in the hub's GET_ERROR_LOGS / Error Log tab —
        same precedent as the opnsense engine's ``logger.error`` on API failure
        and the hub sync loops' ``[sync-error]`` marker (one place to go, no
        spoke-log dig). Best-effort: logging never raises — a transport failure
        is still returned in the envelope regardless."""
        try:
            # Status and message from the result.
            status = str((res or {}).get("status", "")).upper()
            msg = (res or {}).get("message", "") or "transport failure"
            # Default detail: row count for lists, else "ok".
            if detail is None:
                data = (res or {}).get("data")
                detail = f"{len(data)} rows" if isinstance(data, list) else "ok"
            # "[family/transport] method address" tag.
            tag = (f"[{getattr(drv, 'object_type', '')}/"
                   f"{getattr(drv, 'transport', '')}] "
                   f"{method} {getattr(drv, 'address', '')}")
            # INFO on success, ERROR (with the message) on failure.
            if status == "SUCCESS":
                logger.info("nw %s -> %s", tag, detail)
            else:
                logger.error("nw %s -> error: %s", tag, msg)
        except Exception:
            # Logging must never raise.
            logger.debug("nw log_datum %s failed", method, exc_info=True)

    # ── Fleet ───────────────────────────────────────────────────────────────
    def _inventory_group(self, device: Dict[str, Any]) -> str:
        """NW Device inventory group for a fleet row.

        AOS switches running the specific L1 code — they carry the goodmand
        dev_hubmode image stamp / KB.16.02.0000x firmware fingerprint (see
        nw_scanner.is_l1_switch) — are placed under 'L1 Switches'; every other
        switch family stays 'Switches'. Non-switch families get no group: the
        inventory only groups switches."""
        from nw_scanner import device_is_l1, is_l1_switch
        # Evidence on the device record itself (group / image / firmware / os /
        # version), pushed by the hub from the scan result.
        if device_is_l1(device):
            return "L1 Switches"
        # A cached device_info (from a poll) carries the firmware stamp the
        # record lacks — check it without a new network call.
        for (did, _tenant, _addr), (_ts, env) in self._device_info_cache.items():
            if did != device.get("id"):
                continue
            info = (env or {}).get("data")
            if isinstance(info, dict) and is_l1_switch(info.get("firmware")):
                return "L1 Switches"
        if device.get("object_type") in ("aos_switch", "cx_switch", "ex_switch"):
            return "Switches"
        return ""

    async def list_devices(self, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Fleet summary (no credentials) with live reachability via a
        concurrent progress-guarded probe per device (see :mod:`heartbeat`: an
        idle watchdog that keeps a still-streaming device alive but fails a
        dead one fast). Falls back to ``unknown`` on probe error so the UI
        never shows a stale 'up'.

        ``tenant`` (optional) scopes the returned rows to that tenant's own
        devices + the shared tenant (defense-in-depth: the hub already gates
        by the device record's ``tenant_id``). Omit → whole fleet (today's
        behavior). Each row carries ``tenant_id`` + ``shared`` so the hub can
        re-filter its cached envelope on serve."""
        # Devices visible to this tenant.
        fleet = [d for d in self.devices if self._tenant_matches(d, tenant)]
        rows = []
        async def _probe_row(d):
            """Probe one device under the heartbeat guard and build its fleet row."""
            # Driver for this device; reachability starts unknown.
            drv = build_driver(d)
            rcell = {"reachable": None, "latency_ms": None}
            # Only probe devices that have a driver.
            if drv:
                # Probe with the progress-aware idle timeout.
                try:
                    pr = await heartbeat.guard(
                        drv.probe(),
                        idle_timeout=getattr(drv, "fleet_idle_timeout", 3.0),
                        hard_cap=getattr(drv, "fleet_hard_cap", None))
                    # Success: copy reachability and latency.
                    if pr.get("status") == "SUCCESS":
                        rcell.update(pr.get("data") or {})
                    else:
                        # Per-device probe failure — log once at WARNING (not
                        # ERROR: a fleet list isn't a sync push, and one down
                        # device among many is normal). The probe's own datum
                        # log already fired inside drv.probe().
                        logger.warning("nw probe %s during fleet list: %s",
                                       getattr(drv, "address", ""),
                                       pr.get("message", "probe failed"))
                except (asyncio.TimeoutError, Exception) as e:
                    # Timed out or crashed: mark as down.
                    rcell = {"reachable": False, "latency_ms": None}
                    logger.warning("nw probe %s during fleet list: %s",
                                   getattr(drv, "address", ""), e)
            # Fleet row (no credentials).
            return {
                "id": d.get("id", ""),
                "name": d.get("name", ""),
                "object_type": d.get("object_type", ""),
                "address": d.get("address", ""),
                # NW Device inventory group ('L1 Switches' vs 'Switches' — see
                # _inventory_group).
                "group": self._inventory_group(d),
                "transport": NwDriver._resolve_transport(d),
                "reachable": rcell.get("reachable"),
                "latency_ms": rcell.get("latency_ms"),
                "tenant_id": d.get("tenant_id", ""),
                "shared": bool(self.shared_tenant_id
                               and d.get("tenant_id", "") == self.shared_tenant_id),
            }
        # Probe all devices at once.
        rows = await asyncio.gather(*(_probe_row(d) for d in fleet))
        # Tally up/down for the log line.
        up = sum(1 for r in rows if r.get("reachable") is True)
        down = sum(1 for r in rows if r.get("reachable") is False)
        logger.info("nw list_devices -> %d device(s): %d reachable, %d unreachable, "
                    "%d unknown", len(rows), up, down, len(rows) - up - down)
        # Fleet rows.
        return {"status": "SUCCESS", "data": list(rows)}

    # ── Per-device passthroughs ─────────────────────────────────────────────

    # ICMP reachability sweep tunables. ``_PING_TIMEOUT_S`` bounds one probe;
    # ``_REACH_GATE_TTL_S`` is how long a CONFIRMED-down result gates the
    # transport poll before it's considered stale — a touch longer than the
    # 5-min ping cadence so a just-missed sweep still gates.
    _PING_TIMEOUT_S = 2.0
    _REACH_GATE_TTL_S = 420

    async def ping(self, device_id: str, tenant: Optional[str] = None
                   ) -> Dict[str, Any]:
        """Lightweight ICMP-only reachability check for one device, caching the
        result in ``self.reachability``. Cheap alternative to a full
        :meth:`probe` (no SSH/SNMP/REST) used by the spoke's periodic sweep to
        keep fleet up/down fresh and to gate the expensive poll. Returns
        ``{status, reachable (bool|None), latency_ms}``."""
        # Unknown device: error.
        d = self._get_device(device_id, tenant)
        if not d:
            logger.warning("nw ping: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        # ICMP ping the address and cache the verdict with a timestamp.
        res = await icmp_ping(d.get("address", ""), timeout=self._PING_TIMEOUT_S)
        self.reachability[device_id] = {
            "reachable": res.get("reachable"),
            "latency_ms": res.get("latency_ms"),
            "checked_at": time.monotonic(),
        }
        addr = d.get("address")
        if addr:
            self.reachability[addr] = self.reachability[device_id]
        # Debug log and result.
        logger.debug("nw ping %s (%s) -> reachable=%s latency=%sms",
                     device_id, d.get("address", ""), res.get("reachable"),
                     res.get("latency_ms"))
        return {"status": "SUCCESS", "reachable": res.get("reachable"),
                "latency_ms": res.get("latency_ms")}

    def recently_unreachable(self, device_id: str,
                             ttl: Optional[float] = None) -> bool:
        """True iff the last ICMP ping for this device was a CONFIRMED down
        (``reachable is False``) within ``ttl`` seconds. An UNKNOWN result
        (ping unavailable) or a stale/absent entry never gates — the poll must
        fail OPEN so a spoke without a usable ``ping`` binary still polls."""
        # Default to the gate TTL.
        ttl = self._REACH_GATE_TTL_S if ttl is None else ttl
        # Only a confirmed down result can gate.
        r = self.reachability.get(device_id)
        if not r or r.get("reachable") is not False:
            return False
        # Gate only while the result is fresh.
        return (time.monotonic() - float(r.get("checked_at", 0.0))) <= ttl

    async def probe(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Probe reachability for a single device in the fleet."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw probe: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        # Probe and log reachability/latency.
        res = await drv.probe()
        pd = res.get("data") if isinstance(res.get("data"), dict) else {}
        self._log_datum("probe", drv, res,
                        detail=f"reachable={pd.get('reachable')} "
                               f"latency={pd.get('latency_ms')}ms")
        return res

    async def get_device_info(self, device_id: str, tenant: Optional[str] = None,
                              address: Optional[str] = None) -> Dict[str, Any]:
        """Fetch hardware metadata and OS version for a single device.

        ``address`` asks the device's credentials to be tried against another IP
        (e.g. a VLAN address a firewall saw): the reply's serial then says whether
        that IP belongs to the same box."""
        # Serve from TTL cache when fresh to avoid call-rate storms (nw#294) and
        # repeated SSH timeout cascades on offline devices (nw#293 / nw#297).
        key = (str(device_id), str(tenant or ""), str(address or ""))
        cached = self._device_info_cache.get(key)
        if cached is not None:
            ts, cached_res = cached
            # nw#294: fleet-rules 4.8 — 300s (5 min) TTL for healthy devices.
            # nw#297: 60s for transient errors, extended to 120s if confirmed offline.
            is_down = self.recently_unreachable(device_id) if not address else False
            err_ttl = 120.0 if is_down else 60.0
            ttl = err_ttl if cached_res.get("status") == "ERROR" else 300.0
            age_s = time.monotonic() - ts
            if age_s < ttl:
                out = copy.deepcopy(cached_res)
                out["cached"] = True
                out["age_s"] = round(age_s, 1)
                return out

        # In-flight coalescing: concurrent callers await existing flight shielded from caller cancellation (H1).
        if key in self._device_info_inflight:
            res = await asyncio.shield(self._device_info_inflight[key])
            return copy.deepcopy(res)

        # 1. Resolve driver and enforce tenant boundary FIRST (Defect A fix).
        if address:
            addr_str = str(address).strip()
            # Validate address override to prevent credential relaying to loopback, multicast, or malformed targets
            try:
                ip_obj = ipaddress.ip_address(addr_str)
                if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
                    logger.warning("nw get_device_info %s: rejected invalid destination override %s", device_id, address)
                    return _err(f"Invalid target address {address}")
            except ValueError:
                # Disallow CIDRs, ranges, or non-IP strings
                logger.warning("nw get_device_info %s: rejected non-IP address override %s", device_id, address)
                return _err(f"Invalid target address {address}")
            d = self._get_device(device_id, tenant)
            drv = build_driver({**d, "address": addr_str}) if d else None
        else:
            drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_device_info: device %s not in fleet", device_id)
            res = _err(f"Device {device_id} not found")
            self._cache_set_device_info(key, res)
            return res

        # 2. ICMP reachability gate: only checked AFTER tenant verification (Defect A & D fix).
        # Short-circuit without caching the error so recovery is immediate when ping succeeds.
        unreachable = self.recently_unreachable(address) if address else self.recently_unreachable(device_id)
        if unreachable:
            target = address or device_id
            logger.info("nw get_device_info %s -> skipped: ICMP-confirmed offline", target)
            return _err(f"Device {target} is offline (ICMP confirmed)")

        # 3. Single-flight execution with 20.0s time limit and cancellation-safe future (Defects B, C, H1, H2 fix).
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._device_info_inflight[key] = fut
        try:
            try:
                res = await asyncio.wait_for(drv.get_device_info(), timeout=20.0)
            except asyncio.TimeoutError:
                res = _err(f"get_device_info timed out after 20.0s on {device_id}")
                if address:
                    self.reachability[address] = {"reachable": False, "latency_ms": None, "checked_at": time.monotonic()}
            except Exception as e:
                res = _err(f"get_device_info failed on {device_id}: {e}")
                if address and ("Connect call failed" in str(e) or "timed out" in str(e)):
                    self.reachability[address] = {"reachable": False, "latency_ms": None, "checked_at": time.monotonic()}
            self._log_datum("device_info", drv, res)
            self._cache_set_device_info(key, res)
            if not fut.done():
                fut.set_result(res)
            return copy.deepcopy(res)
        finally:
            if not fut.done():
                fut.set_result(_err(f"get_device_info aborted on {device_id}"))
            if self._device_info_inflight.get(key) is fut:
                self._device_info_inflight.pop(key, None)

    async def get_mac_table(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Fetch forwarding MAC table entries for a single device."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_mac_table: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_mac_table %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Augment the MAC table with the client/ARP table so each MAC carries its
        # IP: gateway = `show user-table` ⋈ `show datapath bridge table`;
        # AOS-S = `show arp` (IP+MAC) ⋈ `show mac-address` (MAC+VLAN+port).
        if getattr(drv, "object_type", "") in ("gateway", "aos_switch"):
            async with self._session_scope(drv):  # one session for both datums
                arp = await drv.get_arp()        # user-table / show arp
                mac = await drv.get_mac_table()  # datapath bridge / show mac-address
            self._log_datum("mac_table", drv, mac)
            # Join on MAC; failed datums contribute nothing.
            merged = merge_endpoints(
                arp.get("data") if arp.get("status") == "SUCCESS" else [],
                mac.get("data") if mac.get("status") == "SUCCESS" else [])
            return self._ok_or_partial(merged, [arp, mac], "mac(s)")
        # Other families: plain MAC table.
        res = await drv.get_mac_table()
        self._log_datum("mac_table", drv, res)
        return res

    async def get_lldp_neighbors(self, device_id: str,
                                 tenant: Optional[str] = None) -> Dict[str, Any]:
        """Fetch structured LLDP neighbour records for a single device.

        Each record is one topology edge as the device sees it: which local
        port, and the chassis id / port / system name on the other end.

        A device that does not speak LLDP (or has it disabled) is NOT an error
        — it returns an empty list. Topology is assembled from whatever the
        fleet can tell us, and the gaps are exactly what the hub then fills in
        from MAC-table inference and operator-declared links.
        """
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_lldp_neighbors: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_lldp_neighbors %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Fetch and log.
        res = await drv.get_lldp_neighbors()
        self._log_datum("lldp", drv, res)
        return res

    async def get_arp(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Fetch ARP table entries for a single device."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_arp: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_arp %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Fetch and log.
        res = await drv.get_arp()
        self._log_datum("arp", drv, res)
        return res

    async def get_interfaces(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Fetch interface operational status and metrics for a single device."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_interfaces: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_interfaces %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Fetch and log.
        res = await drv.get_interfaces()
        self._log_datum("interfaces", drv, res)
        return res

    async def get_endpoints(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Unified endpoint list: gather ARP + MAC table (+ interfaces) and fuse
        on MAC → ``[{mac, ip, vlan, interface}]`` (the "IP Addresses" view). On a
        gateway this joins ``show user-table`` with ``show datapath bridge table``."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw get_endpoints: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_endpoints %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Gather the three datums.
        arp, mac, ifs = await self._gather_endpoint_datums(drv)
        self._log_datum("endpoints", drv, arp)
        # Join on MAC; failed datums contribute nothing.
        eps = merge_endpoints(
            arp.get("data") if arp.get("status") == "SUCCESS" else [],
            mac.get("data") if mac.get("status") == "SUCCESS" else [],
            ifs.get("data") if ifs.get("status") == "SUCCESS" else [])
        # SUCCESS or PARTIAL depending on errors.
        return self._ok_or_partial(eps, [arp, mac], "endpoint(s)")

    async def get_vlans(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """VLANs from the authoritative ``show vlan`` list, enriched with live
        endpoint/mac/ip counts → ``[{vlan, name, ports, endpoints, macs, ips,
        gateway_ip}]`` (the "VLANs" view). Falls back to an endpoint-derived
        rollup when the device/transport has no native ``show vlan``."""
        drv = self._driver_for(device_id, tenant)
        # Unknown device: error.
        if not drv:
            logger.warning("nw get_vlans: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw get_vlans %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Native VLANs plus endpoint datums, over one session.
        async with self._session_scope(drv):
            native = await drv.get_vlans()
            arp, mac, ifs = await self._gather_endpoint_datums(drv)
        self._log_datum("vlans", drv, native)
        # Merge endpoints from the successful datums.
        ifdata = ifs.get("data") if ifs.get("status") == "SUCCESS" else []
        eps = merge_endpoints(
            arp.get("data") if arp.get("status") == "SUCCESS" else [],
            mac.get("data") if mac.get("status") == "SUCCESS" else [], ifdata)
        # Native list available: enrich it with counts.
        native_rows = native.get("data") if native.get("status") == "SUCCESS" else None
        if native_rows:
            return self._ok_or_partial(enrich_vlans(native_rows, eps, ifdata),
                                       [native, arp, mac], "vlan(s)")
        # No native `show vlan` (non-gateway / transport w/o CLI) → derive.
        return self._ok_or_partial(summarize_vlans(eps, ifdata), [arp, mac, ifs],
                                   "vlan(s)")

    @staticmethod
    def _session_scope(drv):
        """The driver's shared-session scope (ONE connection for all the datum
        calls inside it); a no-op scope for drivers without one (test fakes) or
        with cheap sessions (SNMP)."""
        # Use the driver's scope if it has one.
        scope = getattr(drv, "session_scope", None)
        if callable(scope):
            return scope()
        return _null_scope()

    @staticmethod
    async def _gather_endpoint_datums(drv):
        """Fetch ARP + MAC + interfaces for the fused endpoint/VLAN views. On a
        session-sharing transport (SSH/REST) the three run SEQUENTIALLY over ONE
        shared session — the handshake is the expensive part, and some devices
        cap concurrent VTY sessions. On SNMP (sessions cheap) they still run
        concurrently. A datum that raises is coerced to an ERROR envelope so
        the merge still runs on whatever succeeded."""
        async def _safe(coro):
            """Safely await a coroutine, converting any exception to an ERROR envelope."""
            try:
                # Await and return the envelope.
                return await coro
            except Exception as e:  # noqa: BLE001 - degrade to ERROR envelope
                return _err(str(e))
        # Session-sharing transports: run one after another on one session.
        if getattr(drv, "shares_session", False):
            async with NwEngine._session_scope(drv):
                return (await _safe(drv.get_arp()),
                        await _safe(drv.get_mac_table()),
                        await _safe(drv.get_interfaces()))
        # Cheap sessions: run all three at once.
        return await asyncio.gather(_safe(drv.get_arp()),
                                    _safe(drv.get_mac_table()),
                                    _safe(drv.get_interfaces()))

    @staticmethod
    def _ok_or_partial(data, sources, noun):
        """SUCCESS envelope; downgrade to PARTIAL (still returning ``data``) when
        any source datum errored, carrying the first error message."""
        # Error messages from failed sources.
        errs = [s.get("message", "failed") for s in sources
                if s.get("status") != "SUCCESS"]
        # Everything failed and nothing came back: plain error.
        if errs and not data:
            return _err("; ".join(errs))
        # SUCCESS, or PARTIAL with the first error noted.
        return {"status": "PARTIAL" if errs else "SUCCESS", "data": data,
                "message": f"{len(data)} {noun}" + (f" ({errs[0]})" if errs else "")}

    async def run_config(self, device_id: str, commands: List[str],
                         tenant: Optional[str] = None) -> Dict[str, Any]:
        """Apply configuration commands to a managed device via its transport driver."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw run_config: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw run_config %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Delegate to the driver.
        return await drv.run_config(commands or [])

    async def install_cert(self, device_id: str, fullchain: str, privkey: str,
                           chain: str, domain: str,
                           tenant: Optional[str] = None) -> Dict[str, Any]:
        """Install a hub-delivered LE cert on a fleet device. Dispatches by
        ``object_type``:

        * ``cx_switch`` (AOS-CX, REST) → ``RestDriver.install_cert`` (inline
          cert+key PUT + https-server binding via REST v10).
        * ``aos_switch`` (AOS-S) → ERROR: the switch generates its keypair
          on-device during CSR creation and has no command to import an
          external private key — fundamentally incompatible with the
          ACME/certbot external-key model.
        * ``ex_switch`` / ``gateway`` → ERROR: not yet implemented (Juniper EX
          needs SFTP upload + config-mode; the gateway path is platform-
          dependent SSH/SFTP). The ERROR message names the gap so the hub's
          cert-distribution ledger surfaces it instead of a silent skip.

        The hub addresses a device by ``identifier`` (its fleet ``id``); the
        spoke maps that to ``device_id`` here. Returns the standard envelope."""
        drv = self._driver_for(device_id, tenant)
        # Unknown device: error.
        if not drv:
            logger.warning("nw install_cert: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        if self.recently_unreachable(device_id):
            logger.info("nw install_cert %s -> skipped: ICMP-confirmed offline", device_id)
            return _err(f"Device {device_id} is offline (ICMP confirmed)")
        # Dispatch by device family.
        ot = (drv.object_type or "").strip().lower()
        if ot == "cx_switch":
            # AOS-CX installs only over REST.
            if drv.transport != "rest":
                return _err(f"cx_switch cert install requires the REST transport "
                            f"(device '{device_id}' is '{drv.transport}'; "
                            f"CLI PEM-paste not yet wired)")
            # Install and log the outcome.
            res = await drv.install_cert(fullchain, privkey, chain, domain)
            self._log_datum(
                "install_cert", drv, res,
                detail=res.get("message") if res.get("status") == "SUCCESS" else None)
            return res
        if ot == "aos_switch":
            # AOS-S cannot import an external key.
            return _err("AOS-Switch cannot import an external private key "
                        "(on-switch CSR model) — ACME/certbot external key "
                        "is incompatible; generate the CSR on the switch instead")
        if ot == "ex_switch":
            # Juniper EX: not implemented yet.
            return _err("Juniper EX cert install not yet implemented "
                        "(needs SFTP upload + config-mode plumbing)")
        if ot == "gateway":
            # ArubaOS mobility gateway/controller: PKCS#12 + SCP upload +
            # crypto pki-import + web-server bind (SshCliDriver.install_cert).
            # Driver must provide an install path.
            if not hasattr(drv, "install_cert"):
                return _err(f"gateway '{device_id}' driver has no cert-install path "
                            f"(transport '{drv.transport}')")
            # Install and log the outcome.
            res = await drv.install_cert(fullchain, privkey, chain, domain)
            self._log_datum(
                "install_cert", drv, res,
                detail=res.get("message") if res.get("status") == "SUCCESS" else None)
            return res
        # Any other family: not supported.
        return _err(f"cert install not supported for object_type '{ot}'")

    async def install_cert_fleet(self, fullchain: str, privkey: str, chain: str,
                                 domain: str,
                                 tenant: Optional[str] = None) -> Dict[str, Any]:
        """Install a hub-delivered LE cert on the WHOLE fleet (spoke-level cert
        target). Installs on every cert-capable device (``cx_switch`` via AOS-CX
        REST, ``gateway`` via ArubaOS PKCS#12/SCP); other types are reported
        SKIPPED, not failed. Returns an aggregate envelope PLUS a per-device
        ``devices`` list so the hub/WebUI can show which devices got the cert.

        ``tenant`` (optional) scopes the fan-out to that tenant's own + shared
        devices on a multi-tenant spoke (defense-in-depth; the hub already
        resolves per-device cert targets). Omit → whole fleet."""
        # Per-device results and success/failure counts.
        results: List[Dict[str, Any]] = []
        ok = fail = 0
        # Walk the fleet visible to this tenant.
        for d in self.devices:
            if not self._tenant_matches(d, tenant):
                continue
            # Device id, family, display name and address for the report.
            did = d.get("id", "")
            ot = (d.get("object_type") or "").strip().lower()
            name = d.get("name") or d.get("hostname") or did
            ip = d.get("address") or d.get("ip") or d.get("mgmt_ip") or ""
            # Families without an install path are skipped, not failed.
            if ot not in ("cx_switch", "gateway"):
                results.append({"device_id": did, "name": name, "ip": ip,
                                "object_type": ot, "status": "SKIPPED",
                                "message": f"cert install not supported for '{ot or 'unknown'}'"})
                continue
            # Install and record the outcome.
            res = await self.install_cert(did, fullchain, privkey, chain, domain)
            st = res.get("status", "ERROR")
            results.append({"device_id": did, "name": name, "ip": ip,
                            "object_type": ot, "status": st,
                            "message": res.get("message", "")})
            # Count successes and failures.
            if st == "SUCCESS":
                ok += 1
            else:
                # Anything else counts as a failure.
                fail += 1
        # Devices attempted.
        total = ok + fail
        # The SPOKE now HOLDS the cert (valid material was received + validated by
        # the caller) — that alone is SUCCESS, like a proxmox node holding a cert
        # regardless of per-VM state. Per-switch install outcomes are reported in
        # ``devices`` for the drill-down, but a device failure does NOT fail the
        # spoke-level target (the operator only needs "the spoke has the cert").
        if total == 0:
            # Summary message for each outcome.
            message = "cert received by spoke (no cert-installable devices in the fleet)"
        elif fail == 0:
            message = f"cert received; installed on all {ok} switch(es)"
        elif ok == 0:
            message = f"cert received by spoke; install failed on all {fail} switch(es) — see devices"
        else:
            message = f"cert received; installed on {ok}/{total} switch(es), {fail} failed — see devices"
        # Log and return the aggregate plus per-device results.
        logger.info("nw install_cert_fleet: spoke holds cert (%d installed, %d failed, %d total)",
                    ok, fail, total)
        return {"status": "SUCCESS", "message": message, "devices": results,
                "installed": ok, "failed": fail, "total": total}

    # Generous overall deadline for one full poll. Every leaf call is already
    # timeout-bounded, but the aggregate isn't; a transport that wedges between
    # sub-calls (or a reconnect that never returns) could otherwise pin the
    # auto-poll worker indefinitely. 180s comfortably covers ~6 sequential
    # sub-calls over one session at their per-call timeouts.
    _POLL_DEADLINE_S = 180

    async def poll(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Full poll for one device, bounded by an overall deadline so no single
        wedged transport can pin the caller. Delegates to :meth:`_poll_once`."""
        try:
            # Run the poll under the overall deadline.
            return await asyncio.wait_for(self._poll_once(device_id, tenant),
                                          timeout=self._POLL_DEADLINE_S)
        except asyncio.TimeoutError:
            # Deadline hit: log and return an error.
            logger.warning("nw poll %s exceeded %ss deadline",
                           device_id, self._POLL_DEADLINE_S)
            return _err(f"poll timed out after {self._POLL_DEADLINE_S}s")

    async def _poll_once(self, device_id: str, tenant: Optional[str] = None) -> Dict[str, Any]:
        """Run a full poll (probe + device_info + interfaces + arp + mac_table)
        for one device. Each sub-call is independent — a failure on one datum
        doesn't sink the rest; failed datums come back as empty lists + an
        entry in ``errors``. Used by the hub's POLL NOW path."""
        # Unknown device: error.
        drv = self._driver_for(device_id, tenant)
        if not drv:
            logger.warning("nw poll: device %s not in fleet", device_id)
            return _err(f"Device {device_id} not found")
        # Errors from sub-datums, plus reachability defaults.
        errors: List[str] = []
        reachable = False
        latency_ms = None

        # ICMP gate: a device the 5-min ping sweep just confirmed DOWN is not
        # worth a full SSH/SNMP/REST poll — every sub-call would only burn the
        # 180s deadline timing out. Short-circuit to an UNREACHABLE result (the
        # same shape a failed-probe poll returns: reachable=False, empty
        # datums, status=ERROR). The hub's nw_cache_set_poll mirrors datums
        # only when reachable is truthy, so this preserves last-known-good and
        # never blanks the UI tabs. UNKNOWN (ping unavailable) does NOT gate.
        if self.recently_unreachable(device_id):
            logger.info("nw poll %s -> skipped: ICMP-confirmed offline "
                        "(no SSH/SNMP/REST attempted)",
                        getattr(drv, "address", device_id))
            return {
                "status": "ERROR",
                "data": {
                    "reachable": False, "latency_ms": None,
                    "device_info": {}, "interfaces": [], "arp": [],
                    "mac_table": [], "endpoints": [], "vlans": [],
                },
                "errors": ["probe: device offline (ICMP) — poll skipped"],
                "message": "reachable=False (ICMP offline — poll skipped)",
            }

        async def _safe(coro, label):
            """Safely execute a poll datum coroutine, logging outcome and collecting errors."""
            # Await the datum and log it.
            r = await coro
            self._log_datum(label, drv, r)
            # Success: return the data.
            if r.get("status") == "SUCCESS":
                return r.get("data")
            # Failure: record the error and return an empty value of the right type.
            errors.append(f"{label}: {r.get('message', 'failed')}")
            return [] if label != "device_info" else {}

        # ONE shared transport session (SSH/REST) for the whole poll — probe +
        # every datum runs over it sequentially instead of a full handshake per
        # sub-call. Each call still fails independently (ERROR envelope), and a
        # session that dies mid-poll gets one reconnect.
        async with self._session_scope(drv):
            # Probe first: sets reachability and latency.
            pr = await drv.probe()
            if pr.get("status") == "SUCCESS":
                pd = pr.get("data") or {}
                reachable = bool(pd.get("reachable"))
                latency_ms = pd.get("latency_ms")
                self._log_datum("probe", drv, pr,
                                detail=f"reachable={reachable} latency={latency_ms}ms")
            else:
                # Probe failed: log and record the error.
                self._log_datum("probe", drv, pr)
                errors.append(f"probe: {pr.get('message', 'failed')}")

            # Fetch each datum independently.
            device_info = await _safe(drv.get_device_info(), "device_info")
            interfaces = await _safe(drv.get_interfaces(), "interfaces")
            arp = await _safe(drv.get_arp(), "arp")
            # ``bridge`` = the raw datapath/native MAC table; the fielded
            # ``mac_table`` for a gateway is user-table+bridge fused (matches
            # the MAC Table tab).
            bridge = await _safe(drv.get_mac_table(), "mac_table")

            # Native VLAN list only on gateways.
            is_gw = getattr(drv, "object_type", "") == "gateway"
            native_vlans = await _safe(drv.get_vlans(), "vlans") if is_gw else []

            # Server hardware health, on a reachable controller whose transport
            # can read it (SNMP). A failure is sent as {"error"} so the hub can
            # show it next to the last good reading.
            hw_health = None
            if (reachable and getattr(drv, "object_type", "") == "ipmi"
                    and hasattr(drv, "get_hw_health")):
                hr = await drv.get_hw_health()
                self._log_datum("hw_health", drv, hr)
                if hr.get("status") == "SUCCESS":
                    # None: not an HPE controller, so nothing is sent.
                    hw_health = hr.get("data")
                else:
                    msg = hr.get("message", "failed")
                    errors.append(f"hw_health: {msg}")
                    hw_health = {"error": msg, "polled_at": time.time()}

        # SUCCESS only when reachable AND no sub-datum errored; else PARTIAL — a
        # reachable device whose info/interfaces/arp/mac probes all failed must not
        # report SUCCESS (the errors[] carry the detail).
        # Fuse ARP/user-table (IP↔MAC) + bridge (MAC↔VLAN) into a unique endpoint
        # list; VLANs come from the authoritative `show vlan`, enriched with the
        # endpoint counts (endpoint-derived rollup is the no-`show vlan` fallback).
        endpoints = merge_endpoints(arp, bridge, interfaces)
        # Gateways show the fused table; other families show the raw bridge table.
        mac_table = endpoints if is_gw else bridge
        # Native VLANs enriched with counts, else a rollup from endpoints.
        vlans = (enrich_vlans(native_vlans, endpoints, interfaces)
                 if native_vlans else summarize_vlans(endpoints, interfaces))

        # Overall status and row counts for the log line.
        status = "SUCCESS" if (reachable and not any(errors)) else "PARTIAL"
        n_if = len(interfaces) if isinstance(interfaces, list) else 0
        n_arp = len(arp) if isinstance(arp, list) else 0
        n_mac = len(mac_table) if isinstance(mac_table, list) else 0
        logger.info("nw poll %s -> status=%s reachable=%s interfaces=%d arp=%d "
                    "mac=%d errors=%d", getattr(drv, "address", ""), status,
                    reachable, n_if, n_arp, n_mac, len(errors))
        # Surface any sub-errors at ERROR level.
        if errors:
            # A reachable-but-PARTIAL poll (one or more sub-datums failed) must
            # also raise the aggregate at ERROR so it lands in the hub's
            # GET_ERROR_LOGS / Error Log tab with the actual failure text — the
            # per-datum ERROR lines live in the spoke log, but the operator who
            # sees "errors=1" in the Poll Now result needs the "what" surfaced
            # in one place without a spoke-log dig.
            logger.error("nw poll %s -> %d error(s): %s",
                         getattr(drv, "address", ""), len(errors),
                         "; ".join(errors))
        # Full poll envelope.
        data = {
            "reachable": reachable,
            "latency_ms": latency_ms,
            "device_info": device_info,
            "interfaces": interfaces,
            "arp": arp,
            "mac_table": mac_table,
            "endpoints": endpoints,
            "vlans": vlans,
        }
        if hw_health is not None:
            data["hw_health"] = hw_health
        return {
            "status": status,
            "data": data,
            "errors": errors,
            "message": (f"reachable={reachable}, "
                        f"{n_if} interface(s), "
                        f"{n_arp} arp, "
                        f"{n_mac} mac"
                        + (f", errors={len(errors)}" if errors else "")),
        }
