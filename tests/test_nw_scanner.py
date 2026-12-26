"""Tests for the NW fingerprint scanner (nw_scanner).

Fully offline: the TCP-probe and SSH/SNMP identify steps are injected with
fakes, so the orchestration (concurrency, bounds, per-target flow, SSH→SNMP
fallback, classification, and the optional LLDP crawl) is exercised without a
network. Mirrors the flat-import style of the other nw tests.
"""
import os
import sys
import asyncio

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import nw_scanner  # noqa: E402
from nw_scanner import NwScanner, classify_platform  # noqa: E402


def run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


# ── classify_platform ────────────────────────────────────────────────────────
def test_classify_cx_switch():
    assert classify_platform("ArubaOS-CX FL.10.09 6300M") == "cx_switch"
    assert classify_platform("Aruba JL658A CX 6300") == "cx_switch"


def test_classify_aos_switch():
    assert classify_platform("Aruba JL256A 2930F, PL.16.10") == "aos_switch"
    assert classify_platform("ProCurve J9728A 2920") == "aos_switch"
    assert classify_platform("HP Switch software") == "aos_switch"


def test_classify_gateway():
    assert classify_platform("ArubaOS (MODEL: Aruba7210), Version 8.10") == "gateway"
    assert classify_platform("Aruba Mobility Controller") == "gateway"


def test_classify_ipmi_before_vendor_matches():
    assert classify_platform("Integrated Lights-Out 5 (Hewlett Packard Enterprise)") == "ipmi"
    assert classify_platform("iDRAC9 Dell Inc.") == "ipmi"
    assert classify_platform("Supermicro IPMI BMC") == "ipmi"
    assert classify_platform("Aruba JL256A 2930F, PL.16.10") == "aos_switch"


def test_classify_snmp_ilo_by_oid_or_name():
    from nw_scanner import classify_snmp
    assert classify_snmp("Linux", "x", "1.3.6.1.4.1.232.9.4.10") == "ipmi"
    assert classify_snmp("Hewlett Packard Enterprise", "", ".1.3.6.1.4.1.232.9.4.10") == "ipmi"
    assert classify_snmp("generic agent", "mipbe-ssplm-n31-ilo-tnas.mip.example.com") == "ipmi"
    assert classify_snmp("hpiLO-5") == "ipmi"
    assert classify_snmp("Aruba JL256A 2930F", "silo-sw1") == "aos_switch"
    assert classify_snmp("generic agent", "pilot-box") is None


def test_scan_snmp_identifies_ilo_with_generic_descr():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.9": {22, 443, 80}}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({"10.0.0.9": {"text": "Some agent", "community": "public",
                                              "hostname": "srv-ilo", "oid": ""}}),
    )
    dev = run(scanner.scan(["10.0.0.9"]))["identified"][0]
    assert dev["object_type"] == "ipmi" and dev["method"] == "snmp"


def test_classify_access_point_is_not_manageable():
    ap = ("Aruba Operating System Software. ArubaOS (MODEL: 515), Version 10.4.0.0 "
          "(c) Copyright 2023 Hewlett Packard Enterprise Development LP. "
          "AP uptime is 13 days 1 hours")
    assert classify_platform(ap) is None
    assert classify_platform("ArubaOS (MODEL: 535), Version 8.10.0.6") is None
    assert classify_platform("T36-AP-01# AP uptime is 4 days") is None
    assert classify_platform(
        "HPE Aruba Networking Wireless Operating System. AOS-10 (MODEL: 725), "
        "Version 10.9.0.0 LSR (c) Copyright 2026 Hewlett Packard Enterprise "
        "Development LP. AP uptime is 15 hours") is None
    assert classify_platform("ArubaOS (MODEL: Aruba7210-US), Version 8.10") == "gateway"


def test_classify_ex_switch():
    assert classify_platform("JUNOS 21.4R1 Juniper EX4300") == "ex_switch"


def test_classify_unknown():
    assert classify_platform("Ubuntu 22.04 OpenSSH_8.9") is None
    assert classify_platform("") is None
    assert classify_platform(None) is None


# ── fake probe/identify builders ─────────────────────────────────────────────
def make_probe(open_map):
    async def _probe(host, port, timeout):
        return port in open_map.get(host, set())
    return _probe


def make_ssh(banner_map):
    async def _ssh(host, port, cred, timeout):
        b = banner_map.get(host)
        if b is None:
            return None
        # Only the credential named "good" logs in, if the fixture uses names.
        if isinstance(b, dict):
            if cred.get("name") != b.get("cred"):
                return None
            return {"text": b["text"], "hostname": b.get("hostname", "")}
        return {"text": b, "hostname": ""}
    return _ssh


def make_snmp(descr_map):
    async def _snmp(host, community, timeout):
        d = descr_map.get(host)
        if d is None:
            return None
        if isinstance(d, dict):
            if community != d.get("community"):
                return None
            return {"text": d["text"], "hostname": d.get("hostname", ""), "oid": d.get("oid", "")}
        return {"text": d, "hostname": ""}
    return _snmp


@pytest.fixture(autouse=True)
def _no_live_profile_probe(monkeypatch):
    async def _none(host, open_ports, timeout):
        return {}
    monkeypatch.setattr(nw_scanner, "_profile_probe", _none)


CREDS = [{"name": "primary", "username": "admin", "password": "x", "snmp_community": "public"}]


# ── scan flow ────────────────────────────────────────────────────────────────
def test_scan_ssh_identifies_switch():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.1": {22, 443}}),
        ssh_identify=make_ssh({"10.0.0.1": "ArubaOS-CX FL.10.09 6300M"}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.1"]))
    assert res["scanned"] == 1
    assert len(res["identified"]) == 1
    dev = res["identified"][0]
    assert dev["address"] == "10.0.0.1"
    assert dev["object_type"] == "cx_switch"
    assert dev["method"] == "ssh"
    assert dev["credential"] == "primary (password unverified)"
    assert 22 in dev["open_ports"]


def test_scan_falls_back_to_snmp():
    # Port 22 closed → SSH skipped; SNMP identifies it.
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.2": {161, 80}}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({"10.0.0.2": "Aruba JL256A 2930F Switch"}),
    )
    res = run(scanner.scan(["10.0.0.2"]))
    assert len(res["identified"]) == 1
    dev = res["identified"][0]
    assert dev["object_type"] == "aos_switch"
    assert dev["method"] == "snmp"


def test_scan_ssh_login_but_unclassified_is_not_identified():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.3": {22}}),
        ssh_identify=make_ssh({"10.0.0.3": "Ubuntu 22.04 server"}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.3"]))
    assert res["identified"] == []
    assert len(res["reachable"]) == 1  # reachable but unknown


def test_scan_unreachable_target():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({}),  # nothing open
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.9"]))
    assert res["scanned"] == 1
    assert res["reachable"] == []
    assert res["identified"] == []


def test_scan_dedupes_and_skips_non_ipv4():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.1": {22}}),
        ssh_identify=make_ssh({"10.0.0.1": "ArubaOS-CX 6300"}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.1", "10.0.0.1", "not-an-ip", ""]))
    assert res["scanned"] == 1


def test_scan_respects_max_targets():
    opens = {f"10.0.0.{i}": {22} for i in range(1, 20)}
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe(opens),
        ssh_identify=make_ssh({h: "ArubaOS-CX" for h in opens}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(list(opens.keys()), max_targets=5))
    assert res["scanned"] == 5


def test_scan_credential_selection():
    # Only the "good" credential logs in over SSH.
    creds = [
        {"name": "wrong", "username": "a", "password": "b"},
        {"name": "good", "username": "admin", "password": "s3cret"},
    ]
    scanner = NwScanner(
        creds,
        tcp_probe=make_probe({"10.0.0.5": {22}}),
        ssh_identify=make_ssh({"10.0.0.5": {"cred": "good", "text": "ArubaOS-CX 6300", "hostname": "core-sw"}}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.5"]))
    dev = res["identified"][0]
    assert dev["credential"] == "good (password unverified)"
    assert dev["hostname"] == "core-sw"


def test_scan_lldp_crawl_enqueues_neighbors():
    opens = {"10.0.0.1": {22}, "10.0.0.2": {22}}
    banners = {"10.0.0.1": "ArubaOS-CX core", "10.0.0.2": "ArubaOS-CX access"}

    def neighbors(host, creds):
        # Core switch advertises the access switch as an LLDP neighbor.
        return ["10.0.0.2"] if host == "10.0.0.1" else []

    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe(opens),
        ssh_identify=make_ssh(banners),
        snmp_identify=make_snmp({}),
        lldp_neighbors=neighbors,
    )
    # Only seed the core; crawl should discover the access switch.
    res = run(scanner.scan(["10.0.0.1"], crawl=True, max_depth=2))
    addrs = {d["address"] for d in res["identified"]}
    assert addrs == {"10.0.0.1", "10.0.0.2"}
    assert res["scanned"] == 2


def test_nmap_augment_target_expansion_rejected():
    from nw_scanner import _nmap_augment
    # Range / CIDR / glob expansions must be rejected
    assert run(_nmap_augment("10.0.0.0/24", 5.0)) == ""
    assert run(_nmap_augment("10.0.0.*", 5.0)) == ""
    assert run(_nmap_augment("10.0.0.[1-10]", 5.0)) == ""
    assert run(_nmap_augment("10.0.0.1; rm -rf /", 5.0)) == ""


# ── discovery_only: the result must say whether credentials were in play ─────
# Scan credentials are optional. Without them nothing can SSH/SNMP-identify, so
# every classification comes from nmap service detection and carries no
# credential or vault reference behind it. The reply used to look identical to a
# credentialed scan that simply failed everywhere, so the hub could not tell
# "identified nothing because nothing was offered" from "the credentials failed
# on every host" — and could not safely decide whether auto-add was allowed.
def test_scan_without_credentials_reports_discovery_only():
    scanner = NwScanner(
        [],
        tcp_probe=make_probe({"10.0.0.1": {22, 443}}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.1"]))
    assert res["discovery_only"] is True
    assert res["status"] == "SUCCESS"


def test_scan_with_credentials_is_not_discovery_only():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.1": {22, 443}}),
        ssh_identify=make_ssh({"10.0.0.1": "ArubaOS-CX FL.10.09 6300M"}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.1"]))
    assert res["discovery_only"] is False


def test_discovery_only_is_reported_even_when_nothing_is_reachable():
    scanner = NwScanner(
        [],
        tcp_probe=make_probe({}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.1"]))
    assert res["identified"] == [] and res["reachable"] == []
    assert res["discovery_only"] is True


@pytest.mark.parametrize("verified", [False, True])
@pytest.mark.parametrize("password_evidence", [False, True])
def test_ssh_identify_falls_back_to_prompt_hostname(monkeypatch, verified, password_evidence):
    # ArubaOS `show version` prints no 'System Name' line; the hostname only
    # shows up in the "(host) #" prompt, so identify must read it from there.
    from transports import cli_io

    class _Sess:
        def __init__(self, dev, command_timeout=None):
            self._last_prompt = ""
            assert dev["_password_only"] is password_evidence
            self.password_verified = verified and password_evidence

        async def connect(self):
            self._last_prompt = "(MIPBE-SSPLM-N31-VPNC1) #"

        async def run(self, cmd):
            return "Aruba Operating System Software.\nArubaOS (MODEL: Aruba7210-US), Version 8.10"

        async def close(self):
            pass

    monkeypatch.setattr(cli_io, "CliSession", _Sess)
    info = run(nw_scanner._ssh_identify("172.21.2.3", 22,
                                        {"username": "u", "password": "p",
                                         "password_evidence": password_evidence}, 5.0))
    assert info["hostname"] == "MIPBE-SSPLM-N31-VPNC1"
    assert info["password_verified"] is (verified and password_evidence)


@pytest.mark.parametrize("verified", [False, True, None, "true"])
def test_scan_only_propagates_explicit_password_authentication_evidence(verified):
    """Legacy or coerced markers cannot certify a normal scan's password."""
    async def ssh(*args):
        """Return the injected transport's classified, secret-free result."""
        return {"text": "ArubaOS-CX FL.10.09 6300M", "password_verified": verified}

    scanner = NwScanner(
        [{"id": "scan1", "username": "operator", "password": "synthetic-password"}],
        tcp_probe=make_probe({"10.0.0.1": {22}}), ssh_identify=ssh, try_snmp=False)
    result = run(scanner.scan(["10.0.0.1"]))["identified"][0]
    assert result["credential_id"] == "scan1"
    assert result["password_verified"] is (verified is True)
    assert ("password unverified" in result["credential"]) is (verified is not True)


def test_non_password_discovery_keeps_candidate_id_without_password_attribution():
    """A key/none fallback identifies the device without naming a password as accepted."""
    async def ssh(*args):
        """Return transport-confirmed non-password discovery."""
        return {"text": "ArubaOS-CX 6300", "password_verified": False,
                "authentication": "non_password"}

    scanner = NwScanner(
        [{"id": "scan1", "name": "Not accepted password", "username": "operator", "password": "synthetic"}],
        tcp_probe=make_probe({"10.0.0.1": {22}}), ssh_identify=ssh, try_snmp=False)
    result = run(scanner.scan(["10.0.0.1"]))["identified"][0]
    assert result["credential_id"] == "scan1" and result["authentication"] == "non_password"
    assert result["credential"] == "Non-password SSH authentication" and result["password_verified"] is False
    assert "Not accepted password" not in str(result)


def test_ssh_identified_device_also_reports_snmp_result():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.1": {22}, "10.0.0.2": {22}}),
        ssh_identify=make_ssh({"10.0.0.1": "ArubaOS-CX FL.10.09 6300M",
                               "10.0.0.2": "ArubaOS-CX FL.10.09 6300M"}),
        snmp_identify=make_snmp({"10.0.0.1": "ArubaOS-CX"}),
    )
    res = run(scanner.scan(["10.0.0.1", "10.0.0.2"]))
    by = {d["address"]: d for d in res["identified"]}
    assert by["10.0.0.1"]["method"] == "ssh" and by["10.0.0.1"]["snmp_ok"] is True
    assert by["10.0.0.2"]["snmp_ok"] is False


def test_slow_ssh_logins_do_not_starve_snmp():
    # Several login credentials that each hang used to eat the whole per-host
    # budget before SNMP was tried, leaving snmp_ok unset. SNMP now runs beside
    # them, so its answer is already in the result when the cap fires.
    creds = [{"id": f"ssh{i}", "name": f"login{i}", "username": "u", "password": "p"}
             for i in range(3)] + [{"id": "snmp1", "name": "comm", "snmp_community": "public"}]

    async def _slow_login(host, port, cred, timeout):
        await asyncio.sleep(1.0)

    scanner = NwScanner(
        creds, tcp_probe=make_probe({"10.0.0.5": {22}}), ssh_identify=_slow_login,
        snmp_identify=make_snmp({"10.0.0.5": {"community": "public", "text": "Aruba JL256A 2930F",
                                              "hostname": "SW-5"}}))
    res = NwScanner._empty_result("10.0.0.5")
    with pytest.raises(asyncio.TimeoutError):
        run(asyncio.wait_for(scanner._fingerprint("10.0.0.5", res), timeout=0.3))
    assert res["snmp_ok"] is True and res["snmp_credential_id"] == "snmp1"
    assert res["hostname"] == "SW-5"


def test_snmp_cut_off_by_the_host_cap_stays_unknown_not_failed():
    # A query still in flight when the per-host cap fires proves nothing about
    # the device, so snmp_ok must stay None rather than read as "no answer".
    async def _hang(host, community, timeout):
        await asyncio.sleep(10)
    scanner = NwScanner([{"id": "snmp1", "name": "comm", "snmp_community": "public"}],
                        tcp_probe=make_probe({"10.0.0.7": {22}}),
                        ssh_identify=make_ssh({}), snmp_identify=_hang)
    res = NwScanner._empty_result("10.0.0.7")
    with pytest.raises(asyncio.TimeoutError):
        run(asyncio.wait_for(scanner._fingerprint("10.0.0.7", res), timeout=0.2))
    assert res["snmp_ok"] is None and res["snmp_credential_id"] is None


def test_ssh_identified_host_gets_its_snmp_hostname_when_ssh_has_none():
    scanner = NwScanner(
        CREDS, tcp_probe=make_probe({"10.0.0.4": {22}}),
        ssh_identify=make_ssh({"10.0.0.4": "ArubaOS-CX FL.10.09 6300M"}),
        snmp_identify=make_snmp({"10.0.0.4": {"community": "public", "text": "ArubaOS-CX",
                                              "hostname": "CX-4"}}))
    dev = run(scanner.scan(["10.0.0.4"]))["identified"][0]
    assert dev["method"] == "ssh" and dev["snmp_ok"] is True and dev["hostname"] == "CX-4"


def test_pinged_host_without_open_ports_still_gets_snmp():
    kw = dict(tcp_probe=make_probe({}), ssh_identify=make_ssh({}),
              snmp_identify=make_snmp({"10.0.0.9": "Aruba JL256A 2930F Switch"}))
    res = run(NwScanner(CREDS, pinged=True, **kw).scan(["10.0.0.9"]))
    assert res["identified"][0]["method"] == "snmp"
    # Without the hint a host with no open port is never SNMP-probed.
    assert run(NwScanner(CREDS, **kw).scan(["10.0.0.9"]))["identified"] == []


def test_slow_identify_keeps_the_open_ports_found():
    # SNMP stuck behind a busy pool must not erase the host: its open ports
    # are still reported as reachable when the per-target cap fires.
    async def _hang(host, community, timeout):
        await asyncio.sleep(10)
    scanner = NwScanner(CREDS, target_timeout=0.01, tcp_probe=make_probe({"10.0.0.6": {22}}),
                        ssh_identify=make_ssh({}), snmp_identify=_hang)
    res = run(scanner.scan(["10.0.0.6", "10.0.0.8"]))
    assert [(d["address"], d["open_ports"]) for d in res["reachable"]] == [("10.0.0.6", [22])]
    assert res["identified"] == []


def test_unidentified_host_carries_its_probe_profile():
    async def _profile(host, open_ports, timeout):
        return {"http_title": "Rack PDU", "http_server": "lighttpd"}
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.7": {443}}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({"10.0.0.7": "APC Web/SNMP Management Card"}),
        profile_probe=_profile,
    )
    dev = run(scanner.scan(["10.0.0.7"]))["reachable"][0]
    assert dev["object_type"] is None
    assert dev["profile"] == {"sys_descr": "APC Web/SNMP Management Card",
                              "http_title": "Rack PDU", "http_server": "lighttpd"}


def test_parse_http_reads_server_realm_title_and_location():
    raw = ("HTTP/1.1 401 Unauthorized\r\nServer: lighttpd\r\n"
           'WWW-Authenticate: Basic realm="APC Management Card"\r\n'
           "Location: /login.html\r\n\r\n<html><title> Rack\n PDU </title>")
    assert nw_scanner._parse_http(raw) == {
        "http_server": "lighttpd", "http_realm": "APC Management Card",
        "location": "/login.html", "http_title": "Rack PDU"}


def test_bmc_web_identity_reads_hpe_xmldata_serial_model_and_mac(monkeypatch):
    import nw_scanner

    page = ("HTTP/1.0 200 OK\r\n\r\n<RIMP><HSI><SBSN>2M284302G6 </SBSN>"
            "<SPN>ProLiant DL380 Gen10</SPN></HSI><MP><ST>1</ST></MP>"
            "<NICS><NIC><MACADDR>08-F1-EA-97-71-5E</MACADDR></NIC></NICS></RIMP>")

    async def fake_get(host, port, tls, path, timeout, **kw):
        return page if "xmldata" in path else ""

    monkeypatch.setattr(nw_scanner, "_http_get", fake_get)
    got = run(nw_scanner.bmc_web_identity("10.0.0.1"))
    assert got == {"serial": "2M284302G6", "host_model": "ProLiant DL380 Gen10",
                   "mac": "08:f1:ea:97:71:5e"}
    async def none(*a, **kw):
        return ""

    monkeypatch.setattr(nw_scanner, "_http_get", none)
    assert run(nw_scanner.bmc_web_identity("10.0.0.1")) == {}


def test_http_get_reads_a_body_sent_after_the_headers():
    # iLO 4 sends the headers and the XML body in separate writes.
    import asyncio
    import nw_scanner

    async def go():
        async def serve(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.0 200 OK\r\n\r\n")
            await writer.drain()
            await asyncio.sleep(0.05)
            writer.write(b"<RIMP><HSI><SBSN>CZJ1234567</SBSN></HSI></RIMP>")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            return await nw_scanner._http_get("127.0.0.1", port, False, "/xmldata?item=all", 2)

    assert "<SBSN>CZJ1234567</SBSN>" in run(go())


def test_snmp_identify_retries_a_dropped_sysname(monkeypatch):
    from transports import snmp_io
    answers = {snmp_io.SYS_DESCR: ["Aruba CX"], snmp_io.SYS_NAME: [TimeoutError(), "tor-1"],
               snmp_io.SYS_OBJECT_ID: [""]}

    class FakeSession:
        def __init__(self, *a, **k):
            pass

        def get(self, oid):
            v = answers[oid].pop(0)
            if isinstance(v, Exception):
                raise v
            return v

    monkeypatch.setattr(snmp_io, "SnmpSession", FakeSession)
    info = run(nw_scanner._snmp_identify("10.0.0.1", "public", 1.0))
    assert info["hostname"] == "tor-1"


def test_nmap_augment_rejects_malicious_inputs():
    """Verify _nmap_augment rejects leading dashes, spaces, control characters, and non-strings."""
    from nw_scanner import _nmap_augment

    invalid_hosts = [
        "-iL /etc/passwd",
        "-oN /tmp/output",
        "-sS",
        "--script vuln",
        "10.0.0.1; rm -rf /",
        "10.0.0.1 192.168.1.1",
        "host\nwith\nnewline",
        "",
        "   ",
        None,
        99999,
    ]
    for bad in invalid_hosts:
        res = run(_nmap_augment(bad, 5.0))
        assert res == "", f"Expected '' for invalid host: {bad!r}"


def test_nmap_augment_uses_argument_separator(monkeypatch):
    """Verify _nmap_augment places '--' before the host parameter to prevent option injection."""
    from nw_scanner import _nmap_augment

    invoked_args = []

    class FakeProc:
        async def communicate(self):
            return b"PORT   STATE SERVICE VERSION\n22/tcp open  ssh     OpenSSH 8.2\n", b""

    async def fake_exec(*args, **kwargs):
        invoked_args.extend(args)
        return FakeProc()

    monkeypatch.setattr(nw_scanner.shutil, "which", lambda _b: "/usr/bin/nmap")
    monkeypatch.setattr(nw_scanner.asyncio, "create_subprocess_exec", fake_exec)

    res = run(_nmap_augment("192.168.1.100", 5.0))
    assert "OpenSSH" in res
    assert "--" in invoked_args
    dash_idx = invoked_args.index("--")
    assert invoked_args[dash_idx + 1] == "192.168.1.100"


# ── L1 fingerprint detection ('L1 Switches' classification) ─────────────────
# An AOS switch running the specific L1 code carries the goodmand dev_hubmode
# image stamp / KB.16.02.0000x firmware in its banner; the scan places it under
# 'L1 Switches' in the NW Device inventory, not 'Switches'.
L1_STAMP = ("/ws/goodmand/dev_hubmode/code/build/bom(goodmand_dev_hubmode_hub)"
            " / KB.16.02.0000x")
L1_BANNER = "Hewlett Packard Enterprise\nImage stamp:" + L1_STAMP + "\n"


def test_is_l1_switch_fingerprint():
    from nw_scanner import is_l1_switch
    assert is_l1_switch(L1_STAMP)
    # The stamp alone, or the firmware stamp alone, is conclusive.
    assert is_l1_switch("/ws/goodmand/dev_hubmode/code/build/"
                        "bom(goodmand_dev_hubmode_hub)")
    assert is_l1_switch("Firmware version: KB.16.02.0000x")
    # Whitespace/line-wrapping and case tolerant.
    assert is_l1_switch("/ws/goodmand/dev_hubmode/code/build/\n"
                        "bom(goodmand_dev_hubmode_hub) / kb.16.02.0000x")
    # Other AOS-S firmware / build paths are NOT the L1 fingerprint.
    assert not is_l1_switch("Aruba 3810M Switch Stack, revision KB.16.11.0031, "
                            "ROM KB.16.01.0008")
    assert not is_l1_switch("/ws/goodmand/dev_hubmode/code/build/bom(other_build)")
    assert not is_l1_switch("")
    assert not is_l1_switch(None)


def test_scan_ssh_l1_switch_grouped_as_l1_switches():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.50": {22}}),
        ssh_identify=make_ssh({"10.0.0.50": L1_BANNER}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.50"]))
    dev = res["identified"][0]
    assert dev["object_type"] == "aos_switch"
    assert dev["group"] == "L1 Switches"


def test_scan_plain_aos_switch_is_not_l1_grouped():
    scanner = NwScanner(
        CREDS,
        tcp_probe=make_probe({"10.0.0.51": {22}}),
        ssh_identify=make_ssh({"10.0.0.51": "Aruba JL256A 2930F, KB.16.11.0031"}),
        snmp_identify=make_snmp({}),
    )
    res = run(scanner.scan(["10.0.0.51"]))
    dev = res["identified"][0]
    assert dev["object_type"] == "aos_switch"
    assert dev["group"] == ""


def test_scan_snmp_l1_switch_grouped_as_l1_switches():
    scanner = NwScanner(
        CREDS,
        # SNMP (UDP 161) is only asked when a TCP port answered or the host was
        # pinged — open 80 so the SNMP phase runs (same trick as the fallback
        # test above).
        tcp_probe=make_probe({"10.0.0.52": {80}}),
        ssh_identify=make_ssh({}),
        snmp_identify=make_snmp({"10.0.0.52": "Aruba 3810M Switch Stack, "
                                              "revision KB.16.02.0000x"}),
    )
    res = run(scanner.scan(["10.0.0.52"]))
    dev = res["identified"][0]
    assert dev["object_type"] == "aos_switch"
    assert dev["group"] == "L1 Switches"

