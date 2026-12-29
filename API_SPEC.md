# Network Devices (`nw`) Spoke — API / Command Contract

The `nw` spoke manages a **fleet** of network devices (Aruba AOS-S switches,
Aruba AOS-CX switches, Juniper EX switches, and Aruba/HPE gateways). It
connects to the LM hub as `module_type="nw"` (service `lm-nw`) and translates
hub commands into per-device SSH/CLI, REST, or SNMP actions.

All command responses use the standard envelope:

```json
{"status": "SUCCESS" | "ERROR", "data": [...], "message": "..."}
```

The hub's `unwrap_spoke` / discovery-sync extraction reads `payload.data`, so
every list response must carry `data` as a list.

## Device model

The hub persists `global_config["nw_devices"]` (a list) and pushes the subset
bound to this spoke via `UPDATE_CONFIG`. Each device dict:

| field          | type | notes                                                       |
|----------------|------|-------------------------------------------------------------|
| `id`           | str  | uuid (hub-assigned)                                         |
| `name`         | str  | display name                                                |
| `object_type`  | str  | `aos_switch` \| `cx_switch` \| `ex_switch` \| `gateway`     |
| `address`      | str  | management IP / hostname                                    |
| `transport`    | str  | `ssh` \| `rest` \| `snmp` \| `auto` (auto = per-type default)|
| `port`         | int  | SSH/REST port (optional)                                    |
| `username`     | str  | SSH/REST username                                           |
| `password`     | str  | SSH/REST password (secret — never logged)                   |
| `enable_secret`| str  | enable/privileged password (secret)                         |
| `api_token`    | str  | REST API token (secret)                                     |
| `snmp_community`| str | SNMP community (secret)                                     |
| `spoke_id`     | str  | hub binding (optional; unbound → this spoke)                |

## Commands

### Lifecycle
- `get_version` / `GET_VERSION` → `{"status":"SUCCESS","version": "<.NN>"}`
  (reads repo-root `VERSION`).
- `UPDATE_CONFIG` `{"devices": [...]}` → store the fleet; returns
  `{"status":"SUCCESS","message":"nw configuration updated from Hub",
  "device_count": N}`. Credentials are masked in logs.
- `*_GET_STATUS` → `get_status()` fleet summary.

### Fleet
- `NW_LIST_DEVICES` → `{"status":"SUCCESS","data":[{id,name,object_type,
  address,transport,reachable}]}`.

### Per-device (data carries `{"device_id": "<id>"}`)
- `NW_PROBE` → `{"status":"SUCCESS","data":{reachable: bool, latency_ms: int}}`.
- `NW_GET_DEVICE_INFO` → `{"status":"SUCCESS","data":{model,serial,firmware,
  interfaces_count}}`.
- `NW_GET_MAC_TABLE` → `{"status":"SUCCESS","data":[{mac, vlan, interface}]}`.
- `NW_GET_ARP` → `{"status":"SUCCESS","data":[{ip, mac, interface}]}`.
  (This is the record set the hub's NW→NetBox discovery sync attributes to
  tenants by IP-prefix containment and pushes to NetBox.)
- `NW_GET_INTERFACES` → `{"status":"SUCCESS","data":[{name, ip, mac, vlan,
  status, speed}]}`.
- `NW_POLL` → one-shot full poll (probe + device_info + interfaces + arp +
  mac_table), each datum independent so a single failure doesn't sink the rest:
  `{"status":"SUCCESS"|"PARTIAL","data":{reachable, latency_ms, device_info,
  interfaces, arp, mac_table}, "errors":[...], "message":"..."}`. MACs are
  canonicalized on the way out. The hub's POLL NOW button sends this and pushes
  the device + interfaces to NetBox via `NETBOX_SYNC_NW_DEVICE`.
  For a reachable `ipmi` controller polled over SNMP, `data` also carries
  `hw_health`: `{"overall": "ok"|"degraded"|"failed"|"other", "source": "snmp",
  "polled_at": <epoch>, "components": {"power"|"memory"|"fans"|"temperatures"|
  "cpus"|"storage": [{name, location?, condition, detail?}]}}`, read from the
  HPE health MIBs (OID map: `src/transports/hw_health_oids.json`). A group the
  controller doesn't implement is left out ("not reported"); a controller
  without the HPE health MIBs (not an iLO) gets no `hw_health` key. When any
  walk fails, `hw_health` is `{"error": "...", "polled_at": <epoch>}` and the
  poll is `PARTIAL`. Older hubs ignore the extra key.

> Every datum method returns an `ERROR` envelope (`{"status":"ERROR","data":[],
> "message":...}`) on transport failure (timeout, no community, auth refused,
> bad JSON) — never raises — so one device's failure doesn't sink a batch. This
> is the fix for the "SNMP scan returned nothing" symptom: the old stubs
> returned `SUCCESS` with empty data; real drivers now surface the error.

### Configure (admin-only at the hub route)
- `NW_RUN_CONFIG` `{"device_id","commands":[...]}` → not implemented this pass
  (`{"status":"ERROR","applied":[],"errors":["run_config not implemented ..."]}`).

### Read-only firewall audit
- `NW_AUDIT_FIREWALL` `{"device_id": "<id>", "tenant": "<owning tenant>"}`:
  supported for `object_type="pfsense"` only. The device must belong to the
  requesting tenant, even if it is otherwise visible as shared infrastructure.
  Uses fleet-delivered vault credentials, password-only SSH and mandatory
  `LM_NW_KNOWN_HOSTS` host pinning; no caller commands or paths are accepted.
- Reads `/conf/config.xml`, then attempts fixed read-only `pfctl -a '*' -sr`
  and `pfctl -a '*' -sn` queries. Raw XML is parsed on NW and discarded.
  The response contains configured `rules`, explicit `nat` mappings, static
  alias expansions, flags, `collected_at`, hashes, runtime collection
  status/line counts and limitations. Password/key sections are excluded.
- Returns `SUCCESS` when configuration and runtime reads succeed, `PARTIAL`
  when runtime evidence is unavailable, and `ERROR` on failed authentication,
  malformed/oversized configuration, missing pins or timeout. Configuration and
  expanded evidence are capped at 2 MiB; actual SSH attempts have a five-minute cooldown.
  Missing pins or credentials do not consume it. Runtime timeouts and connection errors
  return `PARTIAL` with the parsed configuration, not an empty or failed audit.
  Non-string inventory credentials and SSH debug logging are rejected before
  connecting or consuming cooldown. Definite SSH disconnection stops remaining
  runtime queries; command-specific failures may still collect independent evidence.
  `runtime.*.collected=false` means evidence is unavailable, whether a query failed
  or was skipped after disconnection; it does not assert that a query was attempted.
  `runtime.*.attempted` distinguishes those cases; unavailable evidence includes
  a fixed `reason` code: `command_failed`, `timeout`, `connection_lost`,
  `channel_unavailable`, `ssh_error`, or `skipped_after_disconnect`.
  `compliance` is always `not_assessed`: this is not packet-flow simulation,
  proof of an open service, policy scoring or a configuration-write adapter.

### Explicit local password reset
- `NW_RESET_CREDENTIAL` uses the same `{device_id, tenant, candidates}` shape as
  credential verification, with exactly two immutable versions ordered newest
  then the target's recovery version (not necessarily adjacent). Supports `object_type="cx_switch"` with `transport="ssh"` and
  `object_type="aos_switch"` with SSH (including its default/auto transport);
  the device must belong to the requesting tenant.
- Requires `LM_NW_KNOWN_HOSTS`, disabled SSH debug logging, an existing unchanged
  account and local-only SSH authentication. CX accepts distinct 1–32
  printable-ASCII passwords; AOS-S accepts 1–64 characters without spaces. Newlines/control
  characters and unsupported platforms are refused before connecting.
- The latest password is tried first; only explicit authentication refusal
  allows the previous password. It uses the documented AOS-CX
  `user <USERNAME> password` interactive prompts, preserving group membership.
  Raw passwords are never embedded into CLI commands or returned.
- AOS-S supports an explicitly named manager only, with `include-credentials`
  already enabled in running and startup configuration. It uses
  `password manager user-name <USERNAME>` prompts, reads startup with
  `show config` and saves with `write memory`. It never enables credential
  inclusion or changes an operator/AAA account. VT100 cursor queries are answered.
- A clean running/startup baseline is required. New credentials must authenticate
  in a fresh SSH session; only a password-only configuration difference may be
  saved, and saved configuration is checked. A repeated latest-password request
  never reassigns the password or certifies a new rotation date.
- `SUCCESS` returns `{version, changed}`. Errors attempt old-password recovery
  and return an explicit ERROR; uncertain outcomes require manual recovery.
  Pre-change failures after candidate validation include secret-free `reason_code`: `authentication_refused`,
  `configuration_refused`, `invalid_endpoint` or `connection_failed`. They do not establish compliance.
  Cancellation before a password write propagates; after a write it attempts bounded
  recovery and returns `cancelled_recovered` or `cancelled_uncertain`, never success.
  The shared credential-operation cooldown is five minutes after an SSH attempt; invalid candidates and missing pins do not consume it. This does not
  implement generic `NW_RUN_CONFIG` or scheduled rotations.
  Central configuration-management/template-controlled passwords are not
  supported by direct resets; source-configuration integration is deferred.

### Tenant credential verification
When a tenant has selected a current password, the hub adds `password_evidence: true` to its `NW_SCAN` credentials. SSH identification first attempts password-only authentication and adds boolean `password_verified` evidence only with configured host pinning and SSH debug logging disabled. This attempt disables keyboard-interactive and refuses unauthenticated/trivial logins. Explicit password refusal may fall back to key-only discovery, with no second password attempt and no password evidence; connection/host-key failures never trigger that fallback. Scans without the flag retain their existing authentication behavior. Legacy replies, SNMP, key authentication and unpinned scans cannot certify a password. The hub compares its own candidate values against the tenant's selected immutable password; no password or fingerprint is returned.

SSH discovery adds `authentication`: `password` for a successful explicit
password-only attempt, `non_password` for discovery with no password supplied,
or `unknown` for legacy negotiation. This is separate from trusted
`password_verified` evidence. Non-password discovery does not name a password
candidate as accepted; unknown or unpinned password labels say "password unverified".
`credential_id` remains the candidate identifier for backward-compatible discovery.

The supported AsyncSSH floor is 2.24.2, validated with real pinned password,
none and interactive handshakes on Python 3.11 and including upstream's newer
authentication/security fixes. `disable_trivial_auth` first appears in the
official v2.7.1 source (absent from v2.7.0); that historical feature minimum is
not the supported security baseline. All password-only verifier,
reset/recovery and firewall-audit connections reject trivial authentication
and disable keys and keyboard-interactive authentication. Duplicate own-tenant inventory IDs fail
closed with a diagnostic; a foreign duplicate never shadows an unambiguous owner.

- `NW_VERIFY_CREDENTIAL` `{"device_id","tenant","candidates":[
  {"version":2,"credential":{"password":"..."}}]}` verifies password-only SSH
  authentication on an own-tenant device. `LM_NW_KNOWN_HOSTS` is required; SSH
  key and agent authentication are disabled. At most two versions are attempted,
  newest first; only explicit authentication refusal allows the second attempt.
  Every device has a five-minute cooldown. Success returns
  `{"status":"SUCCESS","data":{"version":2}}`, never credentials. Timeout,
  host-key failure, unsupported credentials and refusal return an ERROR.
  This command performs no device configuration writes.

## Driver / transport matrix

| object_type  | default transport | vendor CLI / API                             |
|--------------|-------------------|----------------------------------------------|
| `aos_switch` | ssh               | Aruba AOS-S (`show mac-address`, `show arp`, `show system-information`) |
| `cx_switch`  | rest              | Aruba AOS-CX RESTv1 (`/rest/v1/...`)         |
| `ex_switch`  | ssh               | Junos (`show ethernet-switching table`, `show arp`, `show version`) |
| `gateway`    | rest              | Aruba/HPE gateway REST                       |

All four object types also support SNMP (v2c) as an alternate/fallback
transport (`transport=snmp`). `transport=auto` selects the per-type default.

Drivers are real (not stubbed):
- **SnmpDriver** — SNMPv2c via pysnmp 7.x (v1arch asyncio), standard MIBs only (IF-MIB,
  IP-MIB, BRIDGE-MIB) so the same OIDs work across all four families. Requires
  `snmp_community` on the device. Blocking pysnmp calls run via
  `asyncio.to_thread`. Table walks use GETBULK (25 OIDs per request), and each
  request is bounded by the session timeout, so a dropped reply ends the walk
  with the rows collected so far instead of hanging it. The MAC table names
  ports from ifDescr only.
- **SshCliDriver** — asyncssh interactive PTY, per-vendor text parsers
  (`transports/cli_io.py`); `enable_secret` enters enable mode on AOS-S.
- **RestDriver** — httpx async, AOS-CX RESTv1 (basic auth) + gateway REST
  (bearer `api_token`); `LM_NW_VERIFY_TLS` env knob (default off for lab
  self-signed).

IO lives in `src/transports/` (lazy-imported heavy libs) so `nw_engine.py`
imports cleanly without them.
