# Virtual Switchboard (L1 / VSB) Specification

## Supported Switches & Detection
- **Models:** AOS `5400`, `5400R`, `8200`, `3500`, `3810`
- **Fingerprint:** `Image stamp: /ws/goodmand/dev_hubmode/code/build/bom(goodmand_dev_hubmode_hub)` / `KB.16.02.0000x`
- **NW Inventory Category:** `L1 Switches` (never `Switches`)

## Auto-Initialization on Discovery
1. Run `qinq svlan tag-type c4f3` and answer `y` to erase config and reboot.
2. After reboot, disable L2 discovery & autorun:
   - `no lldp ena all`, `no lldp run`, `no cdp ena all`, `no cdp run`, `no autorun`
3. Default all switch ports to disabled (`interface <port> disable`).
4. Enable VSB: `virtual-switchboard enable`.
5. Management uses the **OOBM** port (no `virtual-switchboard management port` needed).

## Dynamic Connection (SVLAN Groups)
- **SVLAN Allocation:** Start at `1` (no reserve). Each group gets its own unique SVLAN ID.
- **No ISL** for now.
- **Connect 2+ ports:**
  - `svlan <id> untagged <port1>,<port2>`
  - `svlan jumbo`
  - `interface <port1> enable`, `interface <port2> enable`
- **Optional Tap Port:**
  - `virtual-switchboard tap <port>` (must be configured before adding to SVLAN)
  - `svlan <id> untagged <port>`, `interface <port> enable`
- **Disconnect / Cleanup:**
  - `interface <port> disable` for all ports in group, `no svlan <id>`
- **Status:** Parse `show virtual-switchboard` (`VLAN | Ports | ISL | Tap`).

## UI
- Lives in the **CS module** (`lm` / `cs` WebUI): dynamically select 2+ devices/ports to connect/disconnect, optional tap port, and view active `show virtual-switchboard` groups.

## Auto-Configure L1 (when CS is enabled + "Auto Configure L1" enabled for tenant)
- **Trigger:** NW discovers & categorizes device as `L1 Switches` -> if CS is enabled and `Auto Configure L1` is enabled for that tenant, push default config.
- **Hostname & Password:** Hostname from CS L1 Switch Config UI; password pulled from **Credential Vault** (`Current Password`).
- **Port & SVLAN Layout (for `N` ports, `X = N - 2`):**
  - Ports `1..X`: `svlan i untagged <port_i>` for `i = 1..X`, **all ports `1..X` disabled** by default.
  - Last 2 ports (`N-1`, `N`): configured as trunks carrying all SVLANs `1..X` (`svlan 1..X tagged <port_{N-1}>,<port_N>`).
