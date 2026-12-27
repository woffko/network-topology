# network-topology

Lightweight, privacy-preserving network topology discovery daemon (`network-topologyd`)
and interactive LuCI web interface (`luci-app-network-topology`) for **OpenWrt 25.12.x**,
with first-class **High Availability (`ha-cluster` / `owsync`)** and **`apcontroller`** integration.

![Network topology diagram with HA, switches, active traffic flow, and Web UI links](docs/screenshots/diagram-switches-flow.png)

## What It Does

`network-topologyd` is a single-threaded, static-musl Rust daemon (`~1.0–1.4 MiB`,
`~3 MiB` RSS at 500+ devices) that maps local networks on OpenWrt routers without
spawning external commands or a shell:

- **Core passive & gentle active discovery**: Linux `NETLINK_ROUTE` (links,
  bridges, VLANs, bonds, addresses, ARP/NDP neighbors, bridge FDB), `netifd`
  (`network.interface`), firewall zones, DHCP leases & static reservations
  (`dnsmasq`, `odhcpd`, Kea memfile CSV, secret-free projected Kea DHCPv4
  reservations from `/etc/kea/kea-dhcp4.conf`, and UCI `/etc/config/dhcp` static
  hosts with automatic prioritization of Kea when dnsmasq DHCPv4 is disabled),
  plus a rate-limited IPv4 ARP prober (`AF_PACKET`, default 10 pps/interface,
  hard cap 50 pps) and optional IPv6 link-local probe (`ff02::1`).
- **High Availability (`ha-cluster` + `owsync`)**:
  - Automatically detects `MASTER` / `BACKUP` roles, live cluster health
    (`HEALTHY`), VRRP instances, VIPs, peer reachability, and per-uplink HA
    state (`master` vs `vrrp` tracking) without probing from `BACKUP` or ever
    probing VIPs or peer addresses.
  - Visualizes the active HA traffic flow in a top-down topology tree
    (`Internet -> WAN uplinks -> MASTER <-> BACKUP -> LAN & VPN -> AP & LLDP`),
    automatically placing a dedicated HA peer-sync subnet directly above the
    `HA VRRP · HEALTHY` connector between the two routers.
  - Supports **bidirectional HA inventory and node/uplink synchronization via
    `ha-cluster`/`owsync`** with strict single-writer-per-file ownership:
    `/etc/config/network-topology` (settings/aliases/acknowledgements),
    `/etc/config/network-topology_state` (written **only by `MASTER`**:
    discovered LAN inventory, `first_seen` history, vendor/type hints, 24 h
    fingerprints, plus `MASTER` router & WAN uplink status), and
    `/etc/config/network-topology_peer` (written **only by `BACKUP`**: `BACKUP`
    router & WAN uplink status). Both `MASTER` and `BACKUP` display full host
    details, IPs, VIPs, VRRP states, and active `MASTER` WAN uplinks for both
    nodes with zero split-brain conflicts and zero flash writes on steady
    networks (default 30 min throttle, inactive on standalone routers).
- **Remote Access Points (`apcontroller`) & Local Wi-Fi (`hostapd`)**:
  - Polls `apcontroller` over `ubus` (at most once every 2 min; SSH credentials,
    usernames, ports, and keyfile paths are strictly excluded) to display every
    managed OpenWrt AP individually with model, firmware, uptime, 2.4 / 5 / 6 GHz
    channels, and unique Wi-Fi client counts.
  - Automatically reconciles OpenWrt `apcontroller-agent`'s factory label MAC
    (`get_mac_label()`) with multi-port AP management bridge MACs from the same
    globally administered factory OUI block (such as MediaTek Filogic / GL.iNet
    boards) when the management IP also matches.
  - Also supports local `hostapd.*` interfaces over `ubus` with real-time event
    subscriptions.
- **Additional optional passive integrations** (auto-enabled when installed,
  individually toggleable in UCI/LuCI):
  - Multi-WAN uplink state (`mwan3` over `ubus`, polled at most every 1 min)
  - WireGuard interfaces, peer descriptions, and allowed IPs (never keys or endpoints)
  - IEEE 802.1AB LLDP neighbors (passive read-only `AF_PACKET` `0x88cc` listener
    plus optional `lldpd` `ubus` bridge)
  - Hardware MAC vendor lookup (`/usr/share/arp-scan/ieee-oui.txt` from
    `arp-scan-database` plus a compact 4,024-prefix built-in OUI fallback)
  - Conservative zero-packet device type hints from `apcontroller`, LLDP,
    fingerprint banners/titles, DHCP hostnames, and single-category OUI vendors
- **Opt-in host identification & Web UI detection** (`fingerprint '0'` by default):
  local PTR (`127.0.0.1:53`), SSH banner (port 22), HTTP port 80 (`http_ok`,
  `<title>`, `Server`), and HTTPS port 443 (`https_ok`, TLS certificate Subject
  CN) for alive LAN hosts (plus HTTP/HTTPS-only check on private RFC 1918 WAN
  gateways such as an upstream modem/ISP router — never public IPs or CGNAT),
  at most once per 24 h, max 2 concurrent connections, 1 s timeout, 4 KiB read
  cap — surfacing clickable `HTTPS ↗` / `HTTP ↗` links directly on diagram cards
  (WAN uplinks, routers, switches, APs) and on device tiles below.
- **Interactive LuCI web UI** (`Status -> Network topology`): client-side SVG
  top-down topology map with mouse & keyboard (`Enter`/`Space`/`Esc`) node
  selection, permanent semantic path colors (solid blue = active HA route,
  green = online links/LANs/APs, dashed = standby/offline/inferred), clickable
  **`Internet`** pill that highlights and animates live downstream traffic flow
  (`Internet -> active WANs -> active MASTER -> Switches -> active LANs -> online APs`),
  manual **Switch** per-port wiring (`5/8/16/32/48` or custom port counts,
  multiple devices or multi-port physical hosts/routers per port, explicit
  **"Show only connected devices in diagram view"** per-port breakdown hiding
  unassigned/free ports, and automatic subnet inference),
  manual **Physical host** grouping (compact collapsible cards bundling router
  ports, WAN nodes, VMs, containers, and multi-NIC interfaces under one
  physical machine — synced across HA via `owsync`), detail inspector, collapsible IP-sorted device
  groups (by segment, physical host, AP, type, or flat list), search & filters, device editor (`set_alias`), batch confirmation (`ack`),
  discrepancy findings (explicit `Unexpected MAC` / `Unexpected IP` messages
  with `Kea reservation` / `Static host` detail tooltips), Settings view, light
  & dark LuCI themes, **responsive mobile SVG diagram (`>= 360 px`)** with
  compact `3×2` KPIs, `−` / `Fit` / `+` zoom controls, two-finger pinch-to-zoom
  & internal pan, a `Diagram` / `Cards` switcher, and full Russian localization.

## Installation from `.apk`

OpenWrt 25.12 uses `apk`. Download the prebuilt packages from
[GitHub Releases](https://github.com/woffko/network-topology/releases) (or
build them with the SDK via [docs/BUILD.md](docs/BUILD.md)): pick the
architecture-matching daemon package (`x86_64`, `aarch64_cortex-a53`, or
`mipsel_24kc`) plus the architecture-independent (`noarch`) LuCI packages and
copy them to `/tmp` on the router:

```sh
# Install daemon + LuCI UI + optional Russian translation (example for x86_64)
apk add --allow-untrusted /tmp/network-topology-0.1.0-r13-x86_64.apk \
  /tmp/luci-app-network-topology-0.1.0-r14.apk \
  /tmp/luci-i18n-network-topology-ru-*.apk

# Optional: install full IEEE OUI vendor database for manufacturer lookup
apk add arp-scan-database

# Reload ubusd/rpcd ACLs and start the service
killall -HUP ubusd
/etc/init.d/rpcd restart
/etc/init.d/network-topology enable
/etc/init.d/network-topology start
```

Verify from the router shell:

```sh
ubus call network-topology status
ubus call network-topology get '{"since":0}'
```

## High Availability Setup (`ha-cluster` + `owsync`)

When running on an OpenWrt `ha-cluster` pair, `network-topology` automatically
enables HA inventory synchronization (`ha_state_sync '1'`, default interval
`1800` s / 30 min). Add a single `sync_group` to `/etc/config/ha-cluster` on
both routers so `owsync` replicates both configuration and discovered inventory:

```uci
config sync_group 'network_topology'
	option enabled '1'
	list config_files 'network-topology'
	list config_files 'network-topology_state'
	list config_files 'network-topology_peer'
```

- `/etc/config/network-topology` carries settings, aliases, manual device types,
  switch port assignments, physical host groups (`config group`), and confirmed
  ownership (`known='1'`).
- `/etc/config/network-topology_state` is a valid UCI file written **only by
  `MASTER`** carrying discovered LAN inventory, 24 h fingerprints (including
  HTTP/HTTPS Web UI flags), and `MASTER`'s router ports/WAN uplink snapshot;
  `BACKUP` merges it automatically via `owsync-changed -> reload_config` for
  instant failover and full visibility of active `MASTER`-only WAN uplinks.
- `/etc/config/network-topology_peer` is a compact (~500 B) valid UCI file
  written **only by `BACKUP`** carrying `BACKUP`'s router ports/WAN uplink
  snapshot so `MASTER` shows full secondary hostname, IPs, ports, VIPs, VRRP
  states, and WAN status — with strict single-writer-per-file ownership
  eliminating sync loops.
- Live neighbor states (`neigh_state`, `ping_ok`), WAN neighbors, and all
  secrets are never synced and remain strictly local to each router.
- Trigger an on-demand sync export/reload on either node anytime with:

```sh
ubus call network-topology sync_state '{}'
```

## `apcontroller` Integration

When `apcontroller` is installed on the router, `network-topologyd` polls
`ubus call apcontroller status` (at most once per 120 s) with a strict field
allowlist — never reading or storing SSH usernames, ports, or keyfile paths:

- Every managed AP appears individually in the **AP and LLDP** tier with online
  status, model, firmware, management IP, 2.4 / 5 / 6 GHz channels, and client
  counts.
- Clicking any AP card highlights its uplink segment, opens hardware/radio
  details (including both factory label MAC and management bridge MAC when they
  differ within the same hardware OUI block), and filters the device list below
  to clients associated with that AP.

## Kea DHCPv4 Integration (`kea-dhcp4` & `luci-app-kea`)

When **ISC Kea DHCPv4** (`kea.dhcp4.disabled='0'`) is enabled on OpenWrt:

- `/etc/init.d/network-topology` projects only non-secret subnet CIDRs and
  static `reservations` (`hw-address`, `ip-address`, `hostname`) from
  `/etc/kea/kea-dhcp4.conf` into `/tmp/network-topology-ro/kea-reservations`
  (`0640 root:ntopo`). The daemon never mounts `/etc/kea` or reads API
  passwords or hook credentials.
- A `procd` trigger on `kea.service` (emitted by `luci-app-kea` and `kea-pair`
  after saving/reloading Kea) runs `/etc/init.d/network-topology stage_ro`,
  refreshing the projection in ~1 s and waking `network-topologyd` via
  `inotify` **without restarting the daemon**.
- For Kea-managed subnets and routers where dnsmasq DHCPv4 is disabled
  (`dhcpv4='disabled'` or `ignore='1'`), static lease badges (`kea_static`) and
  `Unexpected MAC` / `Unexpected IP` checks automatically use Kea reservations
  instead of stale `/etc/config/dhcp` `config host` entries (while still
  supporting hybrid setups where dnsmasq serves another subnet).

## Configuration

Settings live in `/etc/config/network-topology` (editable directly via UCI or in
LuCI under **Status -> Network topology -> Settings**):

| Option | Default | Description |
|---|---|---|
| `enabled` | `1` | Enable gentle active ARP probing (`0` = purely passive) |
| `interval` | `1800` | Active cycle interval in seconds (`600..86400`) |
| `rate` | `10` | Per-interface probe rate in packets/s (`1..50`) |
| `total_rate` | `20` | Global probe rate across all interfaces (`1..50`) |
| `exclude` | *(empty)* | List of firewall zones, interface names, or CIDRs excluded from probing |
| `ipv6_probe` | `1` | Send one ICMPv6 echo to `ff02::1` per eligible interface per cycle |
| `load_limit` | `0` | Defer active cycles when 1-min loadavg exceeds limit (`0` = `2 * CPUs`) |
| `fingerprint` | `0` | Opt-in host fingerprinting (PTR/SSH/HTTP/HTTPS, disabled by default) |
| `ha_state_sync` | `1` | Sync LAN inventory & fingerprints via `network-topology_state` when `ha-cluster` is active |
| `ha_state_sync_interval` | `1800` | Minimum seconds (`300..86400`) between `MASTER` exports when inventory changes |
| `source_hostapd` | `1` | Enable local `hostapd.*` discovery when present |
| `source_apcontroller` | `1` | Enable remote `apcontroller` polling when present |
| `source_mwan3` | `1` | Enable `mwan3` uplink enrichment when present |
| `source_wireguard` | `1` | Enable public-only WireGuard peer visibility |
| `source_lldp` | `1` | Enable passive 802.1AB LLDP / `lldpd` neighbor collection |
| `source_oui` | `1` | Use external and built-in OUI data |

## Privacy & Safety Guarantees

- **What is polled locally**: only local router kernel state (`netlink`), local
  `ubus` daemons, local DHCP lease files, and gentle ARP/NDP probes on non-WAN
  LAN subnets sourced strictly from the router's primary non-VIP address. When
  opt-in `fingerprint '1'` is enabled, bounded probes (`<= 4 KiB`, `1 s`) go
  only to alive LAN IPv4 hosts and `127.0.0.1:53`.
- **What never leaves the router**: no cloud calls, telemetry, or external LuCI
  resources. Opt-in PTR queries go to the local resolver; its forwarding policy
  determines whether a lookup leaves the LAN.
- **What is never stored or exposed**: WAN firewall zones and VRRP VIPs are
  never probed; WireGuard private keys, preshared keys, and external peer
  endpoints are never stored or returned; `apcontroller` SSH credentials and
  keyfile paths and `ha-cluster` secrets are stripped or ignored; `network-topologyd`
  runs inside `ujail` as unprivileged `ntopo:ntopo` with only `CAP_NET_RAW` and
  `NoNewPrivs=1`, writing zero bytes to flash on steady networks.

## Limitations

- **Physical switch ports**: managed/unmanaged switch port mappings cannot be
  inferred automatically from ARP/FDB alone without IEEE 802.1AB **LLDP** (or
  `lldpd`), but can be configured manually per switch port in LuCI (with
  multi-port assignments for any device, physical host, AP, or router port, and
  automatic HA replication via `owsync`).
- **WireGuard handshake timestamps**: Linux `WG_CMD_GET_DEVICE` requires
  `CAP_NET_ADMIN`, which is intentionally not granted to `ntopo` under least
  privilege. Without `CAP_NET_ADMIN`, `network-topologyd` degrades gracefully to
  showing WireGuard interfaces, peer descriptions, and allowed IPs from
  secret-stripped UCI without live handshake timestamps or byte counters.
- **Third-party access points**: wireless clients behind external APs not
  managed by local `hostapd` or `apcontroller` appear as normal bridge hosts.
- **Large subnets**: subnets larger than `/22` (> 1022 hosts) are excluded from
  active ARP sweeps and tracked passively.

## Screenshots

### Full LuCI Overview (Desktop, `1280 px` — Light & Dark Themes)

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/screenshots/overview-light.png">
        <img src="docs/screenshots/overview-light.png" alt="LuCI Overview — Light theme (1280px)" width="100%" />
      </a>
      <br /><sub>Light theme (OpenWrt 25.12.6 LuCI)</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/screenshots/overview-dark.png">
        <img src="docs/screenshots/overview-dark.png" alt="LuCI Overview — Dark theme (1280px)" width="100%" />
      </a>
      <br /><sub>Dark theme (OpenWrt 25.12.6 LuCI)</sub>
    </td>
  </tr>
</table>

### Responsive Mobile View (`390 px` — Scaled SVG Diagram, Zoom/Pan, and Cards Mode)

<table>
  <tr>
    <td align="center" width="33%">
      <a href="docs/screenshots/mobile-diagram.png">
        <img src="docs/screenshots/mobile-diagram.png" alt="Mobile view — Scaled SVG diagram (Fit)" width="100%" />
      </a>
      <br /><sub>Scaled SVG diagram (<code>Fit</code>)</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/screenshots/mobile-zoom.png">
        <img src="docs/screenshots/mobile-zoom.png" alt="Mobile view — Zoomed SVG diagram (100%)" width="100%" />
      </a>
      <br /><sub>Zoom &amp; pan (<code>100%</code> / pinch-zoom)</sub>
    </td>
    <td align="center" width="33%">
      <a href="docs/screenshots/mobile-cards.png">
        <img src="docs/screenshots/mobile-cards.png" alt="Mobile view — Cards mode" width="100%" />
      </a>
      <br /><sub>Compact <code>Cards</code> mode</sub>
    </td>
  </tr>
</table>

- Full-page OpenWrt 25.12.6 mobile capture (`400 px`): [overview-mobile-400px.png](docs/screenshots/overview-mobile-400px.png)

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — architecture, data model, resource budget, and threat model
- [docs/API.md](docs/API.md) — `ubus` object API, JSON schemas, and UCI configuration
- [docs/BUILD.md](docs/BUILD.md) — OpenWrt 25.12.6 SDK setup and three-architecture build guide
- [docs/RESOURCES.md](docs/RESOURCES.md) — resource budget measurements across releases and architectures
- [docs/SECURITY.md](docs/SECURITY.md) — security audit findings, fixes, and confinement matrix
- [docs/TESTING.md](docs/TESTING.md) — host tests, QEMU functional lab, LuCI/XSS lab, and benchmarks
- [CHANGELOG.md](CHANGELOG.md) — release history

## Licenses

- Daemon and OpenWrt package (`crates/network-topologyd`, `openwrt/network-topology`): **`GPL-2.0-only`** (see [LICENSE](LICENSE)).
- LuCI application (`openwrt/luci-app-network-topology`): **`Apache-2.0`**.
