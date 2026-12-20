# network-topology

Lightweight, privacy-preserving network topology discovery daemon (`network-topologyd`)
and interactive LuCI web interface (`luci-app-network-topology`) for **OpenWrt 25.12.x**,
with first-class **High Availability (`ha-cluster` / `owsync`)** and **`apcontroller`** integration.

![Network topology Overview (light theme)](docs/screenshots/overview-light.png)

## What It Does

`network-topologyd` is a single-threaded, static-musl Rust daemon (`~1.0–1.4 MiB`,
`~3 MiB` RSS at 500+ devices) that maps local networks on OpenWrt routers without
spawning external commands or a shell:

- **Core passive & gentle active discovery**: Linux `NETLINK_ROUTE` (links,
  bridges, VLANs, bonds, addresses, ARP/NDP neighbors, bridge FDB), `netifd`
  (`network.interface`), firewall zones, DHCP leases (`dnsmasq`, `odhcpd`, Kea
  memfile CSV, UCI static hosts), plus a rate-limited IPv4 ARP prober
  (`AF_PACKET`, default 10 pps/interface, hard cap 50 pps) and optional IPv6
  link-local probe (`ff02::1`).
- **High Availability (`ha-cluster` + `owsync`)**:
  - Automatically detects `MASTER` / `BACKUP` roles, live cluster health
    (`HEALTHY`), VRRP instances, VIPs, peer reachability, and per-uplink HA
    state (`master` vs `vrrp` tracking) without probing from `BACKUP` or ever
    probing VIPs or peer addresses.
  - Visualizes the active HA traffic flow in a top-down topology tree
    (`Internet -> WAN uplinks -> MASTER <-> BACKUP -> LAN & VPN -> AP & LLDP`),
    automatically placing a dedicated HA peer-sync subnet directly above the
    `HA VRRP · HEALTHY` connector between the two routers.
  - Supports **HA device inventory synchronization via `ha-cluster`/`owsync`**
    (`/etc/config/network-topology` for settings/aliases/acknowledgements and
    `/etc/config/network-topology_state` for discovered LAN inventory,
    `first_seen` history, vendor/type hints, and 24 h fingerprints) — exported
    only by `MASTER` when meaningful changes occur (default 30 min throttle,
    0 flash writes on steady networks, inactive on standalone routers) and
    merged cleanly on `BACKUP` for instant, zero-alarm failover.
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
- **Opt-in host identification** (`fingerprint '0'` by default): local PTR
  (`127.0.0.1:53`), SSH banner (port 22), HTTP `<title>`/`Server` (port 80), and
  TLS certificate Subject CN (port 443) for alive LAN hosts only, at most once
  per 24 h, max 2 concurrent connections, 1 s timeout, 4 KiB read cap.
- **Interactive LuCI web UI** (`Status -> Network topology`): client-side SVG
  top-down topology map with mouse & keyboard (`Enter`/`Space`/`Esc`) node
  selection, permanent semantic path colors (solid blue = active HA route,
  green = online links/LANs/APs, dashed = standby/offline/inferred), detail
  inspector, collapsible IP-sorted device groups (by segment, AP, type, or flat
  list), search & filters, device editor (`set_alias`), batch confirmation
  (`ack`), discrepancy findings, Settings view, light & dark LuCI themes,
  responsive mobile layout (`>= 360 px`), and full Russian localization.

## Installation from `.apk`

OpenWrt 25.12 uses `apk`. Copy the architecture-matching daemon package
(`x86_64`, `aarch64_cortex-a53`, or `mipsel_24kc`) and the architecture-independent
(`noarch`) LuCI packages to `/tmp` on the router:

```sh
# Install daemon + LuCI UI + optional Russian translation
apk add --allow-untrusted /tmp/network-topology-0.1.0-r4.apk \
  /tmp/luci-app-network-topology-0.1.0-r4.apk \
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
```

- `/etc/config/network-topology` carries settings, aliases, manual device types,
  and confirmed ownership (`known='1'`).
- `/etc/config/network-topology_state` is a valid UCI file written **only by
  `MASTER`** (never by `BACKUP`, eliminating split-brain sync conflicts) when
  meaningful LAN inventory or fingerprint data changes, and automatically merged
  by `BACKUP` via `owsync-changed -> reload_config`.
- Node-local topology (`nodes`, `uplinks`, `segments`, live `neigh_state`,
  `ping_ok`, WAN neighbors, and all secrets) is never synced and is always
  computed locally by each router.
- Trigger an on-demand export on `MASTER` (or reload on `BACKUP`) anytime with:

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
  inferred from ARP/FDB alone and require adjacent switches to advertise IEEE
  802.1AB **LLDP** frames (or `lldpd`).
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

- Light theme (`1280 px`): [overview-light.png](docs/screenshots/overview-light.png)
- Dark theme (`1280 px`): [overview-dark.png](docs/screenshots/overview-dark.png)
- Mobile layout (`400 px`): [overview-mobile-400px.png](docs/screenshots/overview-mobile-400px.png)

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
