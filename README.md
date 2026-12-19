# network-topology

Lightweight, privacy-preserving network topology discovery daemon (`network-topologyd`)
and LuCI web interface (`luci-app-network-topology`) for **OpenWrt 25.12.x**.

![Interactive map with a selected access point, synthetic data](docs/screenshots/audit-branch-desktop.png)

[Mobile preview](docs/screenshots/audit-branch-mobile.png) · [Verification and remaining work](docs/BRANCH_CHECKS.md)

## What It Does

`network-topologyd` is a single-threaded, static-musl Rust daemon that maps local
networks on OpenWrt routers without spawning external commands or a shell:

- **Core passive & gentle active discovery**: Linux `NETLINK_ROUTE` (links,
  bridges, VLANs, bonds, addresses, ARP/NDP neighbors, bridge FDB), `netifd`
  (`network.interface`), firewall zones, DHCP leases (`dnsmasq`, `odhcpd`, Kea
  memfile CSV, UCI static hosts), optional `ha-cluster` status (MASTER/BACKUP
  role, VRRP VIPs, sync peer), plus a rate-limited IPv4 ARP prober (`AF_PACKET`,
  default 10 pps/interface, hard cap 50 pps) and optional IPv6 link-local probe
  (`ff02::1`).
- **Optional passive integrations** (auto-enabled when installed, individually
  toggleable in UCI/LuCI):
  - Local Wi-Fi (`hostapd.*` over `ubus` with event subscriptions)
  - Remote access points (`apcontroller` over `ubus`, polled at most every 2 min)
  - Multi-WAN uplink state (`mwan3` over `ubus`, polled at most every 1 min)
  - WireGuard interfaces, peer descriptions and allowed IPs
  - IEEE 802.1AB LLDP neighbors (passive read-only `AF_PACKET` `0x88cc` listener
    plus optional `lldpd` `ubus` bridge)
  - Hardware MAC vendor lookup (`/usr/share/arp-scan/ieee-oui.txt` from
    `arp-scan-database` plus a built-in fallback for globally assigned MACs)
  - Optional device type suggestions from controller records, LLDP, DHCP names
    and available fingerprint data
- **Opt-in host identification** (`fingerprint '0'` by default): local PTR
  (`127.0.0.1:53`), SSH banner (port 22), HTTP `<title>`/`Server` (port 80), and
  TLS certificate Subject CN (port 443) for alive LAN hosts only, at most once
  per 24 h, max 2 concurrent connections, 1 s timeout, 4 KiB read cap.
- **LuCI web UI** (`Status -> Network topology`): client-side SVG topology map,
  keyboard navigation, device groups by segment, AP or type, flat list, search
  and filters, device editor (`set_alias`), confirmation of selected devices
  (`ack`), discrepancy findings (static DHCP mismatches, silent-on-ICMP hosts,
  unnamed and new devices), Settings view, light & dark LuCI theme support,
  mobile layout (`>= 360 px`), and full Russian localization.

## Installation from `.apk`

OpenWrt 25.12 uses `apk`. Copy the architecture-matching daemon package
(`x86_64`, `aarch64_cortex-a53`, or `mipsel_24kc`) and the architecture-independent
(`noarch`) LuCI packages to `/tmp` on the router:

```sh
# Install daemon + LuCI UI + optional Russian translation
apk add --allow-untrusted /tmp/network-topology-0.1.0-r2.apk \
  /tmp/luci-app-network-topology-0.1.0-r2.apk \
  /tmp/luci-i18n-network-topology-ru-*.apk

# Optional: install OUI vendor database for hardware manufacturer lookup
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
- **What never leaves the router**: no cloud calls, telemetry or external LuCI
  resources. Opt-in PTR queries go to the local resolver. Its forwarding
  policy determines whether a lookup leaves the LAN.
- **What is never stored or exposed**: WAN firewall zones and VRRP VIPs are
  never probed; WireGuard private keys, preshared keys, and external peer
  endpoints are never stored or returned; `apcontroller` SSH credentials and
  keyfile paths and `ha-cluster` secrets are stripped or ignored; `network-topologyd`
  runs inside `ujail` as unprivileged `ntopo:ntopo` with only `CAP_NET_RAW` and
  `NoNewPrivs=1`, writing zero bytes to flash in the background.

## Limitations

- **Physical switch ports**: managed/unmanaged switch port mappings cannot be
  inferred from ARP/FDB alone and require adjacent switches to advertise IEEE
  802.1AB **LLDP** frames (or `lldpd`).
- **WireGuard handshake timestamps**: Linux `WG_CMD_GET_DEVICE` requires
  `CAP_NET_ADMIN`, which is intentionally not granted to `ntopo` under least
  privilege. Without `CAP_NET_ADMIN`, `network-topologyd` degrades gracefully to
  showing WireGuard interfaces, peer descriptions and allowed IPs
  from secret-stripped UCI without live handshake timestamps or byte counters.
- **Third-party access points**: wireless clients behind external APs not
  managed by local `hostapd` or `apcontroller` appear as normal bridge hosts.
- **Large subnets**: subnets larger than `/22` (> 1022 hosts) are excluded from
  active ARP sweeps and tracked passively.

## Earlier r1 lab screenshots

- Light theme (`1280 px`): [overview-light.png](docs/screenshots/overview-light.png)
- Dark theme (`1280 px`): [overview-dark.png](docs/screenshots/overview-dark.png)
- Mobile layout (`400 px`): [overview-mobile-400px.png](docs/screenshots/overview-mobile-400px.png)

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — architecture, data model, resource budget, and threat model
- [docs/API.md](docs/API.md) — `ubus` object API, JSON schemas, and UCI configuration
- [docs/BUILD.md](docs/BUILD.md) — OpenWrt 25.12.6 SDK setup and three-architecture build guide
- [docs/RESOURCES.md](docs/RESOURCES.md) — resource budget measurements (before & after Goal 2)
- [docs/SECURITY.md](docs/SECURITY.md) — security audit findings, fixes, and confinement matrix
- [docs/TESTING.md](docs/TESTING.md) — host tests, QEMU functional lab, LuCI/XSS lab, and benchmarks
- [CHANGELOG.md](CHANGELOG.md) — release history

## Licenses

- Daemon and OpenWrt package (`crates/network-topologyd`, `openwrt/network-topology`): **`GPL-2.0-only`** (see [LICENSE](LICENSE)).
- LuCI application (`openwrt/luci-app-network-topology`): **`Apache-2.0`**.
