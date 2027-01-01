# network-topology

Open **Status → Network topology → Overview** in LuCI to see which devices
are on your network, how they connect and which uplink is active. Select an
access point to see its clients, or a switch to see the ports you've mapped.

One router running **OpenWrt 25.12.x** is enough. A Rust daemon,
`network-topologyd`, collects the data locally. There's no cloud service or
telemetry. **Active discovery is on by default.** [See what it sends](#what-the-router-sends)
before you [install the packages](#installation).

![The active path through a pair of routers, switches and access points](docs/screenshots/diagram-switches-flow.png)

## Read the map

The six counters show devices, LAN segments, access points, Wi-Fi clients,
new devices and findings. Follow the diagram from the internet through
uplinks, routers and switches to LAN and VPN segments, access points and
LLDP neighbors.

Select **Internet** to highlight the active path. The animation does not
measure traffic. Solid blue marks the active path in a
[high availability (HA) pair](https://github.com/woffko/openwrt-ha-feed).
Green marks online links. Dashed lines indicate standby, offline or inferred connections.

Click a node or use Enter or Space to see its details and filter the list
below. Press Esc to clear the selection. Zoom with **−**, **Fit** and **+**.
On phones from 360 pixels wide, pinch to zoom, pan or switch between
**Diagram** and **Cards**. The page supports light and dark themes, English
and Russian. It also runs in [luci-rs](https://github.com/woffko/luci-rs),
an alternative web interface for OpenWrt.

## Installation

The [v0.2.0 packages](https://github.com/woffko/network-topology/releases/tag/v0.2.0)
were built for OpenWrt 25.12.6. The full VM tests ran on `x86_64`. The
`aarch64_cortex-a53` and `mipsel_24kc` binaries passed self-tests under
emulation. For other targets, [build with the SDK](docs/BUILD.md).

Copy the daemon package for your architecture, `luci-app-network-topology`
and the optional Russian translation to `/tmp` on the router. Both LuCI
packages work on all architectures. This example includes Russian on
`x86_64`. Check the downloads against `SHA256SUMS.txt` before using
`--allow-untrusted`.

```sh
# Install daemon + LuCI UI + optional Russian translation (example for x86_64)
apk add --allow-untrusted /tmp/network-topology-0.2.0-r1-x86_64.apk \
  /tmp/luci-app-network-topology-*.apk \
  /tmp/luci-i18n-network-topology-ru-*.apk

# Optional: install full IEEE OUI vendor database for manufacturer lookup
apk add arp-scan-database

# Reload rpcd ACLs and start the service
/etc/init.d/rpcd restart
/etc/init.d/network-topology enable
/etc/init.d/network-topology start
```

Open **Status → Network topology → Overview** to see the map. You can also
check the service and read the first page of devices from the router shell.

```sh
ubus call network-topology status
ubus call network-topology get '{"since":0}'
```

### Upgrading

After upgrading to v0.2.0, run `/etc/init.d/network-topology restart`.
The device history in `/tmp` survives a service restart. Automatic restart on
package upgrades is on `main` and has not shipped in a release yet.

## Find and label devices

Start with **New**. Open a device, give it a name of up to 40 characters and
select **This is mine**. **Confirm shown** accepts the visible devices together.
Others stay marked as new until you confirm them. Read-only LuCI users can
inspect the network without controls that change it.

Search the list or filter by Online, Wi-Fi, Wired, New, Unnamed, DHCP issues,
No ICMP reply or Other / link-local. The IP-sorted list can be flat or grouped
by segment, physical host, access point or type. Expand a finding to check an
unnamed or new device, a missing ping reply, or an **Unexpected MAC** or
**Unexpected IP** against the static DHCP entry.

The daemon can recognize 16 device types. It marks these guesses as automatic. You can choose
among 19 types yourself. It cannot recognize a virtual machine automatically.
Use **Physical hosts** to group a server with its virtual machines or a router
with its ports. You can create up to 64 groups of up to 128 MAC addresses each.

### Map switch ports

ARP and bridge tables alone cannot tell you the wiring behind a switch.
Set the device type to **Switch**, choose 5, 8, 16, 32 or 48 ports, or enter
a custom count up to 256. Assign devices, physical hosts, router ports,
access points or another switch. Several devices can share a port and one
device can use several ports. The map works out which subnets a switch carries from the devices and access points you assign to it. Select **Show only
connected devices in diagram view** to hide free ports.

## What the router sends

The daemon reads interfaces, bridges, VLANs, bonds, IPv4 and IPv6 neighbors
and bridge forwarding tables without sending packets. It also reads DHCP
leases and static entries from dnsmasq, odhcpd, [Kea](https://www.isc.org/kea/)
and OpenWrt configuration.

**For passive discovery, set `enabled '0'`.** This also turns off host identification.

- Every 30 minutes by default, the daemon scans IPv4 LANs from `/22` through
  `/30` by ARP. Larger subnets stay passive. The default rate is 10 packets
  per second per interface and 20 total, with a hard ceiling of 50.
- It sends at most one IPv4 ping per scan to each ARP responder or fresh
  neighbor confirmed by the kernel. A device can answer ARP and still appear
  under **No ICMP reply**. IPv6 discovery sends one echo to `ff02::1` per
  eligible interface per cycle by default.
- Scans skip interfaces without a firewall zone, zones with masquerading,
  and zones or interfaces whose names start with `wan`. Exclude additional
  zones, interfaces or networks in Settings. Scans wait under high load.
  The daemon uses a verified primary address. It skips VRRP virtual addresses
  and HA peer addresses.
- **Refresh now** requests a scan at most once every five minutes. It rereads
  DHCP leases and staged Kea reservations even during the cooldown.

### Optional host identification

**Off by default.** Select **Enable host fingerprinting (opt-in)** for reverse
DNS names, SSH banners, HTTP titles and server headers, and names from TLS
certificates. The daemon checks live LAN IPv4 hosts at most once every 24
hours. The local resolver may forward reverse lookups outside the LAN.

**This option also checks ports 80 and 443 on directly connected private
(RFC 1918) WAN gateways**, such as a modem. It skips public and carrier-grade
NAT gateways. Detected HTTP and HTTPS links appear on map cards and device
tiles. A link does not certify the site's identity.

## Works with

Each optional source can be switched off. The map works without them.

| Source | What you see |
|---|---|
| Local `hostapd` | The router's Wi-Fi clients, updated from local events. Clients behind unmanaged access points appear as bridge hosts. |
| [mwan3](https://openwrt.org/docs/guide-user/network/wan/multiwan/mwan3) | Uplink status, polled at most once a minute. |
| [WireGuard](https://www.wireguard.com/) | Interfaces, peer descriptions and allowed IPs. The packaged daemon lacks `CAP_NET_ADMIN` for handshake times and byte counts. It exposes no keys or peer endpoints. |
| LLDP | Neighbors from the built-in passive listener or [lldpd](https://lldpd.github.io/). |
| [arp-scan-database](https://github.com/royhills/arp-scan) | MAC vendors from the full list, with 4,024 built-in prefixes as a fallback. |

### Two routers

For a pair managed by [ha-cluster](https://github.com/woffko/openwrt-ha-feed),
install [luci-app-ha-cluster](https://github.com/woffko/openwrt-ha-feed/blob/master/luci-app-ha-cluster/README.md)
on both routers. It provides the `ubus` status call. [Keepalived](https://www.keepalived.org/)
uses VRRP to move virtual addresses between the active router (MASTER)
and its standby (BACKUP).

The [original feed](https://github.com/pgaufillet/openwrt-ha-feed) provides
roles, virtual addresses, peer reachability and health. Use woffko's fork
for [per-uplink state](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#uplinks-interfaces-that-follow-the-role-advanced-multi-wan-management)
and for received files to take effect immediately. The map has only been
tested with the fork.

Only MASTER scans and identifies hosts. BACKUP and routers with an unknown
role stay passive. This includes missing status and a router that is MASTER
in one VRRP instance and BACKUP in another.

To copy settings, names, confirmations, switches, groups, device history and
router status with [owsync](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#sync-groups-config-sync_group-name),
add this group to `/etc/config/ha-cluster` on both routers.

```uci
config sync_group 'network_topology'
	option enabled '1'
	list config_files 'network-topology'
	list config_files 'network-topology_state'
	list config_files 'network-topology_peer'
```

[How the two routers exchange data](docs/DESIGN.md#two-routers) covers
file ownership, timing and manual sync.

### Managed access points

Use [woffko's apcontroller fork](https://github.com/woffko/apcontroller) for
online status. The [original](https://github.com/obsy/apcontroller) provides
model, firmware, channels and clients but no status field, so the map shows
its access points as offline. The map omits disabled devices.

The daemon asks the controller at most once every two minutes. Select an
access point for its management IP, uptime, 2.4, 5 and 6 GHz channels, client count
and uplink segment.

### Kea reservations

Kea DHCPv4 reservations work without a LuCI add-on. For automatic updates
about a second after a change, use [luci-app-kea](https://github.com/woffko/luci-app-kea)
0.11.0 or later. This includes changes from
[kea-pair](https://github.com/woffko/luci-app-kea#one-configuration-for-two-routers),
which keeps one configuration on two routers. After manual edits, run
`/etc/init.d/network-topology stage_ro` to reread Kea, DHCP and firewall
settings without restarting the daemon.

## Settings

Edit `/etc/config/network-topology` or open **Status → Network topology → Settings**.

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

## Storage and limits

The daemon runs as `ntopo` inside `ujail` with `NoNewPrivs=1` and only
`CAP_NET_RAW`. It sees filtered configuration data. It ignores access point
credentials and key paths. LuCI loads no external resources.

Settings, names, types, switches and groups survive a reboot or sysupgrade
with settings preserved. On a single router, rebooting clears the device list
and first and last sightings in `/tmp`. A synchronized pair keeps an inventory
copy in `/etc/config/network-topology_state`.

The daemon tracks up to 4,096 devices. It reads up to 64 managed access
point records and 512 clients per band list, or 512 clients per local
`hostapd` instance.

## Screenshots

[Light](docs/screenshots/overview-light.png) and [dark](docs/screenshots/overview-dark.png)
desktop views (1280 px). On a phone, compare [Fit](docs/screenshots/mobile-diagram.png),
[zoom](docs/screenshots/mobile-zoom.png) and [Cards](docs/screenshots/mobile-cards.png)
at 390 px, or open the [full page at 400 px](docs/screenshots/overview-mobile-400px.png).

## Documentation

- [API and command line](docs/API.md) covers `status`, `get`, `refresh`, `set_alias`,
  `ack`, `set_group` and `sync_state` on the `network-topology` object.
- [Design](docs/DESIGN.md) and [security audit](docs/SECURITY.md)
- [Build guide](docs/BUILD.md), [testing](docs/TESTING.md) and [resource measurements](docs/RESOURCES.md)
- [Changelog](CHANGELOG.md)

## Licenses

- Daemon and OpenWrt package (`crates/network-topologyd`, `openwrt/network-topology`): **`GPL-2.0-only`** (see [LICENSE](LICENSE)).
- LuCI application (`openwrt/luci-app-network-topology`): **`Apache-2.0`**.
