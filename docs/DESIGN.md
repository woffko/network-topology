# Design: `network-topologyd`

## 1. Goals and Constraints

`network-topologyd` collects an accurate, low-overhead live topology model of
an OpenWrt router (standalone or paired with [ha-cluster](https://github.com/woffko/openwrt-ha-feed)) and serves it as JSON
over OpenWrt's `ubus` socket.

Design constraints:

- **Single binary, no async runtime.** One single-threaded `epoll` event loop
  built directly on `libc` primitives (`epoll`, `timerfd`, `signalfd`,
  `inotify`, `AF_NETLINK`, `AF_PACKET`, `AF_UNIX`). No `tokio` or thread pools.
- **Dynamic musl linking since v0.2.0.** The daemon links to `libc.so` and
  `libgcc_s.so.1`. It implements the OpenWrt `ubus`
  and `blobmsg` binary wire protocol directly in Rust so `libubus`/`libubox`
  soname transitions cannot break the daemon.
- **Zero external command execution.** The daemon never spawns a shell or runs
  external utilities (`exec*` is never used).
- **Event-driven first, gentle active probing second.** Netlink multicast
  notifications, `inotify` file watches, and `ubus` events keep state warm with
  near-zero idle CPU. Active probing is strictly rate-limited and bounded.
- **Storage.** The daemon writes a changed snapshot to
  `/tmp/network-topology/state.json` at most once per minute. This tmpfs
  file survives a service restart but disappears at reboot. User edits
  (`set_alias`, `ack` and `set_group`) persist in `/etc/config/network-topology`.
  Paired routers also [export changed state](#two-routers) to flash.
- **Determinism.** Ordered maps/sets (`BTreeMap`/`BTreeSet`) are used for state
  and serialization so identical inputs produce identical output.

## 2. High-Level Architecture

```
Netlink (LINK/ADDR/NEIGH/FDB)  ─┐
netifd (ubus network.interface) ┤
Firewall zones (/etc/config/..) ┤
Leases (dnsmasq, odhcpd, Kea,   ├─► Topology Model ─► ubus: network-topology
        UCI static hosts)       │    (versioned)    └─► /tmp/.../state.json
HA status (ubus ha-cluster +    ┤
           /etc/config/ha-..)   │
Active ARP / IPv6 ff02::1 probe ┘
```

### Event Loop (`epoll`)

The main loop registers non-blocking file descriptors with `epoll_create1`:

1. **`signalfd`** — handles `SIGTERM` and `SIGINT` cleanly (flushes dirty
   `/tmp` snapshot if eligible, closes sockets, exits 0).
2. **Netlink route socket (`NETLINK_ROUTE`)** — subscribed to
   `RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`, `RTNLGRP_IPV6_IFADDR`, and
   `RTNLGRP_NEIGH`. On startup (and on netlink `ENOBUFS` overflow), performs a
   bounded dump of links, addresses, IPv4/IPv6 neighbors, and bridge FDB entries
   (`AF_BRIDGE` `RTM_GETNEIGH`).
3. **`ubus` Unix socket** — bidirectional framing: serves incoming
   `UBUS_MSG_INVOKE` requests for object `network-topology`, receives
   `network.interface` event notifications, and issues outbound RPC calls
   (`network.interface dump`, `dhcp ipv6leases`, `ha-cluster status`) on
   reconnect or timer expiry. Reconnects with capped exponential backoff if
   `ubusd` restarts.
4. **`inotify` descriptor** — watches parent directories of configured lease
   files (`/tmp`, `/var/lib/kea`, `/tmp/network-topology-ro`, `/etc/config`) for `IN_CLOSE_WRITE`,
   `IN_MOVED_TO`, `IN_CREATE`, and `IN_DELETE`, filtering events to target
   filenames (`dhcp`, `firewall`, `network-topology`, `ha-cluster`,
   `kea-leases4.csv`, `kea-leases4.csv.2`, and the configured dnsmasq
   `leasefile`). Watching directories handles atomic replace-by-rename cleanly.
5. **Active ARP raw socket (`AF_PACKET`, `ETH_P_ARP`)** — opened on demand
   during active cycles (or bound for replies during a probe window) and
   drained via `epoll` to observe ARP replies directly alongside kernel
   `RTNLGRP_NEIGH` updates.
6. **`timerfd` descriptors**:
   - Periodic scan timer (default 1800 s, UCI `interval`).
   - Probe pacing tick timer (active only while an ARP cycle is in progress;
     disarmed when idle so idle CPU stays near zero).
   - Periodic ubus source refresh timer (polls `ha-cluster` / `odhcpd` when
     present, default every 60 s; low overhead).
   - Snapshot flush timer (armed only when state is dirty, fires after >= 60 s
     since the last `/tmp/network-topology/state.json` write).

## 3. Data Model

All collections use deterministic ordering (`BTreeMap` / sorted `Vec`):

- **`meta`**: schema version (`1`), daemon version, monotonic snapshot
  `version`, UNIX epoch timestamps (`generated_at`, `last_scan_start`,
  `last_scan_end`), active scan state (`idle` / `probing` / `deferred_load` /
  `standby_backup` / `disabled`), and HA role (`standalone` / `master` /
  `backup` / `unknown`).
- **`uplinks`**: WAN-zone interfaces from `netifd` (`name`, `device`,
  `proto`, `up`, `metric`, `v4_gateway`, `v6_gateway`). The optional
  [mwan3](https://openwrt.org/docs/guide-user/network/wan/multiwan/mwan3)
  source adds uplink status at most once per minute.
- **`nodes`**: Router nodes in the deployment:
  - Local node: hostname (from `/proc/sys/kernel/hostname`), `role`,
    `primary_addresses` per interface, `vips` (addresses from `ha-cluster`
    config/status or `IFA_F_SECONDARY` VRRP addresses).
  - Peer nodes (when `ha-cluster` is active): `name`, `address`, `online`,
    `role`.
  - Any IP matching a local router address, VIP, or HA peer address is tagged
    as infrastructure and excluded from the `devices` list.
- **`segments`**: Logical L2/L3 network segments derived from `netifd` +
  netlink + firewall zones:
  - `id` (deterministic key, e.g. `lan:192.0.2.0/24`)
  - `interface` (`netifd` logical name, e.g. `lan`, `vlan87`)
  - `device` (Linux L3 device, e.g. `br-lan`, `bond0.87`)
  - `zone` (firewall zone name, e.g. `lan`, `wan`)
  - `is_wan` (boolean: true if zone has `masq = 1` or zone/interface is named
    `wan` / `wan6` or starts with `wan`)
  - `link_kind` (`bridge`, `vlan`, `bond`, `ethernet`, `other`), `vlan_id`,
    `parent_device`, `bridge_ports`, `bond_slaves`, `oper_up`
  - `cidr`, `family` (`ipv4` | `ipv6`), `router_ip` (primary address from
    `netifd`, never a VIP), `probe_eligible` (boolean + reason if excluded)
- **`devices`**: Unique L2 endpoints keyed by canonical lowercase MAC address
  (`aa:bb:cc:dd:ee:ff`):
  - `mac`, `locally_administered` (bit 1 of first octet `octet[0] & 0x02 != 0`)
  - `alias` (user-assigned name from UCI, max 40 chars)
  - `hostname` (best hostname across UCI static host, Kea, dnsmasq, odhcpd)
  - `kind` (user-assigned or inferred device class from fixed allowlist)
  - `known` (boolean; set via `ack` or persisted UCI `known='1'`)
  - `vendor` (from the OUI database, `null` for locally administered MACs)
  - `bridge_port` (resolved via bridge FDB `AF_BRIDGE` when available)
  - `first_seen`, `last_seen` (UNIX epoch seconds)
  - `sources` (sorted list: `netlink`, `arp`, `dnsmasq`, `odhcpd`, `kea`,
    `kea_static`, `uci_static`)
  - `addresses`: sorted list of IP entries associated with this MAC:
    - `ip`, `family`, `segment_id`, `device` (Linux iface), `neigh_state`
      (`reachable`, `stale`, `delay`, `probe`, `permanent`, `none`),
      `last_seen`, `static_lease` (bool), `arp_seen` (bool), `ping_ok`
      (`Option<bool>`)
- **`findings`**: Actionable discrepancies derived deterministically from the
  merged model:
  - `static_mismatch_mac`: A static DHCP reservation (UCI `config host` or
    projected Kea DHCPv4 reservation) binds IP `X` to MAC `A`, but an active
    neighbor/ARP reply on `X` reports MAC `B != A`.
  - `static_mismatch_ip`: A static DHCP reservation (UCI `config host` or
    projected Kea DHCPv4 reservation) binds MAC `A` to IP `X`, and MAC `A` is
    active on a different IP `Y != X` (and not on `X`).
  - `silent_icmp`: Device answered ARP / is `REACHABLE` in neighbor table, and
    an ICMP check was performed without reply (`ping_ok == Some(false)`).
  - `unnamed`: Active device has neither `alias` nor `hostname`.
  - `new_device`: Active device has `known == false` (not yet acknowledged).
    Devices with `locally_administered == true` include a
    `locally_administered: true` flag and optional `hostname` so UI clients
    can group randomized phone MACs without false alarms.

## 4. Gentle Active Probing and HA Safety

The daemon limits scan traffic. An intrusion detection system can still
report the probes.

1. **LAN scans.** The daemon skips masquerading zones, zones and logical
   interfaces whose names start with `wan`, and interfaces with no zone.
   UCI `list exclude` can exclude more interfaces, zones or CIDRs.
   The [optional gateway check](#host-identification) is separate.
2. **Prefix size ceiling.** Only IPv4 subnets with prefix length `>= 22`
   (at most 1022 host addresses, `/22` through `/30`) are actively probed.
   Larger prefixes (`/21` and broader) are observed passively only.
3. **Strict source IP selection (anti-VIP invariant).** The ARP sender protocol
   address (`spa`) MUST be the primary IPv4 address reported by `netifd` for
   that logical interface (`network.interface dump` `ipv4-address[0].address`),
   cross-checked against:
   - The kernel address must NOT carry `IFA_F_SECONDARY`.
   - The address must NOT appear in `ha-cluster` VIPs (neither from `ubus`
     nor from `/etc/config/ha-cluster` `config vrrp` `virtual_ip`).
   - The address must NOT be an HA peer address.
   If no non-VIP primary address is verified for an interface, active probing
   on that interface is refused.
4. **HA role gating.** When `ha-cluster` is present (`ubus` object or
   `/etc/config/ha-cluster` enabled):
   - Only `MASTER` executes active probes.
   - `BACKUP`, `FAULT`, `INIT` run strictly passively.
   - A missed HA response blocks active work and retains VIP exclusions.
     A mixed or explicitly unknown role also blocks active work.
   - When `ha-cluster` is absent, the router operates as `standalone`.
5. **Rate limiting & randomization.**
   - Target host IPs are shuffled with a seeded `SplitMix64` PRNG (seeded from
     kernel entropy at runtime, fixed seed in tests) so subnets are not swept
     sequentially.
   - Default pacing: `10 pkt/s` per interface, `20 pkt/s` global total, plus
     small per-tick jitter.
   - Hard compile-time & runtime cap: `<= 50 pkt/s` regardless of UCI value.
   - Skip ARP for `REACHABLE` and `PERMANENT` neighbors updated within
     `interval`. `STALE` entries remain eligible. The daemon queues an
     ICMPv4 echo for these fresh neighbors and for ARP responders, at most
     once per address per cycle. A missed reply can produce `silent_icmp`.
6. **Aborts and backoffs.**
   - Link-down (`!IFF_UP || !IFF_RUNNING`) on an interface immediately aborts
     pending probes for that interface.
   - Setting `enabled '0'` via UCI reload aborts active probing immediately.
   - Before starting a cycle, `/proc/loadavg` (1-minute average) is compared
     against `load_limit` (default `2 * nproc`). If exceeded, the cycle is
     deferred and re-checked later.
   - Manual `refresh` calls are rate-limited to at most once every 300 s
     (5 minutes).
7. **IPv6 gentle probe.** IPv6 discovery is primarily passive via kernel NDP
   (`RTNLGRP_NEIGH`) and `odhcpd`. When UCI `ipv6_probe` is `1` (default),
   the daemon sends at most **one** ICMPv6 Echo Request to `ff02::1` per
   eligible non-WAN interface per cycle, using the interface's non-VIP
   link-local address (`fe80::...`).

### Host identification

`fingerprint '1'` enables PTR lookups, SSH banner reads, HTTP requests
and TLS handshakes for live LAN IPv4 hosts. HTTP and HTTPS checks also
cover directly connected RFC 1918 gateways on active WAN interfaces.
This exception excludes public and CGNAT addresses. It respects configured
exclusions and skips local, peer and virtual addresses. Turning off active
discovery also stops identification.

The engine caches results for 24 hours, allows two concurrent connections,
times out after one second and reads at most 4 KiB per probe. It extracts
the certificate subject's common name without validating the certificate.
`http_ok` and `https_ok` control links on the corresponding uplink, router,
switch, access point and device cards.

### Two routers

[Setup](../README.md#two-routers) uses
[luci-app-ha-cluster](https://github.com/woffko/openwrt-ha-feed/blob/master/luci-app-ha-cluster/README.md)
for `ubus call ha-cluster status`. Without that status an enabled cluster
stays passive. The map places a dedicated peer sync subnet above the
VRRP connector. The fork supplies the [uplink state](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#uplinks-interfaces-that-follow-the-role-advanced-multi-wan-management)
for links that follow MASTER or a VRRP instance.

[owsync](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#sync-groups-config-sync_group-name)
copies three files under `/etc/config`. Immediate application of incoming files
requires the fork. The original feed provides basic status and file
transfer.

| File | Contents and writer |
|---|---|
| `network-topology` | User settings, names, manual types, switch wiring, physical host groups and confirmations (`known='1'`). |
| `network-topology_state` | MASTER writes LAN inventory, first sightings, vendor and type hints, cached fingerprints and web flags, plus its ports and WAN uplinks. |
| `network-topology_peer` | BACKUP writes its own ports and WAN uplinks. |

Each router merges the other's snapshot to display both nodes, their addresses,
VRRP instances, virtual addresses and uplinks. Live neighbor state, ping results,
WAN neighbors and credentials stay local. Normal automatic exports require
a change and respect `ha_state_sync_interval` (30 minutes by default).
Shutdown can bypass the interval. To request an export and reload on either
node, including before the interval expires, run

```sh
ubus call network-topology sync_state '{}'
```

### Access points and DHCP

Type hints use AP data, LLDP, cached banners and titles, DHCP hostnames
and vendors associated with a single device type. Classification itself sends
no packets.

The daemon subscribes to local `hostapd` events. Every two minutes at most,
it reads `ubus call apcontroller status`. The [apcontroller fork](https://github.com/woffko/apcontroller)
provides the `status` field for online detection. The parser skips disabled
records, ignores SSH usernames, credentials, ports and key paths, and counts
unique clients across 2.4, 5 and 6 GHz. If the management IP matches, a factory
label MAC and a bridge MAC from the same globally administered factory block
can identify one device. The details show both addresses.

For [Kea](https://www.isc.org/kea/) DHCPv4 the init script reads
`/etc/kea/kea-dhcp4.conf` when enabled. It writes only subnet CIDRs and
reservation fields (`hw-address`, `ip-address`, `hostname`) to
`/tmp/network-topology-ro/kea-reservations` (`0640 root:ntopo`).
The jail never mounts `/etc/kea`. The daemon also reads Kea memfile CSV leases.
On Kea subnets and where dnsmasq DHCPv4 is disabled (`dhcpv4='disabled'`
or `ignore='1'`), Kea reservations take precedence for `kea_static` and
address mismatch checks. Other subnets can still use dnsmasq.

[luci-app-kea](https://github.com/woffko/luci-app-kea) 0.11.0 or later
and [kea-pair](https://github.com/woffko/luci-app-kea#one-configuration-for-two-routers)
emit `kea.service`. After about a second, procd runs
`/etc/init.d/network-topology stage_ro` and `inotify` alerts the daemon.
Manual edits need the same command or a service restart.

## 5. Resource Budget

These are design targets. See [measurements by build](RESOURCES.md) for
the versions and workloads tested.

| Metric | Default | Hard Limit |
|---|---|---|
| Full ARP cycle interval (`interval`) | 1800 s (30 min) | 600 s … 86400 s |
| Probe rate (`rate`) | 10 pps/iface, 20 pps total | `<= 50` pps |
| Active probe subnet size | up to `/22` | larger: passive only |
| Manual `refresh` cooldown | 300 s (5 min) | `>= 300` s |
| Idle CPU usage | ~0% (event/timer wakeups only) | negligible over 1 h |
| Resident memory (RSS) | — | `<= 10 MiB` at 500 devices (`x86_64`) |
| Stripped binary size | — | `<= 2 MiB` |
| Background flash writes | None on a standalone router | Paired routers export changes as described above. |
| `/tmp/network-topology/` usage | — | `<= 1 MiB` |
| `get {since: current}` response | — | `< 5 ms`, minimal payload |

Hard in-memory caps protect against memory exhaustion on hostile networks:

- Maximum tracked devices: `4096` (oldest inactive evicted on cap).
- Maximum addresses per device: `32`.
- Maximum lease/file read size: `1 MiB` per file.
- Maximum incoming `ubus` frame: `1 MiB` (inbound method arguments capped at
  `16 KiB`).
- The warm snapshot is capped at 480 KiB so atomic replacement keeps peak tmpfs
  usage below 1 MiB. If the full model does not fit, only timestamp history is saved.

## 6. Threat Model and Privilege Isolation

### Assets and Non-Goals

- **Sensitive data never touched:** The daemon MUST NEVER read, store, log, or
  emit WireGuard private/preshared keys, UCI `password`/`secret`/`key`/
  `shared_secret`/`psk` options, SSH private keys, `/etc/shadow`, or AP
  management keys. Our read-only UCI parser parses only explicitly allowlisted
  option names per config file and ignores all others.
- **Network traffic.** No telemetry, external LuCI assets or cloud calls.
  LAN discovery can send ARP, ICMPv4 and link-local ICMPv6. Optional
  [host identification](#host-identification) adds TCP requests, including
  HTTP and HTTPS on private WAN gateways. The resolver at `127.0.0.1:53`
  may forward PTR queries outside the LAN.

### Trust Boundaries & Untrusted Inputs

| Input Source | Trust Level | Mitigations |
|---|---|---|
| ARP / NDP / netlink neighbor entries | Untrusted (LAN hosts) | Strict length/type parsing, zero `unwrap()`, bounded table sizes, MAC canonicalization. |
| DHCP hostnames (dnsmasq, Kea CSV, odhcpd) | Untrusted (LAN clients) | Stripped of control characters (`< 0x20`, `0x7f`), capped at 63 bytes, treated strictly as opaque UTF-8 text (never interpreted by shell or HTML). |
| Optional `ubus` sources (`hostapd.*`, `apcontroller`, `mwan3`, `lldpd`) | Semi-trusted (local daemons returning LAN-derived strings) | Allowlisted fields only (`apcontroller` `keyfile`, `username`, `authmode`, `usekeyfile` are explicitly ignored), bounded array/map iteration, control chars stripped and lengths capped. |
| Passive LLDP (`AF_PACKET` `0x88cc`) | Untrusted (L2 neighbors) | Pure receive-only socket, bounds-checked IEEE 802.1AB TLV parser, TTL expiry, max 256 neighbors, sanitized UTF-8 strings. |
| `WireGuard` (`NETLINK_GENERIC` + staged UCI `network-wg`) | Local kernel + secret-stripped UCI | `project_section()` extracts only `description`, `public_key`, and `allowed_ips` from `/etc/config/network`; `private_key`, `preshared_key`, and `endpoint` are never stored or exposed, and raw netlink buffers are zeroed immediately after parsing. `CAP_NET_ADMIN` is NOT granted to `ntopo`; `WG_CMD_GET_DEVICE` falls back to `NETLINK_ROUTE` + UCI metadata on `EPERM`. |
| OUI database (`/usr/share/arp-scan/ieee-oui.txt`) | Local read-only package file | Bounded 4 MiB streaming lookup caching only queried non-random OUIs (max 2048 entries); locally administered MACs are never mapped to a vendor. |
| Opt-in fingerprinting (`fingerprint '1'`, OFF by default) | Untrusted (LAN TCP/DNS replies) | Local UDP PTR strictly to `127.0.0.1:53` (compression pointer loop guarded); TCP 22/80/443 bound to primary non-VIP source IP, max 2 concurrent, 1 s timeout, 4 KiB read cap, 24 h cache; port 22 passive read only, port 80 minimal `GET / HTTP/1.0`, port 443 minimal TLS 1.2 `ClientHello` -> leaf cert Subject CN without cert validation. |
| `ubus` client arguments (`set_alias`, `ack`, `get`) | Semi-trusted (ACL-gated callers) | `mac` strictly parsed as 6 hex octets; `name` max 40 Unicode scalar chars, no control chars, no UCI quote/newline injection; `kind` validated against fixed allowlist; `ack` list capped at 256 MACs; `since` bounded `u64`; inbound invoke args capped at 16 KiB. |
| `/tmp/network-topology/state.json` | Local tmpfs (owned by `ntopo:ntopo`, dir `0750`) | Loaded with 1 MiB cap; malformed JSON safely ignored (cold start); `O_NOFOLLOW` used on writes to prevent symlink attacks. |
| `/etc/config/network-topology` | Regular UCI file | Sanitized values and a recovery copy for locked writes inside the jail. |

### OS Privilege Model

- **User/Group:** Dedicated `ntopo:ntopo` system account provisioned by OpenWrt
  `USERID:=ntopo:ntopo`.
- **Capabilities:** Only `CAP_NET_RAW` granted via
  `/etc/capabilities/network-topology.json` (bounding, effective, permitted,
  inheritable, ambient) so `AF_PACKET` ARP and optional ICMPv6 raw sockets work
  without root.
- **Filesystem permissions:**
  - `/tmp/network-topology` is created by `/etc/init.d/network-topology` owned
    by `ntopo:ntopo` (`0750`) for the throttled warm-start `state.json`.
  - The root-owned `/etc/config` directory is not mounted as a whole. The init
    script mounts just three regular files there for writing by `ntopo`
    (`0640 ntopo:ntopo`). They are the files listed under [Two routers](#two-routers).
    `prepare_storage` migrates the pre-r4 symlink to a regular file.
  - `stage_ro` re-encodes only allowed UCI fields for firewall zones, DHCP,
    HA and WireGuard. It also stages Kea reservations. Each finished file
    replaces its predecessor in `/tmp/network-topology-ro` (`0750 root:ntopo`)
    after the script sets ownership and mode (`0640 root:ntopo`).
  - Where atomic replacement is possible the writer uses a temporary file,
    `fsync` and `rename`. For a bind-mounted file it first saves an atomic
    backup under `/etc/network-topology` (`0750 ntopo:ntopo`), then locks
    and rewrites the file in place. At startup the init script can restore
    an empty file from `config.bak`, `state.bak` or `peer.bak`.

- **ubusd ACL (`/usr/share/acl.d/network-topology.json`):**
  Grants user `ntopo` ONLY:
  - `publish`: `["network-topology"]`
  - `access`: `network.interface` (`dump`), `dhcp` (`ipv6leases`), `ha-cluster`
    (`status`), `hostapd.*` (`get_status`, `get_clients`), `apcontroller`
    (`status`), `mwan3` (`status`), `lldpd` (`status`)
  - `listen`: `["network.interface*"]`
  - `subscribe`: `["hostapd.*"]`

- **`ujail` and seccomp (verified on OpenWrt 25.12.6 `x86_64`):**
  - `procd_add_jail network-topologyd requirejail ronly ubus log procfs` with
    `user/group ntopo`, `capabilities /etc/capabilities/network-topology.json`,
    and `no_new_privs 1` works cleanly with `AF_PACKET` ARP, raw `ICMPv4`,
    `ICMPv6 ff02::1`, `NETLINK_ROUTE`, and `ubusd`.
  - In OpenWrt 25.12.6, `procd` only applies `/etc/capabilities/*.json` when a
    jail is active; verified `/proc/<pid>/status` shows `Uid=Gid=32768 (ntopo)`,
    `CapPrm=CapEff=CapAmb=0000000000002000` (`CAP_NET_RAW` only), `NoNewPrivs=1`,
    with only the three individual UCI files mounted for writing.
  - The package ships no `procd-seccomp` policy. The original `Seccomp: 0`
    measurement came from a static build that could not load
    `libpreload-seccomp.so`. Since v0.2.0 the binary is dynamically linked.

## 7. `unsafe` Policy

`#![deny(unsafe_op_in_unsafe_fn)]` is enabled workspace-wide. `unsafe` is used
only inside tightly scoped Linux syscall wrappers:

- `event.rs`: `epoll_create1`, `epoll_ctl`, `epoll_wait`, `timerfd_create`,
  `timerfd_settime`, `signalfd`, `sigemptyset`/`sigaddset`/`pthread_sigmask`,
  `inotify_init1`, `inotify_add_watch`, `close`, `read`.
- `netlink.rs`: `socket(AF_NETLINK, ...)`, `bind`, `sendto`, `recvfrom`,
  `setsockopt`. All netlink message parsing uses safe byte-slice decoding
  (`u16::from_ne_bytes`, `u32::from_ne_bytes`) with zero unsafe pointer casts.
- `probe.rs`: `socket(AF_PACKET, ...)`, `bind`, `sendto`, `recvfrom`,
  `socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)` for optional `ff02::1` probe.
  Packet construction and parsing use safe byte arrays/slices.
- `wireguard.rs`: `socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC)`, `bind`,
  `setsockopt`, `sendto`, `recv` (public attributes only; raw receive buffer
  zeroed immediately).
- `lldp.rs`: passive receive-only `socket(AF_PACKET, SOCK_DGRAM, ETH_P_LLDP)`,
  `bind`, `recvfrom`.
- `fingerprint.rs`: non-blocking `socket`/`bind`/`connect`/`send`/`recv` for
  opt-in local PTR (`127.0.0.1:53`) and bounded TCP 22/80/443 probes.
- `syslog.rs`: `openlog`, `syslog`, `closelog` with NUL-terminated `CString`s
  and fixed `"%s"` format string (never passing untrusted strings as format
  arguments).

Every `unsafe` block carries an explicit `// SAFETY:` comment stating
preconditions, why they hold, and failure handling.
