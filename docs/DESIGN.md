# Design: `network-topologyd`

## 1. Goals and Constraints

`network-topologyd` collects an accurate, low-overhead live topology model of
an OpenWrt router (standalone or High-Availability pair) and serves it as JSON
over OpenWrt's `ubus` socket.

Design constraints:

- **Single binary, no async runtime.** One single-threaded `epoll` event loop
  built directly on `libc` primitives (`epoll`, `timerfd`, `signalfd`,
  `inotify`, `AF_NETLINK`, `AF_PACKET`, `AF_UNIX`). No `tokio` or thread pools.
- **Static musl binary without C ubus linkage.** Implements the OpenWrt `ubus`
  and `blobmsg` binary wire protocol directly in Rust so `libubus`/`libubox`
  soname transitions cannot break the daemon.
- **Zero external command execution.** The daemon never spawns a shell or runs
  external utilities (`exec*` is never used).
- **Event-driven first, gentle active probing second.** Netlink multicast
  notifications, `inotify` file watches, and `ubus` events keep state warm with
  near-zero idle CPU. Active probing is strictly rate-limited and bounded.
- **Zero background flash writes.** Warm-start snapshots go only to `tmpfs`
  (`/tmp/network-topology/state.json`), throttled to at most once every 60 s
  and only on version change. Persistent flash (`/etc/config/network-topology`)
  is written only in response to explicit user calls (`set_alias`, `ack`).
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
   files (`/tmp`, `/var/lib/kea`, `/etc/config`) for `IN_CLOSE_WRITE`,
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
  `proto`, `up`, `metric`, `v4_gateway`, `v6_gateway`). Public WAN addresses
  are redacted or marked non-probed; Stage 2 enriches uplinks with `mwan3`.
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
  - `vendor` (`null` in Stage 1; populated from OUI database in Stage 2; always
    `null` for locally administered MACs)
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

Active probing is designed never to disrupt production LANs or trigger IDS
false positives (such as NeuroGuard):

1. **Non-WAN zones only.** Any firewall zone with `option masq '1'` or named
   `wan` / `wan6` / `wan*` is unconditionally excluded from active probing.
   Interfaces without a firewall zone default to non-probed unless explicitly
   mapped to a non-WAN zone. Additional interfaces, zones, or CIDRs can be
   excluded via UCI `list exclude`.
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
   - Fresh neighbor skip: any IPv4 address already `REACHABLE` or `STALE` in
     the kernel neighbor table and seen more recently than `interval` is
     skipped.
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

## 5. Resource Budget

These limits are hard requirements enforced by architecture and verified in
`docs/RESOURCES.md`:

| Metric | Default | Hard Limit |
|---|---|---|
| Full ARP cycle interval (`interval`) | 1800 s (30 min) | 600 s … 86400 s |
| Probe rate (`rate`) | 10 pps/iface, 20 pps total | `<= 50` pps |
| Active probe subnet size | up to `/22` | larger: passive only |
| Manual `refresh` cooldown | 300 s (5 min) | `>= 300` s |
| Idle CPU usage | ~0% (event/timer wakeups only) | negligible over 1 h |
| Resident memory (RSS) | — | `<= 10 MiB` at 500 devices (`x86_64`) |
| Stripped binary size | — | `<= 2 MiB` |
| Background flash writes | 0 | 0 (UCI writes only on user action) |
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
- **No outbound internet traffic:** No DNS queries to public resolvers, no HTTP
  calls, no telemetry. Only local LAN ARP / optional link-local `ff02::1`
  frames on eligible non-WAN interfaces.

### Trust Boundaries & Untrusted Inputs

| Input Source | Trust Level | Mitigations |
|---|---|---|
| ARP / NDP / netlink neighbor entries | Untrusted (LAN hosts) | Strict length/type parsing, zero `unwrap()`, bounded table sizes, MAC canonicalization. |
| DHCP hostnames (dnsmasq, Kea CSV, odhcpd) | Untrusted (LAN clients) | Stripped of control characters (`< 0x20`, `0x7f`), capped at 63 bytes, treated strictly as opaque UTF-8 text (never interpreted by shell or HTML). |
| Optional `ubus` sources (`hostapd.*`, `apcontroller`, `mwan3`, `lldpd`) | Semi-trusted (local daemons returning LAN-derived strings) | Allowlisted fields only (`apcontroller` `keyfile`, `username`, `authmode`, `usekeyfile` are explicitly ignored), bounded array/map iteration, control chars stripped and lengths capped. |
| Passive LLDP (`AF_PACKET` `0x88cc`) | Untrusted (L2 neighbors) | Pure receive-only socket, bounds-checked IEEE 802.1AB TLV parser, TTL expiry, max 256 neighbors, sanitized UTF-8 strings. |
| `WireGuard` (`NETLINK_GENERIC` + staged UCI `network-wg`) | Local kernel + secret-stripped UCI | `stage_ro_wg()` extracts ONLY `description`, `public_key`, and `allowed_ips` from `/etc/config/network`; `private_key`, `preshared_key`, and `endpoint` are never stored or exposed, and raw netlink buffers are zeroed immediately after parsing. `CAP_NET_ADMIN` is NOT granted to `ntopo`; `WG_CMD_GET_DEVICE` gracefully degrades to `NETLINK_ROUTE` + UCI metadata on `EPERM`. |
| OUI database (`/usr/share/arp-scan/ieee-oui.txt`) | Local read-only package file | Bounded 4 MiB streaming lookup caching only queried non-random OUIs (max 2048 entries); locally administered MACs are never mapped to a vendor. |
| Opt-in fingerprinting (`fingerprint '1'`, OFF by default) | Untrusted (LAN TCP/DNS replies) | Local UDP PTR strictly to `127.0.0.1:53` (compression pointer loop guarded); TCP 22/80/443 bound to primary non-VIP source IP, max 2 concurrent, 1 s timeout, 4 KiB read cap, 24 h cache; port 22 passive read only, port 80 minimal `GET / HTTP/1.0`, port 443 minimal TLS 1.2 `ClientHello` -> leaf cert Subject CN without cert validation. |
| `ubus` client arguments (`set_alias`, `ack`, `get`) | Semi-trusted (ACL-gated callers) | `mac` strictly parsed as 6 hex octets; `name` max 40 Unicode scalar chars, no control chars, no UCI quote/newline injection; `kind` validated against fixed allowlist; `ack` list capped at 256 MACs; `since` bounded `u64`; inbound invoke args capped at 16 KiB. |
| `/tmp/network-topology/state.json` | Local tmpfs (owned by `ntopo:ntopo`, dir `0750`) | Loaded with 1 MiB cap; malformed JSON safely ignored (cold start); `O_NOFOLLOW` used on writes to prevent symlink attacks. |
| `/etc/config/network-topology` | Local UCI config (symlink to `/etc/network-topology/network-topology`) | Atomic write via `O_NOFOLLOW` temp file + `fsync` + `rename` inside `ntopo`-owned `/etc/network-topology/` with sanitized UCI single-quoted escaping. |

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
  - `/etc/config/` remains `0755 root:root` and stock OpenWrt UCI configs
    (`/etc/config/firewall`, `/etc/config/dhcp`, `/etc/config/ha-cluster`)
    remain `0600 root:root`; `ntopo` never gets write access to `/etc/config/`
    and never mounts `/etc/config/` inside its jail.
  - At service start/reload, the init script atomically stages read-only copies
    of `firewall`, `dhcp`, and a secret-filtered copy of `ha-cluster` (with any
    `secret`/`password`/`key`/`psk` lines stripped) into
    `/tmp/network-topology-ro/` (`0750 root:ntopo`, files `0640 root:ntopo`)
    using temp-file + `chown`/`chmod` + `mv` so inotify never observes partial
    or unreadable files.
  - For atomic `set_alias` and `ack` persistence without granting `ntopo` write
    access to `/etc/config/`, `/etc/network-topology/` is owned by `ntopo:ntopo`
    (`0750`) and `/etc/config/network-topology` is maintained as a symlink to
    `/etc/network-topology/network-topology`. The daemon writes via
    `O_NOFOLLOW` temp file + `fsync` + `rename` inside `/etc/network-topology/`.
    If an administrator edits settings via `uci commit network-topology` (which
    replaces the symlink with a regular file as `root`), `service_triggers`
    invokes `reload_service`, whose `prepare_storage()` moves the updated file
    into `/etc/network-topology/network-topology` and restores the symlink.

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
    and `/etc/config/*` absent from the jailed rootfs.
  - OpenWrt's `procd-seccomp` (`ujail -S <json>`) works by injecting
    `LD_PRELOAD=/lib/libpreload-seccomp.so` into dynamically linked binaries.
    Because `network-topologyd` is a static musl binary (no dynamic linker,
    avoiding `libubus`/`libubox` soname breakage per architecture), `LD_PRELOAD`
    does not execute and `/proc/<pid>/status` reports `Seccomp: 0`. Therefore
    the package does not ship a misleading no-op `procd-seccomp` JSON; native
    in-process `seccomp(SECCOMP_SET_MODE_FILTER)` BPF can be evaluated as an
    optional Stage 2 hardening enhancement if desired.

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
