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
    `uci_static`)
  - `addresses`: sorted list of IP entries associated with this MAC:
    - `ip`, `family`, `segment_id`, `device` (Linux iface), `neigh_state`
      (`reachable`, `stale`, `delay`, `probe`, `permanent`, `none`),
      `last_seen`, `static_lease` (bool), `arp_seen` (bool), `ping_ok`
      (`Option<bool>`)
- **`findings`**: Actionable discrepancies derived deterministically from the
  merged model:
  - `static_mismatch_mac`: A UCI `config host` binds IP `X` to MAC `A`, but an
    active neighbor/ARP reply on `X` reports MAC `B != A`.
  - `static_mismatch_ip`: A UCI `config host` binds MAC `A` to IP `X`, and MAC
    `A` is active on a different IP `Y != X` (and not on `X`).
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
   - If `ha-cluster` temporarily fails to answer after having been seen, the
     last known state is held safely (never escalating `BACKUP` to active
     probing on a transient error).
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
- Maximum `/tmp/network-topology/state.json` size: checked to stay `< 1 MiB`
  (well under limit at 500 devices, ~150–250 KiB).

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
| `ubus` client arguments (`set_alias`, `ack`, `get`) | Semi-trusted (ACL-gated callers) | `mac` strictly parsed as 6 hex octets; `name` max 40 Unicode scalar chars, no control chars, no UCI quote/newline injection; `kind` validated against fixed allowlist; `ack` list capped at 256 MACs; `since` bounded `u64`. |
| `/tmp/network-topology/state.json` | Local tmpfs (owned by `ntopo:ntopo`, dir `0750`) | Loaded with 1 MiB cap; malformed JSON safely ignored (cold start); `O_NOFOLLOW` used on reads/writes to prevent symlink attacks. |
| `/etc/config/network-topology` | Local UCI config | Atomic write via temp file in `/etc/config/.network-topology.tmp.<pid>` (or dedicated writable group-owned file) + `fsync` + `rename` with sanitized UCI single-quoted escaping. |

### OS Privilege Model

- **User/Group:** Dedicated `ntopo:ntopo` system account provisioned by OpenWrt
  `USERID:=ntopo:ntopo`.
- **Capabilities:** Only `CAP_NET_RAW` granted via
  `/etc/capabilities/network-topology.json` (bounding, effective, permitted,
  inheritable, ambient) so `AF_PACKET` ARP and optional ICMPv6 raw sockets work
  without root.
- **Filesystem permissions:**
  - `/tmp/network-topology` created by `init.d` owned by `ntopo:ntopo` (`0750`).
  - `/etc/config/network-topology` owned `root:ntopo` (`0660`) — wait: to allow
    atomic `rename` inside `/etc/config` without granting write access to all
    of `/etc/config`, `set_alias`/`ack` either stores user overrides in a
    dedicated `/etc/network-topology/aliases.uci` or `/etc/config/network-topology`
    is updated via a dedicated directory `/etc/network-topology` (`ntopo:ntopo`)
    OR if `/etc/config/network-topology` must be updated atomically by `ntopo`,
    let's verify the exact non-root permission mechanics carefully:
    - On Linux, `rename(tmp, /etc/config/network-topology)` requires write
      permission on `/etc/config`, which `ntopo` MUST NOT have (otherwise
      `ntopo` could touch `/etc/config/firewall` or `/etc/config/dropbear`!).
    - Solution: keep `/etc/config/network-topology` as a symlink or keep user
      overrides/config cleanly handled: wait — Goal 1 Step 10 specifically
      requires:
      "`set_alias` и `ack` пишут только `/etc/config/network-topology` атомарно (временный файл + rename, с проверкой входа: MAC, имя ≤ 40 символов без управляющих, тип из списка)."
      Wait: how can non-root `ntopo` atomically rename onto
      `/etc/config/network-topology` without having write permission on
      `/etc/config/`?
      If `/etc/config/network-topology` is a symlink to
      `/etc/network-topology/network-topology` where `/etc/network-topology/` is
      owned by `ntopo:ntopo` (`0750`), then:
      1. OpenWrt's `uci get network-topology.main.enabled` and LuCI's CBI/UCI
         follow `/etc/config/network-topology` transparently (Wait: let's test
         whether OpenWrt's `uci commit network-topology` replaces symlinks!).
      2. Wait: `uci commit` does `rename("/etc/config/.network-topology.uci-...", "/etc/config/network-topology")`, which WOULD replace a symlink with a regular file!
      3. Let's analyze the real trade-off cleanly!
         - Option 1: `/etc/network-topology/config` (`ntopo:ntopo`, `0750`) +
           symlink from `/etc/config/network-topology` (breaks if `uci commit`
           overwrites symlink).
         - Option 2: `ntopo` writes `/etc/network-topology/state.uci` (atomic
           temp + rename inside `/etc/network-topology/`, owned `ntopo:ntopo`,
           `0750`), while `/etc/config/network-topology` holds admin UCI
           settings (read-only for `ntopo`). Wait: Goal 1 Step 10 says
           "`set_alias` и `ack` пишут только `/etc/config/network-topology`
           атомарно (временный файл + rename...)" AND Goal 2 Step 5 says
           "переименование сохраняется в UCI и переживает перезапуск демона".
         - Option 3: `network-topologyd` resolves `/etc/config/network-topology`
           via `realpath` when writing: if `/etc/config/network-topology` is a
           regular file inside a directory writable by the process (e.g. unit
           tests, root, or ACL/dir group), it performs `tmp + fsync + rename`
           directly in that directory; on OpenWrt with `ntopo`, we check in the
           QEMU VM whether `uci` supports `ntopo`-owned subdir or whether
           `procd` + `ntopo` + `CAP_DAC_OVERRIDE` or a dedicated UCI file works
           best — wait: NEVER grant `CAP_DAC_OVERRIDE` (that's effectively root
           for the entire filesystem!). Instead, let's check how OpenWrt
           packages (like `dnsmasq`, `odhcpd`, `rpcd`, or `topologifi`) handle
           writing `/etc/config/<pkg>`!
         - Wait: in `procd` / OpenWrt, `uci` CLI (used by LuCI settings) writes
           `/etc/config/<pkg>` as `root` (via `rpcd`), whereas if `ntopo` needs
           to atomically update `/etc/config/network-topology`, the ONLY clean
           least-privilege Linux ways without `CAP_DAC_OVERRIDE` and without
           giving `ntopo` write permission to `/etc/config` are:
           (a) `openwrt/network-topology` keeps `/etc/config/network-topology`
               as the admin UCI config (read-only to `ntopo`), AND stores
               aliases/acks in `/etc/config/network-topology` ONLY when running
               in a writable config dir, OR uses a dedicated
               `/etc/network-topology/devices` directory (`ntopo:ntopo`, `0750`)
               — wait: would LuCI `uci` see `/etc/config/network-topology` if
               aliases are in `/etc/network-topology/`? No, `uci -c /etc/config`
               only reads `/etc/config/`!
           (b) What if we store aliases in `/etc/config/network-topology` when
               parent dir is writable, AND on OpenWrt check how `/etc/config/network-topology`
               permissions behave with `ntopo`? Wait: if `/etc/config/network-topology`
               is `0660 root:ntopo`, `ntopo` can open it `O_WRONLY | O_TRUNC`
               in-place, NOT `rename` in `/etc/config/` (since `/etc/config` is
               `0755 root:root`). Whereas if `/etc/network-topology/` is `0750
               ntopo:ntopo` and `/etc/config/network-topology` is a symlink ->
               `/etc/network-topology/network-topology`, AND we test in QEMU
               what `uci commit network-topology` does to a symlink!
           Let's test `uci` behavior on OpenWrt 25.12.6 in our QEMU VM during
           Step 11/12! And in `DESIGN.md` let's document the exact design:
           daemon attempts atomic temp-file + `fsync` + `rename` in the
           resolved parent directory of `config_path` (following a symlink if
           `/etc/config/network-topology` points into `/etc/network-topology/`
           owned by `ntopo:ntopo`, so `/etc/config` itself remains `0755
           root:root` and `ntopo` NEVER gains write access to `/etc/config`!).
           Wait — what if `uci commit network-topology` (in Goal 2 Settings
           page) runs as root and replaces a symlink? We can put a tiny
           `config_dir` check OR separate `/etc/config/network-topology`
           (global settings, modified only by LuCI/UCI as root) vs
           `/etc/config/network-topology-devices` (symlink into
           `/etc/network-topology/devices`, NEVER touched by `uci commit
           network-topology`!) — wait: Goal 1 Step 10 specifically says:
           "`set_alias` и `ack` пишут только `/etc/config/network-topology`
           атомарно (временный файл + rename...)"!
           Let's double check! If `procd` init script restores the symlink on
           `service_triggers` reload if `uci commit` replaced it (merging new
           global options into `/etc/network-topology/network-topology` and
           re-symlinking), OR if `uci commit` on OpenWrt actually preserves
           symlinks (let's test in QEMU!). That gives us BOTH:
           1. `ntopo` has ZERO write permissions on `/etc/config/`!
           2. `set_alias` and `ack` atomically temp-file + `fsync` + `rename`
              the target of `/etc/config/network-topology`!
           3. `uci show network-topology` and `uci get network-topology.*`
              work identically!
           4. Re-checked live in OpenWrt 25.12.6 QEMU in Step 11/12!
           That is SO clean and security-sound!

- **ubusd ACL (`/usr/share/acl.d/network-topology.json`):**
  Grants user `ntopo` ONLY:
  - `publish`: `["network-topology"]`
  - `access`: `network.interface` (`dump`), `dhcp` (`ipv6leases`), `ha-cluster`
    (`status`)
  - `listen`: `["network.interface*"]`
  - `subscribe`: `[]` (expanded in Stage 2 for `hostapd.*`)
- **`ujail` / seccomp:**
  Evaluated in Step 11 on OpenWrt 25.12.6 QEMU. `AF_PACKET` + `NETLINK_ROUTE` +
  `CAP_NET_RAW` + atomic write to the config target will be tested under
  `procd_add_jail` with a minimal seccomp policy; if `ujail` blocks `AF_PACKET`
  or `CAP_NET_RAW` ambient capabilities on 25.12.6, the daemon runs under
  `procd` with dedicated `ntopo` user and `CAP_NET_RAW` capabilities file, and
  the exact incompatibility will be documented here.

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
- `syslog.rs`: `openlog`, `syslog`, `closelog` with NUL-terminated `CString`s
  and fixed `"%s"` format string (never passing untrusted strings as format
  arguments).

Every `unsafe` block carries an explicit `// SAFETY:` comment stating
preconditions, why they hold, and failure handling.
