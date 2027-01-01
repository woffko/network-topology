# API and Configuration Specification

This document defines the `ubus` interface of `network-topologyd` (object
`network-topology`) and its UCI configuration (`/etc/config/network-topology`).

All examples below use RFC 5737 documentation IPv4 ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`) and locally administered documentation
MAC addresses (`02:00:00:00:00:xx`).

---

## 1. `ubus` Object: `network-topology`

### 1.1 `status`

Returns lightweight daemon health, version, HA role, and active scan status.

- **Request:** `{}` (no arguments)
- **Response schema:**

```json
{
  "schema_version": 1,
  "daemon_version": "0.1.0",
  "version": 42,
  "uptime_sec": 3612,
  "enabled": true,
  "ha_role": "master",
  "scan_state": "idle",
  "last_scan_start": 1797650000,
  "last_scan_end": 1797650026,
  "next_scan_in_sec": 1774,
  "refresh_cooldown_sec": 0,
  "device_count": 12,
  "segment_count": 2,
  "finding_count": 2,
  "ha_state_sync": true,
  "ha_state_sync_active": true,
  "ha_state_sync_interval": 1800,
  "ha_state_last_export": 1797650000,
  "ha_state_peer_devices": 12,
  "ha_state_peer_exported_at": 1797650000,
  "ha_peer_last_export": null,
  "ha_peer_info_loaded": true
}
```

| Field | Type | Description |
|---|---|---|
| `schema_version` | `u32` | API schema version (currently `1`). |
| `daemon_version` | `string` | `network-topologyd` version string. |
| `version` | `u64` | Version of the published model. A restart can reset it. |
| `uptime_sec` | `u64` | Seconds since daemon startup (monotonic clock). |
| `enabled` | `bool` | Whether active probing is enabled in UCI. |
| `ha_role` | `string` | One of `"standalone"`, `"master"`, `"backup"`, `"unknown"`. |
| `scan_state` | `string` | One of `"idle"`, `"probing"`, `"deferred_load"`, `"standby_backup"`, `"disabled"`. |
| `last_scan_start` | `u64 \| null` | UNIX epoch seconds when last active cycle started. |
| `last_scan_end` | `u64 \| null` | UNIX epoch seconds when last active cycle finished. |
| `next_scan_in_sec` | `u64 \| null` | Seconds until next scheduled cycle (`null` if disabled/standby). |
| `refresh_cooldown_sec` | `u64` | Remaining cooldown before `refresh` is accepted (`0` = ready). |
| `device_count` | `u32` | Number of tracked client devices (excluding router/VIP/peer IPs). |
| `segment_count` | `u32` | Number of discovered L2/L3 segments. |
| `finding_count` | `u32` | Number of active findings. |
| `ha_state_sync` | `bool` | Whether HA inventory sync is enabled in UCI (`ha_state_sync`). |
| `ha_state_sync_active` | `bool` | `true` when `ha_state_sync` is enabled and [ha-cluster](https://github.com/woffko/openwrt-ha-feed) is present. The status call requires [luci-app-ha-cluster](https://github.com/woffko/openwrt-ha-feed/blob/master/luci-app-ha-cluster/README.md). |
| `ha_state_sync_interval` | `u64` | Minimum interval in seconds (`300..86400`) between `MASTER` exports. |
| `ha_state_last_export` | `u64 \| null` | UNIX epoch seconds of the last `MASTER` export to `/etc/config/network-topology_state`. |
| `ha_state_peer_devices` | `u32` | Number of LAN devices loaded from `/etc/config/network-topology_state`. |
| `ha_state_peer_exported_at` | `u64 \| null` | `exported_at` timestamp from the loaded `/etc/config/network-topology_state`. |
| `ha_peer_last_export` | `u64 \| null` | UNIX epoch seconds of the last `BACKUP` peer-node export to `/etc/config/network-topology_peer`. |
| `ha_peer_info_loaded` | `bool` | `true` when peer router/uplink metadata has been loaded from the synced HA state or peer file. |

---

### 1.2 `get`

Returns the full topology snapshot, or a compact `unchanged` response when the
caller already holds the latest version.

- **Request:**
  - `since` (`u64`, optional): caller's last observed `version`.
  - `cursor` (optional unsigned integer) requests a page. Start at `0`.
  - `snapshot_version` (optional unsigned integer) is required on continuation pages.

For large snapshots, send `{"since":0,"cursor":0}`. Append the nine arrays
(`uplinks`, `nodes`, `segments`, `access_points`, `wireguard`, `lldp_neighbors`,
`groups`, `devices`, `findings`) independently. Each page contains complete rows. Use the
returned `next_cursor` as an opaque offset, pass the first page's `version` as
`snapshot_version` and keep `since` at zero on continuation requests. Stop at
`next_cursor: null`. A daemon without paging can omit this field. On
`{"restart":true}` or a different version, discard the partial result and start
again. LuCI retries once and preserves its last complete view on failure.

A page targets 192 KiB of blobmsg rows. A single larger row can occupy its own
page within the ubus frame bound. Omit `cursor` for the original full response.
An oversized full request or an invalid cursor returns
`UBUS_STATUS_INVALID_ARGUMENT`. The client can retry in paged mode.
The compact unchanged response is available for both initial request forms.

- **Response when unchanged (`since == current version` and `since > 0`):**

```json
{
  "unchanged": true,
  "version": 42
}
```

- **Response when changed (or `since` omitted / `0`):**

```json
{
  "unchanged": false,
  "schema_version": 1,
  "version": 42,
  "generated_at": 1797650030,
  "status": {
    "enabled": true,
    "ha_role": "master",
    "scan_state": "idle",
    "last_scan_start": 1797650000,
    "last_scan_end": 1797650026
  },
  "uplinks": [
    {
      "interface": "wan",
      "device": "eth0",
      "proto": "dhcp",
      "zone": "wan",
      "up": true,
      "metric": 10,
      "gateway_v4": "203.0.113.1",
      "gateway_v6": null,
      "mwan3_status": "online",
      "mwan3_tracking": "active",
      "mwan3_score": 5,
      "mwan3_uptime": 7200,
      "mwan3_online_sec": 7190,
      "gateway_http_ok": false,
      "gateway_https_ok": false
    }
  ],
  "nodes": [
    {
      "id": "self",
      "hostname": "router-primary",
      "role": "master",
      "is_local": true,
      "online": true,
      "addresses": ["192.0.2.1", "198.51.100.1"],
      "vips": ["192.0.2.5", "198.51.100.5"],
      "ports": [
        {
          "interface": "lan",
          "device": "br-lan",
          "mac": "02:00:00:00:00:01",
          "ips": ["192.0.2.1", "198.51.100.1"],
          "is_wan": false
        },
        {
          "interface": "wan",
          "device": "eth0",
          "mac": "02:00:00:00:00:02",
          "ips": ["203.0.113.2"],
          "is_wan": true
        }
      ]
    },
    {
      "id": "peer:192.0.2.2",
      "hostname": "router-backup",
      "role": "unknown",
      "is_local": false,
      "online": true,
      "addresses": ["192.0.2.2"],
      "vips": [],
      "ports": []
    }
  ],
  "segments": [
    {
      "id": "lan:192.0.2.0/24",
      "interface": "lan",
      "device": "br-lan",
      "zone": "lan",
      "is_wan": false,
      "link_kind": "bridge",
      "vlan_id": null,
      "parent_device": null,
      "bridge_ports": ["eth1", "eth2"],
      "bond_slaves": [],
      "oper_up": true,
      "family": "ipv4",
      "cidr": "192.0.2.0/24",
      "router_ip": "192.0.2.1",
      "probe_eligible": true,
      "probe_skip_reason": null
    }
  ],
  "devices": [
    {
      "mac": "02:00:00:00:00:10",
      "locally_administered": true,
      "vendor": null,
      "alias": "Lab NAS",
      "hostname": "nas-lab",
      "kind": "nas",
      "kind_source": "manual",
      "known": true,
      "bridge_port": "eth1",
      "first_seen": 1797640000,
      "last_seen": 1797650025,
      "sources": ["arp", "kea", "kea_static", "netlink"],
      "addresses": [
        {
          "ip": "192.0.2.10",
          "family": "ipv4",
          "segment_id": "lan:192.0.2.0/24",
          "device": "br-lan",
          "neigh_state": "reachable",
          "last_seen": 1797650025,
          "static_lease": true,
          "arp_seen": true,
          "ping_ok": true
        },
        {
          "ip": "198.51.100.10",
          "family": "ipv4",
          "segment_id": "lab2:198.51.100.0/24",
          "device": "br-lan",
          "neigh_state": "stale",
          "last_seen": 1797650020,
          "static_lease": false,
          "arp_seen": true,
          "ping_ok": null
        }
      ],
      "wifi": null,
      "lldp": null,
      "fingerprint": {
        "ptr": "nas-lab.lan",
        "ssh_banner": "SSH-2.0-OpenSSH_9.6",
        "http_title": "Lab NAS",
        "http_server": "nginx",
        "https_cn": "nas-lab.lan",
        "http_ok": true,
        "https_ok": true,
        "updated_at": 1797650025
      }
    }
  ],
  "access_points": [
    {
      "id": "apcontroller:ap1",
      "name": "ap-lab-1",
      "source": "apcontroller",
      "interface": null,
      "ip": "192.0.2.87",
      "mac": "02:00:00:00:00:87",
      "model": "OpenWrt Test AP",
      "software": "OpenWrt 25.12.6",
      "online": true,
      "ssid": null,
      "band": null,
      "channel": null,
      "channels_2g": "6",
      "channels_5g": "36",
      "client_count": 2,
      "uptime_sec": 86400
    }
  ],
  "wireguard": [
    {
      "interface": "wg0",
      "listen_port": 51820,
      "runtime_available": true,
      "peers": [
        {
          "public_key_prefix": "",
          "description": "Lab Phone",
          "allowed_ips": ["198.18.0.2/32"],
          "last_handshake_epoch": 1797650000,
          "rx_bytes": 1024,
          "tx_bytes": 2048,
          "active": true
        }
      ]
    }
  ],
  "lldp_neighbors": [
    {
      "local_interface": "eth1",
      "chassis_id": "02:00:00:00:00:21",
      "chassis_mac": "02:00:00:00:00:21",
      "port_id": "ge1/0/1",
      "port_desc": "Uplink Port 1",
      "sys_name": "core-switch-lab",
      "sys_desc": "Managed Switch",
      "mgmt_ip": "192.0.2.21",
      "capabilities": ["bridge"],
      "ttl_sec": 120,
      "last_seen": 1797650025
    }
  ],
  "findings": [
    {
      "kind": "static_mismatch_mac",
      "severity": "warn",
      "mac": "02:00:00:00:00:22",
      "expected_mac": "02:00:00:00:00:21",
      "ip": "192.0.2.21",
      "expected_ip": null,
      "hostname": "printer-lab",
      "segment_id": "lan:192.0.2.0/24",
      "locally_administered": true,
      "detail": "Static host 'printer-lab' expects 02:00:00:00:00:21 on 192.0.2.21, but 02:00:00:00:00:22 answered"
    }
  ]
}
```

#### Optional v1 metadata

- `kind` contains the user's choice. Use `inferred_kind` only when `kind` is
  empty. The inference may remain visible as a suggestion. `kind_source` is
  `manual`, [`apcontroller`](https://github.com/woffko/apcontroller), `lldp`, `fingerprint`, `dhcp` or `oui`. Only automatic
  results have `kind_confidence` (`high`, `medium`, `low`). These are qualitative
  hints. Classifying a device never writes UCI.
- `vendor_source` is `apcontroller`, `lldp`, `fingerprint`, `oui` or
  `oui_builtin`. OUI matching is disabled for locally administered addresses.
- `channels_6g` is optional. AP client counts use distinct station MACs.
  Online status for remote APs requires the apcontroller fork.
  A device has one current association. During roaming, reported AP counts
  may exceed the number of devices linked to that AP.
- A peer's HA role is inferred (`backup` / `master`) only in a 2-node cluster
  explicitly reported `HEALTHY` by `ha-cluster` with the peer online; otherwise
  it remains `unknown`. When reported by `ha-cluster`, `nodes[]` carries optional
  `ha_state`, `config_last_sync`, and `vrrp_instances`, and `uplinks[]` carries
  optional `ha_mode`, `ha_role`, `ha_state`, and `ha_vrrp_instance`.
- When HA peer metadata is synced via `/etc/config/network-topology_state`
  (`MASTER` -> `BACKUP`) and `/etc/config/network-topology_peer` (`BACKUP` ->
  `MASTER`), the peer entry in `nodes[]` is enriched with the peer router's
  full hostname, non-link-local addresses, VIPs, `ha_state`, `config_last_sync`,
  and `vrrp_instances` (strictly matched by peer IP with zero non-VIP IP overlap
  against the local router to prevent self-mirroring during failover; live
  `online` status always comes from `ha-cluster`). Matching entries in
  `uplinks[]` additionally expose optional peer uplink metadata (`peer_up`,
  `peer_mwan3_status`, `peer_metric`, `peer_device`, `peer_gateway_v4`,
  `peer_gateway_v6`, `peer_cidrs`) so `BACKUP` can display active `MASTER`-only
  WAN uplinks accurately.
- WireGuard `public_key_prefix` stays empty for compatibility. The example above shows
  runtime fields for a privileged environment. The packaged daemon lacks
  `CAP_NET_ADMIN`. With `runtime_available: false`, the peer list comes from configuration.
  Handshakes, byte counters and peer activity are unavailable.
- The daemon batches topology changes for 250 ms with a 1 s maximum timer
  window. Transitions between resolved dynamic neighbor states update the
  internal kernel cache. Diagnostics appear on another publication or at
  the next source refresh, normally within 60 s.

#### Finding `kind` Values

- `static_mismatch_mac`: A static DHCP reservation (UCI `config host` or
  projected Kea DHCPv4 reservation) binds `ip` to `expected_mac`, but `mac`
  answered on `ip`.
- `static_mismatch_ip`: A static DHCP reservation (UCI `config host` or
  projected Kea DHCPv4 reservation) binds `mac` to `expected_ip`, but `mac`
  answered on `ip` instead.
- `silent_icmp`: Device answered ARP (`arp_seen == true`) while an ICMP check
  got no response (`ping_ok == false`).
- `unnamed`: Active device has empty `alias` and empty `hostname`.
- `new_device`: Active device has `known == false`.

---

### 1.3 `refresh`

Rereads DHCP and Kea lease data and staged reservations, then requests
an active scan subject to cooldown, `enabled`, HA role and system load.
After editing the Kea configuration by hand, run
`/etc/init.d/network-topology stage_ro` first to update the staged files.

- **Request:** `{}` (no arguments)
- **Responses:**

Accepted:
```json
{
  "accepted": true,
  "reason": "started",
  "cooldown_sec": 300
}
```

Rate-limited or blocked (returns `UBUS_STATUS_OK` with `accepted: false`):
```json
{
  "accepted": false,
  "reason": "cooldown",
  "cooldown_sec": 184
}
```

Possible `reason` values:
- `"started"` — active probe cycle started immediately.
- `"already_probing"` — a cycle is already in progress.
- `"cooldown"` — fewer than 300 seconds since the previous `refresh`.
- `"disabled"` — UCI `enabled` is `0`.
- `"standby_backup"` — active probing is blocked by HA, ubus or netlink readiness.
- `"deferred_load"` — 1-minute load average exceeds `load_limit`.
- `"no_eligible_segments"` — no non-WAN eligible segments to probe.

---

### 1.4 `set_alias`

Assigns or clears a user-defined display name, device kind, and optional manual
switch topology links / port settings for a MAC address, saving the change
to `/etc/config/network-topology`.
Any omitted optional parameter preserves its previous value. An explicit empty
string (`""`) or empty array (`[]`) / `0` / `false` clears the corresponding field.

- **Request:**

```json
{
  "mac": "02:00:00:00:00:10",
  "name": "Core Switch",
  "kind": "switch",
  "links": ["router:router-primary@p1", "group:g_proxmox_01@p2", "dev:02:00:00:00:00:11@p2", "ap:apcontroller:ap1@p4"],
  "switch_ports": 8,
  "switch_only_linked": true
}
```

- **Validation rules:**
  - `mac` (required, string): 6 colon-separated hex octets (case-insensitive,
    canonicalized to lowercase `aa:bb:cc:dd:ee:ff`). Rejects broadcast
    (`ff:ff:ff:ff:ff:ff`) and all-zero (`00:00:00:00:00:00`).
  - `name` (optional, string): trimmed; length `<= 40` Unicode scalar values;
    MUST NOT contain ASCII control characters (`0x00..=0x1F`, `0x7F`) or
    Unicode control characters (`char::is_control()`). Empty string clears the
    alias.
  - `kind` (optional, string): MUST be empty (clears kind) or one of the fixed
    allowlisted device kinds:
    `"unknown"`, `"router"`, `"switch"`, `"ap"`, `"server"`, `"nas"`, `"vm"`,
    `"pc"`, `"laptop"`, `"phone"`, `"tablet"`, `"printer"`, `"iot"`, `"tv"`,
    `"camera"`, `"ups"`, `"kvm"`, `"phone_voip"`, `"other"`.
  - `links` (optional, array of strings): `0..=256` unique targets; each item
    must match `router:<hostname>`, `ap:<ap_id>` (non-empty, `<= 96` chars, no
    control chars), `group:<group_id>` (`[a-z][a-z0-9_]{0,39}`), or
    `dev:<unicast-mac>` (canonicalized to lowercase; self-MAC rejected), each
    optionally suffixed with `@p<1..=256>` to assign a specific switch port
    (multiple targets may share the same port).
  - `switch_ports` (optional, integer): `0..=256` (`0` = unspecified).
  - `switch_only_linked` (optional, bool; also accepts legacy `switch_sealed`):
    when `true`, clicking the switch on the topology map filters the list below
    to connected devices grouped by port; when `false`, all devices in derived
    subnets are shown.
  - Unknown or invalid input returns `UBUS_STATUS_INVALID_ARGUMENT`.

- **Response:**

```json
{
  "ok": true,
  "mac": "02:00:00:00:00:10",
  "name": "Core Switch",
  "kind": "switch",
  "links": ["ap:apcontroller:ap1@p4", "dev:02:00:00:00:00:11@p2", "group:g_proxmox_01@p2", "router:router-primary@p1"],
  "switch_ports": 8,
  "switch_only_linked": true,
  "version": 43
}
```

---

### 1.5 `ack`

Marks one or more MAC addresses as known (`known = true`), clearing
`new_device` findings, and saves the change to
`/etc/config/network-topology`.

- **Request:**

```json
{
  "macs": ["02:00:00:00:00:10", "02:00:00:00:00:11"]
}
```

- **Validation rules:**
  - `macs` (required, array of strings): `1..=256` entries; every entry must
    pass canonical MAC validation (non-zero, non-broadcast). Any invalid entry
    fails the entire call with `UBUS_STATUS_INVALID_ARGUMENT` before writing.

- **Response:**

```json
{
  "ok": true,
  "acknowledged": 2,
  "version": 44
}
```

---

### 1.6 `sync_state`

Requests a local export and reload for
[owsync](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#sync-groups-config-sync_group-name)
replication outside the normal interval. Immediate application on receipt
requires the fork. See [pair setup](../README.md#two-routers).
- On `MASTER`: exports discovered LAN inventory, `MASTER` node metadata, and
  WAN uplink snapshots to `/etc/config/network-topology_state`, and reloads
  `/etc/config/network-topology_peer`.
- On `BACKUP`: exports `BACKUP` node metadata and WAN uplink snapshots to
  `/etc/config/network-topology_peer`, and reloads
  `/etc/config/network-topology_state`.

- **Request:** `{}` (no arguments)
- **Responses:**

On `MASTER`:
```json
{
  "ok": true,
  "ha_role": "master",
  "exported": true,
  "reloaded_peer": false,
  "devices": 49,
  "reason": "exported",
  "last_export": 1797650050
}
```

On `BACKUP`:
```json
{
  "ok": true,
  "ha_role": "backup",
  "exported": true,
  "reloaded": true,
  "peer_devices": 49,
  "reason": "exported",
  "last_export": 1797650055
}
```

On standalone routers (`ha-cluster` absent) or when `ha_state_sync` is `0`:
`{"ok": false, "ha_role": "standalone", "reason": "standalone"}` (or `"disabled"`).

---

### 1.7 `set_group`

Creates, updates, or deletes a manual **physical host / device group**
(`config group '<id>'`) in `/etc/config/network-topology` (automatically synced
across HA pairs via `owsync`). Each MAC may belong to at most one group; adding
a MAC already in another group moves it cleanly, and deleting a group also
removes stale `group:<id>` switch links.

- **Request (create / update):**

```json
{
  "id": "",
  "name": "Proxmox-01",
  "kind": "server",
  "primary_mac": "02:00:00:00:00:10",
  "members": ["02:00:00:00:00:10", "02:00:00:00:00:21", "02:00:00:00:00:22"],
  "delete": false
}
```

- **Request (delete):**

```json
{
  "id": "g_proxmox_01",
  "delete": true
}
```

- **Validation rules:**
  - `id` (optional string): `""` generates a unique `g_<slug>` ID; otherwise must
    match `[a-z][a-z0-9_]{0,39}` (max 64 groups total).
  - `name` (required on create): `1..=40` chars without control characters.
  - `kind` (optional string): allowlisted device kind or `""`.
  - `primary_mac` (optional string): unicast MAC or `""` (automatically included
    in `members` when non-empty).
  - `members` (optional array): `0..=128` unicast MACs; passing `[]` on an
    existing group deletes it.
  - `delete` (optional bool): removes `id` and cleans stale `group:<id>` links.

- **Response:**

```json
{
  "ok": true,
  "id": "g_proxmox_01",
  "deleted": false,
  "name": "Proxmox-01",
  "kind": "server",
  "members": ["02:00:00:00:00:10", "02:00:00:00:00:21", "02:00:00:00:00:22"],
  "version": 45
}
```

---

## 2. UCI Configuration: `/etc/config/network-topology`

```uci
config global 'main'
	option enabled '1'
	option interval '1800'
	option rate '10'
	option total_rate '20'
	option ipv6_probe '1'
	option fingerprint '0'
	option load_limit '0'
	option source_hostapd '1'
	option source_apcontroller '1'
	option source_mwan3 '1'
	option source_wireguard '1'
	option source_lldp '1'
	option source_oui '1'
	option ha_state_sync '1'
	option ha_state_sync_interval '1800'
	# list exclude 'guest'
	# list exclude '198.51.100.0/24'

config device 'd_020000000010'
	option mac '02:00:00:00:00:10'
	option name 'Lab NAS'
	option kind 'nas'
	option known '1'
```

### Global Options (`config global 'main'`)

| Option | Type | Default | Range / Notes |
|---|---|---|---|
| `enabled` | bool (`0`/`1`) | `1` | Enables active probing (`0` = passive only). |
| `interval` | integer (sec) | `1800` | Clamped to `600..=86400` (10 min … 24 h). |
| `rate` | integer (pps) | `10` | Per-interface ARP rate; clamped to `1..=50`. |
| `total_rate` | integer (pps) | `20` | Global ARP rate across all interfaces; clamped to `1..=50`. |
| `exclude` | list of string | empty | Firewall zone names, logical/Linux interface names, or IPv4/IPv6 CIDRs excluded from active probing. |
| `ipv6_probe` | bool (`0`/`1`) | `1` | Send one link-local ICMPv6 echo to `ff02::1` per eligible interface per cycle. |
| `fingerprint` | bool (`0`/`1`) | `0` | Opt-in local PTR (`127.0.0.1:53`), SSH banner, HTTP port 80 (`http_ok`, `<title>`, `Server`), and HTTPS port 443 (`https_ok`, TLS cert CN) identification (disabled by default; alive LAN hosts + HTTP/HTTPS-only check on private RFC 1918 WAN `gateway_v4` addresses, 24 h cache, max 2 concurrent, 1 s timeout, 4 KiB read cap). |
| `load_limit` | float | `0` | 1-minute loadavg ceiling above which active cycles are deferred; `0` means automatic `2.0 * nproc`. |
| `source_hostapd` | bool (`0`/`1`) | `1` | Auto-discover and subscribe to local `hostapd.*` ubus objects when present. |
| `source_apcontroller` | bool (`0`/`1`) | `1` | Poll `apcontroller status` (at most once per 120 s) when present; credentials and keyfile paths are never stored. |
| `source_mwan3` | bool (`0`/`1`) | `1` | Poll `mwan3 status` (`section: interfaces`, at most once per 60 s) when present. |
| `source_wireguard` | bool (`0`/`1`) | `1` | Collect public-only WireGuard peer metadata (no private/preshared keys, no external endpoints). |
| `source_lldp` | bool (`0`/`1`) | `1` | Passively receive IEEE 802.1AB LLDP (`0x88cc`) frames and optional `lldpd` ubus status. |
| `source_oui` | bool (`0`/`1`) | `1` | Use the installed `ieee-oui.txt` first, then the built-in subset for globally assigned unicast addresses. |
| `ha_state_sync` | bool (`0`/`1`) | `1` | Automatically export LAN inventory & node/uplink metadata from `MASTER` to `/etc/config/network-topology_state` and `BACKUP` node/uplink metadata to `/etc/config/network-topology_peer`, merging symmetrically on both nodes when `ha-cluster` is active (inactive on standalone routers). |
| `ha_state_sync_interval` | integer (sec) | `1800` | Minimum interval between `MASTER` exports when meaningful inventory changes occur (`300..=86400` s; `0` flash writes when unchanged). |

For the difference between atomic replacement and the locked rewrite used
in the jail, see [storage permissions](DESIGN.md#os-privilege-model).

### Device Override Sections (`config device '<section>'`)

Written by `set_alias` and `ack` using section name
`d_<12-hex-mac-digits>`:

| Option | Type | Description |
|---|---|---|
| `mac` | string | Canonical lowercase MAC address (`aa:bb:cc:dd:ee:ff`). |
| `name` | string | Optional user alias (`<= 40` chars, no control chars). |
| `kind` | string | Optional device kind from the fixed allowlist. |
| `known` | bool (`0`/`1`) | `'1'` when acknowledged by the user. |
| `switch_ports` | integer (`0..=256`) | Optional physical port count for `switch` devices (`0` = unspecified). |
| `switch_only_linked` | bool (`0`/`1`) | `'1'` when "Show only connected devices" is enabled for a switch (also reads legacy `switch_sealed`). |
| `link_to` | list of string | Optional manual topology links (`router:<hostname>`, `ap:<ap_id>`, `group:<id>`, `dev:<mac>`, optional `@p<1..=256>`, up to 256). |

### Physical Host Group Sections (`config group '<id>'`)

Written by `set_group`:

| Option | Type | Description |
|---|---|---|
| `name` | string | Display name of the physical host (`1..=40` chars, no control chars). |
| `kind` | string | Optional device kind from the fixed allowlist. |
| `primary_mac` | string | Optional canonical MAC of the primary physical host interface. |
| `member_mac` | list of string | Member unicast MAC addresses belonging to this physical host (`1..=128`). |

## Command line

`network-topologyd --help` lists the options. Use `--version` to print the
version or `--self-test` to run the built-in parser and wire protocol checks.
For a manual run, `--foreground` sends logs to standard error instead of
syslog and `--verbose` enables debug messages.
