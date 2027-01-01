# Security Audit — `network-topology` & `luci-app-network-topology`

This document records the security audit of `network-topologyd` (daemon),
its OpenWrt packaging/init confinement, and `luci-app-network-topology` (LuCI web UI),
verified against the threat model in [`DESIGN.md`](DESIGN.md).

## 1. Privilege, Confinement, and Filesystem Isolation

| Control | Enforced State | Verification |
|---|---|---|
| Process user/group | `ntopo:ntopo` (non-root, dedicated UID/GID via `USERID:=ntopo:ntopo`) | Verified via `/proc/<pid>/status` in QEMU lab |
| Capabilities | `CapEff = 0x2000` (`CAP_NET_RAW` only); `CapBnd = 0x2000`; `CAP_NET_ADMIN` **not** granted | Verified in `/proc/<pid>/status` and `/etc/capabilities/network-topology.json` |
| `NoNewPrivs` | `1` (`procd_set_param no_new_privs 1`) | Verified in `/proc/<pid>/status` |
| `ujail` | `procd_add_jail network-topologyd requirejail ronly ubus log procfs` | Only explicitly mounted paths are visible; read-only rootfs |
| External processes / shell | Zero `Command`, `execve`, `popen`, or `system` calls in daemon binary | Source audit. The v0.2.0 package links dynamically to musl. |
| Writable directories | `/tmp/network-topology` (`0750 ntopo:ntopo`), `/etc/network-topology` (`0750 ntopo:ntopo`), regular UCI files `/etc/config/network-topology{,_state,_peer}` (`0640 ntopo:ntopo`) | `/etc/config/` directory remains `root:root`; regular files support [ha-cluster](https://github.com/woffko/openwrt-ha-feed) and [owsync](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#sync-groups-config-sync_group-name) replication with crash-recovery backups in `/etc/network-topology/` |
| Staged read-only UCI | `/tmp/network-topology-ro/{firewall,dhcp,ha-cluster,network-wg,kea-reservations}` (`0750`/`0640 root:ntopo`) | Atomically staged via temp file + `chown`/`chmod` + `mv`; `ha-cluster`, `network-wg`, and `kea-reservations` (`/etc/kea/kea-dhcp4.conf` CIDRs + reservations only; `/etc/kea` is never mounted) strip all secrets before `ntopo` can read them |
| `ubusd` ACL | `/usr/share/acl.d/network-topology.json`: publish `network-topology`; read-only access to `network.interface:dump`, `dhcp:ipv6leases`, `ha-cluster:status`, `hostapd.*:get_status,get_clients`, [`apcontroller:status`](https://github.com/woffko/apcontroller), `mwan3:status`, `lldpd:status`; listen `network.interface*`; subscribe `hostapd.*` | No write methods on foreign ubus objects |
| LuCI `rpcd` ACL | `/usr/share/rpcd/acl.d/luci-app-network-topology.json`: `read` grants only `status`, `get`, and UCI read; `write` grants `refresh`, `set_alias`, `ack`, `sync_state`, `set_group`, and UCI write | Split read/write privilege separation |
| Core dumps | Disabled (`procd_set_param limits core="0"`) | Prevents memory dumps |

## 2. Untrusted Input Surface & Size Caps

Every network-facing, IPC, and file parser treats all incoming bytes as untrusted:

| Input Surface | Parser Module | Hard Size / Count Caps | Sanitization & Malformed Input Behavior |
|---|---|---|---|
| `NETLINK_ROUTE` links/addrs/neigh/FDB | `netlink.rs` | `MAX_NEIGHBORS = 8192`, `MAX_FDB_ENTRIES = 8192` | Bounds-checked header/RTA walking; truncated attributes ignored without panic |
| `ubus` wire framing & blobmsg | `ubus.rs` | `UBUS_MAX_MSGLEN = 1 MiB`, `read_buf <= 2 MiB`, `MAX_INVOKE_DATA_LEN = 16 KiB`, `MAX_NESTING_DEPTH = 16`, `MAX_RPC_DATA_FRAMES = 64`, `MAX_DEFERRED_INCOMING = 256` | Rejects malformed lengths/depth with protocol error; never panics on truncated blobs |
| `dnsmasq`, Kea CSV, `odhcpd` leases | `leases.rs` | `MAX_UCI_FILE_BYTES = 1 MiB`, `MAX_LEASES = 8192`, hostname `<= 63` chars | Strips all control characters via `sanitize_label()`; ignores expired/invalid rows and malformed JSON |
| UCI configs (`network-topology`, `firewall`, `dhcp`, `ha-cluster`, `network-wg`) | `uci.rs` | `MAX_UCI_FILE_BYTES = 1 MiB`, alias `<= 40` Unicode scalar values, WG peers `<= 256`, `allowed_ips <= 32`/peer | Allowlist-only option parsing; ignores secrets; clamps `interval` (`600..=86400`), `rate`/`total_rate` (`1..=50`) |
| `hostapd.*`, `apcontroller`, `mwan3` ubus JSON | `sources.rs` | `MAX_APS = 64`, `MAX_CLIENTS_PER_AP = 512`, `MAX_MWAN3_INTERFACES = 32` | Strict field allowlists; wrong JSON types return empty/default without error; `apcontroller` ignores `username`, `keyfile`, `usekeyfile`, `autokeysetup`, `authmode`, `port` |
| `WireGuard` (`NETLINK_GENERIC` + UCI) | `wireguard.rs` | `MAX_WG_PEERS = 256`, `<= 32` interfaces | Never parses/stores `WGDEVICE_A_PRIVATE_KEY`, `WGPEER_A_PRESHARED_KEY`, or `WGPEER_A_ENDPOINT`; volatile-zeroes every netlink recv buffer immediately after parse; degrades cleanly on `EPERM` without `CAP_NET_ADMIN` |
| LLDP (`AF_PACKET` `0x88cc` + optional `lldpd` ubus) | `lldp.rs` | `MAX_LLDP_FRAME_LEN = 1518`, `MAX_LLDP_NEIGHBORS = 256`, drain `<= 64` frames/wakeup | Purely passive receive; strict TLV bounds checks; IEEE 802.1AB Chassis vs Port subtype separation; TTL=0 withdraws entry |
| OUI table (`/usr/share/arp-scan/ieee-oui.txt`) | `sources.rs` | `MAX_OUI_FILE_BYTES = 4 MiB`, `MAX_OUI_CACHE_ENTRIES = 2048` | Streaming on-demand lookup; locally administered (random) MACs never mapped to a vendor |
| Fingerprinting (opt-in, default `0`) | `fingerprint.rs` | `MAX_CONCURRENT = 2`, `PROBE_TIMEOUT_MS = 1000`, `MAX_READ_BYTES = 4096`, `CACHE_TTL_SEC = 86400`, `MAX_CACHE_ENTRIES = 2048`, `MAX_QUEUE_LEN = 512` | Alive non-WAN LAN IPv4 hosts (plus HTTP 80 / HTTPS 443 only on active private RFC 1918 WAN gateways — never public IPs, CGNAT `100.64/10`, VIPs, or HA `BACKUP`); bound to verified primary non-VIP source IP; DNS PTR strictly to `127.0.0.1:53` with compression-pointer loop guard & `qdcount <= 4`; zero cert verification, sends only `GET /` on port 80 and minimal TLS 1.2 `ClientHello` on port 443 |
| Device edits (`set_alias`, `ack`) | `daemon.rs`, `uci.rs` | `MAX_ALIAS_CHARS = 40`, `MAX_ACK_BATCH = 256`, fixed 19-value `ALLOWED_DEVICE_KINDS` | Rejects control chars, invalid/multicast/zero MACs, and unknown kinds with `UBUS_STATUS_INVALID_ARGUMENT`; rolls back in-memory state if the UCI write fails |
| Other write methods (`set_group`, `sync_state`, `refresh`) | `daemon.rs`, `uci.rs`, `ha_sync.rs` | 64 groups of up to 128 members, role-specific HA export, 300 s scan cooldown | LuCI requires write access. `sync_state` can bypass the export interval, while `refresh` respects active scan restrictions. |
| Snapshot serialization (`state.json`, `get`) | `model.rs` | `MAX_DEVICES = 4096`, `MAX_ADDRS_PER_DEVICE = 32`, `MAX_SNAPSHOT_BYTES = 480 KiB` | Falls back to timestamp history for large warm files. Pages large ubus snapshots without dropping rows |
| LuCI browser UI (`overview.js`, `settings.js`) | `luci-app-network-topology` | Client-side DOM & SVG built solely via `E()`, `createElementNS()`, and `.textContent` | Zero `innerHTML`, `outerHTML`, `document.write`, or external CDN/font URLs |

## 3. Audit Findings & Remediations

| ID | Component | Finding | Fix & Verification |
|---|---|---|---|
| **F-01** | `crates/network-topologyd/src/ubus.rs` | Synchronous `wait_rpc_reply()` did not cap accumulated `UBUS_MSG_DATA` frames or `deferred_incoming` async events, allowing memory growth if a noisy/faulty ubus peer flooded frames during a 1 s wait. | Added hard caps `MAX_RPC_DATA_FRAMES = 64` (returns `UbusError::Protocol`) and `MAX_DEFERRED_INCOMING = 256` (drops excess async notifications cleanly). |
| **F-02** | `crates/network-topologyd/src/wireguard.rs` | Raw `NETLINK_GENERIC` receive buffers were cleared with `buf[..n].fill(0)` right before drop; link-time optimization (`lto = true`) could legally eliminate dead-store writes. | Replaced with volatile byte-by-byte `zeroize_bytes()` followed by `compiler_fence(Ordering::SeqCst)` after every netlink chunk. |
| **F-03** | `crates/network-topologyd/src/lldp.rs` | `decode_id_subtype()` combined Chassis ID and Port ID subtype checks (`subtype == 4 \|\| subtype == 3`), causing a 6-byte Chassis ID subtype 3 (interface alias, e.g., `"eth001"`) to be misparsed as a MAC address. | Split IEEE 802.1AB Table 8-2 (Chassis: `4` = MAC, `5` = Network address) and Table 8-3 (Port: `3` = MAC, `4` = Network address) via `decode_id_subtype(is_chassis, ...)`. Covered by `lldp_distinguishes_chassis_and_port_subtypes_and_handles_corrupt_frames`. |
| **F-04** | `crates/network-topologyd/src/fingerprint.rs` | Three parser edge cases on adversarial LAN replies: (1) DNS PTR packets with `qdcount > 4` truncated the question skip loop instead of rejecting the packet; (2) HTTP `<title` matching could match unrelated tags such as `<titlebar>`; (3) TLS `Certificate` handshakes with `total_certs == 0` were not rejected before DER scanning. | Rejected `qdcount > 4` in `parse_ptr_response()`; added `find_html_title_open()` tag-boundary check + `.get(...)` slicing in `parse_http_response()`; validated `total_certs >= 3 && cert_len > 0` in `parse_tls_server_cert_cn()`. Covered by `fingerprint_parsers_reject_malformed_dns_http_and_tls_payloads`. |
| **F-05** | `openwrt/network-topology/files/network-topology.init` | `stage_ro_file()` secret filter for `/etc/config/ha-cluster` matched `secret\|password\|key\|psk`, which could miss VRRP/keepalived `auth_pass`, `token`, or `cred` options. | The audit fix broadened the filter. Since 0.1.0-r2 the init script rebuilds `/tmp/network-topology-ro/ha-cluster` from allowed UCI fields only (`project_section`). |
| **F-06** | `crates/network-topologyd/src/wireguard.rs` | `merge_wireguard_state()` only fell back to UCI peers for interfaces present in `NETLINK_ROUTE`, omitting UCI-configured `wireguard_*` interfaces when down or when `kmod-wireguard` was not loaded. | Included UCI-only `wireguard_*` interfaces in fallback merge while keeping strict exclusion of private keys, preshared keys, and external endpoints. Covered by `secrets_never_appear_in_wireguard_or_ha_parsed_views`. |
| **F-07** | `openwrt/luci-app-network-topology/.../overview.js` | **Stored XSS caught by live headless Chromium test**: OpenWrt `LuCI.dom.append()` (invoked by `E(tag, attrs, child)`) assigns `node.innerHTML = child` whenever `child` is a bare string rather than an array or `Node`. Passing untrusted hostnames or HTTP `<title>` strings as a bare string child to `E('span', {}, str)` triggered `alert(1)` on `<img src=x onerror=alert(1)>`. | Replaced every text-bearing `E()` call in `overview.js` with `textEl(tag, attrs, text)` which constructs `E(tag, attrs)` without children and assigns `el.textContent = String(text)`. Re-verified in headless Chromium with `<img src=x onerror=alert(1)>` in both DHCP lease and HTTP `<title>`: 0 dialogs, 0 injected DOM nodes, literal text rendered safely. |

## 4. Secret Non-Disclosure & Graceful Degradation Checks

- **Zero secrets in `get` and `/tmp`**:
  - Verified by unit/integration tests (`crates/network-topologyd/tests/security_audit.rs`) and live QEMU lab (`tests/lab/run_luci_test.py`) that WireGuard `private_key`, `preshared_key`, `endpoint_host`, `endpoint_port`, `apcontroller` `username`/`keyfile`/`authmode`/`port`, and `ha-cluster` `auth_pass`/`secret` never appear in `ubus call network-topology get`, `/tmp/network-topology/state.json`, `/tmp/network-topology-ro/*`, or the LuCI DOM.
- **Missing optional ubus objects / files**:
  - When `ha-cluster`, `hostapd.*`, `apcontroller`, `mwan3`, `lldpd`, `/var/lib/kea`, or `/usr/share/arp-scan/ieee-oui.txt` are absent, the daemon silently skips them with zero errors and operates normally in standalone/passive-or-active mode (verified in the base lab `tests/lab/run_lab.py` where none of the optional sources are installed).
- **XSS verification**:
  - Verified in headless Chromium (`tests/lab/run_luci_test.py` + `tests/lab/luci_browser_check.mjs`) with the payload `<img src=x onerror=alert(1)>` injected simultaneously into a Kea DHCP lease hostname and a live HTTP server `<title>` response: zero JavaScript dialogs fired, zero `<img>`/`<script>` nodes were created inside `.ntopo-root`, and the literal string rendered safely as plain text.

## 5. Verification Commands

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --test security_audit
cargo test
python3 tests/lab/run_luci_test.py
```
