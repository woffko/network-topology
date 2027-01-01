# Changelog

All notable changes to `network-topology` and `luci-app-network-topology` are documented in this file.

## Unreleased

After a package upgrade, procd now restarts the daemon when its binary or
capabilities file changes. With v0.2.0, restart the service manually.

## [0.2.0] - 2026-12-28

The packages now follow OpenWrt 25.12 build and versioning conventions without changing the map.

### OpenWrt Packaging Standards Alignment
- **Public GitHub release tarball source (`openwrt/network-topology/Makefile`)**:
  - Replaced the local `NTOPO_REPO` / `file://` git override with the official OpenWrt release archive convention (`PKG_SOURCE_URL:=https://codeload.github.com/woffko/network-topology/tar.gz/v$(PKG_VERSION)?`, `PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz`, pinned `PKG_HASH`).
  - Bumped upstream crate & package version to `0.2.0` (`PKG_RELEASE:=1`) following OpenWrt's `PKG_VERSION` / `PKG_RELEASE` policy.
- **Standard OpenWrt dynamic musl Rust build (`openwrt/network-topology/Makefile`)**:
  - Removed custom `+crt-static` and `CARGO_PROFILE_RELEASE_PANIC=abort` overrides so OpenWrt's `rust-values.mk` defaults (`-Ctarget-feature=-crt-static`, `opt-level=z`, `lto=true`, `codegen-units=1`) apply cleanly; verified inside `ujail` (`libgcc_s.so.1`, `libc.so`) across all three architectures (`x86_64` `1.52 MiB`, `aarch64_cortex-a53` `1.32 MiB`, `mipsel_24kc` `1.94 MiB`).
- **Clean `postinst`, `test.sh`, and portable `include` (`openwrt/network-topology/`)**:
  - Removed redundant `prerm` (handled automatically by OpenWrt's `default_prerm`) and trimmed `postinst` to only signal `killall -HUP ubusd` so `ubusd` reloads `/usr/share/acl.d/network-topology.json`.
  - Added `openwrt/network-topology/test.sh` for OpenWrt CI runtime checks (`network-topologyd --version` + `--self-test`).
  - Updated `rust-package.mk` / `luci.mk` includes to prefer relative `../../` paths (for official feeds) with automatic fallback to `$(TOPDIR)/feeds/...` (for standalone feeds).
- **LuCI package metadata & auto-versioning (`openwrt/luci-app-network-topology/Makefile`)**:
  - Switched to `LUCI_MAINTAINER`, added `LUCI_URL` and `LUCI_DESCRIPTION`, dropped redundant `LUCI_PKGARCH:=all`, and removed manual `PKG_VERSION` / `PKG_RELEASE` so `luci.mk` auto-versions `luci-app-network-topology` and `luci-i18n-network-topology-ru` consistently from git history.

## [0.1.0-r14] (LuCI) - 2026-12-27

On phones you can now pan and zoom the diagram or switch to cards.

### Responsive Mobile SVG Diagram, Zoom/Pan, and Mobile View Polish
- **Scaled SVG topology diagram on mobile viewports (`graph.js`, `overview.js`, `topology.css`, `po/ru`)**:
  - Replaced the mobile-only fallback that hid the topology SVG below `750 px` with a compact responsive SVG layout (`640 px` coordinate width, bumped typography, 2-column uplinks/switches, side-by-side HA routers with centered sync subnet and `HA VRRP` badge, 3-column LAN/AP rows) scaled cleanly to fit container width (`Fit` mode) with zero horizontal page overflow.
  - Added compact diagram zoom controls (`−`, `Fit` / `%`, `+`) and two-finger touch pinch-to-zoom + smooth internal pan inside `.nt-graph` (`max-height: 68–75vh` when zoomed, keeping `scrollWidth <= innerWidth`), plus a narrow-screen `Diagram` / `Cards` view switcher (`Cards` mode now also includes the interactive `Internet` summary card and `HA VRRP` badge).
- **Mobile layout & ergonomics audit fixes (`topology.css`, `settings.js`)**:
  - Compacted mobile KPIs into a `3×2` grid (`<= 750 px`), organized the diagram toolbar into 3 clean rows, scoped touch heights so filter chips and device card action buttons (`Edit`, `This is mine`, `HTTPS ↗`, `HTTP ↗`) share uniform compact proportions, added explicit button border/fill styling to `.ntopo-web-btn`, stacked switch port rows and modal link rows cleanly below `480 px`, added responsive spacing to `Settings` section tabs, and fixed the `--nt-mute` variable reference on `.ntopo-finding-expected`.

## [0.1.0-r13] - 2026-12-23

The map checks devices against [Kea](https://www.isc.org/kea/) reservations and explains which address differs.

### Kea DHCPv4 Static Reservations, Active DHCP Backend Selection, and Clearer Findings UI
- **Secret-free Kea DHCPv4 reservations projection (`network-topology.init`, `tests/lab/projection.sh`)**:
  - Added read-only projection of `/etc/kea/kea-dhcp4.conf` (`Dhcp4.reservations[]`, `subnet4[]`, `shared-networks[].subnet4[]`, with comment-stripping fallback for hand-edited configs) into `/tmp/network-topology-ro/kea-reservations` (`0640 root:ntopo`) when Kea DHCPv4 is enabled, strictly allowlisting subnet CIDRs and `hw-address`/`ip-address`/`hostname` while never exposing `/etc/kea` or secrets.
  - Added `dhcp/dhcp` pool flag projection (`interface`, `ignore`, `dhcpv4`, `dhcpv6`), an `extra_command` `stage_ro` init action, and a `procd_add_raw_trigger "kea.service"` hook (plus UCI `kea` reload trigger) so edits applied in [luci-app-kea](https://github.com/woffko/luci-app-kea) or synced by [kea-pair](https://github.com/woffko/luci-app-kea#one-configuration-for-two-routers) refresh `/tmp/network-topology-ro/kea-reservations` in ~1 s and wake `network-topologyd` via `inotify` without restarting the daemon.
- **Active DHCPv4 backend prioritization in daemon (`uci.rs`, `main.rs`, `daemon.rs`, `model.rs`)**:
  - Added `--kea-reservations <PATH>`, `parse_kea_reservations_uci`, and `resolve_active_static_hosts`: when Kea DHCPv4 is enabled, static reservations and mismatch checks use Kea for Kea-managed subnets and suppress stale `/etc/config/dhcp` `config host` entries on disabled dnsmasq pools (`dhcpv4='disabled'` / `ignore='1'`), while preserving hybrid routers where dnsmasq still serves another subnet.
  - Tagged Kea-backed static matches with `kea_static` in `devices[].sources` and `"Kea reservation ..."` in finding `detail`, and re-read staged DHCP/Kea projections on manual `refresh` even during active-scan cooldown.
- **Clearer `Unexpected MAC` / `Unexpected IP` presentation in LuCI (`overview.js`, `topology.css`, `po/ru`)**:
  - Replaced the ambiguous `→` arrow in `Findings` with explicit `— expected in static DHCP: …` (RU: `— ожидается в static DHCP: …`) and attached the full `detail` string as a hover tooltip.

## [0.1.0-r12] - 2026-12-21

With identification enabled, you can open a modem or router at a private WAN gateway address from its map card.

### Private RFC 1918 WAN Gateway Web UI Detection & Links
- **Local WAN gateway HTTP/HTTPS detection (`fingerprint.rs`, `daemon.rs`, `model.rs`, `ha_sync.rs`)**:
  - When opt-in `fingerprint '1'` is enabled on `MASTER`/standalone, checks active non-excluded WAN interfaces whose `gateway_v4` is a private RFC 1918 IPv4 address (`10/8`, `172.16/12`, `192.168/16` — e.g. upstream ISP router or LTE/ONT modem) strictly on HTTP port 80 and HTTPS port 443 (no PTR, no SSH, no WAN ARP/ICMP sweeps, and never on public IPs, CGNAT `100.64/10`, VIPs, or HA `BACKUP`).
  - Exported `gateway_http_ok`, `gateway_https_ok`, `gateway_http_title`, and `gateway_https_cn` on `uplinks[]` and replicated them via HA [owsync](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#sync-groups-config-sync_group-name) (`HaUplinkSnapshot`) so `BACKUP` displays the links symmetrically without sending probes.
- **WAN uplink Web UI links in LuCI (`graph.js`, `details.js`)**:
  - Rendered clickable `HTTPS ↗` / `HTTP ↗` links directly on WAN uplink diagram cards (desktop SVG and mobile cards) and inside `#nt-details` for private RFC 1918 WAN gateways.

## [0.1.0-r11] - 2026-12-20

Switches no longer turn gray on the map while they are online, and the map links to detected web interfaces.

### Reliable Switch Online State, HTTP/HTTPS Web UI Links, and Opaque SVG Cards
- **Fixed intermittent gray/offline switch state (`netlink.rs`, `probe.rs`, `daemon.rs`)**:
  - Excluded `NeighState::Stale` from `is_probe_fresh()` (only kernel-verified `Reachable` / `Permanent` entries skip active ARP), because Linux retains stale neighbor entries for offline hosts and timestamps pre-existing stale entries at daemon startup.
  - Credited skipped `Reachable` / `Permanent` LAN neighbors into `arp_seen` and the rate-limited ICMP reachability queue at scan start, and extended `arp_seen` retention to `interval_sec + 300 s` so live switches and devices never blink gray when Linux ages `REACHABLE -> STALE` or while the next periodic scan is running.
- **HTTP (80) & HTTPS (443) web UI detection and clickable links (`fingerprint.rs`, `model.rs`, `ha_sync.rs`, `graph.js`, `details.js`, `overview.js`, `topology.css`, `po/ru`)**:
  - Added `http_ok` and `https_ok` flags to `HostFingerprint` (validated strictly via HTTP status lines `HTTP/x.y NNN` and TLS Handshake/Alert records), upgraded the TLS 1.2 `ClientHello` with standard ECDHE/signature extensions (`supported_groups`, `ec_point_formats`, `signature_algorithms`) for compatibility with OpenWrt `uhttpd`/`mbedTLS` and switches whose certs lack a `CN=`, merged fingerprints across multi-IP devices, and replicated `http_ok`/`https_ok` via HA sync.
  - Added clickable `HTTPS ↗` / `HTTP ↗` links (constructed strictly from validated IPv4 addresses with `target="_blank" rel="noopener noreferrer"`) directly on SVG and mobile diagram cards (routers, switches, APs, LLDP), inside `#nt-details`, and on every device tile below the diagram.
- **Opaque SVG diagram cards (`topology.css`)**:
  - Replaced semi-transparent `rgba(...)` card fills on active green/red SVG nodes with opaque `color-mix(..., var(--nt-panel))` (`--nt-ok-card`, `--nt-warn-card`) so animated traffic flow lines and tier-spanning wires remain strictly behind cards.

## [0.1.0-r10] (LuCI) - 2026-12-20

You can now assign any device to more than one switch port.

- **Multi-port switch assignments for all device types (`overview.js`)**:
  - Enabled multi-port selection (`P2 ×`, `P4 ×`, `+ Port`) for every target category inside the switch editor (routers, physical hosts, router ports, access points, child switches, regular LAN/WAN devices, and offline saved targets), with matching `Ports: ...` badges on device cards and per-port listing under every assigned port.
  - Aligned the switch device card's linked-count badge with `Show only connected devices in diagram view` so unassigned-port entries are excluded from the count when enabled.

## [0.1.0-r9] - 2026-12-20

You can group router ports and WAN devices under one physical host and hide unassigned ports.

### Router Ports & WAN Nodes in Physical Hosts, Switch Connected-Only Polish
- **Router port inventory & bidirectional HA sync (`model.rs`, `ha_sync.rs`)**:
  - Exported local Ethernet router ports (`nodes[].ports`: `interface`, `device`, `mac`, `ips`, `is_wan`, excluding VIPs, loopback, link-local, `ifb*`, and `IFF_NOARP` virtual links) on `NodeView` without polluting `devices[]`, `findings[]`, KPI counts, or active prober targets.
  - Replicated router `ports[]` bidirectionally inside `HaNodeSnapshot` across `/etc/config/network-topology_state` (`MASTER -> BACKUP`) and `/etc/config/network-topology_peer` (`BACKUP -> MASTER`) so both HA nodes expose primary and secondary router ports.
- **Router ports & WAN devices in Physical hosts and Switch pickers (`graph.js`, `details.js`, `overview.js`, `po/ru`)**:
  - Surfaced **Router ports** (from both `MASTER` and `BACKUP`, deduplicated against ARP entries), **LAN devices**, and **WAN devices** (`uplinkOnly`) in the **Physical hosts** editor (`openGroupEditor`) and **Switch** editor (`openDeviceModal`), and rendered router-port members inside expanded host cards, `By physical host`, switch per-port views, and the Router `#nt-details` inspector.
- **Switch filter toggle rename & unassigned port hiding (`graph.js`, `details.js`, `overview.js`, `po/ru`)**:
  - Renamed the switch filter checkbox to **`Show only connected devices in diagram view`** (RU: «Показывать только подключённые устройства на диаграмме»).
  - When enabled, hides `Unassigned port` (`port == null`) entries and the `Free ports` footer from the diagram wiring, `#nt-details`, and per-port list below the diagram without losing saved link targets in the switch edit modal.

## [0.1.0-r8] (LuCI) - 2026-12-20

Physical hosts and routers can now occupy several ports on a switch.

- **Multi-port switch assignments for physical hosts and routers (`graph.js`, `overview.js`, `topology.css`, `po/ru`)**:
  - Added multi-port selection (`P2 ×`, `P4 ×`, `+ Port`) on **Physical hosts** and **Router / HA** rows inside the switch editor so a multi-NIC server, hypervisor, or router can be assigned to multiple ports of the same switch (`group:<id>@p2`, `group:<id>@p4`, ...), showing combined `Ports: 2, 4` badges and listing the host under every port it occupies.

## [0.1.0-r7] - 2026-12-20

You can record which devices share a switch port and group several MAC addresses under one physical host.

### Per-Port Switch Assignments, Explicit Connected-Only Filter, and Physical Host Grouping
- **Per-port switch assignments & explicit connected-only mode (`uci.rs`, `model.rs`, `daemon.rs`, `graph.js`, `details.js`, `overview.js`)**:
  - Removed the automatic port-count-full filtering rule; replaced `Nothing else connected` (`switch_sealed`) with the explicit **`Show only connected devices`** (`option switch_only_linked '1'`, backward-compatible with legacy `switch_sealed`).
  - Extended `list link_to` with optional switch port numbers `@p<1..=256>` (`router:<hostname>@p1`, `ap:<ap_id>@p4`, `group:<id>@p2`, `dev:<mac>@p2`) so multiple devices or entire physical hosts can share the same switch port (such as a trunk or hypervisor uplink).
  - Clicking a switch on the topology map now shows a structured **Port assignments** table + free ports summary inside `#nt-details`, and when **`Show only connected devices`** is enabled, groups the list below the diagram by switch port (`Port 1`, `Port 2`, ..., `Unassigned port`) with cards for linked routers, APs, physical hosts, and devices.
- **Manual physical host / device grouping (`uci.rs`, `model.rs`, `daemon.rs`, `overview.js`, `topology.css`, `po/ru`)**:
  - Added UCI `config group '<id>'` sections (`name`, `kind`, `primary_mac`, `list member_mac`, max 64 groups / 128 MACs per group, unique MAC membership) persisted via the new `ubus call network-topology set_group` RPC (added to `rpcd` ACL) and automatically synced across HA pairs via `owsync`.
  - Added `Physical hosts` manager modal and per-device `Physical host` selector in LuCI Edit Device, plus **`By physical host`** grouping mode and support for assigning an entire physical host (`group:<id>@p<N>`) to a switch port in one click.
  - Grouped devices collapse into compact, click-to-expand physical host cards (`open=false` by default, auto-expanding on search match) showing primary IP, online count, switch port badge, and nested host/VM cards.

## [0.1.0-r6] (LuCI) - 2026-12-20

Up to eight LAN and VPN cards now fit in a single row.

- **Single-row `LAN & VPN` layout (`graph.js`)**: Dynamically fits up to 8 LAN & VPN tiles on a single horizontal row (down to `132 px` card width with compact `10 px` gaps and `9 px` inner text padding on narrow cards), eliminating unnecessary 2-row wrapping and crossed wires when 5–8 subnets/VPNs are present on desktop screens.

## [0.1.0-r5] - 2026-12-20

Both routers show each other's uplinks, and you can draw switches and highlight the active path.

### Symmetric HA Peer Node/Uplink Visibility, Interactive Traffic Flow, and Manual Switch Topology
- **Bidirectional single-writer-per-file HA node & uplink sync (`ha_sync.rs`, `model.rs`, `daemon.rs`, `network-topology.init`)**:
  - Extended `/etc/config/network-topology_state` (written **only by `MASTER`**) to carry `MASTER`'s router snapshot (`node`) and WAN uplink snapshots (`uplinks`) alongside the LAN device inventory.
  - Added compact `/etc/config/network-topology_peer` (written **only by `BACKUP`**, ~500 B valid UCI with FNV-1a verification, pre-created as `ntopo:ntopo`, backed up to `/etc/network-topology/peer.bak`, guarded against symlinks, and preserved across sysupgrade) carrying `BACKUP`'s router & WAN uplink snapshot.
  - Strict single-writer ownership eliminates split-brain write conflicts and `owsync` loops while exposing full peer hostname, non-link-local IPs, VIPs, `ha_state`, `config_last_sync`, and `vrrp_instances` on **both** `MASTER` and `BACKUP` (matched strictly by peer IP with zero non-VIP IP overlap against the local router so failover can never self-mirror; live `online` state always comes from `ha-cluster`).
  - Enriched `uplinks[]` with optional peer uplink telemetry (`peer_up`, `peer_mwan3_status`, `peer_metric`, `peer_device`, `peer_gateway_v4`, `peer_gateway_v6`, `peer_cidrs`) so `BACKUP` displays active `MASTER`-only uplinks (`ha_mode: "master"`) in green (`MASTER: online · m10`) with peer gateway/CIDR/device details and exposes peer uplink facts in the inspector.
  - Updated `ubus call network-topology sync_state '{}'` to export & reload bidirectionally on both `MASTER` and `BACKUP`, and added `ha_peer_last_export` / `ha_peer_info_loaded` to `status`.
- **Manual switch topology linking, port counts & sealed filter (`uci.rs`, `model.rs`, `daemon.rs`, `graph.js`, `details.js`, `overview.js`, `po/ru`)**:
  - Added validated UCI fields `list link_to` (up to 256 HA-safe targets: `router:<hostname>`, `ap:<ap_id>`, `dev:<mac>`), `option switch_ports` (`0..=256`), and `option switch_sealed` (`0`/`1`) inside `config device`, persisted via `set_alias` and automatically replicated across HA pairs via `owsync`.
  - Added a switch configuration panel inside the LuCI Edit Device modal (shown when device type is `Switch`) with port presets (`5`, `8`, `16`, `32`, `48`), custom port input (`0..256`), **"Nothing else connected"** (`switch_sealed`) toggle, live filter preview, and searchable multi-select checklist of routers, APs, other switches, and LAN devices.
  - Renders linked switches in a dedicated **Switches** tier between **Router / HA** and **LAN & VPN** (`Router(s) -> Switch -> Derived Subnets -> APs`, with daisy-chained switch depth ordering), automatically inferring downstream subnets from linked devices & APs and integrating switches into the `Internet` traffic-flow animation.
  - Clicking a switch filters the device list to **only linked devices** (+ switch) when all configured ports are occupied or **"Nothing else connected"** is checked, and to **all devices in the derived subnets** (+ switch and linked devices) while open ports remain.
- **Interactive `Internet` traffic-flow animation (`graph.js`, `details.js`, `topology.css`, `po/ru`)**:
  - Made the top `Internet` pill clickable (explicit click/keyboard activation only, not hover) to toggle live downstream traffic-flow visualization (`.nt-flow-active`).
  - Highlights active downstream nodes (`Internet -> active WANs -> active MASTER -> Switches -> active LANs -> online APs/LLDP`), dims standby/inactive nodes and edges, animates downward SVG pulses along every active downstream wire (respecting `@media (prefers-reduced-motion: reduce)`), and shows an active-path summary in `#nt-details`.

## [0.1.0-r4] - 2026-12-20

Paired routers can now share their device inventory, and the map recognizes more access points by their MAC addresses.

### HA Inventory Synchronization (`owsync`), Same-Chassis AP MAC Matching, and Topology Map Polish
- **HA state synchronization (`ha_sync.rs`, `uci.rs`, `model.rs`, `daemon.rs`, `network-topology.init`)**:
  - Migrated `/etc/config/network-topology` from a symlink to a regular UCI file (with seamless automatic migration from `<= 0.1.0-r3`, crash-recovery backup in `/etc/network-topology/config.bak`, and locked in-place writes inside `ujail`) so `ha-cluster` / `owsync` can replicate it natively.
  - Added `/etc/config/network-topology_state` (valid UCI payload with FNV-1a integrity verification and base64-chunked JSON) carrying strictly node-independent discovered LAN device inventory (`first_seen`, `last_seen`, `hostname`, non-WAN LAN IPs, `vendor`, `inferred_kind`, and 24 h `fingerprint` cache) while keeping node-local topology (`nodes`, `uplinks`, `segments`, live `neigh_state`/`ping_ok`, WAN neighbors, and secrets) strictly local.
  - Exported exclusively by `MASTER` when [ha-cluster](https://github.com/woffko/openwrt-ha-feed) is active (`ha_state_sync '1'`, default `ha_state_sync_interval '1800'` s = 30 min, configurable in LuCI Settings), gated by a semantic content digest for zero flash writes on unchanged networks, and merged cleanly on `BACKUP` (including `FingerprintEngine::seed_from_ha` and `ModelCache::merge_ha_history`) via `owsync-changed -> reload_config`, so the standby already has the inventory when it takes over.
  - Added `ubus call network-topology sync_state '{}'` RPC method and HA sync diagnostics in `status`.
  - Extended `ha-cluster` UCI projection and parser to support `config global` and `config vip` (`address`, `address6`) alongside legacy `config ha-cluster` / `config vrrp` sections.
- **Same-chassis [`apcontroller`](https://github.com/woffko/apcontroller) factory MAC block matching (`identify.rs`, `graph.js`, `details.js`)**:
  - Reconciles OpenWrt `apcontroller-agent`'s factory label MAC (`get_mac_label()`) with adjacent multi-port AP management bridge MACs from the same globally administered 24-bit OUI block (offset `<= 15`) when the management IP also matches, linking the AP cleanly with a solid green edge and displaying `Management MAC` in the detail inspector while still flagging genuinely mismatched OUIs.
- **LuCI topology map polish (`graph.js`, `settings.js`, `po/ru`)**:
  - Highlighted active (`oper_up`) LAN segments in green (`nt-tone-ok`) to match active WAN uplinks and online APs, while keeping configuration-only WireGuard neutral.
  - Automatically promotes a dedicated HA peer-sync subnet (containing an HA peer IP with 0 regular LAN endpoints) to sit cleanly above the `HA VRRP · HEALTHY` connector between `MASTER` and `BACKUP`.
  - Added `HA inventory sync (owsync)` and `HA sync interval (seconds)` options to LuCI Settings with full Russian localization.

## [0.1.0-r3] - 2026-12-20

The map follows the network from the internet down to each segment and shows the active router.

### Live HA Path Metadata & Top-Down Interactive Topology UI
- Extended `ha-cluster` status parsing (`ha.rs`, `model.rs`) to expose optional live cluster health (`ha_state`), config sync timestamp (`config_last_sync`), per-instance VRRP states (`vrrp_instances`), and per-uplink HA tracking (`ha_mode`, `ha_role`, `ha_state`, `ha_vrrp_instance`), while inferring the peer's role (`MASTER`/`BACKUP`) only when a 2-node cluster is explicitly reported `HEALTHY` with the peer online.
- Redesigned the desktop LuCI topology diagram (`graph.js`, `topology.css`) as a clean top-down HA architecture tree (`Internet -> WAN uplinks -> HA MASTER <-> BACKUP with live HA VRRP · HEALTHY sync pill -> LAN segments & WireGuard -> all APs & LLDP`). Permanent blue arrows indicate active HA traffic paths, green lines indicate online/standby-ready uplinks, and dashed lines indicate standby/offline/inferred paths; hovering or selecting a node preserves each edge's true semantic color while opening the detail inspector and filtering the device list.
- Replaced the uneven multi-column segment staircase in `overview.js` with full-width collapsible group sections (`<details open>`) containing uniform multi-column IP-sorted device cards and compact extra-IP badges (`Also: ... (+N)`).
- Updated Russian translations (`po/ru`), refreshed light/dark/400px real OpenWrt LuCI screenshots, and verified all 3 SDK architectures (`x86_64`, `aarch64_cortex-a53`, `mipsel_24kc`) plus two-VM QEMU functional and LuCI/XSS/Chromium labs.

## [0.1.0-r2] - 2026-12-20

You can select a node to narrow the device list and see suggested device types without sending extra packets.

### Daemon Hardening, Paged Snapshots, and Zero-Packet Device Classification
- Hardened active probe & HA safety gating: fail-safe blocking on missing/unknown firewall zones, mixed or lost HA cluster responses, `enabled=0` with `fingerprint=1`, shared per-interface probe rate budget across multi-subnet bridges, `SO_BINDTOIFINDEX` binding for opt-in TCP fingerprinting, ARP/ICMP reply correlation (`sent_arp` + ICMP `seq`), and scoped probe aborts on relevant link changes.
- Eliminated dynamic NUD state churn (`STALE`/`DELAY`/`PROBE`/`REACHABLE`) from triggering redundant model rebuilds and added 250 ms / 1 s publication coalescing.
- Added cursor-based `ubus` snapshot paging (`cursor`, `snapshot_version`, `next_cursor`, `restart`) while preserving backward compatibility for unpaged `get {since}` callers, and bounded atomic warm-start snapshots (`480 KiB`, history-only fallback) to guarantee `< 1 MiB` peak `/tmp` usage.
- Replaced regex UCI staging in `network-topology.init` with strict allowlisted UCI field projection, removed WireGuard `public_key_prefix` output, and fixed quote/backslash round-trip escaping in `uci.rs`.
- Added unique AP identifiers, cross-radio unique client counts, 6 GHz support, a compact 4,024-prefix built-in OUI fallback (filtered from `hwdata 0.412`), and a conservative zero-packet device vendor/type classifier (`inferred_kind`, `kind_source`, `kind_confidence`, `vendor_source`) covering `apcontroller`, `LLDP`, opt-in fingerprint banners/titles, DHCP hostnames, and single-category OUI vendors.

### Interactive LuCI Topology Map & UX Fixes
- Split LuCI UI into modular `network-topology.graph` and `network-topology.details` views with a 3-column interactive SVG map (plus mobile `< 750 px` branch cards) displaying every AP, WAN uplink, WireGuard interface, LAN segment, and LLDP neighbor without clipping.
- Added mouse and keyboard (`Enter`/`Space`/`Esc`) node selection with highlighted links, detail inspector panel, synchronized device filtering, segment/AP/type/flat grouping, preserved search/focus/scroll/modal state across polls, batch `ack` confirmation, and full Russian translation (200/200 strings).
- Hardened LuCI SDK DOM boundaries (`ui.showModal`, `ui.addNotification`, `settings.js` `safeField` + `TextValue` exclude list) for zero `innerHTML` writes, and fixed real-LuCI `Poll.add` pre-mount teardown so the map and polling initialize reliably.
- Verified across all 3 official OpenWrt 25.12.6 SDK targets (`x86_64`, `aarch64_cortex-a53`, `mipsel_24kc`), two-VM QEMU functional + `r1 -> r2` upgrade + 501-device KVM benchmark + real QEMU LuCI/XSS/Chromium labs.

## [0.1.0] - 2026-12-19

The first version discovers devices and shows them in LuCI, with optional active scans and host identification.

### Stage 1 — Core Daemon, OpenWrt Packaging, and QEMU Verification
- Added single-threaded static-musl Rust daemon (`network-topologyd`) with zero external command execution and zero dynamic `libubus`/`libubox` linkage.
- Implemented passive discovery via `NETLINK_ROUTE` (links, bridges, VLANs, bonds, addresses, ARP/NDP neighbors, bridge FDB), `netifd` (`network.interface`), firewall zones, DHCP leases (`dnsmasq`, `odhcpd`, Kea memfile CSV, UCI static hosts), and `ha-cluster` role/VIP/peer state.
- Implemented gentle, rate-limited active IPv4 ARP prober (`AF_PACKET`, hard cap 50 pps, randomized target order, strict WAN/VIP/HA-backup exclusion, loadavg deferral) and optional IPv6 `ff02::1` echo.
- Published `network-topology` `ubus` object (`status`, `get`, `refresh`, `set_alias`, `ack`) with cached `since` change detection and atomic UCI alias/acknowledgement persistence.
- Packaged `network-topology` (`GPL-2.0-only`) with `ujail` (`ronly`, `requirejail`), non-root `ntopo:ntopo`, `CAP_NET_RAW`-only capabilities, `NoNewPrivs=1`, and rootless two-VM QEMU/KVM functional and 1-hour resource benchmarks.

### Stage 2 — Optional Sources, Opt-In Fingerprinting, LuCI UI, Security Audit, and Multi-Arch Builds
- Added auto-detected, individually toggleable optional daemon sources:
  - `hostapd.*` local Wi-Fi AP/client discovery with `ubus` subscriptions;
  - `apcontroller` remote AP/client polling (<= 1/2 min, credentials/keyfiles ignored);
  - `mwan3` uplink enrichment (<= 1/min);
  - `WireGuard` public-only peer visibility (`NETLINK_GENERIC` with volatile buffer zeroization + secret-stripped UCI fallback, never exposing keys or external endpoints);
  - Passive IEEE 802.1AB LLDP (`AF_PACKET` `0x88cc`) listener and optional `lldpd` `ubus` parser;
  - Streaming on-demand OUI vendor lookup (`/usr/share/arp-scan/ieee-oui.txt`) tagging locally administered MACs as random.
- Added opt-in non-blocking host fingerprinting (`fingerprint '0'` default: local `127.0.0.1:53` PTR, SSH banner, HTTP `<title>`/`Server`, TLS certificate Subject CN; alive LAN hosts only, 24 h cache, max 2 concurrent, 1 s timeout, 4 KiB read cap).
- Added `luci-app-network-topology` (`Apache-2.0`, `arch: noarch`) and `luci-i18n-network-topology-ru` with client-side SVG topology map, per-segment device list, search/filter, edit/ack actions, Settings form, light/dark LuCI theme support, and responsive `>= 360 px` mobile layout.
- Completed security audit (`docs/SECURITY.md`), fixing 7 findings (F-01..F-07), including `LuCI.dom.append()` bare-string `innerHTML` XSS hardening verified in headless Chromium against `<img src=x onerror=alert(1)>` in both DHCP leases and HTTP `<title>`.
- Added portable `libc::time_t`/`c_long` timer handling for 32-bit musl and built verified `.apk` packages across three official OpenWrt 25.12.6 SDK architectures (`x86_64`, `aarch64_cortex-a53`, `mipsel_24kc`), verifying `--self-test` natively on `x86_64` and via `qemu-user-static` on `aarch64` and `mipsel`.
