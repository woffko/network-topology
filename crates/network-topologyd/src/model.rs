// SPDX-License-Identifier: GPL-2.0-only
//! Topology data model, multi-source MAC merging, findings engine,
//! monotonic versioning, and throttled `/tmp/network-topology/state.json` warm-start cache.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::fingerprint::{FingerprintEngine, HostFingerprint, CACHE_TTL_SEC};
use crate::ha::{HaRole, HaState};
use crate::ha_sync::{HaDeviceRecord, HaNodeSnapshot, HaUplinkSnapshot};
use crate::leases::LeaseTable;
use crate::lldp::LldpNeighbor;
use crate::netifd::{is_interface_wan, NetifdInterface, ZoneAssignment};
use crate::netlink::{LinkKind, NeighState, NetlinkState};
use crate::probe::{evaluate_ipv4_segment, ProbeContext, SegmentEligibility};
use crate::sources::{AccessPointInfo, Mwan3InterfaceStatus, OuiCache, WifiClientInfo};
use crate::types::{IpCidr, MacAddr};
use crate::uci::{
    atomic_write_bytes, link_target_base, read_bounded_file, DaemonConfig, DeviceGroup,
};
use crate::wireguard::WireguardInterfaceView;

/// Current API schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum devices kept in memory (protects RSS budget on hostile LANs).
pub const MAX_DEVICES: usize = 4096;

/// Maximum addresses stored per device.
const MAX_ADDRS_PER_DEVICE: usize = 32;

/// Minimum interval between `/tmp/network-topology/state.json` snapshot writes (seconds).
pub const SNAPSHOT_MIN_INTERVAL_SEC: u64 = 60;

/// Leave room for both versions during atomic replacement in tmpfs (< 1 MiB peak).
const MAX_SNAPSHOT_BYTES: usize = 480 * 1024;

/// Current active scan state reported in `status` and `get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Idle,
    Probing,
    DeferredLoad,
    StandbyBackup,
    Disabled,
}

impl ScanState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Probing => "probing",
            Self::DeferredLoad => "deferred_load",
            Self::StandbyBackup => "standby_backup",
            Self::Disabled => "disabled",
        }
    }
}

/// Uplink view (WAN interface, optionally enriched with `mwan3` status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UplinkView {
    pub interface: String,
    pub device: Option<String>,
    pub proto: String,
    pub zone: String,
    pub up: bool,
    pub metric: Option<u32>,
    pub gateway_v4: Option<String>,
    pub gateway_v6: Option<String>,
    #[serde(default)]
    pub mwan3_status: Option<String>,
    #[serde(default)]
    pub mwan3_tracking: Option<String>,
    #[serde(default)]
    pub mwan3_score: Option<i32>,
    #[serde(default)]
    pub mwan3_uptime: Option<u64>,
    #[serde(default)]
    pub mwan3_online_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_vrrp_instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_up: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_mwan3_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_metric: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_gateway_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_gateway_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gateway_http_ok: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gateway_https_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_http_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_https_cn: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

/// One Ethernet port / L3 interface owned by a router node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePortView {
    pub interface: String,
    pub device: String,
    pub mac: MacAddr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(default)]
    pub is_wan: bool,
}

/// Router or HA peer infrastructure node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeView {
    pub id: String,
    pub hostname: String,
    pub role: HaRole,
    pub is_local: bool,
    pub online: bool,
    pub addresses: Vec<String>,
    pub vips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_last_sync: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vrrp_instances: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<NodePortView>,
}

/// Logical L2/L3 network segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentView {
    pub id: String,
    pub interface: String,
    pub device: String,
    pub zone: Option<String>,
    pub is_wan: bool,
    pub link_kind: String,
    pub vlan_id: Option<u16>,
    pub parent_device: Option<String>,
    pub bridge_ports: Vec<String>,
    pub bond_slaves: Vec<String>,
    pub oper_up: bool,
    pub family: String,
    pub cidr: String,
    pub router_ip: String,
    pub probe_eligible: bool,
    pub probe_skip_reason: Option<String>,
}

/// Single IP address entry attached to a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAddressView {
    pub ip: String,
    pub family: String,
    pub segment_id: Option<String>,
    pub device: Option<String>,
    pub neigh_state: NeighState,
    pub last_seen: u64,
    pub static_lease: bool,
    pub arp_seen: bool,
    pub ping_ok: Option<bool>,
}

/// Wi-Fi association metadata attached to a device (`hostapd` or `apcontroller`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceWifiView {
    pub ap: String,
    pub ap_id: String,
    pub ssid: String,
    pub band: String,
    pub signal_dbm: Option<i32>,
    pub source: String,
}

/// LLDP neighbor metadata linked to a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLldpView {
    pub local_interface: String,
    pub sys_name: String,
    pub port_id: String,
    pub port_desc: String,
}

/// Unique L2 endpoint merged by canonical MAC address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    pub mac: MacAddr,
    pub locally_administered: bool,
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_source: Option<String>,

    pub alias: String,
    pub hostname: String,
    pub kind: String,
    pub known: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_ports: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub switch_only_linked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub bridge_port: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub sources: Vec<String>,
    pub addresses: Vec<DeviceAddressView>,
    #[serde(default)]
    pub wifi: Option<DeviceWifiView>,
    #[serde(default)]
    pub lldp: Option<DeviceLldpView>,
    #[serde(default)]
    pub fingerprint: Option<HostFingerprint>,
}

/// Actionable discrepancy or notable host condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingView {
    pub kind: String,
    pub severity: String,
    pub mac: Option<MacAddr>,
    pub expected_mac: Option<MacAddr>,
    pub ip: Option<String>,
    pub expected_ip: Option<String>,
    pub hostname: Option<String>,
    pub segment_id: Option<String>,
    pub locally_administered: bool,
    pub detail: String,
}

/// Summary status embedded in `get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStatus {
    pub enabled: bool,
    pub ha_role: HaRole,
    pub scan_state: ScanState,
    pub last_scan_start: Option<u64>,
    pub last_scan_end: Option<u64>,
}

/// Core comparable topology payload (excluding `generated_at` so unchanged rebuilds keep `version`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyContent {
    pub uplinks: Vec<UplinkView>,
    pub nodes: Vec<NodeView>,
    pub segments: Vec<SegmentView>,
    pub devices: Vec<DeviceView>,
    pub findings: Vec<FindingView>,
    #[serde(default)]
    pub access_points: Vec<AccessPointInfo>,
    #[serde(default)]
    pub wireguard: Vec<WireguardInterfaceView>,
    #[serde(default)]
    pub lldp_neighbors: Vec<LldpNeighbor>,
    #[serde(default)]
    pub groups: Vec<DeviceGroup>,
}

/// Recorded active ARP observation for an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpObservation {
    pub mac: MacAddr,
    pub ifindex: u32,
    pub last_seen_epoch: u64,
}

/// Recorded `ICMPv4` reachability check for an ARP-confirmed IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingObservation {
    pub ok: bool,
    pub updated_epoch: u64,
}

/// Persisted warm-start timestamps per MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTimestamps {
    pub first_seen: u64,
    pub last_seen: u64,
}

/// Serialized `/tmp/network-topology/state.json` warm-start payload.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmStartFile {
    pub schema_version: u32,
    pub version: u64,
    pub saved_at: u64,
    pub history: BTreeMap<MacAddr, DeviceTimestamps>,
    pub content: TopologyContent,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    schema_version: u32,
    version: u64,
    saved_at: u64,
    history: &'a BTreeMap<MacAddr, DeviceTimestamps>,
    content: &'a TopologyContent,
}

/// A single cursor spans all arrays in wire order. Measure each row before
/// retaining it so a large model does not need a second complete JSON tree.
struct Page {
    skip: usize,
    count: usize,
    bytes: usize,
    limit: usize,
    full: bool,
}

impl Page {
    fn append<T: Serialize>(
        &mut self,
        map: &mut Map<String, Value>,
        key: &str,
        items: &[T],
    ) -> Option<()> {
        let start = items.len().min(self.skip);
        self.skip -= start;
        let mut rows = Vec::new();
        for row in &items[start..] {
            if self.full {
                break;
            }
            let value = serde_json::to_value(row).ok()?;
            let mut blob = crate::ubus::BlobBuilder::new();
            blob.put_json_value("", &value, 1);
            let bytes = blob.into_bytes().len();
            if self.bytes + bytes > self.limit {
                if self.count == 0 && bytes < crate::ubus::UBUS_MAX_MSGLEN - 4096 {
                    // A single large interface (e.g. WireGuard) can occupy its own page.
                    self.full = true;
                } else {
                    self.full = true;
                    break;
                }
            }
            self.bytes += bytes;
            rows.push(value);
            self.count += 1;
        }
        map.insert(key.into(), Value::Array(rows));
        Some(())
    }
}

/// Inputs required to rebuild the topology snapshot.
pub struct BuildInputs<'a> {
    pub local_hostname: &'a str,
    pub cfg: &'a DaemonConfig,
    pub netlink: &'a NetlinkState,
    pub netifd: &'a [NetifdInterface],
    pub zone_map: &'a BTreeMap<String, ZoneAssignment>,
    pub has_firewall_zones: bool,
    pub leases: &'a LeaseTable,
    pub ha: &'a HaState,
    pub arp_seen: &'a BTreeMap<IpAddr, ArpObservation>,
    pub ping_results: &'a BTreeMap<IpAddr, PingObservation>,
    pub mwan3: &'a BTreeMap<String, Mwan3InterfaceStatus>,
    pub access_points: &'a [AccessPointInfo],
    pub wifi_clients: &'a BTreeMap<MacAddr, WifiClientInfo>,
    pub wireguard: &'a [WireguardInterfaceView],
    pub lldp_neighbors: &'a [LldpNeighbor],
    pub oui: Option<&'a OuiCache>,
    pub fingerprints: Option<&'a FingerprintEngine>,
    pub ha_peer_inventory: Option<&'a BTreeMap<MacAddr, HaDeviceRecord>>,
    pub ha_peer_candidates: &'a [(&'a HaNodeSnapshot, &'a [HaUplinkSnapshot])],
    pub now_epoch: u64,
}

/// Versioned topology cache with warm-start persistence throttling.
pub struct ModelCache {
    version: u64,
    generated_at: u64,
    history: BTreeMap<MacAddr, DeviceTimestamps>,
    content: TopologyContent,
    last_flushed_version: u64,
    last_flush_mono_sec: u64,
}

impl Default for ModelCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelCache {
    #[must_use]
    pub fn new() -> Self {
        Self {
            version: 1,
            generated_at: 0,
            history: BTreeMap::new(),
            content: TopologyContent::default(),
            last_flushed_version: 0,
            last_flush_mono_sec: 0,
        }
    }

    /// Load warm-start state from `/tmp/network-topology/state.json` if valid.
    pub fn load_warm_start(&mut self, path: &Path) -> bool {
        let Ok(text) = read_bounded_file(path) else {
            return false;
        };
        let Ok(parsed) = serde_json::from_str::<WarmStartFile>(&text) else {
            return false;
        };
        if parsed.schema_version != SCHEMA_VERSION {
            return false;
        }
        self.version = parsed.version.max(1);
        self.generated_at = parsed.saved_at;
        self.history = parsed.history;
        self.content = parsed.content;
        self.last_flushed_version = self.version;
        true
    }

    /// Merge `first_seen` / `last_seen` timestamps from an HA peer inventory baseline.
    pub fn merge_ha_history(&mut self, peers: &BTreeMap<MacAddr, HaDeviceRecord>) {
        for (&mac, rec) in peers {
            if !mac.is_usable_unicast() {
                continue;
            }
            let entry = self.history.entry(mac).or_insert(DeviceTimestamps {
                first_seen: rec.first_seen,
                last_seen: rec.last_seen,
            });
            if rec.first_seen > 0 && (entry.first_seen == 0 || rec.first_seen < entry.first_seen) {
                entry.first_seen = rec.first_seen;
            }
            if rec.last_seen > entry.last_seen {
                entry.last_seen = rec.last_seen;
            }
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn content(&self) -> &TopologyContent {
        &self.content
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.version > self.last_flushed_version
    }

    /// Rebuild topology model from all current sources. Increments `version` if content changed.
    /// Returns `true` if `version` changed.
    pub fn rebuild(&mut self, inputs: &BuildInputs<'_>) -> bool {
        let mut prev_addr_seen: BTreeMap<(MacAddr, IpAddr), u64> = BTreeMap::new();
        for dev in &self.content.devices {
            for addr in &dev.addresses {
                if let Ok(ip) = addr.ip.parse::<IpAddr>() {
                    prev_addr_seen.insert((dev.mac, ip), addr.last_seen);
                }
            }
        }
        let new_content = build_topology_content(inputs, &prev_addr_seen, &mut self.history);
        if new_content == self.content {
            false
        } else {
            self.generated_at = inputs.now_epoch;
            self.content = new_content;
            self.version = self.version.saturating_add(1);
            true
        }
    }

    /// Inject pre-built devices (used in benchmarks / self-tests to test 500-device RSS and `get`).
    pub fn replace_content_for_test(&mut self, content: TopologyContent, now_epoch: u64) {
        self.content = content;
        self.generated_at = now_epoch;
        self.version = self.version.saturating_add(1);
    }

    /// Build the `ubus` response map for `get { since }`.
    /// When `since == Some(self.version)` and `self.version > 0`, returns the tiny `unchanged` payload.
    #[must_use]
    pub fn render_get_response(
        &self,
        since: Option<u64>,
        status: &SnapshotStatus,
    ) -> Map<String, Value> {
        self.get_page(since, status, None).unwrap_or_default()
    }

    #[must_use]
    pub fn get_page(
        &self,
        since: Option<u64>,
        status: &SnapshotStatus,
        cursor: Option<usize>,
    ) -> Option<Map<String, Value>> {
        let mut map = Map::new();
        if let Some(s) = since {
            if s > 0 && s == self.version {
                map.insert("unchanged".to_owned(), Value::Bool(true));
                map.insert("version".to_owned(), Value::from(self.version));
                return Some(map);
            }
        }

        map.insert("unchanged".to_owned(), Value::Bool(false));
        map.insert("schema_version".to_owned(), Value::from(SCHEMA_VERSION));
        map.insert("version".to_owned(), Value::from(self.version));
        map.insert("generated_at".to_owned(), Value::from(self.generated_at));
        map.insert(
            "status".to_owned(),
            serde_json::to_value(status).unwrap_or(Value::Null),
        );
        let offset = cursor.unwrap_or_default();
        let mut page = Page {
            skip: offset,
            count: 0,
            bytes: 0,
            limit: if cursor.is_some() {
                192 * 1024
            } else {
                crate::ubus::UBUS_MAX_MSGLEN - 4096
            },
            full: false,
        };
        let c = &self.content;
        page.append(&mut map, "uplinks", &c.uplinks)?;
        page.append(&mut map, "nodes", &c.nodes)?;
        page.append(&mut map, "segments", &c.segments)?;
        page.append(&mut map, "access_points", &c.access_points)?;
        page.append(&mut map, "wireguard", &c.wireguard)?;
        page.append(&mut map, "lldp_neighbors", &c.lldp_neighbors)?;
        page.append(&mut map, "groups", &c.groups)?;
        page.append(&mut map, "devices", &c.devices)?;
        page.append(&mut map, "findings", &c.findings)?;
        if page.skip > 0 || (page.full && (cursor.is_none() || page.count == 0)) {
            return None;
        }
        if cursor.is_some() {
            map.insert(
                "next_cursor".into(),
                if page.full {
                    Value::from(offset + page.count)
                } else {
                    Value::Null
                },
            );
        }
        Some(map)
    }

    /// Flush warm-start snapshot to `path` (e.g. `/tmp/network-topology/state.json`)
    /// ONLY if dirty AND at least `SNAPSHOT_MIN_INTERVAL_SEC` elapsed (or `force` on clean shutdown).
    pub fn maybe_flush_snapshot(
        &mut self,
        path: &Path,
        now_mono_sec: u64,
        now_epoch: u64,
        force: bool,
    ) -> io::Result<bool> {
        if !self.is_dirty() {
            return Ok(false);
        }
        if !force
            && self.last_flush_mono_sec > 0
            && now_mono_sec.saturating_sub(self.last_flush_mono_sec) < SNAPSHOT_MIN_INTERVAL_SEC
        {
            return Ok(false);
        }

        // Keep history even when the optional warm UI snapshot does not fit.
        // Leave space for the previous file during atomic replacement.
        let empty = TopologyContent::default();
        let mut payload = Snapshot {
            schema_version: SCHEMA_VERSION,
            version: self.version,
            saved_at: now_epoch,
            history: &self.history,
            content: &self.content,
        };
        let mut bytes = vec![0; MAX_SNAPSHOT_BYTES];
        let mut writer = io::Cursor::new(bytes.as_mut_slice());
        if serde_json::to_writer(&mut writer, &payload).is_err() {
            writer.set_position(0);
            payload.content = &empty;
            serde_json::to_writer(&mut writer, &payload).map_err(io::Error::other)?;
        }
        let len = usize::try_from(writer.position()).map_err(io::Error::other)?;
        bytes.truncate(len);
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "snapshot path has no parent")
        })?;
        std::fs::create_dir_all(parent)?;
        atomic_write_bytes(parent, path, &bytes, 0o640)?;
        self.last_flushed_version = self.version;
        self.last_flush_mono_sec = now_mono_sec;
        Ok(true)
    }

    /// Remaining seconds until the next snapshot flush is allowed (`0` if ready now).
    #[must_use]
    pub const fn next_flush_delay_sec(&self, now_mono_sec: u64) -> u64 {
        if !self.is_dirty() {
            return 0;
        }
        if self.last_flush_mono_sec == 0 {
            return SNAPSHOT_MIN_INTERVAL_SEC;
        }
        let elapsed = now_mono_sec.saturating_sub(self.last_flush_mono_sec);
        SNAPSHOT_MIN_INTERVAL_SEC.saturating_sub(elapsed)
    }
}

struct SegmentLookup {
    id: String,
    device: String,
    cidr: IpCidr,
}

#[derive(Default)]
struct DeviceAccum {
    hostname: String,
    hostname_prio: u8,
    sources: BTreeSet<String>,
    addresses: BTreeMap<IpAddr, DeviceAddressAccum>,
}

struct DeviceAddressAccum {
    ip: IpAddr,
    device: Option<String>,
    neigh_state: NeighState,
    last_seen: u64,
    static_lease: bool,
    arp_seen: bool,
    ping_ok: Option<bool>,
}

fn build_topology_content(
    inputs: &BuildInputs<'_>,
    prev_addr_seen: &BTreeMap<(MacAddr, IpAddr), u64>,
    history: &mut BTreeMap<MacAddr, DeviceTimestamps>,
) -> TopologyContent {
    let local_ips = inputs.netlink.local_non_loopback_ips();
    let (nodes, peer_uplinks) = build_nodes(inputs, &local_ips);
    let uplinks = build_uplinks(inputs, peer_uplinks);
    let (segments, seg_lookups) = build_segments(inputs);

    let mut accums: BTreeMap<MacAddr, DeviceAccum> = BTreeMap::new();
    let mut active_ip_to_mac: BTreeMap<IpAddr, MacAddr> = BTreeMap::new();
    let mut ip_to_lease_host: BTreeMap<IpAddr, String> = BTreeMap::new();
    let static_ip_set = build_static_ip_set(inputs);

    fold_netlink_neighbors(
        inputs,
        &local_ips,
        &static_ip_set,
        prev_addr_seen,
        &mut accums,
        &mut active_ip_to_mac,
    );
    fold_arp_observations(
        inputs,
        &local_ips,
        &static_ip_set,
        &mut accums,
        &mut active_ip_to_mac,
    );
    fold_leases(
        inputs,
        &local_ips,
        &static_ip_set,
        &active_ip_to_mac,
        prev_addr_seen,
        &mut accums,
        &mut ip_to_lease_host,
    );
    fold_wifi_clients(
        inputs,
        &local_ips,
        &static_ip_set,
        prev_addr_seen,
        &mut accums,
    );
    fold_ha_peer_inventory(
        inputs,
        &local_ips,
        &static_ip_set,
        &segments,
        &seg_lookups,
        &mut accums,
    );
    attach_pings_and_fallback_hostnames(inputs, &ip_to_lease_host, &mut accums);

    let devices = finalize_devices(inputs, accums, &seg_lookups, history);
    let findings = build_findings(inputs, &devices, &active_ip_to_mac, &seg_lookups);

    let mut groups: Vec<DeviceGroup> = inputs.cfg.groups.values().cloned().collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    TopologyContent {
        uplinks,
        nodes,
        segments,
        devices,
        findings,
        access_points: inputs.access_points.to_vec(),
        wireguard: inputs.wireguard.to_vec(),
        lldp_neighbors: inputs.lldp_neighbors.to_vec(),
        groups,
    }
}

fn build_static_ip_set(inputs: &BuildInputs<'_>) -> BTreeSet<(MacAddr, IpAddr)> {
    let mut static_ip_set = BTreeSet::new();
    for sh in &inputs.leases.static_hosts {
        if let Some(ip) = sh.ip {
            for &mac in &sh.macs {
                static_ip_set.insert((mac, ip));
            }
        }
    }
    static_ip_set
}

fn fold_netlink_neighbors(
    inputs: &BuildInputs<'_>,
    local_ips: &[IpAddr],
    static_ip_set: &BTreeSet<(MacAddr, IpAddr)>,
    prev_addr_seen: &BTreeMap<(MacAddr, IpAddr), u64>,
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
    active_ip_to_mac: &mut BTreeMap<IpAddr, MacAddr>,
) {
    for neigh in inputs.netlink.neighbors.values() {
        if !neigh.state.is_active() || inputs.ha.is_infrastructure_ip(neigh.ip, local_ips) {
            continue;
        }
        let Some(mac) = neigh.mac.filter(|m| m.is_usable_unicast()) else {
            continue;
        };
        active_ip_to_mac.insert(neigh.ip, mac);
        let dev_name = inputs.netlink.link_name(neigh.ifindex).map(str::to_owned);
        let entry = accums.entry(mac).or_default();
        entry.sources.insert("netlink".to_owned());
        let seen = prev_addr_seen
            .get(&(mac, neigh.ip))
            .copied()
            .unwrap_or(inputs.now_epoch);
        let addr = entry
            .addresses
            .entry(neigh.ip)
            .or_insert_with(|| DeviceAddressAccum {
                ip: neigh.ip,
                device: dev_name.clone(),
                neigh_state: neigh.state,
                last_seen: seen,
                static_lease: static_ip_set.contains(&(mac, neigh.ip)),
                arp_seen: false,
                ping_ok: None,
            });
        addr.neigh_state = neigh.state;
        if addr.device.is_none() {
            addr.device = dev_name;
        }
    }
}

fn fold_arp_observations(
    inputs: &BuildInputs<'_>,
    local_ips: &[IpAddr],
    static_ip_set: &BTreeSet<(MacAddr, IpAddr)>,
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
    active_ip_to_mac: &mut BTreeMap<IpAddr, MacAddr>,
) {
    for (&ip, obs) in inputs.arp_seen {
        if inputs.ha.is_infrastructure_ip(ip, local_ips) || !obs.mac.is_usable_unicast() {
            continue;
        }
        if active_ip_to_mac.get(&ip).is_some_and(|mac| *mac != obs.mac) {
            continue;
        }
        active_ip_to_mac.insert(ip, obs.mac);
        let dev_name = inputs.netlink.link_name(obs.ifindex).map(str::to_owned);
        let entry = accums.entry(obs.mac).or_default();
        entry.sources.insert("arp".to_owned());
        let addr = entry
            .addresses
            .entry(ip)
            .or_insert_with(|| DeviceAddressAccum {
                ip,
                device: dev_name.clone(),
                neigh_state: NeighState::Reachable,
                last_seen: obs.last_seen_epoch,
                static_lease: static_ip_set.contains(&(obs.mac, ip)),
                arp_seen: true,
                ping_ok: None,
            });
        addr.arp_seen = true;
        addr.last_seen = addr.last_seen.max(obs.last_seen_epoch);
        if addr.device.is_none() {
            addr.device = dev_name;
        }
    }
}

fn fold_leases(
    inputs: &BuildInputs<'_>,
    local_ips: &[IpAddr],
    static_ip_set: &BTreeSet<(MacAddr, IpAddr)>,
    active_ip_to_mac: &BTreeMap<IpAddr, MacAddr>,
    prev_addr_seen: &BTreeMap<(MacAddr, IpAddr), u64>,
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
    ip_to_lease_host: &mut BTreeMap<IpAddr, String>,
) {
    for lease in inputs.leases.all_dynamic() {
        if inputs.ha.is_infrastructure_ip(lease.ip, local_ips) {
            continue;
        }
        if !lease.hostname.is_empty() {
            ip_to_lease_host
                .entry(lease.ip)
                .or_insert_with(|| lease.hostname.clone());
        }
        let mac_opt = lease
            .mac
            .filter(|m| m.is_usable_unicast())
            .or_else(|| active_ip_to_mac.get(&lease.ip).copied());
        let Some(mac) = mac_opt else {
            continue;
        };
        let entry = accums.entry(mac).or_default();
        entry.sources.insert(lease.source.as_str().to_owned());
        set_hostname_with_prio(entry, &lease.hostname, 2);
        let seen = prev_addr_seen
            .get(&(mac, lease.ip))
            .copied()
            .unwrap_or(inputs.now_epoch);
        entry
            .addresses
            .entry(lease.ip)
            .or_insert_with(|| DeviceAddressAccum {
                ip: lease.ip,
                device: None,
                neigh_state: NeighState::None,
                last_seen: seen,
                static_lease: static_ip_set.contains(&(mac, lease.ip)),
                arp_seen: false,
                ping_ok: None,
            });
    }

    for sh in &inputs.leases.static_hosts {
        for &mac in &sh.macs {
            if let Some(entry) = accums.get_mut(&mac) {
                entry.sources.insert(sh.source.source_tag().to_owned());
                set_hostname_with_prio(entry, &sh.name, 3);
                if let Some(ip) = sh.ip {
                    if let Some(addr) = entry.addresses.get_mut(&ip) {
                        addr.static_lease = true;
                    }
                }
            }
        }
    }
}

fn fold_wifi_clients(
    inputs: &BuildInputs<'_>,
    local_ips: &[IpAddr],
    static_ip_set: &BTreeSet<(MacAddr, IpAddr)>,
    prev_addr_seen: &BTreeMap<(MacAddr, IpAddr), u64>,
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
) {
    for (&mac, client) in inputs.wifi_clients {
        if !mac.is_usable_unicast() {
            continue;
        }
        let entry = accums.entry(mac).or_default();
        entry.sources.insert(client.source.clone());
        set_hostname_with_prio(entry, &client.hostname, 1);
        if let Some(ip) = client.ip {
            if !inputs.ha.is_infrastructure_ip(ip, local_ips) {
                let seen = prev_addr_seen
                    .get(&(mac, ip))
                    .copied()
                    .unwrap_or(inputs.now_epoch);
                entry
                    .addresses
                    .entry(ip)
                    .or_insert_with(|| DeviceAddressAccum {
                        ip,
                        device: None,
                        neigh_state: NeighState::None,
                        last_seen: seen,
                        static_lease: static_ip_set.contains(&(mac, ip)),
                        arp_seen: false,
                        ping_ok: None,
                    });
            }
        }
    }
}

fn fold_ha_peer_inventory(
    inputs: &BuildInputs<'_>,
    local_ips: &[IpAddr],
    static_ip_set: &BTreeSet<(MacAddr, IpAddr)>,
    segments: &[SegmentView],
    seg_lookups: &[SegmentLookup],
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
) {
    let Some(peers) = inputs.ha_peer_inventory else {
        return;
    };
    let local_macs: BTreeSet<MacAddr> = inputs
        .netlink
        .links
        .values()
        .filter_map(|l| l.mac)
        .collect();
    let wan_segments: BTreeSet<&str> = segments
        .iter()
        .filter(|s| s.is_wan)
        .map(|s| s.id.as_str())
        .collect();

    for (&mac, rec) in peers {
        if !mac.is_usable_unicast() || local_macs.contains(&mac) {
            continue;
        }
        let had_local = accums.contains_key(&mac);
        let mut added_peer_data = false;

        let mut peer_addrs: Vec<(IpAddr, Option<String>, u64)> = Vec::new();
        for a in &rec.addresses {
            let Ok(ip) = a.ip.parse::<IpAddr>() else {
                continue;
            };
            if inputs.ha.is_infrastructure_ip(ip, local_ips) {
                continue;
            }
            let matched_seg = match_segment_id(ip, a.device.as_deref(), seg_lookups)
                .or_else(|| match_segment_id(ip, None, seg_lookups));
            if let Some(ref sid) = matched_seg {
                if wan_segments.contains(sid.as_str()) {
                    continue;
                }
            }
            // Only import addresses that map onto a known local non-WAN LAN segment (or when device already exists locally).
            if matched_seg.is_none() && !had_local {
                continue;
            }
            peer_addrs.push((ip, a.device.clone(), a.last_seen));
        }

        if !had_local && peer_addrs.is_empty() && !inputs.cfg.devices.contains_key(&mac) {
            continue;
        }

        let entry = accums.entry(mac).or_default();
        if entry.hostname.is_empty() && !rec.hostname.is_empty() {
            set_hostname_with_prio(entry, &rec.hostname, 0);
            added_peer_data = true;
        }
        for (ip, dev_name, seen) in peer_addrs {
            entry.addresses.entry(ip).or_insert_with(|| {
                added_peer_data = true;
                DeviceAddressAccum {
                    ip,
                    device: dev_name,
                    neigh_state: NeighState::None,
                    last_seen: seen,
                    static_lease: static_ip_set.contains(&(mac, ip)),
                    arp_seen: false,
                    ping_ok: None,
                }
            });
        }
        if !had_local || added_peer_data {
            entry.sources.insert("ha_sync".to_owned());
        }
    }
}

fn attach_pings_and_fallback_hostnames(
    inputs: &BuildInputs<'_>,
    ip_to_lease_host: &BTreeMap<IpAddr, String>,
    accums: &mut BTreeMap<MacAddr, DeviceAccum>,
) {
    for entry in accums.values_mut() {
        let mut fallback_host: Option<String> = None;
        for (&ip, addr) in &mut entry.addresses {
            if let Some(ping) = inputs.ping_results.get(&ip) {
                addr.ping_ok = Some(ping.ok);
            }
            if entry.hostname.is_empty() && fallback_host.is_none() {
                if let Some(lh) = ip_to_lease_host.get(&ip) {
                    fallback_host = Some(lh.clone());
                }
            }
        }
        if let Some(lh) = fallback_host {
            set_hostname_with_prio(entry, &lh, 1);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn finalize_devices(
    inputs: &BuildInputs<'_>,
    accums: BTreeMap<MacAddr, DeviceAccum>,
    seg_lookups: &[SegmentLookup],
    history: &mut BTreeMap<MacAddr, DeviceTimestamps>,
) -> Vec<DeviceView> {
    let mut devices = Vec::with_capacity(accums.len().min(MAX_DEVICES));
    for (mac, accum) in accums {
        let peer_rec = inputs.ha_peer_inventory.and_then(|map| map.get(&mac));
        let ts = history.entry(mac).or_insert(DeviceTimestamps {
            first_seen: peer_rec
                .map(|r| r.first_seen)
                .filter(|&t| t > 0)
                .unwrap_or(inputs.now_epoch),
            last_seen: peer_rec
                .map(|r| r.last_seen)
                .filter(|&t| t > 0)
                .unwrap_or(inputs.now_epoch),
        });
        if let Some(rec) = peer_rec {
            if rec.first_seen > 0 && (ts.first_seen == 0 || rec.first_seen < ts.first_seen) {
                ts.first_seen = rec.first_seen;
            }
            if rec.last_seen > ts.last_seen {
                ts.last_seen = rec.last_seen;
            }
        }
        let latest = accum
            .addresses
            .values()
            .map(|a| a.last_seen)
            .max()
            .unwrap_or(ts.last_seen);
        ts.last_seen = ts.last_seen.max(latest);
        if ts.first_seen == 0 {
            ts.first_seen = ts.last_seen;
        }

        let uci_dev = inputs.cfg.devices.get(&mac);
        let alias = uci_dev.map(|d| d.name.clone()).unwrap_or_default();
        let kind = uci_dev.map(|d| d.kind.clone()).unwrap_or_default();
        let known = uci_dev.is_some_and(|d| d.known);
        let own_link = format!("dev:{mac}");
        let links: Vec<String> = uci_dev
            .map(|d| {
                d.links
                    .iter()
                    .filter(|l| link_target_base(l) != own_link)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let switch_ports = uci_dev.and_then(|d| (d.switch_ports > 0).then_some(d.switch_ports));
        let switch_only_linked = uci_dev.is_some_and(|d| d.switch_only_linked);
        let group_id = inputs
            .cfg
            .groups
            .values()
            .find(|g| g.members.contains(&mac))
            .map(|g| g.id.clone());

        let mut addresses: Vec<DeviceAddressView> = accum
            .addresses
            .into_values()
            .take(MAX_ADDRS_PER_DEVICE)
            .map(|a| DeviceAddressView {
                ip: a.ip.to_string(),
                family: if a.ip.is_ipv4() { "ipv4" } else { "ipv6" }.to_owned(),
                segment_id: match_segment_id(a.ip, a.device.as_deref(), seg_lookups),
                device: a.device,
                neigh_state: a.neigh_state,
                last_seen: a.last_seen,
                static_lease: a.static_lease,
                arp_seen: a.arp_seen,
                ping_ok: a.ping_ok,
            })
            .collect();
        addresses.sort_by(|a, b| a.ip.cmp(&b.ip));

        let vendor = if inputs.cfg.source_oui {
            inputs
                .oui
                .and_then(|o| o.lookup_cached(mac))
                .map(str::to_owned)
        } else {
            None
        };
        let wifi = inputs.wifi_clients.get(&mac).map(|c| DeviceWifiView {
            ap: c.ap_name.clone(),
            ap_id: c.ap_id.clone(),
            ssid: c.ssid.clone(),
            band: c.band.clone(),
            signal_dbm: c.signal_dbm,
            source: c.source.clone(),
        });
        let lldp = inputs
            .lldp_neighbors
            .iter()
            .find(|n| {
                n.chassis_mac == Some(mac)
                    || n.mgmt_ip
                        .as_deref()
                        .is_some_and(|mip| addresses.iter().any(|a| a.ip == mip))
            })
            .map(|n| DeviceLldpView {
                local_interface: n.local_interface.clone(),
                sys_name: n.sys_name.clone(),
                port_id: n.port_id.clone(),
                port_desc: n.port_desc.clone(),
            });
        let fingerprint = inputs
            .fingerprints
            .and_then(|eng| merge_device_fingerprints(eng, &addresses, mac, inputs.now_epoch))
            .or_else(|| {
                peer_rec
                    .and_then(|r| r.fingerprint.as_ref())
                    .filter(|fp| {
                        !fp.is_empty()
                            && inputs.now_epoch.saturating_sub(fp.updated_at) < CACHE_TTL_SEC
                    })
                    .cloned()
            });
        let mut hostname = accum.hostname;
        if hostname.is_empty() {
            if let Some(ptr) = fingerprint.as_ref().and_then(|fp| fp.ptr.as_deref()) {
                ptr.clone_into(&mut hostname);
            }
        }
        let mut sources: BTreeSet<String> = accum.sources;
        if lldp.is_some() {
            sources.insert("lldp".to_owned());
        }
        if fingerprint.is_some() {
            sources.insert("fingerprint".to_owned());
        }

        let mut device = DeviceView {
            inferred_kind: None,
            kind_source: None,
            kind_confidence: None,
            vendor_source: None,

            mac,
            locally_administered: mac.is_locally_administered(),
            vendor,
            alias,
            hostname,
            kind,
            known,
            links,
            switch_ports,
            switch_only_linked,
            group_id,
            bridge_port: inputs.netlink.bridge_port_for_mac(mac, None),
            first_seen: ts.first_seen,
            last_seen: ts.last_seen,
            sources: sources.into_iter().collect(),
            addresses,
            wifi,
            lldp,
            fingerprint,
        };
        crate::identify::classify(
            &mut device,
            inputs.access_points,
            inputs.lldp_neighbors,
            inputs.cfg.source_oui,
            accum.hostname_prio == 2,
        );
        if let Some(rec) = peer_rec {
            if device.vendor.is_none() && rec.vendor.is_some() {
                device.vendor.clone_from(&rec.vendor);
                device.vendor_source = rec
                    .vendor_source
                    .clone()
                    .or_else(|| Some("ha_sync".to_owned()));
            }
            if device.inferred_kind.is_none() && rec.inferred_kind.is_some() {
                device.inferred_kind.clone_from(&rec.inferred_kind);
                if device.kind.is_empty() {
                    device.kind_source = rec
                        .kind_source
                        .clone()
                        .or_else(|| Some("ha_sync".to_owned()));
                    device.kind_confidence.clone_from(&rec.kind_confidence);
                }
            }
        }
        devices.push(device);
    }

    if devices.len() > MAX_DEVICES {
        devices.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.mac.cmp(&b.mac))
        });
        devices.truncate(MAX_DEVICES);
    }
    devices.sort_by_key(|d| d.mac);

    if history.len() > MAX_DEVICES {
        let mut by_age: Vec<(u64, MacAddr)> =
            history.iter().map(|(&m, t)| (t.last_seen, m)).collect();
        by_age.sort_unstable();
        let remove_count = history.len() - MAX_DEVICES;
        for (_, m) in by_age.into_iter().take(remove_count) {
            history.remove(&m);
        }
    }
    devices
}

fn set_hostname_with_prio(accum: &mut DeviceAccum, name: &str, prio: u8) {
    if !name.is_empty() && prio >= accum.hostname_prio {
        name.clone_into(&mut accum.hostname);
        accum.hostname_prio = prio;
    }
}

fn uplink_ha_base(name: &str) -> &str {
    name.strip_suffix("_6")
        .or_else(|| name.strip_suffix("_4"))
        .unwrap_or(name)
}

fn merge_device_fingerprints(
    eng: &FingerprintEngine,
    addresses: &[DeviceAddressView],
    mac: MacAddr,
    now_epoch: u64,
) -> Option<HostFingerprint> {
    let mut merged: Option<HostFingerprint> = None;
    for ip in addresses.iter().filter_map(|a| a.ip.parse::<IpAddr>().ok()) {
        let Some(fp) = eng.get(ip, mac, now_epoch) else {
            continue;
        };
        match &mut merged {
            None => merged = Some(fp.clone()),
            Some(dst) => {
                if dst.ptr.is_none() {
                    dst.ptr.clone_from(&fp.ptr);
                }
                if dst.ssh_banner.is_none() {
                    dst.ssh_banner.clone_from(&fp.ssh_banner);
                }
                if dst.http_title.is_none() {
                    dst.http_title.clone_from(&fp.http_title);
                }
                if dst.http_server.is_none() {
                    dst.http_server.clone_from(&fp.http_server);
                }
                if dst.https_cn.is_none() {
                    dst.https_cn.clone_from(&fp.https_cn);
                }
                dst.http_ok |= fp.http_ok;
                dst.https_ok |= fp.https_ok;
                dst.updated_at = dst.updated_at.max(fp.updated_at);
            }
        }
    }
    merged
}

fn resolve_gateway_web_ui(
    inputs: &BuildInputs<'_>,
    iface: &NetifdInterface,
    peer_u: Option<&HaUplinkSnapshot>,
) -> (bool, bool, Option<String>, Option<String>) {
    let local_gw_fp = inputs.fingerprints.and_then(|eng| {
        iface
            .gateway_v4
            .filter(|&g| crate::fingerprint::is_local_wan_gateway_ipv4(g))
            .and_then(|g| eng.get_by_ip(g, inputs.now_epoch))
    });
    if let Some(fp) = local_gw_fp {
        return (
            fp.http_ok || fp.http_title.is_some() || fp.http_server.is_some(),
            fp.https_ok || fp.https_cn.is_some(),
            fp.http_title.clone(),
            fp.https_cn.clone(),
        );
    }
    let peer_gw_matches =
        peer_u.is_some_and(|p| match (iface.gateway_v4, p.gateway_v4.as_deref()) {
            (Some(local), Some(remote)) => local.is_private() && local.to_string() == remote,
            (None, Some(remote)) => remote
                .parse::<Ipv4Addr>()
                .is_ok_and(crate::fingerprint::is_local_wan_gateway_ipv4),
            _ => false,
        });
    if peer_gw_matches {
        if let Some(p) = peer_u {
            return (
                p.gateway_http_ok,
                p.gateway_https_ok,
                p.gateway_http_title.clone(),
                p.gateway_https_cn.clone(),
            );
        }
    }
    (false, false, None, None)
}

fn build_uplinks(inputs: &BuildInputs<'_>, peer_uplinks: &[HaUplinkSnapshot]) -> Vec<UplinkView> {
    let mut out = Vec::new();
    for iface in inputs.netifd {
        if !is_interface_wan(&iface.name, inputs.zone_map) {
            continue;
        }
        let zone = inputs
            .zone_map
            .get(&iface.name)
            .map_or_else(|| "wan".to_owned(), |z| z.zone_name.clone());
        let mw = inputs.mwan3.get(&iface.name);
        let base = uplink_ha_base(&iface.name);
        let ha_up = inputs
            .ha
            .uplinks
            .get(&iface.name)
            .or_else(|| inputs.ha.uplinks.get(base));
        let (ha_mode, ha_role, ha_state, ha_vrrp_instance) = if let Some(u) = ha_up {
            (
                u.mode.clone(),
                u.role.clone(),
                u.state.clone(),
                u.vrrp_instance.clone(),
            )
        } else if let Some((inst_name, inst_role)) = inputs
            .ha
            .instances
            .get_key_value(&iface.name)
            .or_else(|| inputs.ha.instances.get_key_value(base))
        {
            (
                Some("vrrp".to_owned()),
                Some(inst_role.clone()),
                None,
                Some(inst_name.clone()),
            )
        } else {
            (None, None, None, None)
        };
        let peer_u = peer_uplinks.iter().find(|u| u.interface == iface.name);
        let (gw_web_http, gw_web_tls, gw_web_title, gw_web_cn) =
            resolve_gateway_web_ui(inputs, iface, peer_u);
        out.push(UplinkView {
            interface: iface.name.clone(),
            device: iface.effective_device().map(str::to_owned),
            proto: iface.proto.clone(),
            zone,
            up: iface.up,
            metric: iface.metric,
            gateway_v4: iface.gateway_v4.map(|g| g.to_string()),
            gateway_v6: iface.gateway_v6.map(|g| g.to_string()),
            mwan3_status: mw.map(|m| m.status.clone()),
            mwan3_tracking: mw.map(|m| m.tracking.clone()),
            mwan3_score: mw.and_then(|m| m.score),
            mwan3_uptime: mw.and_then(|m| m.uptime_sec),
            mwan3_online_sec: mw.and_then(|m| m.online_sec),
            ha_mode,
            ha_role,
            ha_state,
            ha_vrrp_instance,
            peer_up: peer_u.map(|p| p.up),
            peer_mwan3_status: peer_u.and_then(|p| p.mwan3_status.clone()),
            peer_metric: peer_u.and_then(|p| p.metric),
            peer_device: peer_u.and_then(|p| p.device.clone()),
            peer_gateway_v4: peer_u.and_then(|p| p.gateway_v4.clone()),
            peer_gateway_v6: peer_u.and_then(|p| p.gateway_v6.clone()),
            peer_cidrs: peer_u.map(|p| p.cidrs.clone()).unwrap_or_default(),
            gateway_http_ok: gw_web_http,
            gateway_https_ok: gw_web_tls,
            gateway_http_title: gw_web_title,
            gateway_https_cn: gw_web_cn,
        });
    }
    out
}

/// Match a synced peer snapshot against an HA peer IP. Matches only when the
/// candidate includes `peer_addr` and shares zero non-VIP addresses with the local router.
fn match_peer_snapshot<'a>(
    candidates: &'a [(&'a HaNodeSnapshot, &'a [HaUplinkSnapshot])],
    peer_addr: IpAddr,
    non_vip_local: &BTreeSet<String>,
) -> Option<(&'a HaNodeSnapshot, &'a [HaUplinkSnapshot])> {
    let target = peer_addr.to_string();
    candidates.iter().copied().find(|(node, _)| {
        node.addresses.iter().any(|a| a == &target)
            && !node.addresses.iter().any(|a| non_vip_local.contains(a))
    })
}

fn is_link_local_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

struct LocalPortAcc {
    ifaces: BTreeSet<String>,
    device: String,
    ips: BTreeSet<String>,
    is_wan: bool,
}

fn is_selectable_eth_link(link: &crate::netlink::LinkInfo) -> bool {
    const IFF_NOARP: u32 = 0x80;
    !link.is_loopback()
        && !link.name.starts_with("ifb")
        && (link.flags & IFF_NOARP) == 0
        && link.mac.is_some_and(MacAddr::is_usable_unicast)
}

fn append_unaddressed_eth_links(
    inputs: &BuildInputs<'_>,
    by_mac: &mut BTreeMap<MacAddr, LocalPortAcc>,
) {
    for link in inputs.netlink.links.values() {
        if !is_selectable_eth_link(link) {
            continue;
        }
        let Some(mac) = link.mac else {
            continue;
        };
        if by_mac.contains_key(&mac)
            || !matches!(
                link.kind,
                LinkKind::Ethernet | LinkKind::Bridge | LinkKind::Bond | LinkKind::Vlan
            )
        {
            continue;
        }
        let mut ips = BTreeSet::new();
        for addr in inputs.netlink.addrs.values() {
            if addr.ifindex == link.ifindex
                && !addr.is_secondary()
                && !inputs.ha.vips.contains(&addr.ip)
                && !addr.ip.is_loopback()
                && !is_link_local_addr(addr.ip)
            {
                ips.insert(addr.ip.to_string());
            }
        }
        by_mac.insert(
            mac,
            LocalPortAcc {
                ifaces: BTreeSet::new(),
                device: link.name.clone(),
                ips,
                is_wan: false,
            },
        );
    }
}

/// Collect Ethernet ports / L3 interfaces owned by the local router (grouped by MAC).
fn build_local_node_ports(inputs: &BuildInputs<'_>) -> Vec<NodePortView> {
    let mut by_mac: BTreeMap<MacAddr, LocalPortAcc> = BTreeMap::new();

    for iface in inputs.netifd {
        if iface.name == "loopback" {
            continue;
        }
        let link = iface
            .l3_device
            .as_deref()
            .and_then(|d| inputs.netlink.link_by_name(d))
            .filter(|l| is_selectable_eth_link(l))
            .or_else(|| {
                iface
                    .device
                    .as_deref()
                    .and_then(|d| inputs.netlink.link_by_name(d))
                    .filter(|l| is_selectable_eth_link(l))
            });
        let Some((link, mac)) = link.and_then(|l| l.mac.map(|m| (l, m))) else {
            continue;
        };
        let is_wan = is_interface_wan(&iface.name, inputs.zone_map);
        let entry = by_mac.entry(mac).or_insert_with(|| LocalPortAcc {
            ifaces: BTreeSet::new(),
            device: link.name.clone(),
            ips: BTreeSet::new(),
            is_wan,
        });
        entry.ifaces.insert(iface.name.clone());
        entry.is_wan |= is_wan;
        for ip in iface
            .ipv4_addrs
            .iter()
            .map(|a| IpAddr::V4(a.address))
            .chain(iface.ipv6_addrs.iter().map(|a| IpAddr::V6(a.address)))
        {
            if !inputs.ha.vips.contains(&ip) && !ip.is_loopback() && !is_link_local_addr(ip) {
                entry.ips.insert(ip.to_string());
            }
        }
    }

    append_unaddressed_eth_links(inputs, &mut by_mac);

    let mut ports: Vec<NodePortView> = by_mac
        .into_iter()
        .map(|(mac, acc)| {
            let mut ips: Vec<String> = acc.ips.into_iter().collect();
            ips.sort_by(|a, b| a.contains(':').cmp(&b.contains(':')).then_with(|| a.cmp(b)));
            ips.truncate(8);
            let interface = if acc.ifaces.is_empty() {
                acc.device.clone()
            } else {
                acc.ifaces.into_iter().collect::<Vec<_>>().join("/")
            };
            NodePortView {
                interface,
                device: acc.device,
                mac,
                ips,
                is_wan: acc.is_wan,
            }
        })
        .collect();
    ports.sort_by(|a, b| {
        a.is_wan
            .cmp(&b.is_wan)
            .then_with(|| a.interface.cmp(&b.interface))
            .then_with(|| a.device.cmp(&b.device))
    });
    ports.truncate(32);
    ports
}

fn build_nodes<'a>(
    inputs: &BuildInputs<'a>,
    local_ips: &[IpAddr],
) -> (Vec<NodeView>, &'a [HaUplinkSnapshot]) {
    let mut nodes = Vec::new();
    let vips: Vec<String> = inputs.ha.vips.iter().map(ToString::to_string).collect();
    let non_vip_local: Vec<String> = local_ips
        .iter()
        .filter(|ip| !inputs.ha.vips.contains(ip) && !ip.is_loopback())
        .map(ToString::to_string)
        .collect();
    let non_vip_local_set: BTreeSet<String> = non_vip_local.iter().cloned().collect();

    nodes.push(NodeView {
        id: "self".to_owned(),
        hostname: inputs.local_hostname.to_owned(),
        role: inputs.ha.role,
        is_local: true,
        online: true,
        addresses: non_vip_local,
        vips,
        ha_state: inputs.ha.cluster_state.clone(),
        config_last_sync: inputs.ha.config_last_sync,
        vrrp_instances: inputs.ha.instances.clone(),
        ports: build_local_node_ports(inputs),
    });

    let cluster_healthy = inputs.ha.ubus_available
        && inputs.ha.peers.len() == 1
        && inputs
            .ha
            .cluster_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("HEALTHY"));

    let mut matched_uplinks: &'a [HaUplinkSnapshot] = &[];
    for peer in &inputs.ha.peers {
        // Only infer peer role in a 2-node cluster explicitly reported HEALTHY with peer online.
        let peer_role = if cluster_healthy && peer.online {
            match inputs.ha.role {
                HaRole::Master => HaRole::Backup,
                HaRole::Backup => HaRole::Master,
                _ => HaRole::Unknown,
            }
        } else {
            HaRole::Unknown
        };
        let matched =
            match_peer_snapshot(inputs.ha_peer_candidates, peer.address, &non_vip_local_set);
        let (hostname, addresses, peer_vips, ha_state, config_last_sync, vrrp_instances, ports) =
            if let Some((snap, uplinks)) = matched {
                if peer.online && matched_uplinks.is_empty() {
                    matched_uplinks = uplinks;
                }
                let mut addrs = snap.addresses.clone();
                let sync_ip = peer.address.to_string();
                if !addrs.iter().any(|a| a == &sync_ip) {
                    addrs.push(sync_ip);
                }
                (
                    if snap.hostname.is_empty() {
                        peer.name.clone()
                    } else {
                        snap.hostname.clone()
                    },
                    addrs,
                    snap.vips.clone(),
                    peer.online.then(|| snap.ha_state.clone()).flatten(),
                    snap.config_last_sync,
                    if peer.online {
                        snap.vrrp_instances.clone()
                    } else {
                        BTreeMap::new()
                    },
                    snap.ports.clone(),
                )
            } else {
                (
                    peer.name.clone(),
                    vec![peer.address.to_string()],
                    Vec::new(),
                    None,
                    None,
                    BTreeMap::new(),
                    Vec::new(),
                )
            };
        nodes.push(NodeView {
            id: format!("peer:{}", peer.address),
            hostname,
            role: peer_role,
            is_local: false,
            online: peer.online,
            addresses,
            vips: peer_vips,
            ha_state,
            config_last_sync,
            vrrp_instances,
            ports,
        });
    }
    (nodes, matched_uplinks)
}

fn build_segments(inputs: &BuildInputs<'_>) -> (Vec<SegmentView>, Vec<SegmentLookup>) {
    let mut segments = Vec::new();
    let mut lookups = Vec::new();
    let ctx = ProbeContext {
        interfaces: inputs.netifd,
        zone_map: inputs.zone_map,
        has_firewall_zones: inputs.has_firewall_zones,
        cfg: inputs.cfg,
        netlink: inputs.netlink,
        ha: inputs.ha,
    };
    for iface in inputs.netifd {
        append_interface_segments(inputs, iface, &ctx, &mut segments, &mut lookups);
    }
    segments.sort_by(|a, b| a.id.cmp(&b.id));
    (segments, lookups)
}

fn append_interface_segments(
    inputs: &BuildInputs<'_>,
    iface: &NetifdInterface,
    ctx: &ProbeContext<'_>,
    segments: &mut Vec<SegmentView>,
    lookups: &mut Vec<SegmentLookup>,
) {
    let Some(dev_name) = iface.effective_device() else {
        return;
    };
    let is_wan = is_interface_wan(&iface.name, inputs.zone_map);
    let zone = inputs
        .zone_map
        .get(&iface.name)
        .map(|z| z.zone_name.clone());
    let link = inputs.netlink.link_by_name(dev_name);

    let link_kind = link.map_or("other", |l| l.kind.as_str()).to_owned();
    let vlan_id = link.and_then(|l| l.vlan_id);
    let parent_device = link
        .and_then(|l| l.parent_ifindex)
        .and_then(|p| inputs.netlink.link_name(p))
        .map(str::to_owned);
    let (bridge_ports, bond_slaves) = match link {
        Some(l) if l.kind == LinkKind::Bridge => (inputs.netlink.slaves_of(l.ifindex), Vec::new()),
        Some(l) if l.kind == LinkKind::Bond => (Vec::new(), inputs.netlink.slaves_of(l.ifindex)),
        _ => (Vec::new(), Vec::new()),
    };
    let oper_up = iface.up && link.is_some_and(crate::netlink::LinkInfo::is_oper_up);

    for v4 in &iface.ipv4_addrs {
        let id = format!("{}:{}", iface.name, v4.cidr);
        let (probe_eligible, probe_skip_reason) =
            match evaluate_ipv4_segment(iface, v4.cidr, v4.address, ctx) {
                SegmentEligibility::Eligible { .. } => (true, None),
                SegmentEligibility::Skip(reason) => (false, Some(reason.as_str().to_owned())),
            };
        if lookups.iter().any(|entry| entry.id == id) {
            continue;
        }
        lookups.push(SegmentLookup {
            id: id.clone(),
            device: dev_name.to_owned(),
            cidr: IpCidr::V4(v4.cidr),
        });
        segments.push(SegmentView {
            id,
            interface: iface.name.clone(),
            device: dev_name.to_owned(),
            zone: zone.clone(),
            is_wan,
            link_kind: link_kind.clone(),
            vlan_id,
            parent_device: parent_device.clone(),
            bridge_ports: bridge_ports.clone(),
            bond_slaves: bond_slaves.clone(),
            oper_up,
            family: "ipv4".to_owned(),
            cidr: v4.cidr.to_string(),
            router_ip: v4.address.to_string(),
            probe_eligible,
            probe_skip_reason,
        });
    }

    for v6 in &iface.ipv6_addrs {
        let id = format!("{}:{}", iface.name, v6.cidr);
        if lookups.iter().any(|entry| entry.id == id) {
            continue;
        }
        lookups.push(SegmentLookup {
            id: id.clone(),
            device: dev_name.to_owned(),
            cidr: IpCidr::V6(v6.cidr),
        });
        segments.push(SegmentView {
            id,
            interface: iface.name.clone(),
            device: dev_name.to_owned(),
            zone: zone.clone(),
            is_wan,
            link_kind: link_kind.clone(),
            vlan_id,
            parent_device: parent_device.clone(),
            bridge_ports: bridge_ports.clone(),
            bond_slaves: bond_slaves.clone(),
            oper_up,
            family: "ipv6".to_owned(),
            cidr: v6.cidr.to_string(),
            router_ip: v6.address.to_string(),
            probe_eligible: !is_wan && inputs.cfg.ipv6_probe,
            probe_skip_reason: if is_wan {
                Some("wan_zone".to_owned())
            } else if !inputs.cfg.ipv6_probe {
                Some("ipv6_probe_disabled".to_owned())
            } else {
                None
            },
        });
    }
}

fn match_segment_id(ip: IpAddr, device: Option<&str>, lookups: &[SegmentLookup]) -> Option<String> {
    let mut best: Option<(&SegmentLookup, u8)> = None;
    let mut ambiguous = false;
    for segment in lookups {
        if device.is_some_and(|dev| dev != segment.device) || !segment.cidr.contains(ip) {
            continue;
        }
        let length = match segment.cidr {
            IpCidr::V4(v) => v.prefix_len(),
            IpCidr::V6(v) => v.prefix_len(),
        };
        match best {
            Some((other, n)) if n == length => ambiguous |= segment.id != other.id,
            Some((_, n)) if n > length => (),
            _ => {
                best = Some((segment, length));
                ambiguous = false;
            }
        }
    }
    best.filter(|_| !ambiguous).map(|(seg, _)| seg.id.clone())
}

fn build_findings(
    inputs: &BuildInputs<'_>,
    devices: &[DeviceView],
    active_ip_to_mac: &BTreeMap<IpAddr, MacAddr>,
    lookups: &[SegmentLookup],
) -> Vec<FindingView> {
    let mut findings = Vec::new();
    append_static_mismatch_findings(inputs, active_ip_to_mac, lookups, &mut findings);
    append_device_findings(devices, &mut findings);
    findings
}

fn append_static_mismatch_findings(
    inputs: &BuildInputs<'_>,
    active_ip_to_mac: &BTreeMap<IpAddr, MacAddr>,
    lookups: &[SegmentLookup],
    findings: &mut Vec<FindingView>,
) {
    let mut active_mac_to_ips: BTreeMap<MacAddr, Vec<IpAddr>> = BTreeMap::new();
    for (&ip, &mac) in active_ip_to_mac {
        active_mac_to_ips.entry(mac).or_default().push(ip);
    }

    for sh in &inputs.leases.static_hosts {
        let Some(expected_ip) = sh.ip else {
            continue;
        };
        let seg_id = match_segment_id(expected_ip, None, lookups);
        let label = if sh.name.is_empty() {
            expected_ip.to_string()
        } else {
            sh.name.clone()
        };

        let prefix = sh.source.detail_prefix();
        if let Some(&actual_mac) = active_ip_to_mac.get(&expected_ip) {
            if !sh.macs.is_empty() && !sh.macs.contains(&actual_mac) {
                let expected_mac = sh.macs[0];
                findings.push(FindingView {
                    kind: "static_mismatch_mac".to_owned(),
                    severity: "warn".to_owned(),
                    mac: Some(actual_mac),
                    expected_mac: Some(expected_mac),
                    ip: Some(expected_ip.to_string()),
                    expected_ip: None,
                    hostname: (!sh.name.is_empty()).then(|| sh.name.clone()),
                    segment_id: seg_id.clone(),
                    locally_administered: actual_mac.is_locally_administered(),
                    detail: format!(
                        "{prefix} '{label}' expects {expected_mac} on {expected_ip}, but {actual_mac} answered"
                    ),
                });
            }
        }

        for &mac in &sh.macs {
            if let Some(ips) = active_mac_to_ips.get(&mac) {
                let same_family: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv4() == expected_ip.is_ipv4())
                    .collect();
                if !same_family.is_empty() && !same_family.contains(&expected_ip) {
                    let actual_ip = same_family[0];
                    findings.push(FindingView {
                        kind: "static_mismatch_ip".to_owned(),
                        severity: "warn".to_owned(),
                        mac: Some(mac),
                        expected_mac: None,
                        ip: Some(actual_ip.to_string()),
                        expected_ip: Some(expected_ip.to_string()),
                        hostname: (!sh.name.is_empty()).then(|| sh.name.clone()),
                        segment_id: match_segment_id(actual_ip, None, lookups),
                        locally_administered: mac.is_locally_administered(),
                        detail: format!(
                            "{prefix} '{label}' ({mac}) is configured for {expected_ip}, but answered on {actual_ip}"
                        ),
                    });
                }
            }
        }
    }
}

fn append_device_findings(devices: &[DeviceView], findings: &mut Vec<FindingView>) {
    for dev in devices {
        let primary_addr = dev.addresses.first();
        let primary_ip = primary_addr.map(|a| a.ip.clone());
        let primary_seg = primary_addr.and_then(|a| a.segment_id.clone());

        for addr in &dev.addresses {
            if addr.arp_seen && addr.ping_ok == Some(false) {
                findings.push(FindingView {
                    kind: "silent_icmp".to_owned(),
                    severity: "info".to_owned(),
                    mac: Some(dev.mac),
                    expected_mac: None,
                    ip: Some(addr.ip.clone()),
                    expected_ip: None,
                    hostname: (!dev.hostname.is_empty()).then(|| dev.hostname.clone()),
                    segment_id: addr.segment_id.clone(),
                    locally_administered: dev.locally_administered,
                    detail: format!(
                        "{} ({}) answered ARP but did not reply to ICMP echo",
                        addr.ip, dev.mac
                    ),
                });
            }
        }

        if dev.alias.is_empty() && dev.hostname.is_empty() {
            findings.push(FindingView {
                kind: "unnamed".to_owned(),
                severity: "info".to_owned(),
                mac: Some(dev.mac),
                expected_mac: None,
                ip: primary_ip.clone(),
                expected_ip: None,
                hostname: None,
                segment_id: primary_seg.clone(),
                locally_administered: dev.locally_administered,
                detail: format!("Device {} has no DHCP hostname or user alias", dev.mac),
            });
        }

        if !dev.known {
            findings.push(FindingView {
                kind: "new_device".to_owned(),
                severity: "info".to_owned(),
                mac: Some(dev.mac),
                expected_mac: None,
                ip: primary_ip,
                expected_ip: None,
                hostname: (!dev.hostname.is_empty()).then(|| dev.hostname.clone()),
                segment_id: primary_seg,
                locally_administered: dev.locally_administered,
                detail: if dev.locally_administered {
                    format!(
                        "Unacknowledged device {} (locally administered/random MAC)",
                        dev.mac
                    )
                } else {
                    format!("Unacknowledged device {}", dev.mac)
                },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netifd::NetifdIpv4;
    use crate::netlink::{LinkInfo, NeighEntry};
    use crate::types::Ipv4Cidr;
    use crate::uci::{StaticHost, StaticHostSource};
    use std::net::Ipv4Addr;

    #[test]
    fn segment_match_is_scoped_and_unambiguous() {
        let segment = |name: &str, dev: &str, net| SegmentLookup {
            id: name.to_owned(),
            device: dev.to_owned(),
            cidr: IpCidr::parse(net).unwrap(),
        };
        let ip = "2001:db8:1::1".parse().unwrap();
        let mut items = vec![
            segment("cover", "a", "2001:db8::/32"),
            segment("specific", "a", "2001:db8:1::/64"),
        ];
        assert_eq!(
            match_segment_id(ip, None, &items).as_deref(),
            Some("specific")
        );
        items.push(segment("second", "b", "2001:db8:1::/64"));
        assert_eq!(match_segment_id(ip, None, &items), None);
        assert_eq!(
            match_segment_id(ip, Some("b"), &items).as_deref(),
            Some("second")
        );
        assert_eq!(match_segment_id(ip, Some("c"), &items), None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn merges_multi_ip_mac_detects_mismatches_and_silent_icmp_and_caches_unchanged() {
        let mut nl = NetlinkState::default();
        nl.links.insert(
            10,
            LinkInfo {
                ifindex: 10,
                name: "br-lan".to_owned(),
                mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, 1])),
                mtu: 1500,
                flags: 0x1 | 0x40,
                operstate: 6,
                master_ifindex: None,
                parent_ifindex: None,
                kind: LinkKind::Bridge,
                slave_kind: None,
                vlan_id: None,
            },
        );
        // Same MAC on two IPs (multi-IP NAS).
        let nas_mac = MacAddr::new([0x02, 0, 0, 0, 0, 0x10]);
        nl.neighbors.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            NeighEntry {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                mac: Some(nas_mac),
                state: NeighState::Reachable,
                updated_mono_sec: 10,
            },
        );
        nl.neighbors.insert(
            (10, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            NeighEntry {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                mac: Some(nas_mac),
                state: NeighState::Stale,
                updated_mono_sec: 10,
            },
        );

        // Silent ICMP host seen only via ARP.
        let silent_mac = MacAddr::new([0x02, 0, 0, 0, 0, 0x22]);
        let mut arp_seen = BTreeMap::new();
        arp_seen.insert(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
            ArpObservation {
                mac: silent_mac,
                ifindex: 10,
                last_seen_epoch: 1000,
            },
        );
        // Moved host answering at .35 instead of static .30
        let moved_mac = MacAddr::new([0x02, 0, 0, 0, 0, 0x30]);
        arp_seen.insert(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 35)),
            ArpObservation {
                mac: moved_mac,
                ifindex: 10,
                last_seen_epoch: 1000,
            },
        );

        let mut ping_results = BTreeMap::new();
        ping_results.insert(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
            PingObservation {
                ok: false,
                updated_epoch: 1000,
            },
        );

        let leases = LeaseTable {
            static_hosts: vec![
                StaticHost {
                    name: "nas-lab".to_owned(),
                    macs: vec![nas_mac],
                    ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
                    dns: true,
                    source: StaticHostSource::Kea,
                },
                StaticHost {
                    name: "wrong-mac-host".to_owned(),
                    macs: vec![MacAddr::new([0x02, 0, 0, 0, 0, 0x21])],
                    ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21))),
                    dns: true,
                    source: StaticHostSource::UciDhcp,
                },
                StaticHost {
                    name: "moved-host".to_owned(),
                    macs: vec![moved_mac],
                    ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30))),
                    dns: true,
                    source: StaticHostSource::Kea,
                },
            ],
            ..LeaseTable::default()
        };

        let netifd = vec![NetifdInterface {
            name: "lan".to_owned(),
            up: true,
            proto: "static".to_owned(),
            l3_device: Some("br-lan".to_owned()),
            device: None,
            metric: None,
            ipv4_addrs: vec![
                NetifdIpv4 {
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    mask: 24,
                    cidr: Ipv4Cidr::parse("192.0.2.0/24").expect("cidr"),
                },
                NetifdIpv4 {
                    address: Ipv4Addr::new(198, 51, 100, 1),
                    mask: 24,
                    cidr: Ipv4Cidr::parse("198.51.100.0/24").expect("cidr"),
                },
            ],
            ipv6_addrs: Vec::new(),
            gateway_v4: None,
            gateway_v6: None,
        }];
        let mut zones = BTreeMap::new();
        zones.insert(
            "lan".to_owned(),
            ZoneAssignment {
                zone_name: "lan".to_owned(),
                is_wan: false,
            },
        );

        let cfg = DaemonConfig::default();
        let ha = HaState::default();
        let mut cache = ModelCache::new();
        let empty_mwan3 = BTreeMap::new();
        let empty_wifi = BTreeMap::new();
        let inputs = BuildInputs {
            local_hostname: "router-lab",
            cfg: &cfg,
            netlink: &nl,
            netifd: &netifd,
            zone_map: &zones,
            has_firewall_zones: true,
            leases: &leases,
            ha: &ha,
            arp_seen: &arp_seen,
            ping_results: &ping_results,
            mwan3: &empty_mwan3,
            access_points: &[],
            wifi_clients: &empty_wifi,
            wireguard: &[],
            lldp_neighbors: &[],
            oui: None,
            fingerprints: None,
            ha_peer_inventory: None,
            ha_peer_candidates: &[],
            now_epoch: 1000,
        };

        assert!(cache.rebuild(&inputs));
        let v = cache.version();
        // Second identical rebuild must NOT bump version!
        assert!(!cache.rebuild(&inputs));
        assert_eq!(cache.version(), v);

        // Multi-IP NAS merged under one device with 2 addresses.
        let nas = cache
            .content()
            .devices
            .iter()
            .find(|d| d.mac == nas_mac)
            .expect("nas present");
        assert_eq!(nas.addresses.len(), 2);
        assert_eq!(nas.hostname, "nas-lab");
        assert!(nas.sources.contains(&"kea_static".to_owned()));

        // Findings check: static_mismatch_mac, static_mismatch_ip, silent_icmp, unnamed, new_device.
        let kinds: BTreeSet<&str> = cache
            .content()
            .findings
            .iter()
            .map(|f| f.kind.as_str())
            .collect();
        assert!(kinds.contains("static_mismatch_mac"));
        assert!(kinds.contains("static_mismatch_ip"));
        assert!(cache.content().findings.iter().any(|f| {
            f.kind == "static_mismatch_ip" && f.detail.starts_with("Kea reservation ")
        }));
        assert!(kinds.contains("silent_icmp"));
        assert!(kinds.contains("unnamed"));
        assert!(kinds.contains("new_device"));

        let mut inputs_later = inputs;
        inputs_later.now_epoch = 1_700_000_060;
        assert!(
            !cache.rebuild(&inputs_later),
            "rebuilding with later now_epoch and unchanged sources must not bump version"
        );
        assert_eq!(cache.version(), v);

        // `get { since: v }` returns compact unchanged payload.
        let status = SnapshotStatus {
            enabled: true,
            ha_role: HaRole::Standalone,
            scan_state: ScanState::Idle,
            last_scan_start: None,
            last_scan_end: None,
        };
        let unchanged = cache.render_get_response(Some(v), &status);
        assert_eq!(unchanged.get("unchanged"), Some(&Value::Bool(true)));
        assert_eq!(unchanged.len(), 2);

        // Snapshot throttling & warm-start reload test.
        let dir = std::env::temp_dir().join(format!("ntopo-snap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("state.json");
        assert!(cache
            .maybe_flush_snapshot(&snap_path, 100, 1000, false)
            .expect("flush"));
        // Modify version & check 60s throttle refuses write at 120s.
        cache.replace_content_for_test(cache.content().clone(), 1020);
        assert!(!cache
            .maybe_flush_snapshot(&snap_path, 120, 1020, false)
            .expect("throttled"));
        // Allowed at 161s.
        assert!(cache
            .maybe_flush_snapshot(&snap_path, 161, 1061, false)
            .expect("flushed"));

        let mut loaded = ModelCache::new();
        assert!(loaded.load_warm_start(&snap_path));
        assert_eq!(loaded.version(), cache.version());
        assert_eq!(loaded.content().devices.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_pages_reassemble_in_order_and_keep_unchanged_small() {
        let mut cache = ModelCache::new();
        let findings = (0..3000)
            .map(|i| FindingView {
                kind: "new_device".into(),
                severity: "info".into(),
                mac: None,
                expected_mac: None,
                ip: None,
                expected_ip: None,
                hostname: None,
                segment_id: None,
                locally_administered: false,
                detail: format!("{i} {}", "x".repeat(280)),
            })
            .collect();
        cache.replace_content_for_test(
            TopologyContent {
                findings,
                ..TopologyContent::default()
            },
            1,
        );
        let status = SnapshotStatus {
            enabled: true,
            ha_role: HaRole::Standalone,
            scan_state: ScanState::Idle,
            last_scan_start: None,
            last_scan_end: None,
        };
        assert!(cache.get_page(None, &status, None).is_none());
        let mut offset = 0;
        loop {
            let page = cache.get_page(None, &status, Some(offset)).unwrap();
            let rows = page["findings"].as_array().unwrap();
            assert!(rows[0]["detail"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{offset} ")));
            offset += rows.len();
            if page["next_cursor"].is_null() {
                break;
            }
            assert_eq!(page["next_cursor"], offset);
        }
        assert_eq!(offset, 3000);
        assert_eq!(
            cache
                .get_page(Some(cache.version()), &status, Some(0))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn merges_ha_peer_inventory_without_overwriting_local_live_state() {
        let local_mac = MacAddr::new([0x00, 0x00, 0x5e, 0, 0x53, 1]);
        let shared_mac = MacAddr::new([0x00, 0x00, 0x5e, 0, 0x53, 0x10]);
        let peer_only_mac = MacAddr::new([0x00, 0x00, 0x5e, 0, 0x53, 0x20]);

        let mut nl = NetlinkState::default();
        nl.links.insert(
            10,
            LinkInfo {
                ifindex: 10,
                name: "br-lan".to_owned(),
                mac: Some(local_mac),
                mtu: 1500,
                flags: 0x1 | 0x40,
                operstate: 6,
                master_ifindex: None,
                parent_ifindex: None,
                kind: LinkKind::Bridge,
                slave_kind: None,
                vlan_id: None,
            },
        );
        nl.neighbors.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            NeighEntry {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                mac: Some(shared_mac),
                state: NeighState::Reachable,
                updated_mono_sec: 50,
            },
        );

        let netifd = vec![NetifdInterface {
            name: "lan".to_owned(),
            up: true,
            proto: "static".to_owned(),
            l3_device: Some("br-lan".to_owned()),
            device: None,
            metric: None,
            ipv4_addrs: vec![NetifdIpv4 {
                address: Ipv4Addr::new(192, 0, 2, 2),
                mask: 24,
                cidr: Ipv4Cidr::parse("192.0.2.0/24").unwrap(),
            }],
            ipv6_addrs: Vec::new(),
            gateway_v4: None,
            gateway_v6: None,
        }];
        let mut zones = BTreeMap::new();
        zones.insert(
            "lan".to_owned(),
            ZoneAssignment {
                zone_name: "lan".to_owned(),
                is_wan: false,
            },
        );

        let mut peer_map = BTreeMap::new();
        // Local router's own MAC must never be imported from peer state.
        peer_map.insert(
            local_mac,
            HaDeviceRecord {
                mac: local_mac,
                first_seen: 10,
                last_seen: 100,
                hostname: "backup-router".into(),
                vendor: None,
                vendor_source: None,
                inferred_kind: None,
                kind_source: None,
                kind_confidence: None,
                fingerprint: None,
                web_checked: true,
                addresses: vec![crate::ha_sync::HaDeviceAddress {
                    ip: "192.0.2.2".into(),
                    segment_id: Some("lan:192.0.2.0/24".into()),
                    device: Some("br-lan".into()),
                    last_seen: 100,
                }],
            },
        );
        // Shared device seen locally: keeps live Reachable, merges earlier first_seen + fingerprint.
        peer_map.insert(
            shared_mac,
            HaDeviceRecord {
                mac: shared_mac,
                first_seen: 500,
                last_seen: 950,
                hostname: "nas-from-master".into(),
                vendor: Some("Synology".into()),
                vendor_source: Some("oui".into()),
                inferred_kind: Some("nas".into()),
                kind_source: Some("fingerprint".into()),
                kind_confidence: Some("medium".into()),
                fingerprint: Some(HostFingerprint {
                    ptr: Some("nas.lan".into()),
                    ssh_banner: Some("SSH-2.0-OpenSSH".into()),
                    http_title: None,
                    http_server: None,
                    https_cn: None,
                    http_ok: false,
                    https_ok: false,
                    updated_at: 950,
                }),
                web_checked: true,
                addresses: vec![crate::ha_sync::HaDeviceAddress {
                    ip: "192.0.2.10".into(),
                    segment_id: Some("lan:192.0.2.0/24".into()),
                    device: Some("br-lan".into()),
                    last_seen: 950,
                }],
            },
        );
        // Peer-only device not in local ARP: imported as historical (NeighState::None, arp_seen=false).
        peer_map.insert(
            peer_only_mac,
            HaDeviceRecord {
                mac: peer_only_mac,
                first_seen: 400,
                last_seen: 900,
                hostname: "sleepy-printer".into(),
                vendor: Some("Brother".into()),
                vendor_source: Some("oui".into()),
                inferred_kind: Some("printer".into()),
                kind_source: Some("oui".into()),
                kind_confidence: Some("low".into()),
                fingerprint: None,
                web_checked: true,
                addresses: vec![crate::ha_sync::HaDeviceAddress {
                    ip: "192.0.2.20".into(),
                    segment_id: Some("lan:192.0.2.0/24".into()),
                    device: Some("br-lan".into()),
                    last_seen: 900,
                }],
            },
        );

        let cfg = DaemonConfig::default();
        let ha = HaState::default();
        let leases = LeaseTable::default();
        let arp_seen = BTreeMap::new();
        let ping_results = BTreeMap::new();
        let empty_mwan3 = BTreeMap::new();
        let empty_wifi = BTreeMap::new();
        let mut cache = ModelCache::new();
        cache.merge_ha_history(&peer_map);

        let inputs = BuildInputs {
            local_hostname: "backup-node",
            cfg: &cfg,
            netlink: &nl,
            netifd: &netifd,
            zone_map: &zones,
            has_firewall_zones: true,
            leases: &leases,
            ha: &ha,
            arp_seen: &arp_seen,
            ping_results: &ping_results,
            mwan3: &empty_mwan3,
            access_points: &[],
            wifi_clients: &empty_wifi,
            wireguard: &[],
            lldp_neighbors: &[],
            oui: None,
            fingerprints: None,
            ha_peer_inventory: Some(&peer_map),
            ha_peer_candidates: &[],
            now_epoch: 1000,
        };
        assert!(cache.rebuild(&inputs));
        assert_eq!(cache.content().devices.len(), 2);

        let shared = cache
            .content()
            .devices
            .iter()
            .find(|d| d.mac == shared_mac)
            .unwrap();
        assert_eq!(shared.first_seen, 500);
        assert_eq!(shared.addresses[0].neigh_state, NeighState::Reachable);
        assert_eq!(shared.hostname, "nas-from-master");
        assert_eq!(shared.vendor.as_deref(), Some("Synology"));
        assert_eq!(shared.inferred_kind.as_deref(), Some("nas"));
        assert!(shared.fingerprint.is_some());

        let peer_only = cache
            .content()
            .devices
            .iter()
            .find(|d| d.mac == peer_only_mac)
            .unwrap();
        assert_eq!(peer_only.first_seen, 400);
        assert_eq!(peer_only.addresses[0].neigh_state, NeighState::None);
        assert!(!peer_only.addresses[0].arp_seen);
        assert!(peer_only.sources.iter().any(|s| s == "ha_sync"));
        assert_eq!(peer_only.vendor.as_deref(), Some("Brother"));
        assert_eq!(peer_only.inferred_kind.as_deref(), Some("printer"));
    }

    #[test]
    fn enriches_peer_node_and_uplinks_without_self_mirroring() {
        let local_snap = HaNodeSnapshot {
            hostname: "router-primary".into(),
            addresses: vec!["192.0.2.1".into(), "198.18.88.1".into()],
            vips: vec!["192.0.2.5".into()],
            ha_state: Some("HEALTHY".into()),
            config_last_sync: Some(1000),
            vrrp_instances: BTreeMap::from([("lan".into(), "MASTER".into())]),
            ports: Vec::new(),
        };
        let remote_snap = HaNodeSnapshot {
            hostname: "router-secondary".into(),
            addresses: vec!["192.0.2.2".into(), "198.18.88.2".into()],
            vips: vec!["192.0.2.5".into()],
            ha_state: Some("HEALTHY".into()),
            config_last_sync: Some(1005),
            vrrp_instances: BTreeMap::from([("lan".into(), "BACKUP".into())]),
            ports: vec![NodePortView {
                interface: "lan".into(),
                device: "br-lan".into(),
                mac: MacAddr::parse("02:00:00:00:00:aa").unwrap(),
                ips: vec!["192.0.2.2".into()],
                is_wan: false,
            }],
        };
        let remote_uplinks = vec![HaUplinkSnapshot {
            interface: "wan".into(),
            device: Some("pppoe-wan".into()),
            proto: "pppoe".into(),
            up: true,
            metric: Some(10),
            gateway_v4: Some("203.0.113.1".into()),
            gateway_v6: None,
            cidrs: vec!["203.0.113.2/32".into()],
            mwan3_status: Some("online".into()),
            mwan3_tracking: Some("active".into()),
            mwan3_score: Some(5),
            ha_mode: Some("master".into()),
            ha_role: Some("MASTER".into()),
            ha_state: Some("up".into()),
            ..HaUplinkSnapshot::default()
        }];

        let local_set = BTreeSet::from(["192.0.2.1".to_owned(), "198.18.88.1".to_owned()]);
        let cands = [
            (&local_snap, &[][..]),
            (&remote_snap, remote_uplinks.as_slice()),
        ];
        // Peer 198.18.88.2 matches remote_snap, never local_snap.
        let matched = match_peer_snapshot(&cands, "198.18.88.2".parse().unwrap(), &local_set)
            .expect("peer matched");
        assert_eq!(matched.0.hostname, "router-secondary");
        assert_eq!(matched.1.len(), 1);
        // Self IP 198.18.88.1 must NEVER match as peer!
        assert!(match_peer_snapshot(&cands, "198.18.88.1".parse().unwrap(), &local_set).is_none());
    }
}
