// SPDX-License-Identifier: GPL-2.0-only
//! HA device inventory export/import for `ha-cluster` / `owsync` replication.
//!
//! Encodes node-independent discovered LAN device metadata (`first_seen`,
//! `last_seen`, `hostname`, non-WAN LAN IPs, `vendor`, `inferred_kind`, and
//! `fingerprint` cache) inside a valid `OpenWrt` UCI file
//! (`/etc/config/network-topology_state`) so `owsync` can replicate it natively
//! and `/sbin/reload_config` can trigger `procd` reloads on `BACKUP`.
//!
//! Strictly excludes node-local topology (`nodes`, `uplinks`, `segments`,
//! `access_points`, `wifi`, `wireguard`, `lldp_neighbors`, live `neigh_state`,
//! `ping_ok`, WAN-only neighbors, and all secrets).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fingerprint::{HostFingerprint, CACHE_TTL_SEC};
use crate::model::{NodePortView, TopologyContent, MAX_DEVICES};
use crate::types::{sanitize_label, MacAddr};
use crate::uci::{parse_uci_allowlisted, read_bounded_file, write_file_safe};

/// Current UCI state payload schema version.
pub const HA_STATE_SCHEMA: u32 = 1;

/// Maximum serialized UCI file size accepted for `/etc/config/network-topology_state`.
const MAX_HA_UCI_BYTES: usize = 512 * 1024;

/// Maximum decoded JSON size accepted from `list data` chunks.
const MAX_HA_JSON_BYTES: usize = 384 * 1024;

/// Maximum addresses retained per synced device record.
const MAX_SYNC_ADDRS_PER_DEVICE: usize = 16;

/// Maximum uplinks retained per HA node metadata snapshot.
const MAX_SYNC_UPLINKS: usize = 32;

/// Maximum CIDRs retained per HA uplink snapshot.
const MAX_SYNC_UPLINK_CIDRS: usize = 8;

/// Base64 chunk width per UCI `list data '...'` line (safe for `libuci` & `uci show`).
const B64_CHUNK_LEN: usize = 512;

/// Replicated router identity & HA state metadata for one HA cluster member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaNodeSnapshot {
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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

/// Replicated WAN uplink runtime summary for one HA cluster member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaUplinkSnapshot {
    pub interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    pub up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mwan3_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mwan3_tracking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mwan3_score: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_state: Option<String>,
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

/// Synced non-WAN LAN address observed on a peer node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaDeviceAddress {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default)]
    pub last_seen: u64,
}

/// Node-independent discovered device record replicated from `MASTER` to `BACKUP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaDeviceRecord {
    pub mac: MacAddr,
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<HostFingerprint>,
    #[serde(default)]
    pub web_checked: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<HaDeviceAddress>,
}

/// Complete HA inventory snapshot serialized inside `/etc/config/network-topology_state`
/// (written exclusively by `MASTER`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaInventoryPayload {
    pub schema_version: u32,
    pub exported_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<HaNodeSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uplinks: Vec<HaUplinkSnapshot>,
    #[serde(default)]
    pub devices: Vec<HaDeviceRecord>,
}

/// Compact peer node metadata serialized inside `/etc/config/network-topology_peer`
/// (written exclusively by `BACKUP` so `MASTER` displays full peer identity & uplink state).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaPeerNodePayload {
    pub schema_version: u32,
    pub exported_at: u64,
    pub node: HaNodeSnapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uplinks: Vec<HaUplinkSnapshot>,
}

impl HaPeerNodePayload {
    /// Deterministic 64-bit digest over stable node & uplink fields (excludes `exported_at`
    /// and `config_last_sync` so steady standby nodes make zero flash writes).
    #[must_use]
    pub fn semantic_digest(&self) -> u64 {
        let mut h = Fnv1a64::new();
        h.update(&self.schema_version.to_be_bytes());
        hash_node_snapshot(&mut h, &self.node);
        hash_uplink_snapshots(&mut h, &self.uplinks);
        h.finish()
    }
}

impl HaInventoryPayload {
    /// Deterministic 64-bit digest over ONLY stable, meaningful inventory fields.
    ///
    /// Deliberately excludes `exported_at`, `origin`, `config_last_sync`,
    /// `device.last_seen`, and `addr.last_seen` so routine ARP/NUD refreshes on a
    /// steady network produce zero flash writes.
    #[must_use]
    pub fn semantic_digest(&self) -> u64 {
        let mut h = Fnv1a64::new();
        h.update(&self.schema_version.to_be_bytes());
        if let Some(node) = &self.node {
            h.update(&[1]);
            hash_node_snapshot(&mut h, node);
        } else {
            h.update(&[0]);
        }
        hash_uplink_snapshots(&mut h, &self.uplinks);
        for d in &self.devices {
            h.update(&d.mac.octets());
            h.update(&d.first_seen.to_be_bytes());
            h.update_str(&d.hostname);
            h.update_opt_str(d.vendor.as_deref());
            h.update_opt_str(d.vendor_source.as_deref());
            h.update_opt_str(d.inferred_kind.as_deref());
            h.update_opt_str(d.kind_source.as_deref());
            h.update_opt_str(d.kind_confidence.as_deref());
            if let Some(fp) = &d.fingerprint {
                h.update(&[1]);
                h.update_opt_str(fp.ptr.as_deref());
                h.update_opt_str(fp.ssh_banner.as_deref());
                h.update_opt_str(fp.http_title.as_deref());
                h.update_opt_str(fp.http_server.as_deref());
                h.update_opt_str(fp.https_cn.as_deref());
                h.update(&[u8::from(fp.http_ok), u8::from(fp.https_ok)]);
                h.update(&fp.updated_at.to_be_bytes());
            } else {
                h.update(&[0]);
            }
            for a in &d.addresses {
                h.update_str(&a.ip);
                h.update_opt_str(a.segment_id.as_deref());
            }
            h.update(&[0xff]);
        }
        h.finish()
    }

    /// Convert to MAC-indexed map for fast merge during topology rebuild.
    #[must_use]
    pub fn into_map(self) -> BTreeMap<MacAddr, HaDeviceRecord> {
        let mut map = BTreeMap::new();
        for rec in self.devices {
            map.insert(rec.mac, rec);
        }
        map
    }
}

fn hash_node_snapshot(h: &mut Fnv1a64, node: &HaNodeSnapshot) {
    h.update_str(&node.hostname);
    for a in &node.addresses {
        h.update_str(a);
    }
    h.update(&[0xfe]);
    for v in &node.vips {
        h.update_str(v);
    }
    h.update(&[0xfd]);
    h.update_opt_str(node.ha_state.as_deref());
    for (k, v) in &node.vrrp_instances {
        h.update_str(k);
        h.update_str(v);
    }
    h.update(&[0xfc]);
    for p in &node.ports {
        h.update_str(&p.interface);
        h.update_str(&p.device);
        h.update(&p.mac.octets());
        h.update(&[u8::from(p.is_wan)]);
        for ip in &p.ips {
            h.update_str(ip);
        }
        h.update(&[0xfa]);
    }
}

fn hash_uplink_snapshots(h: &mut Fnv1a64, uplinks: &[HaUplinkSnapshot]) {
    for u in uplinks {
        h.update_str(&u.interface);
        h.update_opt_str(u.device.as_deref());
        h.update_str(&u.proto);
        h.update(&[u8::from(u.up)]);
        h.update(&u.metric.unwrap_or(0).to_be_bytes());
        h.update_opt_str(u.gateway_v4.as_deref());
        h.update_opt_str(u.gateway_v6.as_deref());
        for c in &u.cidrs {
            h.update_str(c);
        }
        h.update_opt_str(u.mwan3_status.as_deref());
        h.update_opt_str(u.ha_mode.as_deref());
        h.update_opt_str(u.ha_role.as_deref());
        h.update_opt_str(u.ha_state.as_deref());
        h.update(&[u8::from(u.gateway_http_ok), u8::from(u.gateway_https_ok)]);
        h.update_opt_str(u.gateway_http_title.as_deref());
        h.update_opt_str(u.gateway_https_cn.as_deref());
        h.update(&[0xfb]);
    }
}

/// Extract local node identity & WAN uplink summary from the live topology snapshot.
#[must_use]
pub fn build_ha_node_and_uplinks(
    content: &TopologyContent,
) -> (Option<HaNodeSnapshot>, Vec<HaUplinkSnapshot>) {
    let node = content.nodes.iter().find(|n| n.is_local).map(|n| {
        let mut addresses: Vec<String> = n
            .addresses
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|&ip| !is_link_local_ip(ip) && !ip.is_loopback() && !ip.is_unspecified())
            .map(|ip| ip.to_string())
            .collect();
        addresses.sort();
        addresses.dedup();
        addresses.truncate(16);

        let mut vips: Vec<String> = n
            .vips
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|&ip| !is_link_local_ip(ip) && !ip.is_loopback() && !ip.is_unspecified())
            .map(|ip| ip.to_string())
            .collect();
        vips.sort();
        vips.dedup();
        vips.truncate(16);

        let mut vrrp_instances = BTreeMap::new();
        for (k, v) in n.vrrp_instances.iter().take(32) {
            let ck = sanitize_label(k, 32);
            let cv = sanitize_label(v, 24);
            if !ck.is_empty() && !cv.is_empty() {
                vrrp_instances.insert(ck, cv);
            }
        }

        let ports = sanitize_node_ports(&n.ports);

        HaNodeSnapshot {
            hostname: sanitize_label(&n.hostname, 64),
            addresses,
            vips,
            ha_state: n
                .ha_state
                .as_deref()
                .map(|s| sanitize_label(s, 32))
                .filter(|s| !s.is_empty()),
            config_last_sync: n.config_last_sync,
            vrrp_instances,
            ports,
        }
    });

    (node, build_ha_uplink_snapshots(content))
}

fn build_ha_uplink_snapshots(content: &TopologyContent) -> Vec<HaUplinkSnapshot> {
    let mut uplinks = Vec::new();
    for u in content.uplinks.iter().take(MAX_SYNC_UPLINKS) {
        let mut cidrs: Vec<String> = content
            .segments
            .iter()
            .filter(|s| s.is_wan && s.interface == u.interface)
            .map(|s| s.cidr.clone())
            .collect();
        cidrs.sort();
        cidrs.dedup();
        cidrs.truncate(MAX_SYNC_UPLINK_CIDRS);

        uplinks.push(HaUplinkSnapshot {
            interface: sanitize_label(&u.interface, 32),
            device: u
                .device
                .as_deref()
                .map(|s| sanitize_label(s, 32))
                .filter(|s| !s.is_empty()),
            proto: sanitize_label(&u.proto, 24),
            up: u.up,
            metric: u.metric,
            gateway_v4: u.gateway_v4.clone(),
            gateway_v6: u.gateway_v6.clone(),
            cidrs,
            mwan3_status: u
                .mwan3_status
                .as_deref()
                .map(|s| sanitize_label(s, 24))
                .filter(|s| !s.is_empty()),
            mwan3_tracking: u
                .mwan3_tracking
                .as_deref()
                .map(|s| sanitize_label(s, 24))
                .filter(|s| !s.is_empty()),
            mwan3_score: u.mwan3_score,
            ha_mode: u
                .ha_mode
                .as_deref()
                .map(|s| sanitize_label(s, 24))
                .filter(|s| !s.is_empty()),
            ha_role: u
                .ha_role
                .as_deref()
                .map(|s| sanitize_label(s, 24))
                .filter(|s| !s.is_empty()),
            ha_state: u
                .ha_state
                .as_deref()
                .map(|s| sanitize_label(s, 24))
                .filter(|s| !s.is_empty()),
            gateway_http_ok: u.gateway_http_ok,
            gateway_https_ok: u.gateway_https_ok,
            gateway_http_title: u
                .gateway_http_title
                .as_deref()
                .map(|s| sanitize_label(s, 80))
                .filter(|s| !s.is_empty()),
            gateway_https_cn: u
                .gateway_https_cn
                .as_deref()
                .map(|s| sanitize_label(s, 80))
                .filter(|s| !s.is_empty()),
        });
    }
    uplinks.sort_by(|a, b| a.interface.cmp(&b.interface));
    uplinks
}

/// Build the compact peer-node payload exported by `BACKUP` into `/etc/config/network-topology_peer`.
#[must_use]
pub fn build_ha_peer_node(content: &TopologyContent, now_epoch: u64) -> Option<HaPeerNodePayload> {
    let (node, uplinks) = build_ha_node_and_uplinks(content);
    let node = node?;
    if node.addresses.is_empty() && node.hostname.is_empty() {
        return None;
    }
    Some(HaPeerNodePayload {
        schema_version: HA_STATE_SCHEMA,
        exported_at: now_epoch,
        node,
        uplinks,
    })
}

/// Extract the node-independent LAN inventory from the live topology snapshot.
#[must_use]
pub fn build_ha_inventory(
    content: &TopologyContent,
    origin: &str,
    now_epoch: u64,
) -> HaInventoryPayload {
    let wan_segments: BTreeSet<&str> = content
        .segments
        .iter()
        .filter(|s| s.is_wan)
        .map(|s| s.id.as_str())
        .collect();

    let mut devices = Vec::with_capacity(content.devices.len().min(MAX_DEVICES));
    for d in &content.devices {
        if !d.mac.is_usable_unicast() {
            continue;
        }
        let mut has_wan_addr = false;
        let mut lan_addrs = Vec::new();
        for a in &d.addresses {
            let is_wan = a
                .segment_id
                .as_deref()
                .is_some_and(|sid| wan_segments.contains(sid));
            if is_wan {
                has_wan_addr = true;
                continue;
            }
            let Ok(ip) = a.ip.parse::<IpAddr>() else {
                continue;
            };
            if is_link_local_ip(ip) || ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if lan_addrs.len() < MAX_SYNC_ADDRS_PER_DEVICE {
                lan_addrs.push(HaDeviceAddress {
                    ip: ip.to_string(),
                    segment_id: a.segment_id.clone(),
                    device: a.device.clone(),
                    last_seen: a.last_seen,
                });
            }
        }
        // Skip devices observed exclusively on WAN segments.
        if has_wan_addr && lan_addrs.is_empty() && d.wifi.is_none() && d.lldp.is_none() && !d.known
        {
            continue;
        }
        lan_addrs.sort_by(|a, b| a.ip.cmp(&b.ip));

        let fingerprint = d
            .fingerprint
            .as_ref()
            .filter(|fp| !fp.is_empty() && now_epoch.saturating_sub(fp.updated_at) < CACHE_TTL_SEC)
            .cloned();

        devices.push(HaDeviceRecord {
            mac: d.mac,
            first_seen: d.first_seen,
            last_seen: d.last_seen,
            hostname: d.hostname.clone(),
            vendor: d.vendor.clone(),
            vendor_source: d.vendor_source.clone(),
            inferred_kind: d.inferred_kind.clone(),
            kind_source: d.kind_source.clone(),
            kind_confidence: d.kind_confidence.clone(),
            fingerprint,
            web_checked: true,
            addresses: lan_addrs,
        });
        if devices.len() >= MAX_DEVICES {
            break;
        }
    }
    devices.sort_by_key(|d| d.mac);
    let (node, uplinks) = build_ha_node_and_uplinks(content);

    HaInventoryPayload {
        schema_version: HA_STATE_SCHEMA,
        exported_at: now_epoch,
        origin: sanitize_label(origin, 64),
        node,
        uplinks,
        devices,
    }
}

/// Render `HaInventoryPayload` into valid `OpenWrt` UCI syntax for `/etc/config/network-topology_state`.
pub fn render_ha_state_uci(payload: &HaInventoryPayload) -> io::Result<String> {
    let json = serde_json::to_vec(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json encode: {e}")))?;
    render_uci_envelope(
        "inventory",
        "# network-topology HA inventory state (synced by ha-cluster/owsync; managed by network-topologyd)\n",
        payload.schema_version,
        payload.exported_at,
        &payload.origin,
        Some(payload.devices.len()),
        &json,
    )
}

/// Render `HaPeerNodePayload` into valid `OpenWrt` UCI syntax for `/etc/config/network-topology_peer`.
pub fn render_ha_peer_uci(payload: &HaPeerNodePayload) -> io::Result<String> {
    let json = serde_json::to_vec(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json encode: {e}")))?;
    render_uci_envelope(
        "peer_node",
        "# network-topology HA peer node metadata (synced by ha-cluster/owsync; managed by network-topologyd)\n",
        payload.schema_version,
        payload.exported_at,
        &payload.node.hostname,
        None,
        &json,
    )
}

fn render_uci_envelope(
    section_name: &str,
    header: &str,
    schema_version: u32,
    exported_at: u64,
    origin: &str,
    device_count: Option<usize>,
    json: &[u8],
) -> io::Result<String> {
    if json.len() > MAX_HA_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HA payload exceeds size limit",
        ));
    }
    let checksum = fnv1a64(json);
    let b64 = b64_encode(json);

    let mut out = String::with_capacity(b64.len() + 512);
    out.push_str(header);
    let _ = writeln!(out, "config state '{section_name}'");
    let _ = writeln!(out, "\toption schema '{schema_version}'");
    let _ = writeln!(out, "\toption exported_at '{exported_at}'");
    if !origin.is_empty() {
        let safe_origin = sanitize_label(origin, 64).replace('\'', "");
        let _ = writeln!(out, "\toption origin '{safe_origin}'");
    }
    if let Some(n) = device_count {
        let _ = writeln!(out, "\toption devices '{n}'");
    }
    let _ = writeln!(out, "\toption length '{}'", json.len());
    let _ = writeln!(out, "\toption fnv1a '{checksum:016x}'");
    for chunk in b64.as_bytes().chunks(B64_CHUNK_LEN) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            let _ = writeln!(out, "\tlist data '{s}'");
        }
    }
    if out.len() > MAX_HA_UCI_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rendered HA UCI state exceeds size limit",
        ));
    }
    Ok(out)
}

fn parse_uci_envelope(text: &str, section_name: &str) -> io::Result<Option<Vec<u8>>> {
    if text.len() > MAX_HA_UCI_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA state file exceeds size limit",
        ));
    }
    let sections = parse_uci_allowlisted(
        text,
        &["state"],
        &[
            "schema",
            "exported_at",
            "origin",
            "devices",
            "length",
            "fnv1a",
            "data",
        ],
    );
    let Some(sec) = sections
        .into_iter()
        .find(|s| s.name.as_deref() == Some(section_name))
    else {
        return Ok(None);
    };

    let schema: u32 = sec
        .options
        .get("schema")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HA state schema"))?;
    if schema != HA_STATE_SCHEMA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HA state schema {schema}"),
        ));
    }

    let expected_len: usize = sec
        .options
        .get("length")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HA state length"))?;
    if expected_len > MAX_HA_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA state JSON length exceeds limit",
        ));
    }

    let expected_hash: u64 = sec
        .options
        .get("fnv1a")
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HA state checksum"))?;

    let mut b64 = String::new();
    for part in sec.multi_values("data", false) {
        b64.push_str(part.trim());
    }
    let json = b64_decode(&b64)?;
    if json.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA state decoded length mismatch",
        ));
    }
    if fnv1a64(&json) != expected_hash {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA state checksum mismatch",
        ));
    }
    Ok(Some(json))
}

/// Parse and strictly validate `/etc/config/network-topology_state` UCI text.
/// Returns `Ok(None)` for an empty/uninitialized stub file; `Err` on corruption.
pub fn parse_ha_state_uci(text: &str) -> io::Result<Option<HaInventoryPayload>> {
    let Some(json) = parse_uci_envelope(text, "inventory")? else {
        return Ok(None);
    };
    let raw: HaInventoryPayload = serde_json::from_slice(&json)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json decode: {e}")))?;
    if raw.schema_version != HA_STATE_SCHEMA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA state inner schema mismatch",
        ));
    }
    Ok(Some(sanitize_payload(raw)))
}

/// Parse and strictly validate `/etc/config/network-topology_peer` UCI text.
/// Returns `Ok(None)` for an empty/uninitialized stub file; `Err` on corruption.
pub fn parse_ha_peer_uci(text: &str) -> io::Result<Option<HaPeerNodePayload>> {
    let Some(json) = parse_uci_envelope(text, "peer_node")? else {
        return Ok(None);
    };
    let raw: HaPeerNodePayload = serde_json::from_slice(&json)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json decode: {e}")))?;
    if raw.schema_version != HA_STATE_SCHEMA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HA peer inner schema mismatch",
        ));
    }
    Ok(Some(HaPeerNodePayload {
        schema_version: HA_STATE_SCHEMA,
        exported_at: raw.exported_at,
        node: sanitize_node_snapshot(raw.node),
        uplinks: sanitize_uplink_snapshots(raw.uplinks),
    }))
}

/// Load and validate `/etc/config/network-topology_state` from disk.
pub fn load_ha_state_file(path: &Path) -> io::Result<Option<HaInventoryPayload>> {
    match read_bounded_file(path) {
        Ok(text) => parse_ha_state_uci(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Load and validate `/etc/config/network-topology_peer` from disk.
pub fn load_ha_peer_file(path: &Path) -> io::Result<Option<HaPeerNodePayload>> {
    match read_bounded_file(path) {
        Ok(text) => parse_ha_peer_uci(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Write `HaInventoryPayload` to `/etc/config/network-topology_state` safely.
pub fn write_ha_state_file(
    path: &Path,
    backup_dir: Option<&Path>,
    payload: &HaInventoryPayload,
) -> io::Result<()> {
    let rendered = render_ha_state_uci(payload)?;
    write_file_safe(path, backup_dir, "state.bak", rendered.as_bytes(), 0o640)
}

/// Write `HaPeerNodePayload` to `/etc/config/network-topology_peer` safely.
pub fn write_ha_peer_file(
    path: &Path,
    backup_dir: Option<&Path>,
    payload: &HaPeerNodePayload,
) -> io::Result<()> {
    let rendered = render_ha_peer_uci(payload)?;
    write_file_safe(path, backup_dir, "peer.bak", rendered.as_bytes(), 0o640)
}

fn sanitize_node_snapshot(raw: HaNodeSnapshot) -> HaNodeSnapshot {
    let mut addresses: Vec<String> = raw
        .addresses
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|&ip| !is_link_local_ip(ip) && !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect();
    addresses.sort();
    addresses.dedup();
    addresses.truncate(16);

    let mut vips: Vec<String> = raw
        .vips
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|&ip| !is_link_local_ip(ip) && !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect();
    vips.sort();
    vips.dedup();
    vips.truncate(16);

    let mut vrrp_instances = BTreeMap::new();
    for (k, v) in raw.vrrp_instances.into_iter().take(32) {
        let ck = sanitize_label(&k, 32);
        let cv = sanitize_label(&v, 24);
        if !ck.is_empty() && !cv.is_empty() {
            vrrp_instances.insert(ck, cv);
        }
    }

    let ports = sanitize_node_ports(&raw.ports);

    HaNodeSnapshot {
        hostname: sanitize_label(&raw.hostname, 64),
        addresses,
        vips,
        ha_state: raw
            .ha_state
            .map(|s| sanitize_label(&s, 32))
            .filter(|s| !s.is_empty()),
        config_last_sync: raw.config_last_sync,
        vrrp_instances,
        ports,
    }
}

fn sanitize_node_ports(raw: &[NodePortView]) -> Vec<NodePortView> {
    let mut out = Vec::new();
    for p in raw.iter().take(32) {
        if !p.mac.is_usable_unicast() {
            continue;
        }
        let interface = sanitize_label(&p.interface, 48);
        let device = sanitize_label(&p.device, 32);
        if device.is_empty() {
            continue;
        }
        let mut ips: Vec<String> = p
            .ips
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|&ip| !is_link_local_ip(ip) && !ip.is_loopback() && !ip.is_unspecified())
            .map(|ip| ip.to_string())
            .collect();
        ips.sort_by(|a, b| a.contains(':').cmp(&b.contains(':')).then_with(|| a.cmp(b)));
        ips.dedup();
        ips.truncate(8);
        out.push(NodePortView {
            interface: if interface.is_empty() {
                device.clone()
            } else {
                interface
            },
            device,
            mac: p.mac,
            ips,
            is_wan: p.is_wan,
        });
    }
    out
}

fn sanitize_uplink_snapshots(raw: Vec<HaUplinkSnapshot>) -> Vec<HaUplinkSnapshot> {
    let mut out = Vec::new();
    for u in raw.into_iter().take(MAX_SYNC_UPLINKS) {
        let iface = sanitize_label(&u.interface, 32);
        if iface.is_empty() {
            continue;
        }
        let mut cidrs: Vec<String> = u
            .cidrs
            .into_iter()
            .filter(|c| crate::types::IpCidr::parse(c).is_some())
            .collect();
        cidrs.sort();
        cidrs.dedup();
        cidrs.truncate(MAX_SYNC_UPLINK_CIDRS);

        let gateway_v4 = u
            .gateway_v4
            .filter(|g| g.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()));
        let gw_is_local = gateway_v4.as_deref().is_some_and(|g| {
            g.parse::<std::net::Ipv4Addr>()
                .is_ok_and(crate::fingerprint::is_local_wan_gateway_ipv4)
        });
        out.push(HaUplinkSnapshot {
            interface: iface,
            device: u
                .device
                .map(|s| sanitize_label(&s, 32))
                .filter(|s| !s.is_empty()),
            proto: sanitize_label(&u.proto, 24),
            up: u.up,
            metric: u.metric,
            gateway_v4,
            gateway_v6: u
                .gateway_v6
                .filter(|g| g.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6())),
            cidrs,
            mwan3_status: u
                .mwan3_status
                .map(|s| sanitize_label(&s, 24))
                .filter(|s| !s.is_empty()),
            mwan3_tracking: u
                .mwan3_tracking
                .map(|s| sanitize_label(&s, 24))
                .filter(|s| !s.is_empty()),
            mwan3_score: u.mwan3_score,
            ha_mode: u
                .ha_mode
                .map(|s| sanitize_label(&s, 24))
                .filter(|s| !s.is_empty()),
            ha_role: u
                .ha_role
                .map(|s| sanitize_label(&s, 24))
                .filter(|s| !s.is_empty()),
            ha_state: u
                .ha_state
                .map(|s| sanitize_label(&s, 24))
                .filter(|s| !s.is_empty()),
            gateway_http_ok: gw_is_local && u.gateway_http_ok,
            gateway_https_ok: gw_is_local && u.gateway_https_ok,
            gateway_http_title: gw_is_local
                .then_some(u.gateway_http_title)
                .flatten()
                .map(|s| sanitize_label(&s, 80))
                .filter(|s| !s.is_empty()),
            gateway_https_cn: gw_is_local
                .then_some(u.gateway_https_cn)
                .flatten()
                .map(|s| sanitize_label(&s, 80))
                .filter(|s| !s.is_empty()),
        });
    }
    out.sort_by(|a, b| a.interface.cmp(&b.interface));
    out
}

fn sanitize_payload(mut raw: HaInventoryPayload) -> HaInventoryPayload {
    raw.origin = sanitize_label(&raw.origin, 64);
    let node = raw.node.map(sanitize_node_snapshot);
    let uplinks = sanitize_uplink_snapshots(raw.uplinks);
    let mut dedup: BTreeMap<MacAddr, HaDeviceRecord> = BTreeMap::new();
    for mut d in raw.devices {
        if !d.mac.is_usable_unicast() {
            continue;
        }
        d.hostname = sanitize_label(&d.hostname, 63);
        d.vendor = d
            .vendor
            .map(|s| sanitize_label(&s, 80))
            .filter(|s| !s.is_empty());
        d.vendor_source = d
            .vendor_source
            .map(|s| sanitize_label(&s, 24))
            .filter(|s| !s.is_empty());
        d.inferred_kind = d
            .inferred_kind
            .filter(|k| crate::uci::is_valid_device_kind(k));
        d.kind_source = d
            .kind_source
            .map(|s| sanitize_label(&s, 24))
            .filter(|s| !s.is_empty());
        d.kind_confidence = d
            .kind_confidence
            .filter(|c| matches!(c.as_str(), "high" | "medium" | "low"));
        d.fingerprint = d.fingerprint.and_then(|mut fp| {
            fp.ptr = fp
                .ptr
                .map(|s| sanitize_label(&s, 128))
                .filter(|s| !s.is_empty());
            fp.ssh_banner = fp
                .ssh_banner
                .map(|s| sanitize_label(&s, 128))
                .filter(|s| !s.is_empty());
            fp.http_title = fp
                .http_title
                .map(|s| sanitize_label(&s, 128))
                .filter(|s| !s.is_empty());
            fp.http_server = fp
                .http_server
                .map(|s| sanitize_label(&s, 128))
                .filter(|s| !s.is_empty());
            fp.https_cn = fp
                .https_cn
                .map(|s| sanitize_label(&s, 128))
                .filter(|s| !s.is_empty());
            if fp.http_title.is_some() || fp.http_server.is_some() {
                fp.http_ok = true;
            }
            if fp.https_cn.is_some() {
                fp.https_ok = true;
            }
            (!fp.is_empty()).then_some(fp)
        });
        let mut clean_addrs = Vec::new();
        for a in d.addresses {
            let Ok(ip) = a.ip.parse::<IpAddr>() else {
                continue;
            };
            if is_link_local_ip(ip) || ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            if clean_addrs.len() >= MAX_SYNC_ADDRS_PER_DEVICE {
                break;
            }
            clean_addrs.push(HaDeviceAddress {
                ip: ip.to_string(),
                segment_id: a
                    .segment_id
                    .map(|s| sanitize_label(&s, 64))
                    .filter(|s| !s.is_empty()),
                device: a
                    .device
                    .map(|s| sanitize_label(&s, 32))
                    .filter(|s| !s.is_empty()),
                last_seen: a.last_seen,
            });
        }
        clean_addrs.sort_by(|a, b| a.ip.cmp(&b.ip));
        clean_addrs.dedup_by(|a, b| a.ip == b.ip);
        d.addresses = clean_addrs;

        if dedup.len() < MAX_DEVICES || dedup.contains_key(&d.mac) {
            dedup.insert(d.mac, d);
        }
    }
    HaInventoryPayload {
        schema_version: HA_STATE_SCHEMA,
        exported_at: raw.exported_at,
        origin: raw.origin,
        node,
        uplinks,
        devices: dedup.into_values().collect(),
    }
}

const fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

struct Fnv1a64(u64);

impl Fnv1a64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    const fn new() -> Self {
        Self(Self::OFFSET)
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(Self::PRIME);
        }
    }

    fn update_str(&mut self, s: &str) {
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        self.update(&len.to_be_bytes());
        self.update(s.as_bytes());
    }

    fn update_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.update(&[1]);
                self.update_str(v);
            }
            None => self.update(&[0]),
        }
    }

    const fn finish(self) -> u64 {
        self.0
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = Fnv1a64::new();
    h.update(bytes);
    h.finish()
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(B64_ALPHABET[usize::from(b0 >> 2)] as char);
        out.push(B64_ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[usize::from(b2 & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> io::Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid base64 length",
        ));
    }
    let max_out = (bytes.len() / 4) * 3;
    if max_out > MAX_HA_JSON_BYTES + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "base64 payload exceeds limit",
        ));
    }
    let mut out = Vec::with_capacity(max_out);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let v0 = b64_val(chunk[0])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid base64 char"))?;
        let v1 = b64_val(chunk[1])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid base64 char"))?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid base64 padding",
                ));
            }
            break;
        }
        let v2 = b64_val(chunk[2])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid base64 char"))?;
        out.push((v1 << 4) | (v2 >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid base64 padding",
                ));
            }
            break;
        }
        let v3 = b64_val(chunk[3])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid base64 char"))?;
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeviceAddressView, DeviceView, SegmentView};
    use crate::netlink::NeighState;

    #[test]
    fn base64_roundtrip_and_rejection() {
        for len in 0..70usize {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 37 % 256).unwrap())
                .collect();
            let enc = b64_encode(&data);
            let dec = b64_decode(&enc).expect("decode");
            assert_eq!(dec, data);
        }
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("ab=c").is_err());
        assert!(b64_decode("ab!d").is_err());
    }

    #[test]
    fn uci_render_parse_roundtrip_and_digest_stability() {
        let mac = MacAddr::parse("00:00:5e:00:53:10").unwrap();
        let mut p1 = HaInventoryPayload {
            schema_version: HA_STATE_SCHEMA,
            exported_at: 1_700_000_000,
            origin: "router-a".into(),
            node: None,
            uplinks: Vec::new(),
            devices: vec![HaDeviceRecord {
                mac,
                first_seen: 1_699_000_000,
                last_seen: 1_700_000_000,
                hostname: "nas-lab".into(),
                vendor: Some("Synology".into()),
                vendor_source: Some("oui".into()),
                inferred_kind: Some("nas".into()),
                kind_source: Some("fingerprint".into()),
                kind_confidence: Some("medium".into()),
                fingerprint: Some(HostFingerprint {
                    ptr: Some("nas-lab.lan".into()),
                    ssh_banner: Some("SSH-2.0-OpenSSH_9.6".into()),
                    http_title: Some("Synology DiskStation".into()),
                    http_server: None,
                    https_cn: Some("nas-lab.lan".into()),
                    http_ok: true,
                    https_ok: true,
                    updated_at: 1_699_999_000,
                }),
                web_checked: true,
                addresses: vec![HaDeviceAddress {
                    ip: "192.0.2.10".into(),
                    segment_id: Some("lan:192.0.2.0/24".into()),
                    device: Some("br-lan".into()),
                    last_seen: 1_700_000_000,
                }],
            }],
        };

        let uci = render_ha_state_uci(&p1).expect("render");
        assert!(uci.contains("config state 'inventory'"));
        let parsed = parse_ha_state_uci(&uci).expect("parse").expect("some");
        assert_eq!(parsed, p1);

        // Corrupt checksum -> rejected.
        let tampered = uci.replace("option fnv1a '", "option fnv1a 'f");
        assert!(parse_ha_state_uci(&tampered).is_err());

        // Routine last_seen / exported_at / origin drift must NOT change semantic_digest.
        let d1 = p1.semantic_digest();
        p1.exported_at += 1800;
        p1.origin = "router-b".into();
        p1.devices[0].last_seen += 1800;
        p1.devices[0].addresses[0].last_seen += 1800;
        assert_eq!(p1.semantic_digest(), d1);

        // Changing hostname or IP MUST change semantic_digest.
        p1.devices[0].hostname = "nas-renamed".into();
        assert_ne!(p1.semantic_digest(), d1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn build_inventory_excludes_wan_and_link_local() {
        let lan_mac = MacAddr::parse("00:00:5e:00:53:20").unwrap();
        let wan_mac = MacAddr::parse("00:00:5e:00:53:99").unwrap();
        let content = TopologyContent {
            segments: vec![
                SegmentView {
                    id: "lan:192.0.2.0/24".into(),
                    interface: "lan".into(),
                    device: "br-lan".into(),
                    zone: Some("lan".into()),
                    is_wan: false,
                    link_kind: "bridge".into(),
                    vlan_id: None,
                    parent_device: None,
                    bridge_ports: vec![],
                    bond_slaves: vec![],
                    oper_up: true,
                    family: "ipv4".into(),
                    cidr: "192.0.2.0/24".into(),
                    router_ip: "192.0.2.1".into(),
                    probe_eligible: true,
                    probe_skip_reason: None,
                },
                SegmentView {
                    id: "wan:203.0.113.0/24".into(),
                    interface: "wan".into(),
                    device: "eth1".into(),
                    zone: Some("wan".into()),
                    is_wan: true,
                    link_kind: "ether".into(),
                    vlan_id: None,
                    parent_device: None,
                    bridge_ports: vec![],
                    bond_slaves: vec![],
                    oper_up: true,
                    family: "ipv4".into(),
                    cidr: "203.0.113.0/24".into(),
                    router_ip: "203.0.113.2".into(),
                    probe_eligible: false,
                    probe_skip_reason: Some("wan_zone".into()),
                },
            ],
            devices: vec![
                DeviceView {
                    mac: lan_mac,
                    locally_administered: false,
                    vendor: Some("LabCorp".into()),
                    vendor_source: Some("oui".into()),
                    inferred_kind: Some("server".into()),
                    kind_source: Some("fingerprint".into()),
                    kind_confidence: Some("medium".into()),
                    alias: "SecretAlias".into(),
                    hostname: "srv1".into(),
                    kind: "server".into(),
                    known: true,
                    links: Vec::new(),
                    switch_ports: None,
                    switch_only_linked: false,
                    group_id: None,
                    bridge_port: Some("lan1".into()),
                    first_seen: 100,
                    last_seen: 200,
                    sources: vec!["arp".into()],
                    addresses: vec![
                        DeviceAddressView {
                            ip: "192.0.2.20".into(),
                            family: "ipv4".into(),
                            segment_id: Some("lan:192.0.2.0/24".into()),
                            device: Some("br-lan".into()),
                            neigh_state: NeighState::Reachable,
                            last_seen: 200,
                            static_lease: false,
                            arp_seen: true,
                            ping_ok: Some(true),
                        },
                        DeviceAddressView {
                            ip: "fe80::1".into(),
                            family: "ipv6".into(),
                            segment_id: None,
                            device: Some("br-lan".into()),
                            neigh_state: NeighState::Stale,
                            last_seen: 200,
                            static_lease: false,
                            arp_seen: false,
                            ping_ok: None,
                        },
                    ],
                    wifi: None,
                    lldp: None,
                    fingerprint: None,
                },
                DeviceView {
                    mac: wan_mac,
                    locally_administered: false,
                    vendor: None,
                    vendor_source: None,
                    inferred_kind: None,
                    kind_source: None,
                    kind_confidence: None,
                    alias: String::new(),
                    hostname: "isp-gw".into(),
                    kind: String::new(),
                    known: false,
                    links: Vec::new(),
                    switch_ports: None,
                    switch_only_linked: false,
                    group_id: None,
                    bridge_port: None,
                    first_seen: 100,
                    last_seen: 200,
                    sources: vec!["netlink".into()],
                    addresses: vec![DeviceAddressView {
                        ip: "203.0.113.1".into(),
                        family: "ipv4".into(),
                        segment_id: Some("wan:203.0.113.0/24".into()),
                        device: Some("eth1".into()),
                        neigh_state: NeighState::Reachable,
                        last_seen: 200,
                        static_lease: false,
                        arp_seen: false,
                        ping_ok: None,
                    }],
                    wifi: None,
                    lldp: None,
                    fingerprint: None,
                },
            ],
            ..TopologyContent::default()
        };

        let inv = build_ha_inventory(&content, "master-node", 500);
        assert_eq!(inv.devices.len(), 1);
        assert_eq!(inv.devices[0].mac, lan_mac);
        assert_eq!(inv.devices[0].addresses.len(), 1);
        assert_eq!(inv.devices[0].addresses[0].ip, "192.0.2.20");
    }

    #[test]
    fn peer_node_uci_roundtrip_and_digest_ignores_timestamps() {
        let mut p = HaPeerNodePayload {
            schema_version: HA_STATE_SCHEMA,
            exported_at: 1_700_000_000,
            node: HaNodeSnapshot {
                hostname: "router-secondary".into(),
                addresses: vec!["192.0.2.2".into(), "198.18.88.2".into()],
                vips: vec!["192.0.2.5".into()],
                ha_state: Some("HEALTHY".into()),
                config_last_sync: Some(1_699_999_900),
                vrrp_instances: BTreeMap::from([("lan".into(), "BACKUP".into())]),
                ports: vec![NodePortView {
                    interface: "lan".into(),
                    device: "br-lan".into(),
                    mac: MacAddr::parse("02:00:00:00:00:bb").unwrap(),
                    ips: vec!["192.0.2.2".into()],
                    is_wan: false,
                }],
            },
            uplinks: vec![HaUplinkSnapshot {
                interface: "wanb".into(),
                device: Some("eth0".into()),
                proto: "dhcp".into(),
                up: true,
                metric: Some(20),
                gateway_v4: Some("203.0.113.1".into()),
                gateway_v6: None,
                cidrs: vec!["203.0.113.0/24".into()],
                mwan3_status: Some("online".into()),
                mwan3_tracking: Some("active".into()),
                mwan3_score: Some(5),
                ha_mode: Some("vrrp".into()),
                ha_role: Some("BACKUP".into()),
                ha_state: Some("up".into()),
                ..HaUplinkSnapshot::default()
            }],
        };
        let uci = render_ha_peer_uci(&p).expect("render peer");
        assert!(uci.contains("config state 'peer_node'"));
        let parsed = parse_ha_peer_uci(&uci).expect("parse peer").expect("some");
        assert_eq!(parsed, p);

        let d1 = p.semantic_digest();
        p.exported_at += 900;
        p.node.config_last_sync = Some(1_700_000_500);
        assert_eq!(p.semantic_digest(), d1);

        p.node.hostname = "router-secondary-2".into();
        assert_ne!(p.semantic_digest(), d1);
    }
}
