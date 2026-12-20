// SPDX-License-Identifier: GPL-2.0-only
//! High-Availability (`ha-cluster`) state tracking, role gating, and VIP/peer classification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::netlink::NetlinkState;
use crate::types::sanitize_label;
use crate::uci::HaClusterUci;

/// Hold last `ha-cluster` ubus answer for up to 180 seconds on transient errors.
const HOLD_TIMEOUT_SEC: u64 = 180;

/// Effective HA role of this router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRole {
    Standalone,
    Master,
    Backup,
    Unknown,
}

impl HaRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Master => "master",
            Self::Backup => "backup",
            Self::Unknown => "unknown",
        }
    }

    /// True ONLY when this router is allowed to send active probes.
    /// HA `Backup` and `Unknown` (when HA is configured) stay strictly passive.
    #[must_use]
    pub const fn allows_active_probe(self) -> bool {
        matches!(self, Self::Standalone | Self::Master)
    }
}

/// Remote HA peer reported by `ha-cluster`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaPeer {
    pub name: String,
    pub address: IpAddr,
    pub online: bool,
}

/// Per-uplink HA tracking reported by `ha-cluster` (`uplinks[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaUplinkState {
    pub interface: String,
    pub mode: Option<String>,
    pub role: Option<String>,
    pub vrrp_instance: Option<String>,
    pub desired: Option<String>,
    pub state: Option<String>,
}

/// Parsed snapshot of one `ubus call ha-cluster status` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaStatusPayload {
    pub role: HaRole,
    pub cluster_state: Option<String>,
    pub config_last_sync: Option<u64>,
    pub instances: BTreeMap<String, String>,
    pub uplinks: BTreeMap<String, HaUplinkState>,
    pub peers: Vec<HaPeer>,
    pub vips: BTreeSet<IpAddr>,
}

/// Combined live HA topology state.
#[derive(Debug, Clone)]
pub struct HaState {
    pub ha_present: bool,
    pub role: HaRole,
    pub cluster_state: Option<String>,
    pub config_last_sync: Option<u64>,
    pub instances: BTreeMap<String, String>,
    pub uplinks: BTreeMap<String, HaUplinkState>,
    pub ubus_available: bool,
    pub last_ubus_mono_sec: Option<u64>,
    pub last_ubus_role: Option<HaRole>,
    pub peers: Vec<HaPeer>,
    pub vips: BTreeSet<IpAddr>,
    pub peer_addresses: BTreeSet<IpAddr>,
}

impl Default for HaState {
    fn default() -> Self {
        Self {
            ha_present: false,
            role: HaRole::Standalone,
            cluster_state: None,
            config_last_sync: None,
            instances: BTreeMap::new(),
            uplinks: BTreeMap::new(),
            ubus_available: false,
            last_ubus_mono_sec: None,
            last_ubus_role: None,
            peers: Vec::new(),
            vips: BTreeSet::new(),
            peer_addresses: BTreeSet::new(),
        }
    }
}

impl HaState {
    /// Recompute combined HA state from UCI config, optional latest ubus payload, and netlink secondary IPs.
    pub fn update(
        &mut self,
        uci: Option<&HaClusterUci>,
        ubus_payload: Option<&HaStatusPayload>,
        netlink: &NetlinkState,
        now_mono_sec: u64,
    ) {
        let mut vips = BTreeSet::new();
        let mut peer_addrs = BTreeSet::new();
        let mut peers = Vec::new();

        // Always fold in kernel IFA_F_SECONDARY addresses as VIP/secondary candidates.
        for sec_ip in netlink.secondary_ips() {
            vips.insert(sec_ip);
        }

        let uci_enabled = uci.is_some_and(|u| u.enabled);
        if let Some(u) = uci {
            for &vip in &u.vips {
                vips.insert(vip);
            }
            for &peer_ip in &u.peer_addresses {
                peer_addrs.insert(peer_ip);
            }
        }

        if let Some(payload) = ubus_payload {
            self.ha_present = true;
            self.ubus_available = true;
            self.last_ubus_mono_sec = Some(now_mono_sec);
            self.last_ubus_role = Some(payload.role);
            self.role = payload.role;
            self.cluster_state.clone_from(&payload.cluster_state);
            self.config_last_sync = payload.config_last_sync;
            self.instances.clone_from(&payload.instances);
            self.uplinks.clone_from(&payload.uplinks);
            for &vip in &payload.vips {
                vips.insert(vip);
            }
            for p in &payload.peers {
                peer_addrs.insert(p.address);
                peers.push(p.clone());
            }
        } else if uci_enabled || self.last_ubus_mono_sec.is_some() {
            // A missed RPC must never promote a former HA node to standalone.
            self.ha_present = true;
            self.ubus_available = false;
            self.cluster_state = None;
            self.instances.clear();
            self.uplinks.clear();
            vips.extend(&self.vips);
            peer_addrs.extend(&self.peer_addresses);
            self.role = match (self.last_ubus_mono_sec, self.last_ubus_role) {
                (Some(ts), Some(HaRole::Backup))
                    if now_mono_sec.saturating_sub(ts) <= HOLD_TIMEOUT_SEC =>
                {
                    HaRole::Backup
                }
                _ => HaRole::Unknown,
            };
        } else {
            // Standalone router without `ha-cluster`.
            self.ha_present = false;
            self.ubus_available = false;
            self.cluster_state = None;
            self.config_last_sync = None;
            self.instances.clear();
            self.uplinks.clear();
            self.role = HaRole::Standalone;
        }

        // Synthesize peer entries for UCI peer addresses not already present in ubus peers.
        for &ip in &peer_addrs {
            if !peers.iter().any(|p| p.address == ip) {
                peers.push(HaPeer {
                    name: format!("peer-{ip}"),
                    address: ip,
                    online: false,
                });
            }
        }
        peers.sort_by_key(|p| p.address);

        self.vips = vips;
        self.peer_addresses = peer_addrs;
        self.peers = peers;
    }

    /// True if `ip` MUST NEVER be used as an active probe source IP (VIP, HA peer, or `IFA_F_SECONDARY`).
    #[must_use]
    pub fn is_forbidden_probe_source(
        &self,
        ip: IpAddr,
        ifindex: u32,
        netlink: &NetlinkState,
    ) -> bool {
        self.vips.contains(&ip)
            || self.peer_addresses.contains(&ip)
            || !netlink
                .addrs
                .values()
                .any(|addr| addr.ifindex == ifindex && addr.ip == ip)
            || netlink.is_secondary_addr(ifindex, ip)
    }

    /// True if `ip` belongs to router infrastructure (local router address, VIP, or HA peer)
    /// and must be displayed under `nodes` rather than `devices`.
    #[must_use]
    pub fn is_infrastructure_ip(&self, ip: IpAddr, local_ips: &[IpAddr]) -> bool {
        self.vips.contains(&ip)
            || self.peer_addresses.contains(&ip)
            || local_ips.binary_search(&ip).is_ok()
    }
}

/// Parse `ubus call ha-cluster status` JSON output safely.
#[must_use]
pub fn parse_ha_cluster_status(val: &Value) -> Option<HaStatusPayload> {
    let obj = val.as_object()?;
    if obj.is_empty() {
        return None;
    }

    let mut instances = BTreeMap::new();
    if let Some(inst_map) = obj.get("instances").and_then(Value::as_object) {
        for (name, st_val) in inst_map.iter().take(64) {
            if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
                continue;
            }
            if let Some(st) = st_val.as_str() {
                if !st.is_empty()
                    && st.len() <= 16
                    && st.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                {
                    instances.insert(name.clone(), st.to_owned());
                }
            }
        }
    }

    let mut role = match obj.get("role") {
        Some(val) => val.as_str().map_or(HaRole::Unknown, role_from_str),
        None => infer_role_from_instances(&instances),
    };

    if role == HaRole::Master
        && (instances.values().any(|st| st != "MASTER")
            || obj
                .get("instances")
                .is_some_and(|v| v.as_object().map(serde_json::Map::len) != Some(instances.len())))
    {
        role = HaRole::Unknown;
    }

    let mut peers = Vec::new();
    if let Some(arr) = obj.get("peers").and_then(Value::as_array) {
        for p in arr.iter().take(32) {
            let Some(addr_s) = p.get("address").and_then(Value::as_str) else {
                continue;
            };
            let Ok(address) = addr_s
                .split('/')
                .next()
                .unwrap_or("")
                .trim()
                .parse::<IpAddr>()
            else {
                continue;
            };
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .map(|s| sanitize_label(s, 63))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("peer-{address}"));
            let online = p.get("online").and_then(Value::as_bool).unwrap_or(false);
            peers.push(HaPeer {
                name,
                address,
                online,
            });
        }
    }

    let mut vips = BTreeSet::new();
    if let Some(arr) = obj.get("vips").and_then(Value::as_array) {
        for item in arr.iter().take(64) {
            let s = item
                .as_str()
                .or_else(|| item.get("address").and_then(Value::as_str))
                .or_else(|| item.get("ip").and_then(Value::as_str));
            if let Some(raw) = s {
                if let Ok(ip) = raw.split('/').next().unwrap_or("").trim().parse::<IpAddr>() {
                    vips.insert(ip);
                }
            }
        }
    }

    let cluster_state = obj
        .get("state")
        .and_then(Value::as_str)
        .map(|s| sanitize_label(s, 32))
        .filter(|s| !s.is_empty());

    let config_last_sync = obj
        .get("sync")
        .and_then(Value::as_object)
        .and_then(|s| s.get("config_last_sync"))
        .and_then(Value::as_u64)
        .filter(|&ts| ts > 0);

    let uplinks = parse_ha_uplinks(obj);

    if role == HaRole::Unknown && instances.is_empty() && peers.is_empty() && vips.is_empty() {
        return None;
    }

    Some(HaStatusPayload {
        role,
        cluster_state,
        config_last_sync,
        instances,
        uplinks,
        peers,
        vips,
    })
}

fn parse_ha_uplinks(obj: &serde_json::Map<String, Value>) -> BTreeMap<String, HaUplinkState> {
    let mut uplinks = BTreeMap::new();
    let Some(arr) = obj.get("uplinks").and_then(Value::as_array) else {
        return uplinks;
    };
    for item in arr.iter().take(32) {
        let Some(uobj) = item.as_object() else {
            continue;
        };
        let Some(iface) = uobj
            .get("interface")
            .or_else(|| uobj.get("name"))
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 32))
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let field = |k: &str| {
            uobj.get(k)
                .and_then(Value::as_str)
                .map(|s| sanitize_label(s, 32))
                .filter(|s| !s.is_empty())
        };
        uplinks.insert(
            iface.clone(),
            HaUplinkState {
                interface: iface,
                mode: field("mode"),
                role: field("role"),
                vrrp_instance: field("vrrp_instance"),
                desired: field("desired"),
                state: field("state"),
            },
        );
    }
    uplinks
}

fn role_from_str(raw: &str) -> HaRole {
    match raw.trim().to_ascii_uppercase().as_str() {
        "MASTER" => HaRole::Master,
        "BACKUP" | "FAULT" | "INIT" => HaRole::Backup,
        _ => HaRole::Unknown,
    }
}

fn infer_role_from_instances(instances: &BTreeMap<String, String>) -> HaRole {
    if instances.is_empty() {
        return HaRole::Unknown;
    }
    if instances.values().all(|s| s == "MASTER") {
        return HaRole::Master;
    }
    if instances
        .values()
        .all(|s| matches!(s.as_str(), "BACKUP" | "FAULT" | "INIT"))
    {
        return HaRole::Backup;
    }
    HaRole::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::AddrInfo;
    use std::net::Ipv4Addr;

    #[test]
    fn explicit_unknown_role_cannot_be_promoted_by_instance() {
        for role in [serde_json::json!("UNKNOWN"), serde_json::Value::Null] {
            let payload = parse_ha_cluster_status(&serde_json::json!({
                "role": role, "instances":{"a":"MASTER"}
            }))
            .unwrap();
            assert_eq!(payload.role, HaRole::Unknown);
        }
    }

    #[test]
    fn mixed_instances_and_lost_master_are_passive() {
        let payload = parse_ha_cluster_status(&serde_json::json!({
            "role":"MASTER", "instances":{"a":"MASTER","b":"BACKUP"}
        }))
        .unwrap();
        assert_eq!(payload.role, HaRole::Unknown);
        let master = parse_ha_cluster_status(&serde_json::json!({
            "role":"MASTER","vips":["192.0.2.5"]
        }))
        .unwrap();
        let mut ha = HaState::default();
        let nl = NetlinkState::default();
        ha.update(None, Some(&master), &nl, 1);
        for now in [2, 1000] {
            ha.update(None, None, &nl, now);
            assert!(!ha.role.allows_active_probe());
            assert_eq!(ha.vips, master.vips);
        }
    }

    #[test]
    fn standalone_router_allows_active_probe() {
        let nl = NetlinkState::default();
        let mut ha = HaState::default();
        ha.update(None, None, &nl, 100);
        assert!(!ha.ha_present);
        assert_eq!(ha.role, HaRole::Standalone);
        assert!(ha.role.allows_active_probe());
    }

    #[test]
    fn ha_backup_blocks_active_probe_and_holds_on_transient_miss() {
        let nl = NetlinkState::default();
        let uci = HaClusterUci {
            enabled: true,
            configured_role: Some("backup".to_owned()),
            peer_addresses: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]),
            vips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))]),
        };
        let status = parse_ha_cluster_status(&serde_json::json!({
            "role": "BACKUP",
            "instances": {"lan": "BACKUP"},
            "peers": [{"name": "primary", "address": "192.0.2.1", "online": true}],
            "vips": ["192.0.2.5/24"]
        }))
        .expect("parsed");

        let mut ha = HaState::default();
        ha.update(Some(&uci), Some(&status), &nl, 100);
        assert_eq!(ha.role, HaRole::Backup);
        assert!(!ha.role.allows_active_probe());

        // Transient ubus miss 30s later must hold BACKUP, never escalate!
        ha.update(Some(&uci), None, &nl, 130);
        assert_eq!(ha.role, HaRole::Backup);
        assert!(!ha.role.allows_active_probe());
    }

    #[test]
    fn vip_and_secondary_addrs_are_forbidden_probe_sources() {
        let mut nl = NetlinkState::default();
        nl.addrs.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
            AddrInfo {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                prefix_len: 24,
                scope: 0,
                flags: 0x80, // permanent primary
            },
        );
        nl.addrs.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)), 24),
            AddrInfo {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)),
                prefix_len: 24,
                scope: 0,
                flags: 0x01, // IFA_F_SECONDARY
            },
        );

        let uci = HaClusterUci {
            enabled: true,
            configured_role: Some("master".to_owned()),
            peer_addresses: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]),
            vips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))]),
        };
        let mut ha = HaState::default();
        ha.update(Some(&uci), None, &nl, 10);

        assert!(!ha.is_forbidden_probe_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10, &nl));
        assert!(ha.is_forbidden_probe_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)), 10, &nl));
        assert!(ha.is_forbidden_probe_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)), 10, &nl));
        assert!(ha.is_forbidden_probe_source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 10, &nl));
    }

    #[test]
    fn parses_ha_health_sync_and_per_uplink_state() {
        let payload = parse_ha_cluster_status(&serde_json::json!({
            "role": "MASTER",
            "state": "HEALTHY",
            "instances": { "lan": "MASTER", "wanb": "MASTER" },
            "peers": [{ "name": "backup", "address": "192.0.2.2", "online": true }],
            "uplinks": [{
                "name": "wan",
                "interface": "wan",
                "mode": "master",
                "vrrp_instance": "lan",
                "role": "MASTER",
                "desired": "up",
                "state": "up"
            }],
            "sync": { "config_last_sync": 1_797_694_762_u64 }
        }))
        .expect("parsed");
        assert_eq!(payload.role, HaRole::Master);
        assert_eq!(payload.cluster_state.as_deref(), Some("HEALTHY"));
        assert_eq!(payload.config_last_sync, Some(1_797_694_762));
        let wan = payload.uplinks.get("wan").expect("wan uplink");
        assert_eq!(wan.mode.as_deref(), Some("master"));
        assert_eq!(wan.role.as_deref(), Some("MASTER"));
        assert_eq!(wan.state.as_deref(), Some("up"));
    }
}
