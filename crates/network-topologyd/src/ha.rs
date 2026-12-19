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

/// Parsed snapshot of one `ubus call ha-cluster status` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaStatusPayload {
    pub role: HaRole,
    pub instances: BTreeMap<String, String>,
    pub peers: Vec<HaPeer>,
    pub vips: BTreeSet<IpAddr>,
}

/// Combined live HA topology state.
#[derive(Debug, Clone)]
pub struct HaState {
    pub ha_present: bool,
    pub role: HaRole,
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
            for &vip in &payload.vips {
                vips.insert(vip);
            }
            for p in &payload.peers {
                peer_addrs.insert(p.address);
                peers.push(p.clone());
            }
        } else if uci_enabled {
            self.ha_present = true;
            self.ubus_available = false;
            // Hold last confirmed ubus role briefly so a single transient timeout does not flap.
            let held = match (self.last_ubus_mono_sec, self.last_ubus_role) {
                (Some(ts), Some(r)) if now_mono_sec.saturating_sub(ts) <= HOLD_TIMEOUT_SEC => {
                    Some(r)
                }
                _ => None,
            };
            self.role = held.unwrap_or(HaRole::Unknown);
        } else if self
            .last_ubus_mono_sec
            .is_some_and(|ts| now_mono_sec.saturating_sub(ts) <= HOLD_TIMEOUT_SEC)
        {
            // `ha-cluster` was observed over ubus without local UCI file; hold briefly.
            self.ha_present = true;
            self.ubus_available = false;
            self.role = self.last_ubus_role.unwrap_or(HaRole::Unknown);
        } else {
            // Standalone router without `ha-cluster`.
            self.ha_present = false;
            self.ubus_available = false;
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

    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .map(role_from_str)
        .filter(|&r| r != HaRole::Unknown)
        .unwrap_or_else(|| infer_role_from_instances(&instances));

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

    if role == HaRole::Unknown && instances.is_empty() && peers.is_empty() && vips.is_empty() {
        return None;
    }

    Some(HaStatusPayload {
        role,
        instances,
        peers,
        vips,
    })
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
    if instances.values().any(|s| s == "MASTER") {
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
}
