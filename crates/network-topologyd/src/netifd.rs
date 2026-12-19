// SPDX-License-Identifier: GPL-2.0-only
//! Parser for `OpenWrt` `netifd` (`ubus call network.interface dump`) and
//! firewall zone classification (non-WAN vs WAN).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::types::{Ipv4Cidr, Ipv6Cidr};
use crate::uci::FirewallZone;

/// Single IPv4 assignment reported by `netifd` on a logical interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetifdIpv4 {
    pub address: Ipv4Addr,
    pub mask: u8,
    pub cidr: Ipv4Cidr,
}

/// Single IPv6 assignment reported by `netifd` on a logical interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetifdIpv6 {
    pub address: Ipv6Addr,
    pub mask: u8,
    pub cidr: Ipv6Cidr,
}

/// Logical interface from `network.interface dump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetifdInterface {
    pub name: String,
    pub up: bool,
    pub proto: String,
    pub l3_device: Option<String>,
    pub device: Option<String>,
    pub metric: Option<u32>,
    pub ipv4_addrs: Vec<NetifdIpv4>,
    pub ipv6_addrs: Vec<NetifdIpv6>,
    pub gateway_v4: Option<Ipv4Addr>,
    pub gateway_v6: Option<Ipv6Addr>,
}

impl NetifdInterface {
    /// Preferred Linux L3 device name (`l3_device` falling back to `device`).
    #[must_use]
    pub fn effective_device(&self) -> Option<&str> {
        self.l3_device.as_deref().or(self.device.as_deref())
    }

    /// Primary IPv4 address from `netifd` (`ipv4-address[0]`).
    #[must_use]
    pub fn primary_ipv4(&self) -> Option<Ipv4Addr> {
        self.ipv4_addrs.first().map(|a| a.address)
    }

    /// Primary IPv4 address matching a specific subnet (used when one bridge carries multiple subnets).
    #[must_use]
    pub fn primary_ipv4_for_cidr(&self, cidr: Ipv4Cidr) -> Option<Ipv4Addr> {
        self.ipv4_addrs
            .iter()
            .find(|a| a.cidr == cidr)
            .map(|a| a.address)
    }
}

/// Parse the JSON object returned by `ubus call network.interface dump`.
#[must_use]
pub fn parse_netifd_dump(val: &Value) -> Vec<NetifdInterface> {
    let Some(arr) = val.get("interface").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr.iter().take(256) {
        let Some(name) = item.get("interface").and_then(Value::as_str) else {
            continue;
        };
        if name == "loopback" || name.is_empty() || name.len() > 64 {
            continue;
        }
        let up = item.get("up").and_then(Value::as_bool).unwrap_or(false);
        let proto = item
            .get("proto")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_owned();
        let l3_device = item
            .get("l3_device")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let device = item
            .get("device")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let metric = item
            .get("metric")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        let ipv4_addrs = parse_ipv4_addrs(item);
        let ipv6_addrs = parse_ipv6_addrs(item);
        let (gateway_v4, gateway_v6) = parse_default_gateways(item);

        out.push(NetifdInterface {
            name: name.to_owned(),
            up,
            proto,
            l3_device,
            device,
            metric,
            ipv4_addrs,
            ipv6_addrs,
            gateway_v4,
            gateway_v6,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn parse_ipv4_addrs(item: &Value) -> Vec<NetifdIpv4> {
    let mut ipv4_addrs = Vec::new();
    let Some(v4s) = item.get("ipv4-address").and_then(Value::as_array) else {
        return ipv4_addrs;
    };
    for entry in v4s.iter().take(32) {
        if let (Some(addr_s), Some(mask_u)) = (
            entry.get("address").and_then(Value::as_str),
            entry.get("mask").and_then(Value::as_u64),
        ) {
            if let (Ok(addr), Ok(mask)) = (addr_s.parse::<Ipv4Addr>(), u8::try_from(mask_u)) {
                if let Some(cidr) = Ipv4Cidr::new(addr, mask) {
                    ipv4_addrs.push(NetifdIpv4 {
                        address: addr,
                        mask,
                        cidr,
                    });
                }
            }
        }
    }
    ipv4_addrs
}

fn parse_ipv6_addrs(item: &Value) -> Vec<NetifdIpv6> {
    let mut ipv6_addrs = Vec::new();
    for key in ["ipv6-address", "ipv6-prefix-assignment"] {
        let Some(v6s) = item.get(key).and_then(Value::as_array) else {
            continue;
        };
        for entry in v6s.iter().take(32) {
            let addr_opt = entry
                .get("local-address")
                .and_then(|la| la.get("address"))
                .and_then(Value::as_str)
                .or_else(|| entry.get("address").and_then(Value::as_str));
            let mask_opt = entry
                .get("local-address")
                .and_then(|la| la.get("mask"))
                .and_then(Value::as_u64)
                .or_else(|| entry.get("mask").and_then(Value::as_u64));
            if let (Some(addr_s), Some(mask_u)) = (addr_opt, mask_opt) {
                if let (Ok(addr), Ok(mask)) = (addr_s.parse::<Ipv6Addr>(), u8::try_from(mask_u)) {
                    if let Some(cidr) = Ipv6Cidr::new(addr, mask) {
                        let rec = NetifdIpv6 {
                            address: addr,
                            mask,
                            cidr,
                        };
                        if !ipv6_addrs.contains(&rec) {
                            ipv6_addrs.push(rec);
                        }
                    }
                }
            }
        }
    }
    ipv6_addrs
}

fn parse_default_gateways(item: &Value) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut gateway_v4 = None;
    let mut gateway_v6 = None;
    let Some(routes) = item.get("route").and_then(Value::as_array) else {
        return (None, None);
    };
    for r in routes.iter().take(64) {
        let target = r.get("target").and_then(Value::as_str).unwrap_or("");
        let mask = r.get("mask").and_then(Value::as_u64).unwrap_or(99);
        let nexthop = r.get("nexthop").and_then(Value::as_str).unwrap_or("");
        if mask == 0 && (target == "0.0.0.0" || target == "::") {
            match nexthop.parse::<IpAddr>() {
                Ok(IpAddr::V4(gw)) if !gw.is_unspecified() => gateway_v4 = Some(gw),
                Ok(IpAddr::V6(gw)) if !gw.is_unspecified() => gateway_v6 = Some(gw),
                _ => {}
            }
        }
    }
    (gateway_v4, gateway_v6)
}

/// Mapping from logical interface name to firewall zone and WAN flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneAssignment {
    pub zone_name: String,
    pub is_wan: bool,
}

/// Build lookup map `logical_interface -> ZoneAssignment` from parsed firewall zones.
#[must_use]
pub fn map_interfaces_to_zones(zones: &[FirewallZone]) -> BTreeMap<String, ZoneAssignment> {
    let mut map = BTreeMap::new();
    for z in zones {
        for net in &z.networks {
            // If an interface appears in multiple zones and any is WAN, treat as WAN (fail-safe).
            let entry = map.entry(net.clone()).or_insert_with(|| ZoneAssignment {
                zone_name: z.name.clone(),
                is_wan: z.is_wan,
            });
            if z.is_wan {
                entry.is_wan = true;
                entry.zone_name.clone_from(&z.name);
            }
        }
    }
    map
}

/// Determine whether a logical interface is WAN-side (never actively probed).
#[must_use]
pub fn is_interface_wan(iface_name: &str, zone_map: &BTreeMap<String, ZoneAssignment>) -> bool {
    if let Some(z) = zone_map.get(iface_name) {
        if z.is_wan {
            return true;
        }
    }
    let lower = iface_name.to_ascii_lowercase();
    lower == "wan" || lower == "wan6" || lower.starts_with("wan")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uci::parse_firewall_zones;

    #[test]
    fn parses_multi_subnet_bridge_and_wan_interface() {
        let dump = serde_json::json!({
            "interface": [
                {
                    "interface": "loopback",
                    "up": true,
                    "proto": "static",
                    "l3_device": "lo",
                    "ipv4-address": [{"address": "127.0.0.1", "mask": 8}]
                },
                {
                    "interface": "lan",
                    "up": true,
                    "proto": "static",
                    "l3_device": "br-lan",
                    "ipv4-address": [
                        {"address": "192.0.2.1", "mask": 24},
                        {"address": "198.51.100.1", "mask": 24}
                    ],
                    "ipv6-address": [{"address": "2001:db8:1::1", "mask": 64}]
                },
                {
                    "interface": "wan",
                    "up": true,
                    "proto": "dhcp",
                    "l3_device": "eth0",
                    "metric": 10,
                    "ipv4-address": [{"address": "203.0.113.2", "mask": 24}],
                    "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}]
                }
            ]
        });

        let ifaces = parse_netifd_dump(&dump);
        assert_eq!(ifaces.len(), 2, "loopback skipped");
        assert_eq!(ifaces[0].name, "lan");
        assert_eq!(ifaces[0].ipv4_addrs.len(), 2);
        assert_eq!(ifaces[0].primary_ipv4(), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(ifaces[1].gateway_v4, Some(Ipv4Addr::new(203, 0, 113, 1)));

        let zones = parse_firewall_zones(
            "config zone\n\toption name 'lan'\n\tlist network 'lan'\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\toption masq '1'\n",
        );
        let zmap = map_interfaces_to_zones(&zones);
        assert!(!is_interface_wan("lan", &zmap));
        assert!(is_interface_wan("wan", &zmap));
        assert!(is_interface_wan("wan_lte", &zmap));
    }
}
