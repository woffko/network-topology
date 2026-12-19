// SPDX-License-Identifier: GPL-2.0-only
//! DHCP lease collectors: dnsmasq leasefile, Kea memfile CSV (`.2` + active),
//! `odhcpd` (`ubus call dhcp ipv6leases`), and UCI static hosts (`/etc/config/dhcp`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde_json::Value;

use crate::types::{sanitize_label, MacAddr};
use crate::uci::{read_bounded_file, StaticHost};

const MAX_LEASES: usize = 8192;

/// Origin of a dynamic DHCP lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeaseSource {
    Dnsmasq,
    Kea,
    Odhcpd,
}

impl LeaseSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dnsmasq => "dnsmasq",
            Self::Kea => "kea",
            Self::Odhcpd => "odhcpd",
        }
    }
}

/// Active DHCP lease normalized across dnsmasq, Kea, and odhcpd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseEntry {
    pub ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub hostname: String,
    pub expires_at: u64,
    pub source: LeaseSource,
}

/// Aggregated lease state across all sources.
#[derive(Debug, Clone, Default)]
pub struct LeaseTable {
    pub dnsmasq: BTreeMap<IpAddr, LeaseEntry>,
    pub kea: BTreeMap<IpAddr, LeaseEntry>,
    pub odhcpd: BTreeMap<IpAddr, LeaseEntry>,
    pub static_hosts: Vec<StaticHost>,
}

impl LeaseTable {
    /// Iterate over all dynamic leases deterministically (Kea, dnsmasq, odhcpd).
    pub fn all_dynamic(&self) -> impl Iterator<Item = &LeaseEntry> {
        self.kea
            .values()
            .chain(self.dnsmasq.values())
            .chain(self.odhcpd.values())
    }
}

/// Parse a `dnsmasq` leasefile (`/tmp/dhcp.leases` or UCI `leasefile`).
/// Lines format: `<expiry> <mac> <ip> <hostname|*> <client-id|*>`.
#[must_use]
pub fn parse_dnsmasq_leases(text: &str, now_epoch: u64) -> BTreeMap<IpAddr, LeaseEntry> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if map.len() >= MAX_LEASES {
            break;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(exp_s) = parts.next() else {
            continue;
        };
        let Some(mac_s) = parts.next() else {
            continue;
        };
        let Some(ip_s) = parts.next() else {
            continue;
        };
        let host_s = parts.next().unwrap_or("*");

        let Ok(expires_at) = exp_s.parse::<u64>() else {
            continue;
        };
        if expires_at != 0 && now_epoch > 0 && expires_at <= now_epoch {
            continue;
        }
        let Ok(ip) = ip_s.parse::<IpAddr>() else {
            continue;
        };
        let mac = MacAddr::parse(mac_s).filter(|m| m.is_usable_unicast());
        let hostname = if host_s == "*" {
            String::new()
        } else {
            sanitize_hostname(host_s)
        };
        map.insert(
            ip,
            LeaseEntry {
                ip,
                mac,
                hostname,
                expires_at,
                source: LeaseSource::Dnsmasq,
            },
        );
    }
    map
}

/// Parse Kea memfile IPv4 CSV (`kea-leases4.csv.2` followed by `kea-leases4.csv`).
///
/// Kea writes an append-only log: later lines for the same `address` supersede earlier lines.
/// A row with `valid_lifetime == 0`, `state != 0` (declined/expired-reclaimed), or
/// `expire <= now_epoch` removes any prior active lease for that IP.
#[must_use]
pub fn parse_kea_leases_csv(
    older_csv: Option<&str>,
    active_csv: Option<&str>,
    now_epoch: u64,
) -> BTreeMap<IpAddr, LeaseEntry> {
    let mut map = BTreeMap::new();
    if let Some(older) = older_csv {
        apply_kea_csv_chunk(older, now_epoch, &mut map);
    }
    if let Some(active) = active_csv {
        apply_kea_csv_chunk(active, now_epoch, &mut map);
    }
    map
}

fn apply_kea_csv_chunk(text: &str, now_epoch: u64, map: &mut BTreeMap<IpAddr, LeaseEntry>) {
    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        return;
    };
    let headers = parse_csv_row(header_line);
    let idx_addr = headers.iter().position(|h| h == "address");
    let idx_hw = headers.iter().position(|h| h == "hwaddr");
    let idx_life = headers.iter().position(|h| h == "valid_lifetime");
    let idx_exp = headers.iter().position(|h| h == "expire");
    let idx_host = headers.iter().position(|h| h == "hostname");
    let idx_state = headers.iter().position(|h| h == "state");

    let (Some(i_addr), Some(i_hw), Some(i_life), Some(i_exp)) =
        (idx_addr, idx_hw, idx_life, idx_exp)
    else {
        return;
    };

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = parse_csv_row(trimmed);
        let Some(addr_s) = cols.get(i_addr) else {
            continue;
        };
        let Ok(ipv4) = addr_s.parse::<Ipv4Addr>() else {
            continue;
        };
        let ip = IpAddr::V4(ipv4);

        let valid_lifetime = cols
            .get(i_life)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let expire = cols
            .get(i_exp)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let state = idx_state
            .and_then(|i| cols.get(i))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);

        // Kea marks released/deleted leases with valid_lifetime == 0 and expired/declined with state != 0.
        if valid_lifetime == 0 || state != 0 || (now_epoch > 0 && expire > 0 && expire <= now_epoch)
        {
            map.remove(&ip);
            continue;
        }

        if map.len() >= MAX_LEASES && !map.contains_key(&ip) {
            continue;
        }
        let mac = cols
            .get(i_hw)
            .and_then(|s| MacAddr::parse(s))
            .filter(|m| m.is_usable_unicast());
        let hostname = idx_host
            .and_then(|i| cols.get(i))
            .map(|s| sanitize_hostname(s))
            .unwrap_or_default();

        map.insert(
            ip,
            LeaseEntry {
                ip,
                mac,
                hostname,
                expires_at: expire,
                source: LeaseSource::Kea,
            },
        );
    }
}

/// Minimal RFC 4180 CSV line parser handling quoted fields with embedded commas and `""`.
fn parse_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::with_capacity(12);
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == ',' {
            cols.push(std::mem::take(&mut cur));
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
        } else {
            cur.push(c);
        }
    }
    cols.push(cur);
    cols
}

/// Parse `ubus call dhcp ipv6leases` JSON response from `odhcpd`.
#[must_use]
pub fn parse_odhcpd_ipv6leases(val: &Value, now_epoch: u64) -> BTreeMap<IpAddr, LeaseEntry> {
    let mut map = BTreeMap::new();
    let Some(devices) = val.get("device").and_then(Value::as_object) else {
        return map;
    };
    for dev_obj in devices.values().take(64) {
        let Some(leases) = dev_obj.get("leases").and_then(Value::as_array) else {
            continue;
        };
        for lease in leases.iter().take(1024) {
            if map.len() >= MAX_LEASES {
                break;
            }
            let valid = lease.get("valid").and_then(Value::as_i64).unwrap_or(0);
            if valid < 0 {
                continue;
            }
            let expires_at = u64::try_from(valid)
                .ok()
                .map_or(0, |v| now_epoch.saturating_add(v));
            let hostname = lease
                .get("hostname")
                .and_then(Value::as_str)
                .map(sanitize_hostname)
                .unwrap_or_default();
            let mac = lease
                .get("mac")
                .and_then(Value::as_str)
                .and_then(MacAddr::parse)
                .or_else(|| {
                    lease
                        .get("duid")
                        .and_then(Value::as_str)
                        .and_then(mac_from_duid)
                })
                .filter(|m| m.is_usable_unicast());

            let Some(addrs) = lease.get("ipv6-addr").and_then(Value::as_array) else {
                continue;
            };
            for a in addrs.iter().take(16) {
                let Some(ip_s) = a.get("address").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(v6) = ip_s.parse::<Ipv6Addr>() else {
                    continue;
                };
                let ip = IpAddr::V6(v6);
                map.insert(
                    ip,
                    LeaseEntry {
                        ip,
                        mac,
                        hostname: hostname.clone(),
                        expires_at,
                        source: LeaseSource::Odhcpd,
                    },
                );
            }
        }
    }
    map
}

/// Extract Ethernet MAC from `DHCPv6` DUID-LLT (type 1, hwtype 1) or DUID-LL (type 3, hwtype 1).
fn mac_from_duid(duid_hex: &str) -> Option<MacAddr> {
    let hex = duid_hex.trim();
    if hex.len() < 20 || hex.len() % 2 != 0 || hex.len() > 64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        bytes.push(b);
    }
    if bytes.len() < 10 {
        return None;
    }
    let duid_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    let hw_type = u16::from_be_bytes([bytes[2], bytes[3]]);
    if hw_type != 1 {
        return None;
    }
    // DUID-LLT: 2-byte type (1) + 2-byte hwtype (1) + 4-byte time + 6-byte MAC = 14 bytes.
    // DUID-LL:  2-byte type (3) + 2-byte hwtype (1) + 6-byte MAC = 10 bytes.
    let mac_slice = match duid_type {
        1 if bytes.len() == 14 => &bytes[8..14],
        3 if bytes.len() == 10 => &bytes[4..10],
        _ => return None,
    };
    Some(MacAddr::new([
        mac_slice[0],
        mac_slice[1],
        mac_slice[2],
        mac_slice[3],
        mac_slice[4],
        mac_slice[5],
    ]))
}

fn sanitize_hostname(raw: &str) -> String {
    let stripped = raw.trim().trim_end_matches('.');
    sanitize_label(stripped, 63)
}

/// Load dnsmasq leasefile from disk if present.
#[must_use]
pub fn load_dnsmasq_file(path: &Path, now_epoch: u64) -> BTreeMap<IpAddr, LeaseEntry> {
    match read_bounded_file(path) {
        Ok(text) => parse_dnsmasq_leases(&text, now_epoch),
        Err(_) => BTreeMap::new(),
    }
}

/// Load Kea memfile CSV pair (`<path>.2` and `<path>`) from disk if present.
#[must_use]
pub fn load_kea_files(active_path: &Path, now_epoch: u64) -> BTreeMap<IpAddr, LeaseEntry> {
    let older_path = Path::new(&format!("{}.2", active_path.display())).to_path_buf();
    let older = read_bounded_file(&older_path).ok();
    let active = read_bounded_file(active_path).ok();
    parse_kea_leases_csv(older.as_deref(), active.as_deref(), now_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_valid_dnsmasq_leasefiles() {
        assert!(parse_dnsmasq_leases("", 1000).is_empty());

        let text = "\
1797700000 02:00:00:00:00:10 192.0.2.10 host-alpha 01:02:00:00:00:00:10
1797700000 02:00:00:00:00:11 192.0.2.11 * *
500 02:00:00:00:00:12 192.0.2.12 expired-host *
0 02:00:00:00:00:13 192.0.2.13 infinite-host *
";
        let leases = parse_dnsmasq_leases(text, 1_797_650_000);
        assert_eq!(leases.len(), 3, "expired lease skipped, infinite kept");
        let l10 = &leases[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))];
        assert_eq!(l10.hostname, "host-alpha");
        let l11 = &leases[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))];
        assert_eq!(l11.hostname, "");
    }

    #[test]
    fn kea_csv_handles_updates_deletes_expired_and_rotated_file() {
        let older = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.20,02:00:00:00:00:20,,3600,1797700000,1,0,0,old-host.,0,\"{\"\"note\"\":\"\"a,b\"\"}\",0
192.0.2.21,02:00:00:00:00:21,,3600,1797700000,1,0,0,released-host,0,,0
";
        let active = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.21,02:00:00:00:00:21,,0,1797650001,1,0,0,released-host,0,,0
192.0.2.22,02:00:00:00:00:22,,3600,1797700000,1,0,0,reclaimed-host,2,,0
192.0.2.23,02:00:00:00:00:23,,3600,1797700000,1,0,0,fresh-host.lan.,0,,0
192.0.2.24,02:00:00:00:00:24,,3600,1000,1,0,0,expired-kea,0,,0
";
        let leases = parse_kea_leases_csv(Some(older), Some(active), 1_797_650_000);
        assert_eq!(leases.len(), 2);
        assert_eq!(
            leases[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))].hostname,
            "old-host"
        );
        assert_eq!(
            leases[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 23))].hostname,
            "fresh-host.lan"
        );
        assert!(!leases.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21))));
        assert!(!leases.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22))));
        assert!(!leases.contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 24))));
    }

    #[test]
    fn odhcpd_ipv6leases_extracts_hostname_and_duid_mac() {
        let json = serde_json::json!({
            "device": {
                "br-lan": {
                    "leases": [
                        {
                            "duid": "000100012c000001020000000030",
                            "hostname": "v6-client",
                            "valid": 3600,
                            "ipv6-addr": [{"address": "2001:db8::30", "prefix-length": 128}]
                        }
                    ]
                }
            }
        });
        let leases = parse_odhcpd_ipv6leases(&json, 1_797_650_000);
        assert_eq!(leases.len(), 1);
        let ip: IpAddr = "2001:db8::30".parse().expect("v6");
        assert_eq!(leases[&ip].hostname, "v6-client");
        assert_eq!(
            leases[&ip].mac,
            Some(MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x30]))
        );
    }
}
