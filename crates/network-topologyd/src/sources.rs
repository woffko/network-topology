// SPDX-License-Identifier: GPL-2.0-only
//! Optional topology sources: local `hostapd.*`, remote `apcontroller`,
//! `mwan3` uplink status, and on-demand OUI vendor lookup (`arp-scan-database`).
//!
//! All parsers treat incoming JSON and files as untrusted: strict size caps,
//! explicit field allowlists (never storing credentials, SSH keys, or keyfile
//! paths), and control-character sanitization on every string.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{sanitize_label, MacAddr};

const MAX_APS: usize = 64;
const MAX_CLIENTS_PER_AP: usize = 512;
const MAX_MWAN3_INTERFACES: usize = 32;
const MAX_OUI_CACHE_ENTRIES: usize = 2048;
const MAX_OUI_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Default path installed by `OpenWrt`'s `arp-scan-database` package.
pub const DEFAULT_OUI_PATH: &str = "/usr/share/arp-scan/ieee-oui.txt";

/// Wireless access point summary (local `hostapd` BSS or remote `apcontroller` AP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPointInfo {
    pub id: String,
    pub name: String,
    pub source: String,
    pub interface: Option<String>,
    pub ip: Option<String>,
    pub mac: Option<MacAddr>,
    pub model: Option<String>,
    pub software: Option<String>,
    pub online: bool,
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub channels_2g: Option<String>,
    pub channels_5g: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels_6g: Option<String>,
    pub client_count: usize,
    pub uptime_sec: Option<u64>,
}

/// Wireless client association observed via `hostapd` or `apcontroller`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiClientInfo {
    pub mac: MacAddr,
    pub ap_id: String,
    pub ap_name: String,
    pub ssid: String,
    pub band: String,
    pub signal_dbm: Option<i32>,
    pub ip: Option<IpAddr>,
    pub hostname: String,
    pub source: String,
}

/// Aggregated result from either `hostapd` or `apcontroller`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiSnapshot {
    pub aps: Vec<AccessPointInfo>,
    pub clients: BTreeMap<MacAddr, WifiClientInfo>,
}

/// `mwan3` status for a single logical WAN interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mwan3InterfaceStatus {
    pub interface: String,
    pub status: String,
    pub tracking: String,
    pub score: Option<i32>,
    pub uptime_sec: Option<u64>,
    pub online_sec: Option<u64>,
    pub enabled: bool,
    pub up: bool,
}

/// Map Wi-Fi center frequency (MHz) to human band label (`"2.4"`, `"5"`, `"6"`).
#[must_use]
pub const fn freq_to_band(freq_mhz: u32) -> &'static str {
    if freq_mhz >= 5925 {
        "6"
    } else if freq_mhz >= 4900 {
        "5"
    } else if freq_mhz >= 2400 {
        "2.4"
    } else {
        "unknown"
    }
}

/// Parse one local `hostapd.<ifname>` (`get_status` + `get_clients`) pair.
#[must_use]
pub fn parse_hostapd_bss(
    ubus_path: &str,
    status_val: &Value,
    clients_val: &Value,
) -> (AccessPointInfo, Vec<WifiClientInfo>) {
    let ifname = ubus_path
        .strip_prefix("hostapd.")
        .unwrap_or(ubus_path)
        .trim();
    let safe_if = sanitize_label(ifname, 32);

    let ssid = status_val
        .get("ssid")
        .and_then(Value::as_str)
        .map(|s| sanitize_label(s, 32))
        .filter(|s| !s.is_empty());
    let bssid = status_val
        .get("bssid")
        .and_then(Value::as_str)
        .and_then(MacAddr::parse)
        .filter(|m| m.is_usable_unicast());
    let freq = status_val
        .get("freq")
        .and_then(Value::as_u64)
        .or_else(|| clients_val.get("freq").and_then(Value::as_u64))
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let channel = status_val
        .get("channel")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&c| c > 0);
    let status_text = status_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let online =
        status_text.eq_ignore_ascii_case("ENABLED") || status_text.eq_ignore_ascii_case("UP");

    let band = freq_to_band(freq);
    let ap_id = format!("hostapd:{safe_if}");
    let ap_name = ssid.clone().unwrap_or_else(|| safe_if.clone());

    let mut clients = Vec::new();
    if let Some(map) = clients_val.get("clients").and_then(Value::as_object) {
        for (mac_s, info) in map.iter().take(MAX_CLIENTS_PER_AP) {
            let Some(mac) = MacAddr::parse(mac_s).filter(|m| m.is_usable_unicast()) else {
                continue;
            };
            let assoc = info.get("assoc").and_then(Value::as_bool).unwrap_or(true);
            let authorized = info
                .get("authorized")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !assoc && !authorized {
                continue;
            }
            // hostapd encodes signal as a signed dBm value inside u32 blobmsg on some builds.
            let signal_dbm = info
                .get("signal")
                .and_then(Value::as_i64)
                .map(normalize_signal_dbm)
                .filter(|&s| (-120..=0).contains(&s));
            clients.push(WifiClientInfo {
                mac,
                ap_id: ap_id.clone(),
                ap_name: ap_name.clone(),
                ssid: ssid.clone().unwrap_or_default(),
                band: band.to_owned(),
                signal_dbm,
                ip: None,
                hostname: String::new(),
                source: "hostapd".to_owned(),
            });
        }
    }

    let ap = AccessPointInfo {
        id: ap_id,
        name: ap_name,
        source: "hostapd".to_owned(),
        interface: Some(safe_if),
        ip: None,
        mac: bssid,
        model: None,
        software: None,
        online,
        ssid,
        band: (band != "unknown").then(|| band.to_owned()),
        channel,
        channels_2g: None,
        channels_5g: None,
        channels_6g: None,
        client_count: clients.len(),
        uptime_sec: None,
    };
    (ap, clients)
}

fn normalize_signal_dbm(raw: i64) -> i32 {
    if raw > 0x7fff_ffff && raw <= 0xffff_ffff {
        i32::try_from(raw - (1i64 << 32)).unwrap_or(0)
    } else {
        i32::try_from(raw).unwrap_or(0)
    }
}

/// Parse `ubus call apcontroller status` JSON response.
///
/// Strictly allowlists public operational fields (`name`, `hostname`, `ipaddr`,
/// `mac`, `model`, `software`, `channels2g`, `channels5g`, `status`, `uptime`,
/// `clientslist2g`, `clientslist5g`). Never reads or stores `username`,
/// `keyfile`, `usekeyfile`, `autokeysetup`, `authmode`, or SSH ports.
#[must_use]
pub fn parse_apcontroller_status(val: &Value) -> WifiSnapshot {
    let mut snap = WifiSnapshot::default();
    let Some(hosts) = val.get("hosts").and_then(Value::as_array) else {
        return snap;
    };

    let mut ids = BTreeSet::new();
    for host in hosts.iter().take(MAX_APS) {
        if host.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let raw_name = host
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| host.get("hostname").and_then(Value::as_str))
            .or_else(|| host.get("section").and_then(Value::as_str))
            .unwrap_or("ap");
        let name = sanitize_label(raw_name, 48);
        let ip = host
            .get("ipaddr")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|a| a.to_string());
        let mac = host
            .get("mac")
            .and_then(Value::as_str)
            .and_then(MacAddr::parse)
            .filter(|m| m.is_usable_unicast());
        let base = host
            .get("section")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 48))
            .filter(|s| !s.is_empty())
            .or_else(|| mac.map(|addr| addr.to_string()))
            .or_else(|| ip.clone())
            .unwrap_or_else(|| name.clone());
        let mut id = format!("apcontroller:{base}");
        let mut ordinal = 1;
        while !ids.insert(id.clone()) {
            ordinal += 1;
            id = format!("apcontroller:{base}#{ordinal}");
        }
        let status_str = host.get("status").and_then(Value::as_str).unwrap_or("");
        let online = status_str.eq_ignore_ascii_case("online")
            || status_str.eq_ignore_ascii_case("up")
            || status_str.eq_ignore_ascii_case("ok");

        let ap_clients = parse_apcontroller_clients(host, &id, &name, &mut snap.clients);

        snap.aps.push(AccessPointInfo {
            id,
            name,
            source: "apcontroller".to_owned(),
            interface: None,
            ip,
            mac,
            model: opt_sanitized(host, "model", 64),
            software: opt_sanitized(host, "software", 64),
            online,
            ssid: None,
            band: None,
            channel: None,
            channels_2g: opt_sanitized(host, "channels2g", 48),
            channels_5g: opt_sanitized(host, "channels5g", 48),
            channels_6g: opt_sanitized(host, "channels6g", 48),
            client_count: ap_clients,
            uptime_sec: host.get("uptime").and_then(Value::as_u64),
        });
    }

    snap.aps.sort_by(|a, b| a.id.cmp(&b.id));
    snap
}

fn parse_apcontroller_clients(
    host: &Value,
    ap_id: &str,
    ap_name: &str,
    clients: &mut BTreeMap<MacAddr, WifiClientInfo>,
) -> usize {
    let mut ap_clients = BTreeSet::new();
    for (field, band) in [
        ("clientslist2g", "2.4"),
        ("clientslist5g", "5"),
        ("clientslist6g", "6"),
    ] {
        let Some(arr) = host.get(field).and_then(Value::as_array) else {
            continue;
        };
        for item in arr.iter().take(MAX_CLIENTS_PER_AP) {
            let Some(client_mac) = item
                .get("mac")
                .and_then(Value::as_str)
                .and_then(MacAddr::parse)
                .filter(|m| m.is_usable_unicast())
            else {
                continue;
            };
            let ssid = item
                .get("ssid")
                .and_then(Value::as_str)
                .map(|s| sanitize_label(s, 32))
                .unwrap_or_default();
            let signal_dbm = item
                .get("signal")
                .and_then(Value::as_i64)
                .map(normalize_signal_dbm)
                .filter(|&s| (-120..=0).contains(&s));
            let client_ip = item
                .get("ipaddr")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse::<IpAddr>().ok());
            let hostname = item
                .get("name")
                .and_then(Value::as_str)
                .map(|s| sanitize_label(s, 63))
                .unwrap_or_default();
            ap_clients.insert(client_mac);
            clients.insert(
                client_mac,
                WifiClientInfo {
                    mac: client_mac,
                    ap_id: ap_id.to_owned(),
                    ap_name: ap_name.to_owned(),
                    ssid,
                    band: band.to_owned(),
                    signal_dbm,
                    ip: client_ip,
                    hostname,
                    source: "apcontroller".to_owned(),
                },
            );
        }
    }
    ap_clients.len()
}

fn opt_sanitized(obj: &Value, key: &str, max_chars: usize) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(|s| sanitize_label(s, max_chars))
        .filter(|s| !s.is_empty())
}

/// Parse `ubus call mwan3 status '{"section":"interfaces"}'` JSON response.
#[must_use]
pub fn parse_mwan3_status(val: &Value) -> BTreeMap<String, Mwan3InterfaceStatus> {
    let mut map = BTreeMap::new();
    let Some(ifaces) = val.get("interfaces").and_then(Value::as_object) else {
        return map;
    };
    for (name, obj) in ifaces.iter().take(MAX_MWAN3_INTERFACES) {
        let safe_name = sanitize_label(name, 32);
        if safe_name.is_empty() {
            continue;
        }
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(&s.to_ascii_lowercase(), 24))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let tracking = obj
            .get("tracking")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(&s.to_ascii_lowercase(), 24))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let score = obj
            .get("score")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok());
        let uptime_sec = obj.get("uptime").and_then(Value::as_u64);
        let online_sec = obj.get("online").and_then(Value::as_u64);
        let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        let up = obj.get("up").and_then(Value::as_bool).unwrap_or(false);
        map.insert(
            safe_name.clone(),
            Mwan3InterfaceStatus {
                interface: safe_name,
                status,
                tracking,
                score,
                uptime_sec,
                online_sec,
                enabled,
                up,
            },
        );
    }
    map
}

/// On-demand OUI vendor lookup backed by `/usr/share/arp-scan/ieee-oui.txt`.
///
/// Instead of keeping all ~36,000 IEEE entries resident in RAM (~5 MiB), only
/// queried non-locally-administered 3-byte OUIs are cached (up to 2,048 entries,
/// keeping memory under ~64 KiB even on 500-device networks).
#[derive(Debug, Clone)]
pub struct OuiCache {
    path: PathBuf,
    entries: BTreeMap<[u8; 3], Option<String>>,
    file_available: bool,
}

impl Default for OuiCache {
    fn default() -> Self {
        Self::new(PathBuf::from(DEFAULT_OUI_PATH))
    }
}

impl OuiCache {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        let file_available = path.is_file();
        Self {
            path,
            entries: BTreeMap::new(),
            file_available,
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Clear cached lookups (e.g., when `ieee-oui.txt` is installed or updated).
    pub fn invalidate(&mut self) {
        self.entries.clear();
        self.file_available = self.path.is_file();
    }

    /// Look up vendor for `mac` from cache; locally administered MACs ALWAYS return `None`.
    #[must_use]
    pub fn lookup_cached(&self, mac: MacAddr) -> Option<&str> {
        if mac.is_locally_administered() || !mac.is_usable_unicast() {
            return None;
        }
        let prefix = oui_prefix(mac);
        self.entries.get(&prefix).and_then(Option::as_deref)
    }

    /// Batch-resolve any missing non-locally-administered OUIs in one sequential file pass.
    pub fn resolve_missing<I>(&mut self, macs: I)
    where
        I: IntoIterator<Item = MacAddr>,
    {
        if !self.file_available {
            self.file_available = self.path.is_file();
            if !self.file_available {
                return;
            }
        }
        let mut needed = BTreeSet::new();
        for mac in macs {
            if mac.is_locally_administered() || !mac.is_usable_unicast() {
                continue;
            }
            let prefix = oui_prefix(mac);
            if !self.entries.contains_key(&prefix) {
                needed.insert(prefix);
            }
        }
        if needed.is_empty() {
            return;
        }
        if self.entries.len().saturating_add(needed.len()) > MAX_OUI_CACHE_ENTRIES {
            self.entries.clear();
            while needed.len() > MAX_OUI_CACHE_ENTRIES {
                needed.pop_last();
            }
        }

        let Ok(file) = File::open(&self.path) else {
            self.file_available = false;
            return;
        };
        let reader = BufReader::new(file.take(MAX_OUI_FILE_BYTES));
        let mut remaining = needed.len();
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            if let Some((prefix, vendor)) = parse_oui_line(&line) {
                if needed.remove(&prefix) {
                    self.entries.insert(prefix, Some(vendor));
                    remaining = remaining.saturating_sub(1);
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        // Negative-cache misses so absent OUIs do not rescan the file on every rebuild.
        for prefix in needed {
            self.entries.entry(prefix).or_insert(None);
        }
    }
}

const fn oui_prefix(mac: MacAddr) -> [u8; 3] {
    let b = mac.octets();
    [b[0], b[1], b[2]]
}

/// Parse one line from `ieee-oui.txt` (`AABBCC\tVendor Name` or `AA:BB:CC\tVendor Name`).
fn parse_oui_line(line: &str) -> Option<([u8; 3], String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.splitn(2, ['\t', ' ']);
    let hex_part = parts.next()?.trim();
    let vendor_raw = parts.next()?.trim();
    if vendor_raw.is_empty() {
        return None;
    }
    let clean_hex: String = hex_part.chars().filter(|&c| c != ':' && c != '-').collect();
    if clean_hex.len() != 6 || !clean_hex.is_ascii() {
        return None;
    }
    let b0 = u8::from_str_radix(&clean_hex[0..2], 16).ok()?;
    let b1 = u8::from_str_radix(&clean_hex[2..4], 16).ok()?;
    let b2 = u8::from_str_radix(&clean_hex[4..6], 16).ok()?;
    let vendor = sanitize_label(vendor_raw, 64);
    if vendor.is_empty() {
        return None;
    }
    Some(([b0, b1, b2], vendor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_hostapd_status_and_clients() {
        let status = json!({
            "status": "ENABLED",
            "bssid": "02:00:00:aa:00:01",
            "ssid": "LabWiFi-5G",
            "freq": 5180,
            "channel": 36
        });
        let clients = json!({
            "freq": 5180,
            "clients": {
                "02:00:00:00:00:55": {
                    "auth": true,
                    "assoc": true,
                    "authorized": true,
                    "signal": -58
                },
                "02:00:00:00:00:56": {
                    "auth": false,
                    "assoc": false,
                    "authorized": false,
                    "signal": -70
                }
            }
        });
        let (ap, list) = parse_hostapd_bss("hostapd.phy1-ap0", &status, &clients);
        assert_eq!(ap.id, "hostapd:phy1-ap0");
        assert_eq!(ap.band.as_deref(), Some("5"));
        assert_eq!(ap.channel, Some(36));
        assert_eq!(ap.client_count, 1);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].signal_dbm, Some(-58));
        assert_eq!(list[0].ssid, "LabWiFi-5G");
    }

    #[test]
    fn repeated_display_names_keep_clients_on_separate_nodes() {
        let snap = parse_apcontroller_status(&json!({"hosts":[
            {"name":"lab", "clientslist2g":[{"mac":"02:00:00:00:00:11"}]},
            {"name":"lab", "clientslist5g":[{"mac":"02:00:00:00:00:12"}]}
        ]}));
        assert_eq!(snap.aps.len(), 2);
        let ids: BTreeSet<_> = snap.clients.values().map(|c| &c.ap_id).collect();
        assert_eq!(ids.len(), 2);
        assert!(snap.aps.iter().all(|ap| ids.contains(&ap.id)));
    }

    #[test]
    fn counts_unique_clients_across_radios_and_supports_six_ghz() {
        let c = json!({"mac":"02:00:00:00:00:01"});
        let snap = parse_apcontroller_status(
            &json!({"hosts":[{"section":"ap","channels6g":"37","clientslist5g":[c],"clientslist6g":[c]}]}),
        );
        assert_eq!(snap.aps[0].client_count, 1);
        assert_eq!(snap.aps[0].channels_6g.as_deref(), Some("37"));
        assert_eq!(snap.clients.values().next().unwrap().band, "6");
        assert_eq!(parse_oui_line("Aé123 vendor"), None);
    }

    #[test]
    fn parses_apcontroller_and_excludes_credentials_and_keyfiles() {
        let payload = json!({
            "hosts": [
                {
                    "section": "ap1",
                    "enabled": true,
                    "name": "ap-lab-1",
                    "ipaddr": "192.0.2.87",
                    "port": 22,
                    "username": "root",
                    "autokeysetup": true,
                    "usekeyfile": true,
                    "keyfile": "/etc/dropbear/secret_key",
                    "authmode": "key",
                    "hostname": "ap-lab-1",
                    "model": "OpenWrt Test AP",
                    "software": "OpenWrt 25.12.6",
                    "mac": "02:00:00:00:00:87",
                    "channels2g": "6",
                    "channels5g": "36",
                    "status": "online",
                    "uptime": 86400,
                    "clientslist2g": [],
                    "clientslist5g": [
                        {
                            "ssid": "LabSSID",
                            "mac": "02:00:00:00:00:91",
                            "signal": -61,
                            "ipaddr": "192.0.2.91",
                            "name": "phone-lab"
                        }
                    ]
                }
            ]
        });
        let snap = parse_apcontroller_status(&payload);
        assert_eq!(snap.aps.len(), 1);
        assert_eq!(snap.aps[0].name, "ap-lab-1");
        assert_eq!(snap.aps[0].client_count, 1);
        assert!(snap.aps[0].online);
        let serialized = serde_json::to_string(&snap.aps).expect("json");
        assert!(!serialized.contains("secret_key"));
        assert!(!serialized.contains("keyfile"));
        assert!(!serialized.contains("username"));
        let mac = MacAddr::parse("02:00:00:00:00:91").expect("mac");
        let client = snap.clients.get(&mac).expect("client");
        assert_eq!(client.band, "5");
        assert_eq!(client.signal_dbm, Some(-61));
        assert_eq!(client.hostname, "phone-lab");
    }

    #[test]
    fn parses_mwan3_interfaces() {
        let payload = json!({
            "interfaces": {
                "wan": {
                    "status": "online",
                    "tracking": "active",
                    "score": 5,
                    "uptime": 7200,
                    "online": 7190,
                    "enabled": true,
                    "up": true
                },
                "wanb": {
                    "status": "offline",
                    "tracking": "active",
                    "score": 0,
                    "uptime": 0,
                    "online": 0,
                    "enabled": true,
                    "up": false
                }
            }
        });
        let map = parse_mwan3_status(&payload);
        assert_eq!(map.len(), 2);
        assert_eq!(map["wan"].status, "online");
        assert_eq!(map["wan"].score, Some(5));
        assert_eq!(map["wanb"].status, "offline");
    }

    #[test]
    fn oui_cache_resolves_ieee_and_skips_locally_administered_macs() {
        let dir = std::env::temp_dir().join(format!("ntopo-oui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("ieee-oui.txt");
        std::fs::write(
            &file,
            "# comment\n00005E\tIANA Test Vendor\n020000\tShould Never Match Random MAC\n",
        )
        .expect("write");

        let mut cache = OuiCache::new(file);
        let global_mac = MacAddr::parse("00:00:5e:00:53:01").expect("mac");
        let local_mac = MacAddr::parse("02:00:00:00:00:10").expect("local mac");
        cache.resolve_missing([global_mac, local_mac]);

        assert_eq!(cache.lookup_cached(global_mac), Some("IANA Test Vendor"));
        assert_eq!(
            cache.lookup_cached(local_mac),
            None,
            "locally administered MAC must never be mapped to an OUI vendor"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
