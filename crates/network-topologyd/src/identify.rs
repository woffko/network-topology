// SPDX-License-Identifier: GPL-2.0-only
//! Conservative, local hints. Only an explicit user action can persist a kind.

use crate::lldp::LldpNeighbor;
use crate::model::DeviceView;
use crate::oui_table::{PREFIXES, VENDORS};
use crate::sources::AccessPointInfo;
use crate::types::MacAddr;

fn builtin_oui(mac: MacAddr) -> Option<&'static str> {
    if mac.is_locally_administered() || !mac.is_usable_unicast() {
        return None;
    }
    let [a, b, c, ..] = mac.octets();
    let prefix = u32::from_be_bytes([0, a, b, c]);
    let index = PREFIXES.binary_search_by_key(&prefix, |v| v >> 8).ok()?;
    VENDORS.get((PREFIXES[index] & 255) as usize).copied()
}

/// ASCII case-insensitive token/boundary-aware substring check (zero allocations).
fn contains_token(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let need_left_bound = n[0].is_ascii_alphanumeric();
    let need_right_bound = n[n.len() - 1].is_ascii_alphanumeric();
    for i in 0..=h.len() - n.len() {
        if !h[i..i + n.len()].eq_ignore_ascii_case(n) {
            continue;
        }
        let left_ok = !need_left_bound || i == 0 || !h[i - 1].is_ascii_alphanumeric();
        let right_ok =
            !need_right_bound || i + n.len() == h.len() || !h[i + n.len()].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// ASCII case-insensitive substring check where the needle itself carries boundary markers
/// (such as trailing `-` or `_`, or a distinctive product prefix).
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn manufacturer(text: &str) -> Option<&'static str> {
    [
        ("Ubiquiti", "Ubiquiti"),
        ("UniFi", "Ubiquiti"),
        ("EdgeRouter", "Ubiquiti"),
        ("EdgeSwitch", "Ubiquiti"),
        ("MikroTik", "MikroTik"),
        ("RouterOS", "MikroTik"),
        ("RouterBOARD", "MikroTik"),
        ("TP-Link", "TP-Link"),
        ("Omada", "TP-Link"),
        ("Zyxel", "Zyxel"),
        ("Cisco", "Cisco"),
        ("Meraki", "Cisco"),
        ("Netgear", "Netgear"),
        ("Synology", "Synology"),
        ("QNAP", "QNAP"),
        ("ASUSTeK", "ASUS"),
        ("ASUS", "ASUS"),
        ("D-Link", "D-Link"),
        ("GL.iNet", "GL.iNet"),
        ("GL-MT", "GL.iNet"),
        ("GL-AX", "GL.iNet"),
        ("GL-BE", "GL.iNet"),
        ("Cudy", "Cudy"),
        ("Keenetic", "Keenetic"),
        ("Aruba", "HPE Aruba"),
        ("ProCurve", "HPE Aruba"),
        ("Ruckus", "Ruckus"),
        ("Juniper", "Juniper"),
        ("Apple", "Apple"),
        ("Samsung", "Samsung"),
        ("Sony", "Sony"),
        ("Epson", "Epson"),
        ("Brother", "Brother"),
        ("Canon", "Canon"),
        ("Hewlett-Packard", "HP"),
        ("HP LaserJet", "HP"),
        ("HP OfficeJet", "HP"),
        ("Hikvision", "Hikvision"),
        ("Dahua", "Dahua"),
        ("Reolink", "Reolink"),
        ("Shelly", "Shelly"),
        ("Sonos", "Sonos"),
        ("Supermicro", "Supermicro"),
        ("Dell", "Dell"),
        ("iDRAC", "Dell"),
        ("Lenovo", "Lenovo"),
        ("Raspberry Pi", "Raspberry Pi"),
        ("Yealink", "Yealink"),
        ("Grandstream", "Grandstream"),
        ("Polycom", "Polycom"),
        ("APC", "APC"),
        ("CyberPower", "CyberPower"),
        ("Eaton", "Eaton"),
    ]
    .into_iter()
    .find(|(pattern, _)| {
        if pattern.ends_with('-') || pattern.starts_with("GL-") {
            contains_ci(text, pattern)
        } else {
            contains_token(text, pattern)
        }
    })
    .map(|(_, brand)| brand)
}

fn product(text: &str) -> Option<(&'static str, Option<&'static str>)> {
    [
        ("Synology DiskStation", "nas", Some("Synology")),
        ("DiskStation", "nas", Some("Synology")),
        ("QNAP Turbo NAS", "nas", Some("QNAP")),
        ("QNAP", "nas", Some("QNAP")),
        ("TrueNAS", "nas", None),
        ("OpenMediaVault", "nas", None),
        ("Unraid", "nas", None),
        ("Proxmox Virtual Environment", "server", None),
        ("Proxmox VE", "server", None),
        ("VMware ESXi", "server", None),
        ("Home Assistant", "server", None),
        ("iDRAC", "kvm", Some("Dell")),
        ("iLO", "kvm", Some("HP")),
        ("PiKVM", "kvm", None),
        ("JetKVM", "kvm", None),
        ("HP LaserJet", "printer", Some("HP")),
        ("HP OfficeJet", "printer", Some("HP")),
        ("HP Color LaserJet", "printer", Some("HP")),
        ("HP DeskJet", "printer", Some("HP")),
        ("HP ENVY", "printer", Some("HP")),
        ("EPSON ET-", "printer", Some("Epson")),
        ("EPSON WF-", "printer", Some("Epson")),
        ("EPSON XP-", "printer", Some("Epson")),
        ("Brother HL-", "printer", Some("Brother")),
        ("Brother MFC-", "printer", Some("Brother")),
        ("Brother DCP-", "printer", Some("Brother")),
        ("Canon MF", "printer", Some("Canon")),
        ("Canon LBP", "printer", Some("Canon")),
        ("Kyocera", "printer", Some("Kyocera")),
        ("Xerox", "printer", Some("Xerox")),
        ("CUPS", "printer", None),
        ("MikroTik RouterOS", "router", Some("MikroTik")),
        ("MikroTik", "router", Some("MikroTik")),
        ("RouterOS", "router", Some("MikroTik")),
        ("SwOS", "switch", Some("MikroTik")),
        ("EdgeRouter", "router", Some("Ubiquiti")),
        ("EdgeSwitch", "switch", Some("Ubiquiti")),
        ("OPNsense", "router", None),
        ("pfSense", "router", None),
        ("Keenetic", "router", Some("Keenetic")),
        ("UniFi AP", "ap", Some("Ubiquiti")),
        ("UniFi U6", "ap", Some("Ubiquiti")),
        ("UniFi U7", "ap", Some("Ubiquiti")),
        ("Hikvision", "camera", Some("Hikvision")),
        ("Dahua", "camera", Some("Dahua")),
        ("Reolink", "camera", Some("Reolink")),
        ("AXIS", "camera", Some("Axis")),
        ("IP Camera", "camera", None),
        ("Network Camera", "camera", None),
        ("PowerChute", "ups", Some("APC")),
        ("APC Smart-UPS", "ups", Some("APC")),
        ("CyberPower", "ups", Some("CyberPower")),
        ("ESPHome", "iot", None),
        ("Tasmota", "iot", None),
        ("Shelly", "iot", Some("Shelly")),
        ("Yealink", "phone_voip", Some("Yealink")),
        ("Grandstream", "phone_voip", Some("Grandstream")),
        ("Polycom", "phone_voip", Some("Polycom")),
        ("Cisco IP Phone", "phone_voip", Some("Cisco")),
        ("Apple TV", "tv", Some("Apple")),
        ("Chromecast", "tv", Some("Google")),
        ("Roku", "tv", Some("Roku")),
        ("Sonos", "tv", Some("Sonos")),
    ]
    .into_iter()
    .find(|(pattern, _, _)| {
        if pattern.ends_with('-') {
            contains_ci(text, pattern)
        } else {
            contains_token(text, pattern)
        }
    })
    .map(|(_, kind, vendor)| (kind, vendor))
}

const HOSTNAME_HINTS: &[(&str, &str)] = &[
    ("iphone", "phone"),
    ("galaxy-s", "phone"),
    ("galaxy-a", "phone"),
    ("galaxy-z", "phone"),
    ("galaxy-note", "phone"),
    ("pixel-", "phone"),
    ("oneplus", "phone"),
    ("redmi", "phone"),
    ("poco-", "phone"),
    ("android-", "phone"),
    ("ipad", "tablet"),
    ("galaxy-tab", "tablet"),
    ("macbook", "laptop"),
    ("thinkpad", "laptop"),
    ("latitude-", "laptop"),
    ("elitebook", "laptop"),
    ("probook", "laptop"),
    ("zenbook", "laptop"),
    ("vivobook", "laptop"),
    ("ideapad", "laptop"),
    ("laptop-", "laptop"),
    ("chromebook", "laptop"),
    ("imac", "pc"),
    ("mac-mini", "pc"),
    ("mac-studio", "pc"),
    ("desktop-", "pc"),
    ("workstation", "pc"),
    ("esphome", "iot"),
    ("shelly", "iot"),
    ("esp_", "iot"),
    ("esp-", "iot"),
    ("esp32", "iot"),
    ("esp8266", "iot"),
    ("tasmota", "iot"),
    ("wled", "iot"),
    ("sonoff", "iot"),
    ("tuya", "iot"),
    ("aqara", "iot"),
    ("yeelight", "iot"),
    ("roborock", "iot"),
    ("dreame", "iot"),
    ("philips-hue", "iot"),
    ("hue-bridge", "iot"),
    ("homepod", "iot"),
    ("echo-dot", "iot"),
    ("smartplug", "iot"),
    ("switchbot", "iot"),
    ("apple-tv", "tv"),
    ("appletv", "tv"),
    ("chromecast", "tv"),
    ("firetv", "tv"),
    ("fire-tv", "tv"),
    ("roku", "tv"),
    ("sonos", "tv"),
    ("lgwebostv", "tv"),
    ("webostv", "tv"),
    ("bravia", "tv"),
    ("samsung-tv", "tv"),
    ("playstation", "tv"),
    ("xbox", "tv"),
    ("nintendo", "tv"),
    ("laserjet", "printer"),
    ("officejet", "printer"),
    ("deskjet", "printer"),
    ("epson", "printer"),
    ("brother", "printer"),
    ("printer", "printer"),
    ("hikvision", "camera"),
    ("dahua", "camera"),
    ("reolink", "camera"),
    ("tapo-c", "camera"),
    ("ipcam", "camera"),
    ("camera", "camera"),
    ("synology", "nas"),
    ("diskstation", "nas"),
    ("qnap", "nas"),
    ("truenas", "nas"),
    ("freenas", "nas"),
    ("unraid", "nas"),
    ("openmediavault", "nas"),
    ("nas-", "nas"),
    ("proxmox", "server"),
    ("esxi", "server"),
    ("pikvm", "kvm"),
    ("jetkvm", "kvm"),
    ("idrac", "kvm"),
    ("ilo-", "kvm"),
    ("ipmi", "kvm"),
    ("apc-ups", "ups"),
    ("cyberpower", "ups"),
    ("yealink", "phone_voip"),
    ("grandstream", "phone_voip"),
    ("polycom", "phone_voip"),
    ("mikrotik", "router"),
];

fn hostname_kind(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return None;
    }
    HOSTNAME_HINTS
        .iter()
        .find(|&&(pattern, _)| {
            if pattern.ends_with('-') || pattern.ends_with('_') {
                contains_ci(name, pattern)
            } else {
                contains_token(name, pattern)
            }
        })
        .map(|&(_, kind)| kind)
}

/// Conservative OUI vendor -> device kind fallback for single-category manufacturers only.
/// Multi-category vendors (Apple, Samsung, Intel, Dell, HP, Xiaomi, Ubiquiti, etc.) return `None`.
fn vendor_kind_hint(vendor: &str) -> Option<&'static str> {
    [
        ("Espressif", "iot"),
        ("Tuya", "iot"),
        ("Shelly", "iot"),
        ("Allterco", "iot"),
        ("ITEAD", "iot"),
        ("Signify", "iot"),
        ("Philips Lighting", "iot"),
        ("Lumi United", "iot"),
        ("Synology", "nas"),
        ("QNAP", "nas"),
        ("Hikvision", "camera"),
        ("Dahua", "camera"),
        ("Reolink", "camera"),
        ("Axis Communications", "camera"),
        ("Uniview", "camera"),
        ("Sonos", "tv"),
        ("Roku", "tv"),
        ("Vizio", "tv"),
        ("Brother", "printer"),
        ("Lexmark", "printer"),
        ("Kyocera", "printer"),
        ("Seiko Epson", "printer"),
        ("Xerox", "printer"),
        ("American Power Conversion", "ups"),
        ("CyberPower", "ups"),
        ("Yealink", "phone_voip"),
        ("Grandstream", "phone_voip"),
        ("Polycom", "phone_voip"),
        ("Routerboard.com", "router"),
        ("MikroTik", "router"),
        ("Ruckus Wireless", "ap"),
    ]
    .into_iter()
    .find(|(pattern, _)| contains_token(vendor, pattern))
    .map(|(_, kind)| kind)
}

fn lldp_kind(n: &LldpNeighbor) -> Option<&'static str> {
    [
        ("wlan_ap", "ap"),
        ("telephone", "phone_voip"),
        ("router", "router"),
        ("bridge", "switch"),
    ]
    .into_iter()
    .find(|(cap, _)| n.capabilities.iter().any(|c| c == cap))
    .map(|(_, kind)| kind)
}

/// `OpenWrt`'s `apcontroller-agent` reports the factory label MAC (`get_mac_label`),
/// while the AP's management bridge (`br-lan` / `ethX`) on multi-port boards often
/// uses an adjacent factory address derived from the same MAC block (`label_mac + 1..15`).
fn same_chassis_mac(a: MacAddr, b: MacAddr) -> bool {
    if a == b {
        return true;
    }
    if !a.is_usable_unicast()
        || !b.is_usable_unicast()
        || a.is_locally_administered()
        || b.is_locally_administered()
    {
        return false;
    }
    let ao = a.octets();
    let bo = b.octets();
    if ao[..3] != bo[..3] {
        return false;
    }
    let a_nic = u32::from_be_bytes([0, ao[3], ao[4], ao[5]]);
    let b_nic = u32::from_be_bytes([0, bo[3], bo[4], bo[5]]);
    a_nic.abs_diff(b_nic) <= 15
}

pub(crate) fn classify(
    device: &mut DeviceView,
    aps: &[AccessPointInfo],
    neighbors: &[LldpNeighbor],
    use_oui: bool,
    dhcp_hostname: bool,
) {
    // An IP address alone cannot establish chassis ownership.
    let mut exact = aps.iter().filter(|ap| {
        ap.source == "apcontroller"
            && ap.mac == Some(device.mac)
            && ap.ip.as_ref().map_or(true, |ip| {
                device.addresses.is_empty() || device.addresses.iter().any(|a| &a.ip == ip)
            })
    });
    let ap = exact.next().filter(|_| exact.next().is_none()).or_else(|| {
        // Allow adjacent factory MACs from the same globally-administered OUI block
        // only when the AP management IP also matches an address on this device.
        let mut chassis = aps.iter().filter(|ap| {
            ap.source == "apcontroller"
                && ap.mac.is_some_and(|m| same_chassis_mac(m, device.mac))
                && ap
                    .ip
                    .as_ref()
                    .is_some_and(|ip| device.addresses.iter().any(|a| &a.ip == ip))
        });
        chassis.next().filter(|_| chassis.next().is_none())
    });
    let lldp = neighbors.iter().find(|n| n.chassis_mac == Some(device.mac));
    let product_hint = device.fingerprint.as_ref().and_then(|f| {
        [
            &f.http_title,
            &f.http_server,
            &f.ssh_banner,
            &f.https_cn,
            &f.ptr,
        ]
        .into_iter()
        .flatten()
        .find_map(|s| product(s))
    });
    let host_hint = if dhcp_hostname {
        hostname_kind(&device.hostname)
    } else {
        None
    };

    // Resolve vendor first so single-category OUI vendors can act as a last-resort low-confidence kind hint.
    let vendor = ap
        .and_then(|a| a.model.as_deref())
        .and_then(manufacturer)
        .map(|v| (v, "apcontroller"))
        .or_else(|| {
            lldp.and_then(|n| manufacturer(&n.sys_desc).or_else(|| manufacturer(&n.sys_name)))
                .map(|v| (v, "lldp"))
        })
        .or_else(|| product_hint.and_then(|(_, v)| v.map(|brand| (brand, "fingerprint"))));
    if let Some((brand, source)) = vendor {
        device.vendor = Some(brand.into());
        device.vendor_source = Some(source.into());
    } else if device.vendor.is_some() {
        device.vendor_source = Some("oui".into());
    } else if use_oui {
        if let Some(brand) = builtin_oui(device.mac) {
            device.vendor = Some(brand.into());
            device.vendor_source = Some("oui_builtin".into());
        }
    }

    let oui_kind = device.vendor.as_deref().and_then(vendor_kind_hint);
    let inferred = ap
        .map(|_| ("ap", "apcontroller", "high"))
        .or_else(|| {
            lldp.and_then(lldp_kind)
                .map(|k| (k, "lldp", if k == "switch" { "low" } else { "medium" }))
        })
        .or_else(|| product_hint.map(|(k, _)| (k, "fingerprint", "medium")))
        .or_else(|| host_hint.map(|k| (k, "dhcp", "low")))
        .or_else(|| oui_kind.map(|k| (k, "oui", "low")));
    if let Some((kind, source, confidence)) = inferred {
        device.inferred_kind = Some(kind.into());
        device.kind_source = Some(source.into());
        device.kind_confidence = Some(confidence.into());
    }
    if !device.kind.is_empty() {
        device.kind_source = Some("manual".into());
        device.kind_confidence = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_sorted_global_unicast_only() {
        assert!(!PREFIXES.is_empty() && PREFIXES.len() <= 4096);
        assert!(!VENDORS.contains(&"Private"));
        assert!(!VENDORS.contains(&"IEEE Registration Authority"));
        assert!(PREFIXES.windows(2).all(|p| p[0] >> 8 < p[1] >> 8));
        for &entry in PREFIXES {
            let [a, b, c, id] = entry.to_be_bytes();
            assert_eq!(
                builtin_oui(MacAddr::new([a, b, c, 1, 2, 3])),
                Some(VENDORS[usize::from(id)])
            );
            assert_eq!(builtin_oui(MacAddr::new([a | 2, b, c, 1, 2, 3])), None);
        }
    }

    #[test]
    fn explicit_kind_wins_over_controller_and_dhcp() {
        let mut device: DeviceView = serde_json::from_value(serde_json::json!({
            "mac":"02:00:00:00:00:01", "locally_administered":true, "hostname":"ipad-lab",
            "alias":"", "kind":"", "known":false, "first_seen":0, "last_seen":1,
            "sources":["kea"], "addresses":[]
        }))
        .unwrap();
        let ap: AccessPointInfo = serde_json::from_value(serde_json::json!({
            "id":"a", "name":"demo", "mac":device.mac, "online":true, "client_count":0,
            "source":"apcontroller", "model":"UniFi U6-Pro"
        }))
        .unwrap();
        classify(&mut device, &[], &[], true, false);
        assert!(device.inferred_kind.is_none());
        classify(&mut device, &[], &[], true, true);
        assert_eq!(device.inferred_kind.as_deref(), Some("tablet"));
        assert!(device.vendor.is_none());
        classify(&mut device, std::slice::from_ref(&ap), &[], true, true);
        assert_eq!(device.inferred_kind.as_deref(), Some("ap"));
        assert_eq!(device.kind_source.as_deref(), Some("apcontroller"));
        assert_eq!(device.vendor.as_deref(), Some("Ubiquiti"));
        device.kind = "router".into();
        classify(&mut device, &[ap], &[], true, true);
        assert_eq!(device.kind, "router");
        assert_eq!(device.kind_source.as_deref(), Some("manual"));
        assert!(device.kind_confidence.is_none());
    }

    #[test]
    fn generic_servers_have_no_hardware_identity() {
        for name in ["OpenSSH", "nginx", "OpenWrt", "NAS"] {
            assert_eq!(product(name), None);
        }
        assert_eq!(product("HP LaserJet Pro"), Some(("printer", Some("HP"))));
        assert_eq!(
            product("SSH-2.0-MikroTik"),
            Some(("router", Some("MikroTik")))
        );
        assert_eq!(
            product("Welcome to Synology DiskStation"),
            Some(("nas", Some("Synology")))
        );
        assert_eq!(product("Proxmox VE"), Some(("server", None)));
        assert_eq!(manufacturer("CiscoLike"), None);
        assert_eq!(manufacturer("GL-MT3000"), Some("GL.iNet"));
        assert_eq!(hostname_kind("iPhone"), Some("phone"));
        assert_eq!(hostname_kind("tasmota-3F12"), Some("iot"));
        assert_eq!(vendor_kind_hint("Espressif Inc."), Some("iot"));
        assert_eq!(vendor_kind_hint("Apple, Inc."), None);
    }

    #[test]
    fn apcontroller_matches_same_chassis_mac_block_with_ip() {
        let ap: AccessPointInfo = serde_json::from_value(serde_json::json!({
            "id":"apcontroller:host2", "name":"ap-lab", "ip":"192.0.2.89",
            "mac":"00:00:5e:00:53:3e", "online":true, "client_count":3,
            "source":"apcontroller", "model":"GL.iNet GL-MT6000"
        }))
        .unwrap();

        // Management bridge MAC is label_mac + 2 on the same factory OUI block + matching IP.
        let mut dev: DeviceView = serde_json::from_value(serde_json::json!({
            "mac":"00:00:5e:00:53:40", "locally_administered":false, "hostname":"",
            "alias":"", "kind":"", "known":false, "first_seen":0, "last_seen":1,
            "sources":["arp"], "addresses":[{"ip":"192.0.2.89","family":"ipv4","device":"br-lan","neigh_state":"reachable","arp_seen":true,"static_lease":false,"last_seen":1}]
        }))
        .unwrap();
        classify(&mut dev, std::slice::from_ref(&ap), &[], true, true);
        assert_eq!(dev.inferred_kind.as_deref(), Some("ap"));
        assert_eq!(dev.kind_source.as_deref(), Some("apcontroller"));
        assert_eq!(dev.vendor.as_deref(), Some("GL.iNet"));

        // Byte-boundary carry within <= 15 still matches.
        assert!(same_chassis_mac(
            MacAddr::parse("00:00:5e:00:01:fe").unwrap(),
            MacAddr::parse("00:00:5e:00:02:01").unwrap()
        ));

        // Same block without matching IP must NOT match.
        let mut no_ip: DeviceView = serde_json::from_value(serde_json::json!({
            "mac":"00:00:5e:00:53:40", "locally_administered":false, "hostname":"",
            "alias":"", "kind":"", "known":false, "first_seen":0, "last_seen":1,
            "sources":["arp"], "addresses":[{"ip":"192.0.2.99","family":"ipv4","device":"br-lan","neigh_state":"reachable","arp_seen":true,"static_lease":false,"last_seen":1}]
        }))
        .unwrap();
        classify(&mut no_ip, std::slice::from_ref(&ap), &[], true, true);
        assert_eq!(no_ip.inferred_kind, None);

        // Unrelated OUI or NIC delta > 15 or LAA must NOT match even with matching IP.
        for mac in [
            "00:00:5e:00:53:4f",
            "00:00:5f:00:53:40",
            "02:00:5e:00:53:40",
        ] {
            let mut other: DeviceView = serde_json::from_value(serde_json::json!({
                "mac":mac, "locally_administered":mac.starts_with("02:"), "hostname":"",
                "alias":"", "kind":"", "known":false, "first_seen":0, "last_seen":1,
                "sources":["arp"], "addresses":[{"ip":"192.0.2.89","family":"ipv4","device":"br-lan","neigh_state":"reachable","arp_seen":true,"static_lease":false,"last_seen":1}]
            }))
            .unwrap();
            classify(&mut other, std::slice::from_ref(&ap), &[], true, true);
            assert_eq!(other.inferred_kind, None, "unexpected match for {mac}");
        }
    }
}
