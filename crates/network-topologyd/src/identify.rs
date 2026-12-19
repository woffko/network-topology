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

fn starts(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

fn manufacturer(text: &str) -> Option<&'static str> {
    [
        "Ubiquiti",
        "MikroTik",
        "TP-Link",
        "Zyxel",
        "Cisco",
        "Netgear",
        "Synology",
        "QNAP",
        "ASUS",
        "D-Link",
        "Epson",
        "Brother",
        "Canon",
        "Hewlett-Packard",
    ]
    .into_iter()
    .find(|brand| {
        starts(text, brand)
            && text
                .as_bytes()
                .get(brand.len())
                .map_or(true, |c| !c.is_ascii_alphanumeric())
    })
}

fn product(text: &str) -> Option<(&'static str, &'static str)> {
    [
        ("Synology DiskStation", "nas", "Synology"),
        ("QNAP Turbo NAS", "nas", "QNAP"),
        ("HP LaserJet", "printer", "HP"),
        ("EPSON ET-", "printer", "Epson"),
        ("Brother HL-", "printer", "Brother"),
        ("Brother MFC-", "printer", "Brother"),
        ("MikroTik RouterOS", "router", "MikroTik"),
        ("UniFi AP", "ap", "Ubiquiti"),
    ]
    .into_iter()
    .find(|(prefix, _, _)| starts(text, prefix))
    .map(|(_, kind, vendor)| (kind, vendor))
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

pub(crate) fn classify(
    device: &mut DeviceView,
    aps: &[AccessPointInfo],
    neighbors: &[LldpNeighbor],
    use_oui: bool,
    dhcp_hostname: bool,
) {
    // An IP address alone cannot establish chassis ownership.
    let mut matching = aps.iter().filter(|ap| {
        ap.source == "apcontroller"
            && ap.mac == Some(device.mac)
            && ap.ip.as_ref().map_or(true, |ip| {
                device.addresses.is_empty() || device.addresses.iter().any(|a| &a.ip == ip)
            })
    });
    let ap = matching.next().filter(|_| matching.next().is_none());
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
        [
            ("iphone-", "phone"),
            ("ipad-", "tablet"),
            ("macbook-", "laptop"),
            ("esphome-", "iot"),
            ("shelly", "iot"),
            ("esp_", "iot"),
        ]
        .into_iter()
        .find(|(prefix, _)| starts(&device.hostname, prefix))
        .map(|(_, k)| k)
    } else {
        None
    };
    let inferred = ap
        .map(|_| ("ap", "apcontroller", "high"))
        .or_else(|| {
            lldp.and_then(lldp_kind)
                .map(|k| (k, "lldp", if k == "switch" { "low" } else { "medium" }))
        })
        .or_else(|| product_hint.map(|(k, _)| (k, "fingerprint", "medium")))
        .or_else(|| host_hint.map(|k| (k, "dhcp", "low")));
    if let Some((kind, source, confidence)) = inferred {
        device.inferred_kind = Some(kind.into());
        device.kind_source = Some(source.into());
        device.kind_confidence = Some(confidence.into());
    }
    if !device.kind.is_empty() {
        device.kind_source = Some("manual".into());
        device.kind_confidence = None;
    }
    let vendor = ap
        .and_then(|a| a.model.as_deref())
        .and_then(manufacturer)
        .map(|v| (v, "apcontroller"))
        .or_else(|| {
            lldp.and_then(|n| manufacturer(&n.sys_desc))
                .map(|v| (v, "lldp"))
        })
        .or_else(|| product_hint.map(|(_, v)| (v, "fingerprint")));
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
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oui_sorted_global_unicast_only() {
        assert_eq!(PREFIXES.len(), 4096);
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
            "source":"apcontroller", "model":"Ubiquiti AP"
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
        assert_eq!(product("HP LaserJet Pro"), Some(("printer", "HP")));
        assert_eq!(manufacturer("CiscoLike"), None);
    }
}
