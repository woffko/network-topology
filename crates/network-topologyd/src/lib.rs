// SPDX-License-Identifier: GPL-2.0-only
//! Core library for `network-topologyd`.

pub mod daemon;
pub mod event;
pub mod fingerprint;
pub mod ha;
pub mod ha_sync;
mod identify;
pub mod leases;
pub mod lldp;
pub mod model;
pub mod netifd;
pub mod netlink;
mod oui_table;
pub mod probe;
pub mod sources;
pub mod syslog;
pub mod types;
pub mod ubus;
pub mod uci;
pub mod wireguard;

/// Daemon version string reported on `ubus` and `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run lightweight built-in sanity checks (parsers, blobmsg codec, UCI validation).
#[must_use]
pub fn self_test() -> bool {
    if VERSION.is_empty() {
        return false;
    }
    let Some(mac) = types::MacAddr::parse("02:00:00:00:00:10") else {
        return false;
    };
    if !mac.is_locally_administered() || !mac.is_usable_unicast() {
        return false;
    }
    // Verify blobmsg round-trip.
    let sample = serde_json::json!({"ok": true, "version": 1, "name": "lab"});
    let mut b = ubus::BlobBuilder::new();
    if let Some(obj) = sample.as_object() {
        b.put_json_object_body(obj, 0);
    }
    let decoded = ubus::decode_blobmsg_table(&b.into_bytes(), 0);
    if decoded != sample {
        return false;
    }
    // Verify Kea CSV + UCI parsing on anonymized fixture.
    let kea = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n\
               192.0.2.10,02:00:00:00:00:10,,3600,4102444800,1,0,0,lab-host,0,,0\n";
    let parsed_kea = leases::parse_kea_leases_csv(None, Some(kea), 1_700_000_000);
    if parsed_kea.len() != 1 {
        return false;
    }
    let kea_res = uci::parse_kea_reservations_uci(
        "config kea\n\toption enabled '1'\nconfig subnet\n\toption cidr '192.0.2.0/24'\nconfig host\n\toption name 'lab-host'\n\toption mac '02:00:00:00:00:10'\n\toption ip '192.0.2.10'\n",
    );
    if !kea_res.enabled || kea_res.static_hosts.len() != 1 {
        return false;
    }
    let cfg = uci::DaemonConfig::parse_uci("config global 'main'\n\toption rate '999'\n");
    if cfg.rate_per_iface != 50 || uci::validate_alias("bad\nctrl").is_some() {
        return false;
    }
    // Verify Goal 2 optional source parsers (apcontroller, mwan3, LLDP, fingerprinting).
    let ap_val = serde_json::json!({
        "hosts": [{
            "section": "ap1", "name": "ap-lab", "ipaddr": "192.0.2.87",
            "keyfile": "/etc/secret", "status": "online",
            "clientslist5g": [{"mac": "02:00:00:00:00:91", "ssid": "Lab", "signal": -60}]
        }]
    });
    let ap_snap = sources::parse_apcontroller_status(&ap_val);
    if ap_snap.aps.len() != 1 || ap_snap.clients.len() != 1 {
        return false;
    }
    let mw = sources::parse_mwan3_status(
        &serde_json::json!({"interfaces": {"wan": {"status": "online", "tracking": "active", "score": 5, "enabled": true, "up": true}}}),
    );
    if mw.get("wan").map(|m| m.status.as_str()) != Some("online") {
        return false;
    }
    let lldp_raw: [u8; 18] = [
        0x02, 0x07, 4, 0x02, 0, 0, 0, 0, 0x21, // Chassis ID (MAC)
        0x04, 0x03, 5, b'p', b'1', // Port ID
        0x06, 0x02, 0, 120, // TTL
    ];
    if lldp::parse_lldp_tlvs(&lldp_raw, "eth0", 1_700_000_000).is_none() {
        return false;
    }
    let ha_payload = ha_sync::HaInventoryPayload {
        schema_version: ha_sync::HA_STATE_SCHEMA,
        exported_at: 1_700_000_000,
        origin: "lab".to_owned(),
        node: None,
        uplinks: Vec::new(),
        devices: Vec::new(),
    };
    let Ok(ha_uci) = ha_sync::render_ha_state_uci(&ha_payload) else {
        return false;
    };
    if ha_sync::parse_ha_state_uci(&ha_uci).ok().flatten() != Some(ha_payload) {
        return false;
    }
    fingerprint::parse_ssh_banner(b"SSH-2.0-dropbear\r\n").is_some()
        && fingerprint::parse_http_response(b"HTTP/1.0 200 OK\r\n\r\n<title>Lab</title>")
            .0
            .as_deref()
            == Some("Lab")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        assert!(self_test());
    }
}
