// SPDX-License-Identifier: GPL-2.0-only
//! Core library for `network-topologyd`.

pub mod daemon;
pub mod event;
pub mod fingerprint;
pub mod ha;
pub mod leases;
pub mod lldp;
pub mod model;
pub mod netifd;
pub mod netlink;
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
    let cfg = uci::DaemonConfig::parse_uci("config global 'main'\n\toption rate '999'\n");
    cfg.rate_per_iface == 50 && uci::validate_alias("bad\nctrl").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        assert!(self_test());
    }
}
