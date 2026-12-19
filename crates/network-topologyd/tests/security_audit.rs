// SPDX-License-Identifier: GPL-2.0-only
//! Security audit regression tests covering every untrusted input surface of `network-topologyd`.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde_json::{json, Value};

use network_topologyd::fingerprint::{
    build_ptr_query, parse_http_response, parse_ptr_response, parse_ssh_banner,
    parse_tls_server_cert_cn,
};
use network_topologyd::ha::parse_ha_cluster_status;
use network_topologyd::leases::{
    parse_dnsmasq_leases, parse_kea_leases_csv, parse_odhcpd_ipv6leases,
};
use network_topologyd::lldp::{parse_lldp_tlvs, parse_lldp_ubus_json, LldpTable};
use network_topologyd::sources::{
    parse_apcontroller_status, parse_hostapd_bss, parse_mwan3_status,
};
use network_topologyd::uci::{
    is_valid_device_kind, parse_ha_cluster_uci, parse_wireguard_uci, validate_alias,
};
use network_topologyd::wireguard::merge_wireguard_state;

#[test]
fn malformed_and_oversized_json_inputs_never_panic_and_respect_caps() {
    let malformed_values = [
        Value::Null,
        json!(false),
        json!(12345),
        json!("not-an-object"),
        json!([]),
        json!({"hosts": "wrong-type", "interfaces": 42, "neighbors": true, "device": null}),
        json!({"role": 999, "peers": "bad", "vips": {"nested": 1}}),
    ];

    for v in &malformed_values {
        assert!(parse_apcontroller_status(v).aps.is_empty());
        assert!(parse_mwan3_status(v).is_empty());
        assert!(parse_lldp_ubus_json(v, 1_700_000_000).is_empty());
        assert!(parse_odhcpd_ipv6leases(v, 1_700_000_000).is_empty());
        assert!(parse_ha_cluster_status(v).is_none());
        let (ap, clients) = parse_hostapd_bss("hostapd.wlan0", v, v);
        assert!(clients.is_empty());
        assert_eq!(ap.source, "hostapd");
    }

    // Oversized apcontroller array (> MAX_APS = 64) must be strictly capped.
    let many_aps: Vec<Value> = (0..300)
        .map(|i| {
            json!({
                "section": format!("ap{i}"),
                "name": format!("ap-{i}\r\n\x1b[31m"),
                "ipaddr": "192.0.2.20",
                "status": "online",
                "username": "root",
                "keyfile": "/etc/dropbear/secret_key",
                "authmode": "key",
                "port": 2222
            })
        })
        .collect();
    let snap = parse_apcontroller_status(&json!({"hosts": many_aps}));
    assert!(snap.aps.len() <= 64);
    let dumped = serde_json::to_string(&snap.aps).expect("serialize");
    assert!(!dumped.contains("secret_key"));
    assert!(!dumped.contains("2222"));
    assert!(!dumped.contains('\x1b'));
    assert!(!dumped.contains('\r'));
}

#[test]
fn secrets_never_appear_in_wireguard_or_ha_parsed_views() {
    let wg_uci_text = "\
config interface 'wg0'
\toption proto 'wireguard'
\toption private_key 'PRIV_KEY_SECRET_1234567890'

config wireguard_wg0
\toption description 'branch-office'
\toption public_key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
\toption preshared_key 'PSK_SECRET_9876543210'
\toption endpoint_host '198.51.100.250'
\toption endpoint_port '51820'
\tlist allowed_ips '198.18.10.0/24'
\tlist allowed_ips 'not-a-cidr'
";
    let peers = parse_wireguard_uci(wg_uci_text);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].allowed_ips, vec!["198.18.10.0/24"]);

    // UCI-only fallback (even when kernel link is absent or genl returns EPERM)
    let views = merge_wireguard_state(&[], &[], &peers, 1_700_000_000);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].interface, "wg0");
    assert_eq!(views[0].peers[0].description, "branch-office");
    assert!(views[0].peers[0].public_key_prefix.is_empty());
    assert!(!views[0].runtime_available);
    assert!(!serde_json::to_string(&views).unwrap().contains("AAAAAAAA"));
    let json_text = serde_json::to_string(&views).expect("serialize");
    for secret in [
        "PRIV_KEY_SECRET",
        "PSK_SECRET",
        "198.51.100.250",
        "51820",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ] {
        assert!(
            !json_text.contains(secret),
            "wireguard output leaked secret token: {secret}"
        );
    }

    let ha_uci_text = "\
config ha-cluster 'config'
\toption enabled '1'
\toption auth_pass 'VRRP_PASS_SECRET'
\toption secret 'HA_SECRET_TOKEN'
\toption peer_address '192.0.2.2'

config vrrp 'lan'
\toption virtual_ip '192.0.2.254/24'
";
    let ha = parse_ha_cluster_uci(ha_uci_text);
    assert!(ha.enabled);
    assert!(ha.vips.contains(&"192.0.2.254".parse().expect("ip")));
    let ha_dbg = format!("{ha:?}");
    assert!(!ha_dbg.contains("VRRP_PASS_SECRET"));
    assert!(!ha_dbg.contains("HA_SECRET_TOKEN"));
}

#[test]
fn lldp_distinguishes_chassis_and_port_subtypes_and_handles_corrupt_frames() {
    fn push_tlv(buf: &mut Vec<u8>, t: u8, val: &[u8]) {
        let hdr = (u16::from(t) << 9) | u16::try_from(val.len()).expect("tlv len");
        buf.extend_from_slice(&hdr.to_be_bytes());
        buf.extend_from_slice(val);
    }

    // Chassis ID subtype 3 is interface-alias (NOT MAC), even when 6 bytes long ("eth001").
    // Port ID subtype 3 IS MAC (6 bytes).
    let mut frame = Vec::new();
    push_tlv(&mut frame, 1, b"\x03eth001");
    push_tlv(&mut frame, 2, &[3, 0x02, 0x00, 0x00, 0x00, 0x00, 0x22]);
    push_tlv(&mut frame, 3, &120u16.to_be_bytes());
    push_tlv(&mut frame, 5, b"sw-core\x00\x1b[2J");
    push_tlv(&mut frame, 0, &[]);

    let nb = parse_lldp_tlvs(&frame, "br-lan", 1_700_000_000).expect("valid lldp");
    assert_eq!(nb.chassis_id, "eth001");
    assert!(nb.chassis_mac.is_none());
    assert_eq!(nb.port_id, "02:00:00:00:00:22");
    assert_eq!(nb.sys_name, "sw-core[2J");

    // TTL=0 removes neighbor from table
    let mut tbl = LldpTable::default();
    assert!(tbl.upsert(nb.clone(), 100));
    let mut withdraw = nb;
    withdraw.ttl_sec = 0;
    assert!(tbl.upsert(withdraw, 105));
    assert!(tbl.snapshot().is_empty());

    // Truncated / bogus frames return None without panicking
    assert!(parse_lldp_tlvs(&[], "br-lan", 0).is_none());
    assert!(parse_lldp_tlvs(&[0xff, 0xff, 0x01], "br-lan", 0).is_none());
}

#[test]
fn fingerprint_parsers_reject_malformed_dns_http_and_tls_payloads() {
    // DNS PTR with qdcount > 4 must be rejected (not misparse questions as answers).
    let mut bad_qd = build_ptr_query(Ipv4Addr::new(192, 0, 2, 10), 0x5555);
    bad_qd[2] = 0x81;
    bad_qd[5] = 10; // qdcount = 10
    bad_qd[7] = 1; // ancount = 1
    assert!(parse_ptr_response(&bad_qd, 0x5555).is_none());

    // HTTP <titlebar> must not trick <title> matcher; invalid UTF-8 + XSS payload must not panic.
    let mut raw_http =
        b"HTTP/1.0 200 OK\r\nServer: \x1b[31mTestSrv\r\n\r\n<titlebar>wrong</titlebar><TITLE>"
            .to_vec();
    raw_http.extend_from_slice(&[0xff, 0xfe]);
    raw_http.extend_from_slice(b" <img src=x onerror=alert(1)> </TITLE>");
    let (title, srv) = parse_http_response(&raw_http);
    assert_eq!(srv.as_deref(), Some("[31mTestSrv"));
    assert!(title
        .as_deref()
        .is_some_and(|t| t.contains("<img src=x onerror=alert(1)>")));

    // SSH banner with control chars / non-SSH text
    assert!(parse_ssh_banner(b"\x00\x01\x02garbage").is_none());
    assert_eq!(
        parse_ssh_banner(b"SSH-2.0-Dropbear\x07\r\n").as_deref(),
        Some("SSH-2.0-Dropbear")
    );

    // TLS empty Certificate handshake (total_certs == 0) must return None.
    let empty_cert_tls = [
        0x16, 0x03, 0x03, 0x00, 0x0a, // TLS record len 10
        0x0b, 0x00, 0x00, 0x06, // HandshakeType::Certificate len 6
        0x00, 0x00, 0x00, // total_certs = 0
        0x00, 0x00, 0x00,
    ];
    assert!(parse_tls_server_cert_cn(&empty_cert_tls).is_none());
    // Truncated random bytes never panic
    assert!(parse_tls_server_cert_cn(&[0x16, 0x03, 0x03, 0xff, 0xff, 0x0b]).is_none());
}

#[test]
fn lease_and_alias_validation_reject_abuse() {
    let mut kea = String::from("address,hwaddr,valid_lifetime,expire,hostname,state\n");
    for i in 0..9000u32 {
        let a = 10 + (i >> 8);
        let b = i & 0xff;
        let _ = writeln!(
            kea,
            "198.18.{a}.{b},02:00:00:00:{:02x}:{:02x},3600,4102444800,\"host-{i}\x00\x07\",0",
            (i >> 8) & 0xff,
            b
        );
    }
    let parsed = parse_kea_leases_csv(None, Some(&kea), 1_700_000_000);
    assert!(parsed.len() <= 8192);
    assert!(parsed
        .values()
        .all(|e| !e.hostname.chars().any(char::is_control)));

    let dnsmasq = "4102444800 02:00:00:00:00:10 192.0.2.10 bad\x07name *\n";
    let dm = parse_dnsmasq_leases(dnsmasq, 1_700_000_000);
    assert_eq!(dm.len(), 1);
    assert_eq!(dm.values().next().expect("entry").hostname, "badname");

    assert!(validate_alias("ok-name").is_some());
    assert!(validate_alias("line1\nline2").is_none());
    assert!(validate_alias(&"a".repeat(41)).is_none());
    assert!(is_valid_device_kind("nas"));
    assert!(is_valid_device_kind(""));
    assert!(!is_valid_device_kind("../etc/passwd"));
}
