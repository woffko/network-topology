// SPDX-License-Identifier: GPL-2.0-only
//! End-to-end integration test driving the `network-topologyd` binary against a
//! mock `ubusd` Unix socket to verify `status`, `get {since}`, `set_alias`,
//! `ack`, atomic UCI persistence, and input validation.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::time::Duration;

use network_topologyd::ubus::{
    decode_blobmsg_table, encode_frame, BlobBuilder, UBUS_MSG_ADD_OBJECT, UBUS_MSG_DATA,
    UBUS_MSG_HELLO, UBUS_MSG_INVOKE, UBUS_MSG_LOOKUP, UBUS_MSG_STATUS,
    UBUS_STATUS_INVALID_ARGUMENT, UBUS_STATUS_NOT_FOUND, UBUS_STATUS_OK,
};
use serde_json::{Map, Value};

const UBUS_ATTR_STATUS: u8 = 1;
const UBUS_ATTR_OBJID: u8 = 3;
const UBUS_ATTR_METHOD: u8 = 4;
const UBUS_ATTR_DATA: u8 = 7;

struct Frame {
    msg_type: u8,
    seq: u16,
    body: Vec<u8>,
}

fn read_frame(s: &mut UnixStream) -> Frame {
    let mut hdr = [0u8; 12];
    s.read_exact(&mut hdr).expect("read header");
    let root_len = (u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) & 0x00ff_ffff) as usize;
    let mut body = vec![0u8; root_len - 4];
    s.read_exact(&mut body).expect("read body");
    Frame {
        msg_type: hdr[1],
        seq: u16::from_be_bytes([hdr[2], hdr[3]]),
        body,
    }
}

fn send_frame(s: &mut UnixStream, msg_type: u8, seq: u16, peer: u32, body: &[u8]) {
    let f = encode_frame(msg_type, seq, peer, body).expect("encode");
    s.write_all(&f).expect("write");
}

fn find_attr(body: &[u8], target_id: u8) -> Option<&[u8]> {
    let mut off = 0;
    while off + 4 <= body.len() {
        let id_len = u32::from_be_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]]);
        let ext = (id_len & 0x8000_0000) != 0;
        let id = ((id_len >> 24) & 0x7f) as u8;
        let len = (id_len & 0x00ff_ffff) as usize;
        if len < 4 || off + len > body.len() {
            break;
        }
        if !ext && id == target_id {
            return Some(&body[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    None
}

fn invoke_daemon(
    s: &mut UnixStream,
    seq: u16,
    objid: u32,
    method: &str,
    args: &Value,
) -> (Option<Value>, u32) {
    let mut data_b = BlobBuilder::new();
    if let Some(obj) = args.as_object() {
        data_b.put_json_object_body(obj, 0);
    }
    let mut b = BlobBuilder::new();
    b.put_u32_attr(UBUS_ATTR_OBJID, objid);
    b.put_string_attr(UBUS_ATTR_METHOD, method);
    b.put_raw_attr(UBUS_ATTR_DATA, &data_b.into_bytes());
    send_frame(s, UBUS_MSG_INVOKE, seq, 0x4242, &b.into_bytes());

    let mut reply_val = None;
    loop {
        let f = read_frame(s);
        if f.seq != seq {
            // Daemon may send async lookup/call requests; reply NOT_FOUND.
            let mut st = BlobBuilder::new();
            st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_NOT_FOUND);
            send_frame(s, UBUS_MSG_STATUS, f.seq, 0, &st.into_bytes());
            continue;
        }
        if f.msg_type == UBUS_MSG_DATA {
            if let Some(d) = find_attr(&f.body, UBUS_ATTR_DATA) {
                reply_val = Some(decode_blobmsg_table(d, 0));
            }
        } else if f.msg_type == UBUS_MSG_STATUS {
            let status = find_attr(&f.body, UBUS_ATTR_STATUS)
                .map_or(99, |d| u32::from_be_bytes([d[0], d[1], d[2], d[3]]));
            return (reply_val, status);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn daemon_serves_ubus_methods_and_persists_aliases_atomically() {
    let dir = std::env::temp_dir().join(format!("ntopo-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let sock_path = dir.join("ubus.sock");
    let cfg_path = dir.join("network-topology");
    let fw_path = dir.join("firewall");
    let dhcp_path = dir.join("dhcp");
    let kea_path = dir.join("kea-leases4.csv");
    let state_path = dir.join("state.json");
    let ha_state_path = dir.join("network-topology_state");
    let ha_peer_path = dir.join("network-topology_peer");
    let backup_dir = dir.join("backup");
    std::fs::create_dir_all(&backup_dir).expect("mkdir backup");

    std::fs::write(
        &cfg_path,
        "config global 'main'\n\toption enabled '0'\n\toption interval '1800'\n",
    )
    .expect("write cfg");
    std::fs::write(
        &fw_path,
        "config zone\n\toption name 'lan'\n\tlist network 'lan'\n",
    )
    .expect("write fw");
    std::fs::write(
        &dhcp_path,
        "config host\n\toption name 'lab-nas'\n\toption mac '02:00:00:00:00:10'\n\toption ip '192.0.2.10'\n",
    )
    .expect("write dhcp");
    std::fs::write(
        &kea_path,
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n\
         192.0.2.10,02:00:00:00:00:10,,3600,4102444800,1,0,0,lab-nas,0,,0\n",
    )
    .expect("write kea");

    // 500 synthetic leases in total, so the real wire codec must split the reply.
    {
        use std::io::Write as _;
        let mut leases = std::fs::OpenOptions::new()
            .append(true)
            .open(&kea_path)
            .unwrap();
        for n in 1..500_u16 {
            let [hi, lo] = n.to_be_bytes();
            writeln!(leases,
                "198.18.{hi}.{lo},02:01:00:00:{hi:02x}:{lo:02x},,3600,4102444800,1,0,0,lab-{n},0,,0").unwrap();
        }
    }

    let listener = UnixListener::bind(&sock_path).expect("bind mock ubus");

    let bin = env!("CARGO_BIN_EXE_network-topologyd");
    let mut child = Command::new(bin)
        .args([
            "--foreground",
            "--config",
            cfg_path.to_str().expect("cfg"),
            "--firewall",
            fw_path.to_str().expect("fw"),
            "--dhcp",
            dhcp_path.to_str().expect("dhcp"),
            "--kea-leases",
            kea_path.to_str().expect("kea"),
            "--state-file",
            state_path.to_str().expect("state"),
            "--ha-state-file",
            ha_state_path.to_str().expect("ha-state"),
            "--ha-peer-file",
            ha_peer_path.to_str().expect("ha-peer"),
            "--backup-dir",
            backup_dir.to_str().expect("backup"),
            "--ubus-socket",
            sock_path.to_str().expect("sock"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn daemon");

    let (mut s, _) = listener.accept().expect("accept daemon");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    send_frame(&mut s, UBUS_MSG_HELLO, 0, 0x1001, &[]);

    // Handle daemon startup sequence: ADD_OBJECT(network-topology), ADD_OBJECT(event), INVOKE(event register), LOOKUPs.
    let mut obj_assigned = false;
    let mut event_assigned = false;
    for _ in 0..16 {
        let f = read_frame(&mut s);
        match f.msg_type {
            UBUS_MSG_ADD_OBJECT if !obj_assigned => {
                obj_assigned = true;
                let mut b = BlobBuilder::new();
                b.put_u32_attr(UBUS_ATTR_OBJID, 500);
                send_frame(&mut s, UBUS_MSG_DATA, f.seq, 0, &b.into_bytes());
                let mut st = BlobBuilder::new();
                st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                send_frame(&mut s, UBUS_MSG_STATUS, f.seq, 0, &st.into_bytes());
            }
            UBUS_MSG_ADD_OBJECT if !event_assigned => {
                event_assigned = true;
                let mut b = BlobBuilder::new();
                b.put_u32_attr(UBUS_ATTR_OBJID, 501);
                send_frame(&mut s, UBUS_MSG_DATA, f.seq, 0, &b.into_bytes());
                let mut st = BlobBuilder::new();
                st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                send_frame(&mut s, UBUS_MSG_STATUS, f.seq, 0, &st.into_bytes());
            }
            UBUS_MSG_INVOKE => {
                // `event.register`
                let mut st = BlobBuilder::new();
                st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                send_frame(&mut s, UBUS_MSG_STATUS, f.seq, 0, &st.into_bytes());
            }
            UBUS_MSG_LOOKUP => {
                // Return NOT_FOUND for network.interface/dhcp/ha-cluster in mock test.
                let mut st = BlobBuilder::new();
                st.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_NOT_FOUND);
                send_frame(&mut s, UBUS_MSG_STATUS, f.seq, 0, &st.into_bytes());
                // After 3 lookups (netifd, dhcp, ha-cluster) daemon enters epoll loop.
                if event_assigned {
                    // Drain remaining startup lookups with short timeout.
                    let _ = s.set_read_timeout(Some(Duration::from_millis(150)));
                    while let Ok(hdr) = {
                        let mut h = [0u8; 12];
                        s.read_exact(&mut h).map(|()| h)
                    } {
                        let root_len = (u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])
                            & 0x00ff_ffff) as usize;
                        let mut body = vec![0u8; root_len - 4];
                        let _ = s.read_exact(&mut body);
                        let seq = u16::from_be_bytes([hdr[2], hdr[3]]);
                        let mut st2 = BlobBuilder::new();
                        st2.put_u32_attr(UBUS_ATTR_STATUS, UBUS_STATUS_NOT_FOUND);
                        send_frame(&mut s, UBUS_MSG_STATUS, seq, 0, &st2.into_bytes());
                    }
                    s.set_read_timeout(Some(Duration::from_secs(5)))
                        .expect("restore timeout");
                    break;
                }
            }
            _ => {}
        }
    }

    // 1. status
    let (res, st) = invoke_daemon(&mut s, 10, 500, "status", &Value::Object(Map::new()));
    assert_eq!(st, UBUS_STATUS_OK);
    let status_val = res.expect("status payload");
    assert_eq!(status_val["enabled"], Value::Bool(false));
    assert!(
        status_val["device_count"].as_u64().unwrap_or(0) >= 500,
        "all Kea test devices must be present"
    );
    let ver = status_val["version"].as_u64().expect("version");

    // 2. get { since: ver } -> unchanged: true
    let (res, st) = invoke_daemon(&mut s, 11, 500, "get", &serde_json::json!({ "since": ver }));
    assert_eq!(st, UBUS_STATUS_OK);
    let unchanged = res.expect("get unchanged");
    assert_eq!(unchanged["unchanged"], Value::Bool(true));

    let (page, st) = invoke_daemon(
        &mut s,
        30,
        500,
        "get",
        &serde_json::json!({"since":0, "cursor":0, "snapshot_version":0}),
    );
    assert_eq!(st, UBUS_STATUS_OK);
    let page = page.expect("first page");
    assert_eq!(page["version"], ver);
    check_paging_and_since(&mut s, page, ver, child.id());
    let (outdated, st) = invoke_daemon(
        &mut s,
        31,
        500,
        "get",
        &serde_json::json!({"since":0, "cursor":1, "snapshot_version":ver + 1}),
    );
    assert_eq!(st, UBUS_STATUS_OK);
    assert_eq!(outdated.expect("restart")["restart"], true);

    // 3. set_alias rejects control chars and invalid kind
    let (_, st_bad_name) = invoke_daemon(
        &mut s,
        12,
        500,
        "set_alias",
        &serde_json::json!({ "mac": "02:00:00:00:00:10", "name": "bad\nctrl", "kind": "nas" }),
    );
    assert_eq!(st_bad_name, UBUS_STATUS_INVALID_ARGUMENT);

    let (_, st_bad_kind) = invoke_daemon(
        &mut s,
        13,
        500,
        "set_alias",
        &serde_json::json!({ "mac": "02:00:00:00:00:10", "name": "ok", "kind": "not_a_kind" }),
    );
    assert_eq!(st_bad_kind, UBUS_STATUS_INVALID_ARGUMENT);

    let (_, st_bad_link) = invoke_daemon(
        &mut s,
        131,
        500,
        "set_alias",
        &serde_json::json!({ "mac": "02:00:00:00:00:10", "links": ["dev:02:00:00:00:00:10@p1"] }),
    );
    assert_eq!(st_bad_link, UBUS_STATUS_INVALID_ARGUMENT);

    let (_, st_bad_ports) = invoke_daemon(
        &mut s,
        132,
        500,
        "set_alias",
        &serde_json::json!({ "mac": "02:00:00:00:00:10", "switch_ports": 999 }),
    );
    assert_eq!(st_bad_ports, UBUS_STATUS_INVALID_ARGUMENT);

    // 3b. set_group creates a physical host group, persists to UCI, and exposes it in get
    let (grp_res, st_grp) = invoke_daemon(
        &mut s,
        133,
        500,
        "set_group",
        &serde_json::json!({
            "name": "Proxmox-01",
            "kind": "server",
            "primary_mac": "02:00:00:00:00:11",
            "members": ["02:00:00:00:00:11", "02:00:00:00:00:12"]
        }),
    );
    assert_eq!(st_grp, UBUS_STATUS_OK);
    let grp_val = grp_res.expect("set_group");
    assert_eq!(grp_val["ok"], Value::Bool(true));
    let grp_id = grp_val["id"].as_str().expect("group id").to_owned();
    assert_eq!(grp_id, "g_proxmox_01");

    // 4. set_alias valid persists name, kind, port-tagged links (incl. group), switch_ports, and switch_only_linked to UCI
    let (res, st) = invoke_daemon(
        &mut s,
        14,
        500,
        "set_alias",
        &serde_json::json!({
            "mac": "02:00:00:00:00:10",
            "name": "Lab Switch",
            "kind": "switch",
            "links": [
                "router:router-primary@p1",
                "ap:apcontroller:ap1@p4",
                format!("group:{grp_id}@p2"),
                "dev:02:00:00:00:00:11@p2"
            ],
            "switch_ports": 8,
            "switch_only_linked": true
        }),
    );
    assert_eq!(st, UBUS_STATUS_OK);
    let set_val = res.expect("set_alias");
    assert_eq!(set_val["ok"], Value::Bool(true));
    assert_eq!(set_val["switch_ports"], Value::from(8));
    assert_eq!(set_val["switch_only_linked"], Value::Bool(true));
    let uci_after = std::fs::read_to_string(&cfg_path).expect("read uci");
    assert!(uci_after.contains("option name 'Lab Switch'"));
    assert!(uci_after.contains("option kind 'switch'"));
    assert!(uci_after.contains("option switch_ports '8'"));
    assert!(uci_after.contains("option switch_only_linked '1'"));
    assert!(uci_after.contains("list link_to 'router:router-primary@p1'"));
    assert!(uci_after.contains("list link_to 'group:g_proxmox_01@p2'"));
    assert!(uci_after.contains("config group 'g_proxmox_01'"));

    // Deleting group cleans up stale group:<id>@p2 link from switches automatically
    let (del_res, st_del) = invoke_daemon(
        &mut s,
        140,
        500,
        "set_group",
        &serde_json::json!({ "id": grp_id, "delete": true }),
    );
    assert_eq!(st_del, UBUS_STATUS_OK);
    assert_eq!(del_res.expect("del_group")["deleted"], Value::Bool(true));
    let uci_after_del = std::fs::read_to_string(&cfg_path).expect("read uci");
    assert!(!uci_after_del.contains("config group 'g_proxmox_01'"));
    assert!(!uci_after_del.contains("group:g_proxmox_01"));

    // Restore alias to Lab NAS / nas cleanly
    let (res, st) = invoke_daemon(
        &mut s,
        141,
        500,
        "set_alias",
        &serde_json::json!({ "mac": "02:00:00:00:00:10", "name": "Lab NAS", "kind": "nas", "links": [], "switch_ports": 0, "switch_only_linked": false }),
    );
    assert_eq!(st, UBUS_STATUS_OK);
    assert_eq!(res.expect("set_alias")["ok"], Value::Bool(true));
    let uci_after = std::fs::read_to_string(&cfg_path).expect("read uci");
    assert!(uci_after.contains("option name 'Lab NAS'"));
    assert!(uci_after.contains("option kind 'nas'"));
    assert!(!uci_after.contains("list link_to"));
    assert!(!uci_after.contains("option switch_ports"));
    assert!(!uci_after.contains("option switch_only_linked"));

    // 5. ack valid marks device known and clears new_device finding
    let (res, st) = invoke_daemon(
        &mut s,
        15,
        500,
        "ack",
        &serde_json::json!({ "macs": ["02:00:00:00:00:10"] }),
    );
    assert_eq!(st, UBUS_STATUS_OK);
    assert_eq!(res.expect("ack")["acknowledged"], Value::from(1));

    let (res, st) = invoke_daemon(&mut s, 16, 500, "get", &Value::Object(Map::new()));
    assert_eq!(st, UBUS_STATUS_OK);
    let full = res.expect("full get");
    let dev = full["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|d| d["mac"] == "02:00:00:00:00:10")
        .expect("test device present");
    assert_eq!(dev["alias"], Value::String("Lab NAS".to_owned()));
    assert_eq!(dev["known"], Value::Bool(true));
    assert!(full["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .all(|f| !(f["kind"] == "new_device" && f["mac"] == "02:00:00:00:00:10")));

    // 7. sync_state reports standalone and never writes HA state file when ha-cluster is absent.
    let (sync_res, st) = invoke_daemon(&mut s, 15, 500, "sync_state", &serde_json::json!({}));
    assert_eq!(st, UBUS_STATUS_OK);
    let sync_val = sync_res.expect("sync_state");
    assert_eq!(sync_val["ok"], Value::Bool(false));
    assert_eq!(sync_val["reason"], Value::String("standalone".to_owned()));
    assert!(!ha_state_path.exists());
    assert!(!ha_peer_path.exists());

    // Cleanly terminate daemon via SIGTERM.
    // SAFETY: sending SIGTERM to our own child PID is safe.
    unsafe {
        libc::kill(i32::try_from(child.id()).expect("pid"), libc::SIGTERM);
    }
    let exit = child.wait().expect("wait child");
    assert!(exit.success(), "daemon should exit 0 on SIGTERM");
    assert!(
        state_path.exists(),
        "dirty warm-start snapshot flushed on shutdown"
    );

    let bytes = state_path.metadata().unwrap().len();
    assert!(bytes <= 480 * 1024);
    eprintln!("warm file {bytes} bytes");
    let _ = std::fs::remove_dir_all(&dir);
}

fn check_paging_and_since(s: &mut UnixStream, mut page: Value, version: u64, pid: u32) {
    let mut devices = std::collections::BTreeSet::new();
    let mut pages = 0;
    for seq in 100..130 {
        pages += 1;
        assert_eq!(page["version"], version);
        for d in page["devices"].as_array().unwrap() {
            assert!(devices.insert(d["mac"].as_str().unwrap().to_owned()));
        }
        let Some(next) = page["next_cursor"].as_u64() else {
            break;
        };
        let (reply, st) = invoke_daemon(
            s,
            seq,
            500,
            "get",
            &serde_json::json!({
                "since":0, "cursor":next, "snapshot_version":version
            }),
        );
        assert_eq!(st, UBUS_STATUS_OK);
        page = reply.unwrap();
    }
    assert!(pages > 1 && page["next_cursor"].is_null());
    assert!(devices.len() >= 500);
    let mut times = Vec::new();
    for seq in 200..300 {
        let start = std::time::Instant::now();
        let (reply, st) = invoke_daemon(s, seq, 500, "get", &serde_json::json!({"since":version}));
        times.push(start.elapsed().as_micros());
        assert_eq!(st, UBUS_STATUS_OK);
        assert_eq!(reply.unwrap()["unchanged"], true);
    }
    times.sort_unstable();
    eprintln!(
        "{} devices, {pages} pages, unchanged round trip (us) p50={} p95={} max={}",
        devices.len(),
        times[49],
        times[94],
        times[99]
    );
    if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status
            .lines()
            .filter(|l| l.starts_with("VmRSS:") || l.starts_with("VmHWM:"))
        {
            eprintln!("{line}");
        }
    }
}
