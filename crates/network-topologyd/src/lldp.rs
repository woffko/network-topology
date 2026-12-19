// SPDX-License-Identifier: GPL-2.0-only
//! Passive IEEE 802.1AB LLDP neighbor collector (`AF_PACKET`, `EtherType` `0x88cc`)
//! plus optional `ubus` LLDP JSON parser.
//!
//! Uses a purely passive `AF_PACKET` receive socket (zero packet transmission,
//! zero `exec`, no architecture-dependent `lldpd` C-struct socket marshaling).

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{sanitize_label, MacAddr};

const ETH_P_LLDP: u16 = 0x88cc;
const MAX_LLDP_FRAME_LEN: usize = 1518;
const MAX_LLDP_NEIGHBORS: usize = 256;

// IEEE 802.1AB mandatory & optional TLV types.
const TLV_END: u8 = 0;
const TLV_CHASSIS_ID: u8 = 1;
const TLV_PORT_ID: u8 = 2;
const TLV_TTL: u8 = 3;
const TLV_PORT_DESC: u8 = 4;
const TLV_SYS_NAME: u8 = 5;
const TLV_SYS_DESC: u8 = 6;
const TLV_SYS_CAPS: u8 = 7;
const TLV_MGMT_ADDR: u8 = 8;

/// Normalized LLDP neighbor visible on one local interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LldpNeighbor {
    pub local_interface: String,
    pub chassis_id: String,
    pub chassis_mac: Option<MacAddr>,
    pub port_id: String,
    pub port_desc: String,
    pub sys_name: String,
    pub sys_desc: String,
    pub mgmt_ip: Option<String>,
    pub capabilities: Vec<String>,
    pub ttl_sec: u16,
    pub last_seen: u64,
}

/// Non-blocking passive `AF_PACKET` receiver for IEEE 802.1AB LLDP (`0x88cc`) frames.
pub struct LldpSocket {
    fd: OwnedFd,
}

impl LldpSocket {
    /// Open passive `AF_PACKET` `SOCK_DGRAM` socket bound to `ETH_P_LLDP` (`0x88cc`).
    pub fn open() -> io::Result<Self> {
        let proto = i32::from(ETH_P_LLDP.to_be());
        // SAFETY: `socket` with `AF_PACKET`/`SOCK_DGRAM` has no pointer preconditions.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                proto,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `libc::sockaddr_ll` is a plain C struct where all-zero bytes are valid.
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = u16::try_from(libc::AF_PACKET).unwrap_or(17);
        sll.sll_protocol = ETH_P_LLDP.to_be();
        sll.sll_ifindex = 0; // All interfaces

        // SAFETY: `fd` is valid and `sll` is a properly initialized `sockaddr_ll`.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const sll).cast::<libc::sockaddr>(),
                u32::try_from(std::mem::size_of::<libc::sockaddr_ll>()).unwrap_or(20),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Drain all queued LLDP frames without blocking, returning `(ifindex, raw_tlv_payload)`.
    pub fn drain_frames(&self, out: &mut Vec<(u32, Vec<u8>)>) -> io::Result<()> {
        let mut buf = [0u8; MAX_LLDP_FRAME_LEN];
        for _ in 0..64 {
            // SAFETY: `libc::sockaddr_ll` is a plain C struct where all-zero bytes are valid.
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut slen = u32::try_from(std::mem::size_of::<libc::sockaddr_ll>()).unwrap_or(20);
            // SAFETY: `self.fd` is valid and `buf`/`sll`/`slen` are valid stack buffers.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    (&raw mut sll).cast::<libc::sockaddr>(),
                    &raw mut slen,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if let (Ok(len), Ok(ifidx)) = (usize::try_from(n), u32::try_from(sll.sll_ifindex)) {
                if len >= 2 && ifidx > 0 {
                    out.push((ifidx, buf[..len].to_vec()));
                }
            }
        }
        Ok(())
    }
}

/// In-memory LLDP neighbor table with TTL expiration.
#[derive(Debug, Clone, Default)]
pub struct LldpTable {
    /// Keyed by `(local_interface, chassis_id, port_id)`.
    entries: BTreeMap<(String, String, String), (LldpNeighbor, u64)>,
}

impl LldpTable {
    /// Insert, refresh, or (if `ttl_sec == 0`) immediately remove an LLDP neighbor.
    /// Returns `true` if the visible neighbor state changed.
    pub fn upsert(&mut self, neighbor: LldpNeighbor, now_mono_sec: u64) -> bool {
        let key = (
            neighbor.local_interface.clone(),
            neighbor.chassis_id.clone(),
            neighbor.port_id.clone(),
        );
        if neighbor.ttl_sec == 0 {
            return self.entries.remove(&key).is_some();
        }
        if self.entries.len() >= MAX_LLDP_NEIGHBORS && !self.entries.contains_key(&key) {
            return false;
        }
        let expiry = now_mono_sec.saturating_add(u64::from(neighbor.ttl_sec));
        let changed = self.entries.get(&key).map_or(true, |(prev, _)| {
            prev.port_desc != neighbor.port_desc
                || prev.sys_name != neighbor.sys_name
                || prev.sys_desc != neighbor.sys_desc
                || prev.mgmt_ip != neighbor.mgmt_ip
                || prev.capabilities != neighbor.capabilities
                || prev.chassis_mac != neighbor.chassis_mac
        });
        let kept_seen = self
            .entries
            .get(&key)
            .filter(|_| !changed)
            .map_or(neighbor.last_seen, |(prev, _)| prev.last_seen);
        let mut stored = neighbor;
        stored.last_seen = kept_seen;
        self.entries.insert(key, (stored, expiry));
        changed
    }

    /// Evict expired neighbors. Returns `true` if any entry was removed.
    pub fn prune_expired(&mut self, now_mono_sec: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|_, (_, exp)| *exp > now_mono_sec);
        self.entries.len() != before
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<LldpNeighbor> {
        self.entries.values().map(|(n, _)| n.clone()).collect()
    }
}

/// Parse an IEEE 802.1AB LLDP TLV payload (excluding the 14-byte Ethernet header).
#[must_use]
pub fn parse_lldp_tlvs(
    payload: &[u8],
    local_interface: &str,
    now_epoch: u64,
) -> Option<LldpNeighbor> {
    let mut chassis_id = String::new();
    let mut chassis_mac = None;
    let mut port_id = String::new();
    let mut port_desc = String::new();
    let mut sys_name = String::new();
    let mut sys_desc = String::new();
    let mut mgmt_ip = None;
    let mut capabilities = Vec::new();
    let mut ttl_sec: Option<u16> = None;

    let mut off = 0usize;
    while off + 2 <= payload.len() {
        let hdr = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let tlv_type = u8::try_from((hdr >> 9) & 0x7f).unwrap_or(0);
        let tlv_len = usize::from(hdr & 0x01ff);
        off += 2;
        if off.saturating_add(tlv_len) > payload.len() {
            break;
        }
        let val = &payload[off..off + tlv_len];
        off += tlv_len;

        match tlv_type {
            TLV_END => break,
            TLV_CHASSIS_ID if val.len() >= 2 => {
                let (id, mac) = decode_id_subtype(true, val[0], &val[1..]);
                chassis_id = id;
                chassis_mac = mac;
            }
            TLV_PORT_ID if val.len() >= 2 => {
                let (id, _) = decode_id_subtype(false, val[0], &val[1..]);
                port_id = id;
            }
            TLV_TTL if val.len() >= 2 => {
                ttl_sec = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            TLV_PORT_DESC => {
                port_desc = decode_utf8_sanitized(val, 64);
            }
            TLV_SYS_NAME => {
                sys_name = decode_utf8_sanitized(val, 64);
            }
            TLV_SYS_DESC => {
                sys_desc = decode_utf8_sanitized(val, 128);
            }
            TLV_SYS_CAPS if val.len() >= 4 => {
                let enabled = u16::from_be_bytes([val[2], val[3]]);
                capabilities = decode_lldp_caps(enabled);
            }
            TLV_MGMT_ADDR if val.len() >= 2 && mgmt_ip.is_none() => {
                mgmt_ip = decode_mgmt_addr(val);
            }
            _ => {}
        }
    }

    if chassis_id.is_empty() || port_id.is_empty() {
        return None;
    }

    Some(LldpNeighbor {
        local_interface: sanitize_label(local_interface, 32),
        chassis_id,
        chassis_mac,
        port_id,
        port_desc,
        sys_name,
        sys_desc,
        mgmt_ip,
        capabilities,
        ttl_sec: ttl_sec.unwrap_or(120),
        last_seen: now_epoch,
    })
}

/// Optional parser for a `ubus` LLDP neighbor JSON object (e.g., `lldpd` ubus bridge if present).
#[must_use]
pub fn parse_lldp_ubus_json(val: &Value, now_epoch: u64) -> Vec<LldpNeighbor> {
    let mut out = Vec::new();
    let Some(arr) = val.get("neighbors").and_then(Value::as_array) else {
        return out;
    };
    for item in arr.iter().take(MAX_LLDP_NEIGHBORS) {
        let local_if = item
            .get("local_interface")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 32))
            .unwrap_or_default();
        let chassis_id = item
            .get("chassis_id")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 64))
            .unwrap_or_default();
        let port_id = item
            .get("port_id")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 64))
            .unwrap_or_default();
        if local_if.is_empty() || chassis_id.is_empty() || port_id.is_empty() {
            continue;
        }
        let chassis_mac = MacAddr::parse(&chassis_id).filter(|m| m.is_usable_unicast());
        let port_desc = item
            .get("port_desc")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 64))
            .unwrap_or_default();
        let sys_name = item
            .get("sys_name")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 64))
            .unwrap_or_default();
        let sys_desc = item
            .get("sys_desc")
            .and_then(Value::as_str)
            .map(|s| sanitize_label(s, 128))
            .unwrap_or_default();
        let mgmt_ip = item
            .get("mgmt_ip")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_string());
        out.push(LldpNeighbor {
            local_interface: local_if,
            chassis_id,
            chassis_mac,
            port_id,
            port_desc,
            sys_name,
            sys_desc,
            mgmt_ip,
            capabilities: Vec::new(),
            ttl_sec: 120,
            last_seen: now_epoch,
        });
    }
    out
}

fn decode_id_subtype(is_chassis: bool, subtype: u8, data: &[u8]) -> (String, Option<MacAddr>) {
    // IEEE 802.1AB Table 8-2 (Chassis): 4=MAC, 5=Network address.
    // IEEE 802.1AB Table 8-3 (Port):    3=MAC, 4=Network address.
    let mac_subtype = if is_chassis { 4 } else { 3 };
    let net_subtype = if is_chassis { 5 } else { 4 };
    if subtype == mac_subtype && data.len() == 6 {
        let mac = MacAddr::new([data[0], data[1], data[2], data[3], data[4], data[5]]);
        let usable = mac.is_usable_unicast().then_some(mac);
        return (mac.to_string(), usable);
    }
    if subtype == net_subtype && data.len() >= 5 && data[0] == 1 {
        let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
        return (ip.to_string(), None);
    }
    if subtype == net_subtype && data.len() >= 17 && data[0] == 2 {
        let mut oct = [0u8; 16];
        oct.copy_from_slice(&data[1..17]);
        return (Ipv6Addr::from(oct).to_string(), None);
    }
    (decode_utf8_sanitized(data, 64), None)
}

fn decode_mgmt_addr(val: &[u8]) -> Option<String> {
    let addr_len = usize::from(val[0]);
    if addr_len < 2 || 1 + addr_len > val.len() {
        return None;
    }
    let family = val[1];
    let addr = &val[2..=addr_len];
    if family == 1 && addr.len() == 4 {
        Some(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string())
    } else if family == 2 && addr.len() == 16 {
        let mut oct = [0u8; 16];
        oct.copy_from_slice(addr);
        Some(Ipv6Addr::from(oct).to_string())
    } else {
        None
    }
}

fn decode_lldp_caps(bits: u16) -> Vec<String> {
    const NAMES: [(u16, &str); 7] = [
        (1 << 1, "repeater"),
        (1 << 2, "bridge"),
        (1 << 3, "wlan_ap"),
        (1 << 4, "router"),
        (1 << 5, "telephone"),
        (1 << 6, "docsis"),
        (1 << 7, "station"),
    ];
    NAMES
        .iter()
        .filter(|&&(mask, _)| (bits & mask) != 0)
        .map(|&(_, name)| name.to_owned())
        .collect()
}

fn decode_utf8_sanitized(data: &[u8], max_chars: usize) -> String {
    let s = String::from_utf8_lossy(data);
    sanitize_label(&s, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_tlv(buf: &mut Vec<u8>, t: u8, val: &[u8]) {
        let hdr = (u16::from(t) << 9) | u16::try_from(val.len()).expect("len");
        buf.extend_from_slice(&hdr.to_be_bytes());
        buf.extend_from_slice(val);
    }

    #[test]
    fn parses_ieee_802_1ab_lldp_frame_and_expires_on_ttl() {
        let mut frame = Vec::new();
        push_tlv(&mut frame, TLV_CHASSIS_ID, &[4, 0x02, 0, 0, 0, 0, 0x21]);
        push_tlv(
            &mut frame,
            TLV_PORT_ID,
            &[5, b'g', b'e', b'1', b'/', b'0', b'/', b'1'],
        );
        push_tlv(&mut frame, TLV_TTL, &120u16.to_be_bytes());
        push_tlv(&mut frame, TLV_PORT_DESC, b"Uplink Port 1");
        push_tlv(&mut frame, TLV_SYS_NAME, b"core-switch-lab\x07\n");
        push_tlv(&mut frame, TLV_SYS_CAPS, &[0, 0x14, 0, 0x14]); // bridge + router
        push_tlv(
            &mut frame,
            TLV_MGMT_ADDR,
            &[5, 1, 192, 0, 2, 21, 2, 0, 0, 0, 1, 0],
        );
        push_tlv(&mut frame, TLV_END, &[]);

        let n = parse_lldp_tlvs(&frame, "eth1", 1_700_000_000).expect("valid lldp");
        assert_eq!(n.local_interface, "eth1");
        assert_eq!(n.chassis_id, "02:00:00:00:00:21");
        assert_eq!(n.chassis_mac, Some(MacAddr::new([0x02, 0, 0, 0, 0, 0x21])));
        assert_eq!(n.port_id, "ge1/0/1");
        assert_eq!(n.port_desc, "Uplink Port 1");
        assert_eq!(n.sys_name, "core-switch-lab");
        assert_eq!(n.mgmt_ip.as_deref(), Some("192.0.2.21"));
        assert_eq!(n.capabilities, vec!["bridge", "router"]);

        let mut table = LldpTable::default();
        assert!(table.upsert(n.clone(), 100));
        assert!(
            !table.upsert(n, 130),
            "identical refresh should not churn state"
        );
        assert!(!table.prune_expired(200));
        assert!(table.prune_expired(251));
        assert!(table.snapshot().is_empty());
    }

    #[test]
    fn truncated_lldp_frame_never_panics() {
        for len in 0..8 {
            let garbage = vec![0xffu8; len];
            assert!(parse_lldp_tlvs(&garbage, "eth0", 1000).is_none());
        }
    }
}
