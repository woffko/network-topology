// SPDX-License-Identifier: GPL-2.0-only
//! Public-only `WireGuard` collector via `NETLINK_GENERIC` (`WG_CMD_GET_DEVICE`)
//! merged with secret-stripped UCI peer descriptions (`config wireguard_<iface>`).
//!
//! Security invariants:
//! - `WGDEVICE_A_PRIVATE_KEY` and `WGPEER_A_PRESHARED_KEY` are never stored,
//!   logged, or exposed; raw netlink receive buffers are zeroed immediately
//!   after parsing.
//! - `WGPEER_A_ENDPOINT` (external peer IP/port) is never parsed, stored, or
//!   exposed.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use serde::{Deserialize, Serialize};

use crate::types::sanitize_label;
use crate::uci::WireguardPeerUci;

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &[u8] = b"wireguard\0";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;

// `enum wgdevice_attribute` (`uapi/linux/wireguard.h`)
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;

// `enum wgpeer_attribute` (`uapi/linux/wireguard.h`)
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;

// `enum wgallowedip_attribute` (`uapi/linux/wireguard.h`)
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const MAX_WG_PEERS: usize = 256;
const ACTIVE_HANDSHAKE_WINDOW_SEC: u64 = 180;

/// Public-only view of one `WireGuard` peer (never contains private/preshared keys or external endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardPeerView {
    pub public_key_prefix: String,
    pub description: String,
    pub allowed_ips: Vec<String>,
    pub last_handshake_epoch: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub active: bool,
}

/// Public-only view of one `WireGuard` interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardInterfaceView {
    pub interface: String,
    pub listen_port: Option<u16>,
    pub peers: Vec<WireguardPeerView>,
}

/// Parsed raw peer record from `WG_CMD_GET_DEVICE` (public attributes only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawWgPeer {
    pub public_key_b64: String,
    pub allowed_ips: Vec<String>,
    pub last_handshake_epoch: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Parsed raw interface record from `WG_CMD_GET_DEVICE` (public attributes only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawWgDevice {
    pub ifname: String,
    pub listen_port: Option<u16>,
    pub peers: Vec<RawWgPeer>,
}

/// Query kernel `NETLINK_GENERIC` `"wireguard"` for `ifnames`.
///
/// Returns `Ok(Vec)` on success or `Err` (such as `EPERM` when running without
/// `CAP_NET_ADMIN`, or `ENOENT` when the `wireguard` kernel module is not loaded).
pub fn query_wireguard_devices(ifnames: &[String]) -> io::Result<Vec<RawWgDevice>> {
    if ifnames.is_empty() {
        return Ok(Vec::new());
    }
    let fd = open_genl_socket()?;
    let family_id = resolve_genl_family(&fd, WG_GENL_NAME)?;
    let mut out = Vec::new();
    let mut seq = 2u32;
    for name in ifnames.iter().take(32) {
        if name.is_empty() || name.len() >= 16 || name.as_bytes().contains(&0) {
            continue;
        }
        match dump_wg_device(&fd, family_id, name, seq) {
            Ok(Some(dev)) => out.push(dev),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            Ok(None) | Err(_) => {}
        }
        seq = seq.wrapping_add(1);
    }
    Ok(out)
}

/// Merge optional kernel generic-netlink `WireGuard` data with secret-stripped UCI peers
/// and `NETLINK_ROUTE`-discovered `WireGuard` interface names.
#[must_use]
pub fn merge_wireguard_state(
    route_wg_ifaces: &[String],
    kernel_devs: &[RawWgDevice],
    uci_peers: &[WireguardPeerUci],
    now_epoch: u64,
) -> Vec<WireguardInterfaceView> {
    let mut desc_by_key: BTreeMap<(&str, &str), &WireguardPeerUci> = BTreeMap::new();
    let mut uci_by_iface: BTreeMap<&str, Vec<&WireguardPeerUci>> = BTreeMap::new();
    for p in uci_peers {
        if !p.public_key.is_empty() {
            desc_by_key.insert((p.interface.as_str(), p.public_key.as_str()), p);
        }
        uci_by_iface
            .entry(p.interface.as_str())
            .or_default()
            .push(p);
    }

    let mut by_iface: BTreeMap<String, WireguardInterfaceView> = BTreeMap::new();

    for dev in kernel_devs {
        let mut peers = Vec::new();
        for p in dev.peers.iter().take(MAX_WG_PEERS) {
            let uci = desc_by_key
                .get(&(dev.ifname.as_str(), p.public_key_b64.as_str()))
                .copied();
            let description = uci.map(|u| u.description.clone()).unwrap_or_default();
            let allowed_ips = if p.allowed_ips.is_empty() {
                uci.map(|u| u.allowed_ips.clone()).unwrap_or_default()
            } else {
                p.allowed_ips.clone()
            };
            let active = p.last_handshake_epoch.is_some_and(|hs| {
                hs > 0 && now_epoch.saturating_sub(hs) <= ACTIVE_HANDSHAKE_WINDOW_SEC
            });
            peers.push(WireguardPeerView {
                public_key_prefix: key_prefix(&p.public_key_b64),
                description,
                allowed_ips,
                last_handshake_epoch: p.last_handshake_epoch.filter(|&v| v > 0),
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
                active,
            });
        }
        peers.sort_by(|a, b| {
            a.description
                .cmp(&b.description)
                .then_with(|| a.public_key_prefix.cmp(&b.public_key_prefix))
        });
        by_iface.insert(
            dev.ifname.clone(),
            WireguardInterfaceView {
                interface: dev.ifname.clone(),
                listen_port: dev.listen_port,
                peers,
            },
        );
    }

    // Include any WireGuard interfaces known from NETLINK_ROUTE or UCI even if
    // generic netlink returned EPERM (non-root without CAP_NET_ADMIN) or the
    // kernel link is currently down.
    let all_fallback_ifaces: Vec<&str> = route_wg_ifaces
        .iter()
        .map(String::as_str)
        .chain(uci_by_iface.keys().copied())
        .collect();
    for ifname in all_fallback_ifaces {
        by_iface.entry(ifname.to_owned()).or_insert_with(|| {
            let mut peers = Vec::new();
            if let Some(list) = uci_by_iface.get(ifname) {
                for u in list.iter().take(MAX_WG_PEERS) {
                    peers.push(WireguardPeerView {
                        public_key_prefix: key_prefix(&u.public_key),
                        description: u.description.clone(),
                        allowed_ips: u.allowed_ips.clone(),
                        last_handshake_epoch: None,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        active: false,
                    });
                }
            }
            peers.sort_by(|a, b| {
                a.description
                    .cmp(&b.description)
                    .then_with(|| a.public_key_prefix.cmp(&b.public_key_prefix))
            });
            WireguardInterfaceView {
                interface: ifname.to_owned(),
                listen_port: None,
                peers,
            }
        });
    }

    by_iface.into_values().collect()
}

fn key_prefix(b64: &str) -> String {
    let clean: String = b64
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .take(8)
        .collect();
    clean
}

fn open_genl_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` with valid `AF_NETLINK`/`NETLINK_GENERIC` arguments has no pointer preconditions.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_GENERIC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: `fd` is valid and `tv` is a valid `libc::timeval`.
    unsafe {
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16),
        );
    }

    // SAFETY: `libc::sockaddr_nl` is a plain C struct where all-zero bytes are valid.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    // SAFETY: `fd` is valid and `addr` is a properly sized `sockaddr_nl`.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn resolve_genl_family(fd: &OwnedFd, family_name_nul: &[u8]) -> io::Result<u16> {
    let mut req = Vec::with_capacity(64);
    append_nl_genl_hdr(
        &mut req,
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        1,
        CTRL_CMD_GETFAMILY,
        1,
    );
    append_nla(&mut req, CTRL_ATTR_FAMILY_NAME, family_name_nul);
    finalize_nlmsg_len(&mut req);

    send_nl(fd, &req)?;
    let mut buf = vec![0u8; 4096];
    let n = recv_nl(fd, &mut buf)?;
    let family = parse_genl_family_id(&buf[..n]);
    zeroize_bytes(&mut buf[..n]);
    family.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "wireguard genl family not found"))
}

fn dump_wg_device(
    fd: &OwnedFd,
    family_id: u16,
    ifname: &str,
    seq: u32,
) -> io::Result<Option<RawWgDevice>> {
    let mut name_nul = Vec::with_capacity(ifname.len() + 1);
    name_nul.extend_from_slice(ifname.as_bytes());
    name_nul.push(0);

    let mut req = Vec::with_capacity(64);
    append_nl_genl_hdr(
        &mut req,
        family_id,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        WG_CMD_GET_DEVICE,
        WG_GENL_VERSION,
    );
    append_nla(&mut req, WGDEVICE_A_IFNAME, &name_nul);
    finalize_nlmsg_len(&mut req);

    send_nl(fd, &req)?;

    let mut acc = RawWgDevice {
        ifname: sanitize_label(ifname, 16),
        ..RawWgDevice::default()
    };
    let mut seen_any = false;
    let mut buf = vec![0u8; 32 * 1024];

    for _ in 0..32 {
        let n = recv_nl(fd, &mut buf)?;
        let res = parse_wg_netlink_chunk(&buf[..n], family_id, &mut acc);
        // Zero raw kernel bytes with volatile writes so the compiler cannot optimize
        // away wiping transient key attributes from heap memory.
        zeroize_bytes(&mut buf[..n]);
        match res {
            Ok(ChunkState::More(got)) => {
                if got {
                    seen_any = true;
                }
            }
            Ok(ChunkState::Done(got)) => {
                if got {
                    seen_any = true;
                }
                break;
            }
            Err(e) => return Err(e),
        }
    }

    Ok(seen_any.then_some(acc))
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid aligned mutable reference to a single byte in `buf`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn send_nl(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
    // SAFETY: `libc::sockaddr_nl` is a plain C struct where all-zero bytes are valid.
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    // SAFETY: `fd` is a valid netlink socket and `msg`/`dst` point to valid memory.
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast::<libc::c_void>(),
            msg.len(),
            0,
            (&raw const dst).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn recv_nl(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is a valid netlink socket and `buf` is a writable slice.
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
            0,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        usize::try_from(n).map_err(|_| io::Error::other("negative recv length"))
    }
}

fn append_nl_genl_hdr(buf: &mut Vec<u8>, nl_type: u16, flags: u16, seq: u32, cmd: u8, ver: u8) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
    buf.extend_from_slice(&nl_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    buf.push(cmd);
    buf.push(ver);
    buf.extend_from_slice(&0u16.to_ne_bytes()); // reserved
}

fn append_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let raw_len = NLA_HDRLEN.saturating_add(payload.len());
    let len_u16 = u16::try_from(raw_len).unwrap_or(0);
    buf.extend_from_slice(&len_u16.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (raw_len % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn finalize_nlmsg_len(buf: &mut [u8]) {
    let len = u32::try_from(buf.len()).unwrap_or(0);
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

enum ChunkState {
    More(bool),
    Done(bool),
}

fn parse_genl_family_id(buf: &[u8]) -> Option<u16> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let msg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        if msg_type == GENL_ID_CTRL && len >= NLMSG_HDRLEN + GENL_HDRLEN {
            let attrs = &buf[off + NLMSG_HDRLEN + GENL_HDRLEN..off + len];
            for (t, v) in iter_nlas(attrs) {
                if t == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
                    return Some(u16::from_ne_bytes([v[0], v[1]]));
                }
            }
        }
        off += align4(len);
    }
    None
}

/// Parse one or more `WG_CMD_GET_DEVICE` netlink messages into `acc`.
/// Strictly ignores `WGDEVICE_A_PRIVATE_KEY`, `WGPEER_A_PRESHARED_KEY`, and `WGPEER_A_ENDPOINT`.
fn parse_wg_netlink_chunk(
    buf: &[u8],
    family_id: u16,
    acc: &mut RawWgDevice,
) -> io::Result<ChunkState> {
    let mut off = 0usize;
    let mut got = false;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let msg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        if msg_type == NLMSG_DONE {
            return Ok(ChunkState::Done(got));
        }
        if msg_type == NLMSG_ERROR {
            if len >= NLMSG_HDRLEN + 4 {
                let code = i32::from_ne_bytes([
                    buf[off + 16],
                    buf[off + 17],
                    buf[off + 18],
                    buf[off + 19],
                ]);
                if code < 0 {
                    return Err(io::Error::from_raw_os_error(-code));
                }
            }
            return Ok(ChunkState::Done(got));
        }
        if msg_type == family_id && len >= NLMSG_HDRLEN + GENL_HDRLEN {
            let attrs = &buf[off + NLMSG_HDRLEN + GENL_HDRLEN..off + len];
            parse_wg_device_attrs(attrs, acc);
            got = true;
        }
        off += align4(len);
    }
    Ok(ChunkState::More(got))
}

/// Parse `WGDEVICE_A_*` netlink attributes into `acc` (public attributes only).
pub fn parse_wg_device_attrs(attrs: &[u8], acc: &mut RawWgDevice) {
    for (attr_type, payload) in iter_nlas(attrs) {
        match attr_type {
            WGDEVICE_A_IFNAME => {
                let end = payload
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(payload.len());
                if let Ok(s) = std::str::from_utf8(&payload[..end]) {
                    let clean = sanitize_label(s, 16);
                    if !clean.is_empty() {
                        acc.ifname = clean;
                    }
                }
            }
            WGDEVICE_A_LISTEN_PORT if payload.len() >= 2 => {
                let port = u16::from_ne_bytes([payload[0], payload[1]]);
                acc.listen_port = (port > 0).then_some(port);
            }
            WGDEVICE_A_PEERS => {
                for (_, peer_bytes) in iter_nlas(payload) {
                    if let Some(peer) = parse_wg_peer_attrs(peer_bytes) {
                        coalesce_peer(&mut acc.peers, peer);
                    }
                }
            }
            // Explicitly ignore WGDEVICE_A_PRIVATE_KEY (3), WGDEVICE_A_PUBLIC_KEY (4), etc.
            _ => {}
        }
    }
}

fn coalesce_peer(peers: &mut Vec<RawWgPeer>, incoming: RawWgPeer) {
    if let Some(existing) = peers.iter_mut().find(|p| {
        !incoming.public_key_b64.is_empty() && p.public_key_b64 == incoming.public_key_b64
    }) {
        for cidr in incoming.allowed_ips {
            if existing.allowed_ips.len() < 32 && !existing.allowed_ips.contains(&cidr) {
                existing.allowed_ips.push(cidr);
            }
        }
        if incoming.last_handshake_epoch.is_some() {
            existing.last_handshake_epoch = incoming.last_handshake_epoch;
        }
        if incoming.rx_bytes > 0 {
            existing.rx_bytes = incoming.rx_bytes;
        }
        if incoming.tx_bytes > 0 {
            existing.tx_bytes = incoming.tx_bytes;
        }
    } else if peers.len() < MAX_WG_PEERS {
        peers.push(incoming);
    }
}

fn parse_wg_peer_attrs(attrs: &[u8]) -> Option<RawWgPeer> {
    let mut peer = RawWgPeer::default();
    for (attr_type, payload) in iter_nlas(attrs) {
        match attr_type {
            WGPEER_A_PUBLIC_KEY if payload.len() == 32 => {
                peer.public_key_b64 = encode_base64_32(payload);
            }
            WGPEER_A_LAST_HANDSHAKE_TIME if payload.len() >= 8 => {
                let sec = i64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                if let Ok(u) = u64::try_from(sec) {
                    if u > 0 {
                        peer.last_handshake_epoch = Some(u);
                    }
                }
            }
            WGPEER_A_RX_BYTES if payload.len() >= 8 => {
                peer.rx_bytes = u64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
            }
            WGPEER_A_TX_BYTES if payload.len() >= 8 => {
                peer.tx_bytes = u64::from_ne_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
            }
            WGPEER_A_ALLOWEDIPS => {
                for (_, aip_bytes) in iter_nlas(payload) {
                    if peer.allowed_ips.len() >= 32 {
                        break;
                    }
                    if let Some(cidr) = parse_wg_allowedip(aip_bytes) {
                        peer.allowed_ips.push(cidr);
                    }
                }
            }
            // Explicitly ignore WGPEER_A_PRESHARED_KEY (2) and WGPEER_A_ENDPOINT (4).
            _ => {}
        }
    }
    (!peer.public_key_b64.is_empty()).then_some(peer)
}

fn parse_wg_allowedip(attrs: &[u8]) -> Option<String> {
    let mut family = 0u16;
    let mut ip_bytes: Option<&[u8]> = None;
    let mut mask: Option<u8> = None;
    for (t, v) in iter_nlas(attrs) {
        match t {
            WGALLOWEDIP_A_FAMILY if v.len() >= 2 => {
                family = u16::from_ne_bytes([v[0], v[1]]);
            }
            WGALLOWEDIP_A_IPADDR => ip_bytes = Some(v),
            WGALLOWEDIP_A_CIDR_MASK if !v.is_empty() => mask = Some(v[0]),
            _ => {}
        }
    }
    let ip_slice = ip_bytes?;
    let cidr_mask = mask?;
    if i32::from(family) == libc::AF_INET && ip_slice.len() >= 4 && cidr_mask <= 32 {
        let ip = IpAddr::V4(Ipv4Addr::new(
            ip_slice[0],
            ip_slice[1],
            ip_slice[2],
            ip_slice[3],
        ));
        return Some(format!("{ip}/{cidr_mask}"));
    }
    if i32::from(family) == libc::AF_INET6 && ip_slice.len() >= 16 && cidr_mask <= 128 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&ip_slice[..16]);
        let ip = IpAddr::V6(Ipv6Addr::from(octets));
        return Some(format!("{ip}/{cidr_mask}"));
    }
    None
}

fn iter_nlas(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= NLA_HDRLEN {
        let nla_len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let nla_type = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        if nla_len < NLA_HDRLEN || nla_len > buf.len() {
            break;
        }
        out.push((nla_type, &buf[NLA_HDRLEN..nla_len]));
        let step = align4(nla_len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Minimal standard Base64 encoder for 32-byte `WireGuard` public keys (44 chars).
fn encode_base64_32(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = usize::from(*chunk.get(1).unwrap_or(&0));
        let b2 = usize::from(*chunk.get(2).unwrap_or(&0));
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_genl_attrs_and_never_exposes_secrets_or_endpoint() {
        // Build a synthetic WGDEVICE attribute buffer containing private key, preshared key,
        // external endpoint (203.0.113.99), plus legitimate public key, handshake, and allowed IP.
        let mut allowed = Vec::new();
        append_nla(&mut allowed, WGALLOWEDIP_A_FAMILY, &(2u16).to_ne_bytes()); // AF_INET
        append_nla(&mut allowed, WGALLOWEDIP_A_IPADDR, &[198, 18, 0, 2]);
        append_nla(&mut allowed, WGALLOWEDIP_A_CIDR_MASK, &[32]);

        let mut allowed_list = Vec::new();
        append_nla(&mut allowed_list, 0, &allowed);

        let mut peer_attrs = Vec::new();
        let pubkey = [0u8; 32]; // Base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        let psk = [0xAAu8; 32];
        let fake_endpoint = [2u8, 0, 0xca, 0x6c, 203, 0, 113, 99, 0, 0, 0, 0, 0, 0, 0, 0];
        append_nla(&mut peer_attrs, WGPEER_A_PUBLIC_KEY, &pubkey);
        append_nla(&mut peer_attrs, 2, &psk); // WGPEER_A_PRESHARED_KEY
        append_nla(&mut peer_attrs, 4, &fake_endpoint); // WGPEER_A_ENDPOINT
        append_nla(
            &mut peer_attrs,
            WGPEER_A_LAST_HANDSHAKE_TIME,
            &[&1_700_000_000i64.to_ne_bytes()[..], &0i64.to_ne_bytes()[..]].concat(),
        );
        append_nla(&mut peer_attrs, WGPEER_A_RX_BYTES, &1024u64.to_ne_bytes());
        append_nla(&mut peer_attrs, WGPEER_A_TX_BYTES, &2048u64.to_ne_bytes());
        append_nla(&mut peer_attrs, WGPEER_A_ALLOWEDIPS, &allowed_list);

        let mut peers_list = Vec::new();
        append_nla(&mut peers_list, 0, &peer_attrs);

        let mut dev_attrs = Vec::new();
        append_nla(&mut dev_attrs, WGDEVICE_A_IFNAME, b"wg0\0");
        append_nla(&mut dev_attrs, 3, &[0xBBu8; 32]); // WGDEVICE_A_PRIVATE_KEY
        append_nla(
            &mut dev_attrs,
            WGDEVICE_A_LISTEN_PORT,
            &51820u16.to_ne_bytes(),
        );
        append_nla(&mut dev_attrs, WGDEVICE_A_PEERS, &peers_list);

        let mut raw = RawWgDevice::default();
        parse_wg_device_attrs(&dev_attrs, &mut raw);
        assert_eq!(raw.ifname, "wg0");
        assert_eq!(raw.listen_port, Some(51820));
        assert_eq!(raw.peers.len(), 1);
        assert_eq!(raw.peers[0].allowed_ips, vec!["198.18.0.2/32"]);
        assert_eq!(raw.peers[0].last_handshake_epoch, Some(1_700_000_000));

        let uci = vec![WireguardPeerUci {
            interface: "wg0".to_owned(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            description: "Lab Phone".to_owned(),
            allowed_ips: vec!["198.18.0.2/32".to_owned()],
        }];
        let merged = merge_wireguard_state(&["wg0".to_owned()], &[raw], &uci, 1_700_000_050);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].peers.len(), 1);
        assert_eq!(merged[0].peers[0].description, "Lab Phone");
        assert!(merged[0].peers[0].active);
        let json_str = serde_json::to_string(&merged).expect("json");
        assert!(!json_str.contains("203.0.113.99"));
        assert!(!json_str.contains("private"));
        assert!(!json_str.contains("preshared"));
    }
}
