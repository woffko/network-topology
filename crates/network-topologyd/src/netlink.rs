// SPDX-License-Identifier: GPL-2.0-only
//! Linux `NETLINK_ROUTE` dump and multicast event collector for links,
//! addresses, IPv4/IPv6 neighbors, bridges, bonds, VLANs, and bridge FDB.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use serde::{Deserialize, Serialize};

use crate::types::{monotonic_secs, MacAddr};

// Netlink message header & attribute constants.
const NLMSG_HDR_LEN: usize = 16;
const RTA_HDR_LEN: usize = 4;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const NDMSG_LEN: usize = 12;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(test)]
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKINFO: u16 = 18;

const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_INFO_SLAVE_KIND: u16 = 4;

const IFLA_VLAN_ID: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;

const IFA_F_SECONDARY: u32 = 0x01;
const IFA_F_PERMANENT: u32 = 0x80;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_VLAN: u16 = 5;
const NDA_MASTER: u16 = 9;

const NUD_INCOMPLETE: u16 = 0x01;
const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;
const NUD_DELAY: u16 = 0x08;
const NUD_PROBE: u16 = 0x10;
const NUD_FAILED: u16 = 0x20;
const NUD_NOARP: u16 = 0x40;
const NUD_PERMANENT: u16 = 0x80;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;

const IF_OPER_UP: u8 = 6;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_BRIDGE: u8 = 7;
const AF_INET6: u8 = 10;

// Multicast group bitmask values for `sockaddr_nl.nl_groups`.
const RTMGRP_LINK: u32 = 1;
const RTMGRP_NEIGH: u32 = 4;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;

const MAX_NEIGHBORS: usize = 8192;
const MAX_FDB_ENTRIES: usize = 8192;

/// Normalized Linux link kind from `IFLA_INFO_KIND`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Bridge,
    Bond,
    Vlan,
    Wireguard,
    Ethernet,
    Loopback,
    Other(String),
}

impl LinkKind {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Bridge => "bridge",
            Self::Bond => "bond",
            Self::Vlan => "vlan",
            Self::Wireguard => "wireguard",
            Self::Ethernet => "ethernet",
            Self::Loopback => "loopback",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// Snapshot of a Linux network interface (`RTM_NEWLINK`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: u32,
    pub name: String,
    pub mac: Option<MacAddr>,
    pub mtu: u32,
    pub flags: u32,
    pub operstate: u8,
    pub master_ifindex: Option<u32>,
    pub parent_ifindex: Option<u32>,
    pub kind: LinkKind,
    pub slave_kind: Option<String>,
    pub vlan_id: Option<u16>,
}

impl LinkInfo {
    /// True if interface is administratively up and carrier/running is active.
    #[must_use]
    pub const fn is_oper_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
            && ((self.flags & IFF_RUNNING) != 0 || self.operstate == IF_OPER_UP)
    }

    /// True if loopback interface.
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        (self.flags & IFF_LOOPBACK) != 0
    }
}

/// Interface IP address (`RTM_NEWADDR`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AddrInfo {
    pub ifindex: u32,
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub scope: u8,
    pub flags: u32,
}

impl AddrInfo {
    /// True if kernel marks this address as secondary (`IFA_F_SECONDARY`, e.g., VRRP VIP or alias).
    #[must_use]
    pub const fn is_secondary(&self) -> bool {
        (self.flags & IFA_F_SECONDARY) != 0
    }

    /// True if permanent address.
    #[must_use]
    pub const fn is_permanent(&self) -> bool {
        (self.flags & IFA_F_PERMANENT) != 0
    }
}

/// Decoded kernel neighbor state (`ndm_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeighState {
    Reachable,
    Stale,
    Delay,
    Probe,
    Permanent,
    Incomplete,
    Failed,
    Noarp,
    None,
}

impl NeighState {
    #[must_use]
    pub const fn from_nud(nud: u16) -> Self {
        if (nud & NUD_REACHABLE) != 0 {
            Self::Reachable
        } else if (nud & NUD_STALE) != 0 {
            Self::Stale
        } else if (nud & NUD_DELAY) != 0 {
            Self::Delay
        } else if (nud & NUD_PROBE) != 0 {
            Self::Probe
        } else if (nud & NUD_PERMANENT) != 0 {
            Self::Permanent
        } else if (nud & NUD_INCOMPLETE) != 0 {
            Self::Incomplete
        } else if (nud & NUD_FAILED) != 0 {
            Self::Failed
        } else if (nud & NUD_NOARP) != 0 {
            Self::Noarp
        } else {
            Self::None
        }
    }

    /// True if this neighbor represents a confirmed/active L2 resolution.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Reachable | Self::Stale | Self::Delay | Self::Probe | Self::Permanent
        )
    }

    /// True if fresh enough to skip active ARP probing when within the scan interval.
    /// `Stale` is intentionally excluded because Linux retains stale neighbor entries for
    /// offline hosts and initial netlink dumps timestamp pre-existing stale entries at boot.
    #[must_use]
    pub const fn is_probe_fresh(self) -> bool {
        matches!(self, Self::Reachable | Self::Permanent)
    }
}

/// Kernel neighbor entry (`RTM_NEWNEIGH` with `AF_INET` / `AF_INET6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighEntry {
    pub ifindex: u32,
    pub ip: IpAddr,
    pub mac: Option<MacAddr>,
    pub state: NeighState,
    pub updated_mono_sec: u64,
}

/// Bridge forwarding database entry (`RTM_NEWNEIGH` with `AF_BRIDGE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbEntry {
    pub mac: MacAddr,
    pub port_ifindex: u32,
    pub master_ifindex: Option<u32>,
    pub vlan: Option<u16>,
    pub is_local_permanent: bool,
}

/// Parsed single netlink event/record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetlinkEvent {
    NewLink(LinkInfo),
    DelLink {
        ifindex: u32,
    },
    NewAddr(AddrInfo),
    DelAddr {
        ifindex: u32,
        ip: IpAddr,
        prefix_len: u8,
    },
    NewNeigh(NeighEntry),
    DelNeigh {
        ifindex: u32,
        ip: IpAddr,
    },
    NewFdb(FdbEntry),
    DelFdb {
        mac: MacAddr,
        port_ifindex: u32,
    },
}

/// Complete live netlink table state maintained by the daemon.
#[derive(Debug, Default, Clone)]
pub struct NetlinkState {
    pub links: BTreeMap<u32, LinkInfo>,
    pub addrs: BTreeMap<(u32, IpAddr, u8), AddrInfo>,
    pub neighbors: BTreeMap<(u32, IpAddr), NeighEntry>,
    pub fdb: BTreeMap<(MacAddr, u32), FdbEntry>,
}

impl NetlinkState {
    /// Update raw state immediately. Only topology changes request publication.
    /// Transitions among resolved NUD states retain their exact state for probe scheduling.
    pub fn apply(&mut self, event: NetlinkEvent) -> bool {
        match event {
            NetlinkEvent::NewLink(link) => {
                let prev = self.links.insert(link.ifindex, link.clone());
                prev.as_ref() != Some(&link)
            }
            NetlinkEvent::DelLink { ifindex } => {
                let removed = self.links.remove(&ifindex).is_some();
                self.addrs.retain(|&(idx, _, _), _| idx != ifindex);
                self.neighbors.retain(|&(idx, _), _| idx != ifindex);
                self.fdb.retain(|&(_, port), _| port != ifindex);
                removed
            }
            NetlinkEvent::NewAddr(addr) => {
                let key = (addr.ifindex, addr.ip, addr.prefix_len);
                let prev = self.addrs.insert(key, addr.clone());
                prev.as_ref() != Some(&addr)
            }
            NetlinkEvent::DelAddr {
                ifindex,
                ip,
                prefix_len,
            } => self.addrs.remove(&(ifindex, ip, prefix_len)).is_some(),
            NetlinkEvent::NewNeigh(neigh) => {
                if neigh.state == NeighState::Failed || neigh.state == NeighState::Incomplete {
                    // Only remove if previously absent MAC; do not store unresolved probes.
                    return self.neighbors.remove(&(neigh.ifindex, neigh.ip)).is_some();
                }
                if self.neighbors.len() >= MAX_NEIGHBORS
                    && !self.neighbors.contains_key(&(neigh.ifindex, neigh.ip))
                {
                    return false;
                }
                let key = (neigh.ifindex, neigh.ip);
                let changed = self.neighbors.get(&key).map_or(true, |old| {
                    old.mac != neigh.mac
                        || (old.state != neigh.state
                            && !(old.state.is_active()
                                && neigh.state.is_active()
                                && old.state != NeighState::Permanent
                                && neigh.state != NeighState::Permanent))
                });
                self.neighbors.insert(key, neigh);
                changed
            }
            NetlinkEvent::DelNeigh { ifindex, ip } => {
                self.neighbors.remove(&(ifindex, ip)).is_some()
            }
            NetlinkEvent::NewFdb(entry) => {
                if entry.is_local_permanent || !entry.mac.is_usable_unicast() {
                    return false;
                }
                if self.fdb.len() >= MAX_FDB_ENTRIES
                    && !self.fdb.contains_key(&(entry.mac, entry.port_ifindex))
                {
                    return false;
                }
                let key = (entry.mac, entry.port_ifindex);
                let prev = self.fdb.insert(key, entry.clone());
                prev.as_ref() != Some(&entry)
            }
            NetlinkEvent::DelFdb { mac, port_ifindex } => {
                self.fdb.remove(&(mac, port_ifindex)).is_some()
            }
        }
    }

    /// Look up link by Linux device name.
    #[must_use]
    pub fn link_by_name(&self, name: &str) -> Option<&LinkInfo> {
        self.links.values().find(|l| l.name == name)
    }

    /// Look up link name by interface index.
    #[must_use]
    pub fn link_name(&self, ifindex: u32) -> Option<&str> {
        self.links.get(&ifindex).map(|l| l.name.as_str())
    }

    /// Sorted names of slave ports belonging to bridge or bond `master_ifindex`.
    #[must_use]
    pub fn slaves_of(&self, master_ifindex: u32) -> Vec<String> {
        let mut names: Vec<String> = self
            .links
            .values()
            .filter(|l| l.master_ifindex == Some(master_ifindex))
            .map(|l| l.name.clone())
            .collect();
        names.sort();
        names
    }

    /// Resolve bridge port name for a client MAC address (optionally filtered to a bridge ifindex).
    #[must_use]
    pub fn bridge_port_for_mac(&self, mac: MacAddr, bridge_ifindex: Option<u32>) -> Option<String> {
        for entry in self.fdb.values() {
            if entry.mac != mac || entry.is_local_permanent {
                continue;
            }
            let Some(port_link) = self.links.get(&entry.port_ifindex) else {
                continue;
            };
            // Skip bridge device itself; we want the member port.
            if port_link.kind == LinkKind::Bridge {
                continue;
            }
            if let Some(br_idx) = bridge_ifindex {
                let matches_br = entry.master_ifindex == Some(br_idx)
                    || port_link.master_ifindex == Some(br_idx);
                if !matches_br {
                    continue;
                }
            }
            return Some(port_link.name.clone());
        }
        None
    }

    /// Check if `ip` on `ifindex` has `IFA_F_SECONDARY` set in kernel address table.
    #[must_use]
    pub fn is_secondary_addr(&self, ifindex: u32, ip: IpAddr) -> bool {
        self.addrs
            .values()
            .any(|a| a.ifindex == ifindex && a.ip == ip && a.is_secondary())
    }

    /// Return all local IP addresses currently assigned to any non-loopback interface.
    #[must_use]
    pub fn local_non_loopback_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for addr in self.addrs.values() {
            if let Some(link) = self.links.get(&addr.ifindex) {
                if link.is_loopback() {
                    continue;
                }
            }
            out.push(addr.ip);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Return all IPv4/IPv6 addresses marked `IFA_F_SECONDARY`.
    #[must_use]
    pub fn secondary_ips(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = self
            .addrs
            .values()
            .filter(|a| a.is_secondary())
            .map(|a| a.ip)
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Persistent non-blocking `NETLINK_ROUTE` multicast subscriber socket.
pub struct NetlinkMonitor {
    fd: OwnedFd,
    recv_buf: Vec<u8>,
}

/// Result of draining the netlink monitor socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainStatus {
    Ok {
        count: usize,
    },
    /// Kernel dropped multicast notifications (`ENOBUFS`); caller must perform a full dump.
    OverflowNeedResync,
}

impl NetlinkMonitor {
    /// Open and bind a non-blocking `NETLINK_ROUTE` multicast socket.
    pub fn open() -> io::Result<Self> {
        let fd = open_netlink_socket(
            RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
            true,
        )?;
        Ok(Self {
            fd,
            recv_buf: vec![0u8; 32768],
        })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Drain all queued multicast netlink messages and decode events into `out`.
    pub fn drain_events(&mut self, out: &mut Vec<NetlinkEvent>) -> io::Result<DrainStatus> {
        let mut count = 0usize;
        let now = monotonic_secs();
        loop {
            // SAFETY: `self.fd` is a valid netlink socket and `self.recv_buf` is valid writable memory.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    self.recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                    self.recv_buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(DrainStatus::Ok { count });
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    return Ok(DrainStatus::OverflowNeedResync);
                }
                return Err(err);
            }
            let len = usize::try_from(n).unwrap_or(0);
            if len == 0 {
                return Ok(DrainStatus::Ok { count });
            }
            let before = out.len();
            let _ = parse_netlink_messages(&self.recv_buf[..len], now, out);
            count = count.saturating_add(out.len().saturating_sub(before));
            if count >= 256 {
                return Ok(DrainStatus::Ok { count });
            }
        }
    }
}

/// Perform a full consistent dump of links, addresses, IPv4/IPv6 neighbors, and bridge FDB
/// on a dedicated short-lived `NETLINK_ROUTE` socket so multicast events never interleave.
pub fn dump_all() -> io::Result<NetlinkState> {
    let fd = open_netlink_socket(0, false)?;
    // Set a 2-second receive timeout so a stalled kernel cannot block the daemon.
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: `fd` is a valid socket and `tv` is a valid `timeval`.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16),
        )
    };

    let mut state = NetlinkState::default();
    let mut buf = vec![0u8; 32768];
    let mut seq = 1u32;

    dump_request(&fd, RTM_GETLINK, AF_UNSPEC, &mut seq, &mut buf, &mut state)?;
    dump_request(&fd, RTM_GETADDR, AF_UNSPEC, &mut seq, &mut buf, &mut state)?;
    dump_request(&fd, RTM_GETNEIGH, AF_UNSPEC, &mut seq, &mut buf, &mut state)?;
    // Bridge FDB dump (`AF_BRIDGE` may return EAFNOSUPPORT if bridge module is absent; ignore gracefully).
    let _ = dump_request(&fd, RTM_GETNEIGH, AF_BRIDGE, &mut seq, &mut buf, &mut state);

    Ok(state)
}

fn open_netlink_socket(groups: u32, nonblock: bool) -> io::Result<OwnedFd> {
    let mut sock_type = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
    if nonblock {
        sock_type |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: `socket(AF_NETLINK, ...)` has no pointer preconditions.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, sock_type, libc::NETLINK_ROUTE) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly created owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let rcvbuf: libc::c_int = 262_144;
    // SAFETY: `fd` is valid and `rcvbuf` is a valid `c_int`.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const rcvbuf).cast::<libc::c_void>(),
            u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        )
    };

    // SAFETY: `libc::sockaddr_nl` is a C POD struct; all-zero initialization is valid.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    addr.nl_pid = 0; // Let kernel assign unique port ID.
    addr.nl_groups = groups;

    // SAFETY: `fd` is valid and `addr` is a properly initialized `sockaddr_nl`.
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

fn dump_request(
    fd: &OwnedFd,
    msg_type: u16,
    family: u8,
    seq: &mut u32,
    buf: &mut [u8],
    state: &mut NetlinkState,
) -> io::Result<()> {
    let req_seq = *seq;
    *seq = seq.wrapping_add(1);

    // Build `nlmsghdr` (16 bytes) + `rtgenmsg` (1 byte, padded to 4 -> 20 bytes total).
    // For `RTM_GETNEIGH` + `AF_BRIDGE`, `ndmsg` (12 bytes) is safer across all kernel versions.
    let payload_len = if msg_type == RTM_GETNEIGH {
        NDMSG_LEN
    } else if msg_type == RTM_GETLINK {
        IFINFOMSG_LEN
    } else {
        IFADDRMSG_LEN
    };
    let total_len = NLMSG_HDR_LEN + payload_len;
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&u32::try_from(total_len).unwrap_or(20).to_ne_bytes());
    req[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&req_seq.to_ne_bytes());
    req[12..16].copy_from_slice(&0u32.to_ne_bytes());
    req[16] = family;

    // SAFETY: `libc::sockaddr_nl` is a C POD struct; all-zero initialization is valid.
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);

    // SAFETY: `fd` is valid, `req[..total_len]` is valid, and `dst` is valid `sockaddr_nl`.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast::<libc::c_void>(),
            total_len,
            0,
            (&raw const dst).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let now = monotonic_secs();
    let mut events = Vec::new();
    // Bounded loop guard against misbehaving kernel stream.
    for _ in 0..4096 {
        // SAFETY: `fd` is valid and `buf` is valid writable memory.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let len = usize::try_from(n).unwrap_or(0);
        if len == 0 {
            break;
        }
        check_dump(&buf[..len], req_seq)?;
        events.clear();
        let done = parse_netlink_messages(&buf[..len], now, &mut events);
        for ev in events.drain(..) {
            state.apply(ev);
        }
        if done {
            return Ok(());
        }
    }
    Err(io::Error::from(io::ErrorKind::UnexpectedEof))
}

fn check_dump(mut data: &[u8], seq: u32) -> io::Result<()> {
    while !data.is_empty() {
        if data.len() < NLMSG_HDR_LEN {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        let flags = u16::from_ne_bytes([data[6], data[7]]);
        if len < NLMSG_HDR_LEN || len > data.len() || data[8..12] != seq.to_ne_bytes()
            || flags & 0x10 != 0 // NLM_F_DUMP_INTR
            || kind == NLMSG_ERROR
            || (kind == NLMSG_DONE && len >= NLMSG_HDR_LEN + 4 && data[NLMSG_HDR_LEN..NLMSG_HDR_LEN+4] != [0;4])
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        data = data.get(nl_align(len)..).unwrap_or_default();
    }
    Ok(())
}

/// Align length up to 4-byte netlink boundary.
#[inline]
const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Parse one or more netlink messages from a raw datagram buffer.
/// Returns `true` if `NLMSG_DONE`, `NLMSG_ERROR`, or a non-multipart message ended the stream.
pub fn parse_netlink_messages(buf: &[u8], now_mono_sec: u64, out: &mut Vec<NetlinkEvent>) -> bool {
    let mut off = 0usize;
    let mut saw_done = false;
    while off.saturating_add(NLMSG_HDR_LEN) <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);

        if nlmsg_len < NLMSG_HDR_LEN || off.saturating_add(nlmsg_len) > buf.len() {
            break;
        }
        let payload = &buf[off + NLMSG_HDR_LEN..off + nlmsg_len];

        match nlmsg_type {
            NLMSG_DONE | NLMSG_ERROR => {
                saw_done = true;
            }
            RTM_NEWLINK => {
                if let Some(link) = parse_link_msg(payload) {
                    out.push(NetlinkEvent::NewLink(link));
                }
            }
            RTM_DELLINK => {
                if let Some(ifindex) = parse_ifinfo_index(payload) {
                    out.push(NetlinkEvent::DelLink { ifindex });
                }
            }
            RTM_NEWADDR => {
                if let Some(addr) = parse_addr_msg(payload) {
                    out.push(NetlinkEvent::NewAddr(addr));
                }
            }
            RTM_DELADDR => {
                if let Some(addr) = parse_addr_msg(payload) {
                    out.push(NetlinkEvent::DelAddr {
                        ifindex: addr.ifindex,
                        ip: addr.ip,
                        prefix_len: addr.prefix_len,
                    });
                }
            }
            RTM_NEWNEIGH => {
                if let Some(ev) = parse_neigh_msg(payload, now_mono_sec, false) {
                    out.push(ev);
                }
            }
            RTM_DELNEIGH => {
                if let Some(ev) = parse_neigh_msg(payload, now_mono_sec, true) {
                    out.push(ev);
                }
            }
            _ => {}
        }

        let step = nl_align(nlmsg_len);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    saw_done
}

fn parse_ifinfo_index(payload: &[u8]) -> Option<u32> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let idx = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    u32::try_from(idx).ok()
}

/// Iterate `rtattr` TLV entries in a slice safely.
struct RtaIter<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> RtaIter<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
}

impl<'a> Iterator for RtaIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.off.saturating_add(RTA_HDR_LEN) > self.buf.len() {
            return None;
        }
        let rta_len = u16::from_ne_bytes([self.buf[self.off], self.buf[self.off + 1]]) as usize;
        let rta_type =
            u16::from_ne_bytes([self.buf[self.off + 2], self.buf[self.off + 3]]) & NLA_TYPE_MASK;
        if rta_len < RTA_HDR_LEN || self.off.saturating_add(rta_len) > self.buf.len() {
            self.off = self.buf.len();
            return None;
        }
        let data = &self.buf[self.off + RTA_HDR_LEN..self.off + rta_len];
        let step = nl_align(rta_len);
        self.off = self.off.saturating_add(step.max(RTA_HDR_LEN));
        Some((rta_type, data))
    }
}

fn parse_cstr_attr(data: &[u8]) -> Option<String> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let s = std::str::from_utf8(&data[..end]).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_u32_attr(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]))
}

fn parse_u16_attr(data: &[u8]) -> Option<u16> {
    if data.len() < 2 {
        return None;
    }
    Some(u16::from_ne_bytes([data[0], data[1]]))
}

fn parse_link_msg(payload: &[u8]) -> Option<LinkInfo> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let ifindex_i32 = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ifindex = u32::try_from(ifindex_i32).ok()?;
    let flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);

    let mut name = None;
    let mut mac = None;
    let mut mtu = 0u32;
    let mut operstate = 0u8;
    let mut master_ifindex = None;
    let mut parent_ifindex = None;
    let mut info_kind: Option<String> = None;
    let mut slave_kind: Option<String> = None;
    let mut vlan_id: Option<u16> = None;

    for (rta_type, data) in RtaIter::new(&payload[IFINFOMSG_LEN..]) {
        match rta_type {
            IFLA_IFNAME => name = parse_cstr_attr(data),
            IFLA_ADDRESS if data.len() == 6 => {
                mac = Some(MacAddr::new([
                    data[0], data[1], data[2], data[3], data[4], data[5],
                ]));
            }
            IFLA_MTU => {
                if let Some(v) = parse_u32_attr(data) {
                    mtu = v;
                }
            }
            IFLA_LINK => parent_ifindex = parse_u32_attr(data).filter(|&v| v > 0),
            IFLA_MASTER => master_ifindex = parse_u32_attr(data).filter(|&v| v > 0),
            IFLA_OPERSTATE if !data.is_empty() => operstate = data[0],
            IFLA_LINKINFO => {
                parse_linkinfo(data, &mut info_kind, &mut slave_kind, &mut vlan_id);
            }
            _ => {}
        }
    }

    let name = name?;
    let kind = if (flags & IFF_LOOPBACK) != 0 {
        LinkKind::Loopback
    } else {
        match info_kind.as_deref() {
            Some("bridge") => LinkKind::Bridge,
            Some("bond") => LinkKind::Bond,
            Some("vlan") => LinkKind::Vlan,
            Some("wireguard") => LinkKind::Wireguard,
            Some(other) => LinkKind::Other(other.to_owned()),
            None => LinkKind::Ethernet,
        }
    };

    Some(LinkInfo {
        ifindex,
        name,
        mac,
        mtu,
        flags,
        operstate,
        master_ifindex,
        parent_ifindex,
        kind,
        slave_kind,
        vlan_id,
    })
}

fn parse_linkinfo(
    data: &[u8],
    info_kind: &mut Option<String>,
    slave_kind: &mut Option<String>,
    vlan_id: &mut Option<u16>,
) {
    let mut info_data: Option<&[u8]> = None;
    for (rta_type, val) in RtaIter::new(data) {
        match rta_type {
            IFLA_INFO_KIND => *info_kind = parse_cstr_attr(val),
            IFLA_INFO_SLAVE_KIND => *slave_kind = parse_cstr_attr(val),
            IFLA_INFO_DATA => info_data = Some(val),
            _ => {}
        }
    }
    if info_kind.as_deref() == Some("vlan") {
        if let Some(vdata) = info_data {
            for (rta_type, val) in RtaIter::new(vdata) {
                if rta_type == IFLA_VLAN_ID {
                    *vlan_id = parse_u16_attr(val);
                }
            }
        }
    }
}

fn parse_addr_msg(payload: &[u8]) -> Option<AddrInfo> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    let family = payload[0];
    let prefix_len = payload[1];
    let mut flags = u32::from(payload[2]);
    let scope = payload[3];
    let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);

    let mut addr_local: Option<IpAddr> = None;
    let mut addr_peer: Option<IpAddr> = None;

    for (rta_type, data) in RtaIter::new(&payload[IFADDRMSG_LEN..]) {
        match rta_type {
            IFA_LOCAL => addr_local = parse_ip_attr(family, data),
            IFA_ADDRESS => addr_peer = parse_ip_attr(family, data),
            IFA_FLAGS => {
                if let Some(f) = parse_u32_attr(data) {
                    flags = f;
                }
            }
            _ => {}
        }
    }

    // For point-to-point links IFA_LOCAL is the local endpoint while IFA_ADDRESS is the peer;
    // for broadcast interfaces IFA_LOCAL == IFA_ADDRESS (or IPv6 supplies IFA_ADDRESS only).
    let ip = addr_local.or(addr_peer)?;
    Some(AddrInfo {
        ifindex,
        ip,
        prefix_len,
        scope,
        flags,
    })
}

fn parse_neigh_msg(payload: &[u8], now_mono_sec: u64, is_delete: bool) -> Option<NetlinkEvent> {
    if payload.len() < NDMSG_LEN {
        return None;
    }
    let family = payload[0];
    let ifindex_i32 = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ifindex = u32::try_from(ifindex_i32).ok()?;
    let ndm_state = u16::from_ne_bytes([payload[8], payload[9]]);

    let mut dst_ip: Option<IpAddr> = None;
    let mut lladdr: Option<MacAddr> = None;
    let mut vlan: Option<u16> = None;
    let mut master_ifindex: Option<u32> = None;

    for (rta_type, data) in RtaIter::new(&payload[NDMSG_LEN..]) {
        match rta_type {
            NDA_DST => dst_ip = parse_ip_attr(family, data),
            NDA_LLADDR if data.len() == 6 => {
                lladdr = Some(MacAddr::new([
                    data[0], data[1], data[2], data[3], data[4], data[5],
                ]));
            }
            NDA_VLAN => vlan = parse_u16_attr(data),
            NDA_MASTER => master_ifindex = parse_u32_attr(data).filter(|&v| v > 0),
            _ => {}
        }
    }

    if family == AF_BRIDGE {
        let mac = lladdr?;
        if is_delete {
            return Some(NetlinkEvent::DelFdb {
                mac,
                port_ifindex: ifindex,
            });
        }
        return Some(NetlinkEvent::NewFdb(FdbEntry {
            mac,
            port_ifindex: ifindex,
            master_ifindex,
            vlan,
            is_local_permanent: (ndm_state & NUD_PERMANENT) != 0,
        }));
    }

    if family != AF_INET && family != AF_INET6 {
        return None;
    }

    let ip = dst_ip?;
    if is_delete {
        return Some(NetlinkEvent::DelNeigh { ifindex, ip });
    }
    Some(NetlinkEvent::NewNeigh(NeighEntry {
        ifindex,
        ip,
        mac: lladdr,
        state: NeighState::from_nud(ndm_state),
        updated_mono_sec: now_mono_sec,
    }))
}

fn parse_ip_attr(family: u8, data: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET if data.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
            data[0], data[1], data[2], data[3],
        ))),
        AF_INET6 if data.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(data);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rta(buf: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
        let len = RTA_HDR_LEN + data.len();
        buf.extend_from_slice(&u16::try_from(len).expect("len").to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(data);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }

    fn build_nlmsg(msg_type: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let total = NLMSG_HDR_LEN + payload.len();
        let mut out = Vec::with_capacity(nl_align(total));
        out.extend_from_slice(&u32::try_from(total).expect("len").to_ne_bytes());
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&1u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn parses_vlan_over_bond_and_bridge_ports() {
        // 1. Bridge br-lan (ifindex 10)
        let mut br_payload = vec![0u8; IFINFOMSG_LEN];
        br_payload[4..8].copy_from_slice(&10i32.to_ne_bytes());
        br_payload[8..12].copy_from_slice(&(IFF_UP | IFF_RUNNING).to_ne_bytes());
        push_rta(&mut br_payload, IFLA_IFNAME, b"br-lan\0");
        push_rta(&mut br_payload, IFLA_ADDRESS, &[0x02, 0, 0, 0, 0, 1]);
        push_rta(&mut br_payload, IFLA_OPERSTATE, &[IF_OPER_UP]);
        let mut br_info = Vec::new();
        push_rta(&mut br_info, IFLA_INFO_KIND, b"bridge\0");
        push_rta(&mut br_payload, IFLA_LINKINFO | NLA_F_NESTED, &br_info);

        // 2. Port eth1 (ifindex 2, master 10)
        let mut eth_payload = vec![0u8; IFINFOMSG_LEN];
        eth_payload[4..8].copy_from_slice(&2i32.to_ne_bytes());
        eth_payload[8..12].copy_from_slice(&(IFF_UP | IFF_RUNNING).to_ne_bytes());
        push_rta(&mut eth_payload, IFLA_IFNAME, b"eth1\0");
        push_rta(&mut eth_payload, IFLA_MASTER, &10u32.to_ne_bytes());

        // 3. VLAN bond0.87 (ifindex 20, parent 15, vlan 87)
        let mut vlan_payload = vec![0u8; IFINFOMSG_LEN];
        vlan_payload[4..8].copy_from_slice(&20i32.to_ne_bytes());
        vlan_payload[8..12].copy_from_slice(&(IFF_UP | IFF_RUNNING).to_ne_bytes());
        push_rta(&mut vlan_payload, IFLA_IFNAME, b"bond0.87\0");
        push_rta(&mut vlan_payload, IFLA_LINK, &15u32.to_ne_bytes());
        let mut vlan_data = Vec::new();
        push_rta(&mut vlan_data, IFLA_VLAN_ID, &87u16.to_ne_bytes());
        let mut vlan_info = Vec::new();
        push_rta(&mut vlan_info, IFLA_INFO_KIND, b"vlan\0");
        push_rta(&mut vlan_info, IFLA_INFO_DATA | NLA_F_NESTED, &vlan_data);
        push_rta(&mut vlan_payload, IFLA_LINKINFO | NLA_F_NESTED, &vlan_info);

        let mut raw = build_nlmsg(RTM_NEWLINK, NLM_F_MULTI, &br_payload);
        raw.extend_from_slice(&build_nlmsg(RTM_NEWLINK, NLM_F_MULTI, &eth_payload));
        raw.extend_from_slice(&build_nlmsg(RTM_NEWLINK, NLM_F_MULTI, &vlan_payload));

        let mut events = Vec::new();
        assert!(!parse_netlink_messages(&raw, 100, &mut events));
        assert_eq!(events.len(), 3);

        let mut state = NetlinkState::default();
        for ev in events {
            state.apply(ev);
        }
        assert_eq!(state.links[&10].kind, LinkKind::Bridge);
        assert!(state.links[&10].is_oper_up());
        assert_eq!(state.slaves_of(10), vec!["eth1".to_owned()]);
        assert_eq!(state.links[&20].kind, LinkKind::Vlan);
        assert_eq!(state.links[&20].vlan_id, Some(87));
        assert_eq!(state.links[&20].parent_ifindex, Some(15));
    }

    #[test]
    fn parses_primary_and_secondary_addrs_and_neighbors_and_fdb() {
        // Primary IPv4 192.0.2.1/24
        let mut a1 = vec![0u8; IFADDRMSG_LEN];
        a1[0] = AF_INET;
        a1[1] = 24;
        a1[2] = u8::try_from(IFA_F_PERMANENT).expect("flag");
        a1[4..8].copy_from_slice(&10u32.to_ne_bytes());
        push_rta(&mut a1, IFA_LOCAL, &[192, 0, 2, 1]);
        push_rta(&mut a1, IFA_FLAGS, &IFA_F_PERMANENT.to_ne_bytes());

        // Secondary VRRP VIP 192.0.2.5/24
        let mut a2 = vec![0u8; IFADDRMSG_LEN];
        a2[0] = AF_INET;
        a2[1] = 24;
        a2[4..8].copy_from_slice(&10u32.to_ne_bytes());
        push_rta(&mut a2, IFA_LOCAL, &[192, 0, 2, 5]);
        push_rta(&mut a2, IFA_FLAGS, &IFA_F_SECONDARY.to_ne_bytes());

        // IPv4 neighbor 192.0.2.10 REACHABLE
        let mut n4 = vec![0u8; NDMSG_LEN];
        n4[0] = AF_INET;
        n4[4..8].copy_from_slice(&10i32.to_ne_bytes());
        n4[8..10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
        push_rta(&mut n4, NDA_DST, &[192, 0, 2, 10]);
        push_rta(&mut n4, NDA_LLADDR, &[0x02, 0, 0, 0, 0, 0x10]);

        // IPv6 neighbor 2001:db8::10 STALE
        let mut n6 = vec![0u8; NDMSG_LEN];
        n6[0] = AF_INET6;
        n6[4..8].copy_from_slice(&10i32.to_ne_bytes());
        n6[8..10].copy_from_slice(&NUD_STALE.to_ne_bytes());
        let v6: Ipv6Addr = "2001:db8::10".parse().expect("v6");
        push_rta(&mut n6, NDA_DST, &v6.octets());
        push_rta(&mut n6, NDA_LLADDR, &[0x02, 0, 0, 0, 0, 0x10]);

        // Bridge FDB entry: 02:00:00:00:00:10 learned on port ifindex 2 (master 10)
        let mut fdb = vec![0u8; NDMSG_LEN];
        fdb[0] = AF_BRIDGE;
        fdb[4..8].copy_from_slice(&2i32.to_ne_bytes());
        fdb[8..10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
        push_rta(&mut fdb, NDA_LLADDR, &[0x02, 0, 0, 0, 0, 0x10]);
        push_rta(&mut fdb, NDA_MASTER, &10u32.to_ne_bytes());

        let mut raw = build_nlmsg(RTM_NEWADDR, NLM_F_MULTI, &a1);
        raw.extend_from_slice(&build_nlmsg(RTM_NEWADDR, NLM_F_MULTI, &a2));
        raw.extend_from_slice(&build_nlmsg(RTM_NEWNEIGH, NLM_F_MULTI, &n4));
        raw.extend_from_slice(&build_nlmsg(RTM_NEWNEIGH, NLM_F_MULTI, &n6));
        raw.extend_from_slice(&build_nlmsg(RTM_NEWNEIGH, NLM_F_MULTI, &fdb));
        raw.extend_from_slice(&build_nlmsg(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes()));

        let mut events = Vec::new();
        assert!(parse_netlink_messages(&raw, 500, &mut events));

        let mut state = NetlinkState::default();
        // Add dummy link 2 ("eth1") so bridge_port_for_mac resolves it.
        state.links.insert(
            2,
            LinkInfo {
                ifindex: 2,
                name: "eth1".to_owned(),
                mac: None,
                mtu: 1500,
                flags: IFF_UP | IFF_RUNNING,
                operstate: IF_OPER_UP,
                master_ifindex: Some(10),
                parent_ifindex: None,
                kind: LinkKind::Ethernet,
                slave_kind: Some("bridge".to_owned()),
                vlan_id: None,
            },
        );
        for ev in events {
            state.apply(ev);
        }

        assert!(!state.is_secondary_addr(10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(state.is_secondary_addr(10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))));
        assert_eq!(state.neighbors.len(), 2);
        let mac = MacAddr::new([0x02, 0, 0, 0, 0, 0x10]);
        assert_eq!(
            state.bridge_port_for_mac(mac, Some(10)).as_deref(),
            Some("eth1")
        );
    }

    #[test]
    fn truncated_netlink_messages_do_not_panic() {
        let mut events = Vec::new();
        assert!(!parse_netlink_messages(&[0u8; 5], 0, &mut events));
        assert!(events.is_empty());

        // Header claims length 9999 on a 20-byte slice.
        let mut bad = vec![0u8; 20];
        bad[0..4].copy_from_slice(&9999u32.to_ne_bytes());
        bad[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        assert!(!parse_netlink_messages(&bad, 0, &mut events));
        assert!(events.is_empty());
    }

    #[test]
    fn live_netlink_dump_succeeds_on_host() {
        let state = dump_all().expect("netlink dump on Linux host");
        assert!(
            state.links.values().any(LinkInfo::is_loopback),
            "loopback interface must appear in live dump"
        );
    }

    #[test]
    fn nud_churn_updates_raw_state_without_publication() {
        let mut state = NetlinkState::default();
        let mut entry = NeighEntry {
            ifindex: 2,
            ip: "192.0.2.2".parse().unwrap(),
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 2])),
            state: NeighState::Reachable,
            updated_mono_sec: 1,
        };
        assert!(state.apply(NetlinkEvent::NewNeigh(entry.clone())));
        for n in 0..1000 {
            entry.state = [
                NeighState::Stale,
                NeighState::Delay,
                NeighState::Probe,
                NeighState::Reachable,
            ][n % 4];
            entry.updated_mono_sec += 1;
            assert!(!state.apply(NetlinkEvent::NewNeigh(entry.clone())));
            assert_eq!(state.neighbors[&(2, entry.ip)], entry);
        }
        entry.mac = Some(MacAddr::new([2, 0, 0, 0, 0, 3]));
        assert!(state.apply(NetlinkEvent::NewNeigh(entry.clone())));
        entry.state = NeighState::Failed;
        assert!(state.apply(NetlinkEvent::NewNeigh(entry)));
    }
}
