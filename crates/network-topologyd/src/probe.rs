// SPDX-License-Identifier: GPL-2.0-only
//! Gentle, strictly bounded active ARP prober (`AF_PACKET`), single-echo
//! `ICMPv4` liveness check for ARP-confirmed hosts (`silent_icmp` detection),
//! and optional single `ICMPv6` Echo Request to `ff02::1` per eligible interface.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::ha::HaState;
use crate::netifd::{is_interface_wan, NetifdInterface, ZoneAssignment};
use crate::netlink::NetlinkState;
use crate::types::{IpCidr, Ipv4Cidr, MacAddr, SplitMix64};
use crate::uci::DaemonConfig;

/// Hard maximum packet rate (packets per second) across all probing.
pub const HARD_MAX_PPS: u32 = 50;

/// Minimum cooldown between manual `refresh` invocations (5 minutes).
pub const REFRESH_COOLDOWN_SEC: u64 = 300;

/// Window after sending an `ICMPv4` echo before classifying an ARP-alive host as `silent_icmp`.
pub const ICMP_REPLY_TIMEOUT_MS: u64 = 2000;

const ETH_P_ARP: u16 = 0x0806;
const ARP_FRAME_LEN: usize = 42;

/// Reason a segment was excluded from active probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeSkipReason {
    WanZone,
    NoFirewallZone,
    ConfigExcluded,
    InterfaceDown,
    PrefixTooLarge,
    NoSafeSourceIp,
    NoInterfaceMac,
}

impl ProbeSkipReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WanZone => "wan_zone",
            Self::NoFirewallZone => "no_firewall_zone",
            Self::ConfigExcluded => "excluded",
            Self::InterfaceDown => "interface_down",
            Self::PrefixTooLarge => "prefix_larger_than_22",
            Self::NoSafeSourceIp => "no_safe_source_ip",
            Self::NoInterfaceMac => "no_interface_mac",
        }
    }
}

/// Verified active-probing plan for one IPv4 subnet on one Linux device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentProbePlan {
    pub segment_id: String,
    pub interface: String,
    pub device: String,
    pub ifindex: u32,
    pub src_mac: MacAddr,
    /// Verified primary non-VIP source IPv4 address from `netifd`.
    pub src_ip: Ipv4Addr,
    pub cidr: Ipv4Cidr,
    pub targets: Vec<Ipv4Addr>,
}

/// Outcome of eligibility evaluation for a single IPv4 segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentEligibility {
    Eligible {
        ifindex: u32,
        src_mac: MacAddr,
        src_ip: Ipv4Addr,
    },
    Skip(ProbeSkipReason),
}

/// Shared immutable inputs for evaluating segment eligibility and building probe plans.
pub struct ProbeContext<'a> {
    pub interfaces: &'a [NetifdInterface],
    pub zone_map: &'a BTreeMap<String, ZoneAssignment>,
    pub has_firewall_zones: bool,
    pub cfg: &'a DaemonConfig,
    pub netlink: &'a NetlinkState,
    pub ha: &'a HaState,
}

/// Evaluate whether an IPv4 subnet on a `netifd` interface may be actively probed,
/// strictly enforcing WAN exclusion, UCI `exclude`, `/22` ceiling, and anti-VIP source verification.
#[must_use]
pub fn evaluate_ipv4_segment(
    iface: &NetifdInterface,
    cidr: Ipv4Cidr,
    router_ip: Ipv4Addr,
    ctx: &ProbeContext<'_>,
) -> SegmentEligibility {
    if is_interface_wan(&iface.name, ctx.zone_map) {
        return SegmentEligibility::Skip(ProbeSkipReason::WanZone);
    }

    let zone_name = ctx.zone_map.get(&iface.name).map(|z| z.zone_name.as_str());
    if !ctx.has_firewall_zones || zone_name.is_none() {
        return SegmentEligibility::Skip(ProbeSkipReason::NoFirewallZone);
    }

    let Some(dev_name) = iface.effective_device() else {
        return SegmentEligibility::Skip(ProbeSkipReason::InterfaceDown);
    };

    // A LAN alias on a WAN link must not reopen that device for active traffic.
    if ctx.interfaces.iter().any(|other| {
        other.effective_device() == Some(dev_name) && is_interface_wan(&other.name, ctx.zone_map)
    }) {
        return SegmentEligibility::Skip(ProbeSkipReason::WanZone);
    }

    if ctx
        .cfg
        .is_excluded(&iface.name, dev_name, zone_name, Some(IpCidr::V4(cidr)))
    {
        return SegmentEligibility::Skip(ProbeSkipReason::ConfigExcluded);
    }

    if !iface.up {
        return SegmentEligibility::Skip(ProbeSkipReason::InterfaceDown);
    }
    let Some(link) = ctx.netlink.link_by_name(dev_name) else {
        return SegmentEligibility::Skip(ProbeSkipReason::InterfaceDown);
    };
    if !link.is_oper_up() || link.is_loopback() {
        return SegmentEligibility::Skip(ProbeSkipReason::InterfaceDown);
    }

    let Some(src_mac) = link.mac.filter(|m| m.is_usable_unicast()) else {
        return SegmentEligibility::Skip(ProbeSkipReason::NoInterfaceMac);
    };

    if cidr.prefix_len() < 22 || cidr.prefix_len() > 30 {
        return SegmentEligibility::Skip(ProbeSkipReason::PrefixTooLarge);
    }

    // Strict anti-VIP invariant: source IP MUST be primary netifd IP for this subnet
    // AND MUST NOT be a VIP, HA peer IP, or kernel IFA_F_SECONDARY address.
    let Some(primary_ip) = iface.primary_ipv4_for_cidr(cidr) else {
        return SegmentEligibility::Skip(ProbeSkipReason::NoSafeSourceIp);
    };
    if primary_ip != router_ip {
        return SegmentEligibility::Skip(ProbeSkipReason::NoSafeSourceIp);
    }
    if ctx
        .ha
        .is_forbidden_probe_source(IpAddr::V4(primary_ip), link.ifindex, ctx.netlink)
    {
        return SegmentEligibility::Skip(ProbeSkipReason::NoSafeSourceIp);
    }

    SegmentEligibility::Eligible {
        ifindex: link.ifindex,
        src_mac,
        src_ip: primary_ip,
    }
}

/// Build shuffled, fresh-neighbor-filtered ARP target lists for all eligible segments.
#[must_use]
pub fn build_probe_plans(
    ifaces: &[NetifdInterface],
    ctx: &ProbeContext<'_>,
    now_mono_sec: u64,
    rng: &mut SplitMix64,
) -> Vec<SegmentProbePlan> {
    let local_ips = ctx.netlink.local_non_loopback_ips();
    let mut plans = Vec::new();
    let mut seen_segments = BTreeSet::new();

    for iface in ifaces {
        let Some(dev_name) = iface.effective_device() else {
            continue;
        };
        for v4 in &iface.ipv4_addrs {
            let seg_id = format!("{}:{}", iface.name, v4.cidr);
            if !seen_segments.insert(seg_id.clone()) {
                continue;
            }
            let SegmentEligibility::Eligible {
                ifindex,
                src_mac,
                src_ip,
            } = evaluate_ipv4_segment(iface, v4.cidr, v4.address, ctx)
            else {
                continue;
            };

            let Some(mut hosts) = v4.cidr.scannable_hosts() else {
                continue;
            };

            hosts.retain(|&ip| {
                let ip_addr = IpAddr::V4(ip);
                if ip == src_ip
                    || ctx.cfg.excludes_address(ip_addr)
                    || ctx.ha.is_infrastructure_ip(ip_addr, &local_ips)
                {
                    return false;
                }
                // Skip addresses already REACHABLE/PERMANENT in kernel neighbor table newer than `interval`.
                if let Some(neigh) = ctx.netlink.neighbors.get(&(ifindex, ip_addr)) {
                    if neigh.state.is_probe_fresh()
                        && neigh.mac.is_some_and(MacAddr::is_usable_unicast)
                        && now_mono_sec.saturating_sub(neigh.updated_mono_sec)
                            < ctx.cfg.interval_sec
                    {
                        return false;
                    }
                }
                true
            });

            rng.shuffle(&mut hosts);

            if !hosts.is_empty() {
                plans.push(SegmentProbePlan {
                    segment_id: seg_id,
                    interface: iface.name.clone(),
                    device: dev_name.to_owned(),
                    ifindex,
                    src_mac,
                    src_ip,
                    cidr: v4.cidr,
                    targets: hosts,
                });
            }
        }
    }

    plans
}

/// One scheduled ARP packet ready for transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTask {
    pub ifindex: u32,
    pub src_mac: MacAddr,
    pub src_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug)]
struct IfaceQueue {
    ifindex: u32,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    targets: VecDeque<Ipv4Addr>,
    next_allowed_ms: u64,
}

/// Rate-limited, jittered, round-robin scheduler enforcing per-interface and global pps caps.
#[derive(Debug)]
pub struct ProbeScheduler {
    queues: Vec<IfaceQueue>,
    cursor: usize,
    per_iface_min_gap_ms: u64,
    global_min_gap_ms: u64,
    next_global_ms: u64,
    rng: SplitMix64,
}

impl ProbeScheduler {
    /// Create a new active probe cycle scheduler from verified plans and clamped rate caps.
    #[must_use]
    pub fn new(
        plans: Vec<SegmentProbePlan>,
        rate_per_iface: u32,
        total_rate: u32,
        now_ms: u64,
        rng: SplitMix64,
    ) -> Self {
        let iface_pps = rate_per_iface.clamp(1, HARD_MAX_PPS);
        let global_pps = total_rate.clamp(1, HARD_MAX_PPS);
        // Ceiling division guarantees actual average rate is strictly `<= pps`.
        let per_iface_min_gap_ms = u64::from(1000u32.div_ceil(iface_pps));
        let global_min_gap_ms = u64::from(1000u32.div_ceil(global_pps));

        let queues = plans
            .into_iter()
            .filter(|p| !p.targets.is_empty())
            .map(|p| IfaceQueue {
                ifindex: p.ifindex,
                src_mac: p.src_mac,
                src_ip: p.src_ip,
                targets: VecDeque::from(p.targets),
                next_allowed_ms: now_ms,
            })
            .collect();

        Self {
            queues,
            cursor: 0,
            per_iface_min_gap_ms,
            global_min_gap_ms,
            next_global_ms: now_ms,
            rng,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queues.iter().all(|q| q.targets.is_empty())
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.queues.iter().map(|q| q.targets.len()).sum()
    }

    /// Return earliest monotonic timestamp (ms) when the next probe can be sent,
    /// or `None` if all queues are empty. Pure read-only query.
    #[must_use]
    pub fn next_wake_ms(&self) -> Option<u64> {
        let min_q = self
            .queues
            .iter()
            .filter(|q| !q.targets.is_empty())
            .map(|q| q.next_allowed_ms)
            .min()?;
        Some(min_q.max(self.next_global_ms))
    }

    /// Immediately abort all pending targets on interface `ifindex` (called on link down).
    pub fn abort_interface(&mut self, ifindex: u32) {
        self.queues.retain(|q| q.ifindex != ifindex);
        if self.cursor >= self.queues.len() {
            self.cursor = 0;
        }
    }

    /// Immediately abort the entire active probe cycle.
    pub fn abort_all(&mut self) {
        self.queues.clear();
        self.cursor = 0;
    }

    /// Pop the next probe task if ready at `now_ms`, or return the monotonic timestamp
    /// (in ms) when the next probe will become eligible (`None` if cycle is complete).
    pub fn poll_next(&mut self, now_ms: u64) -> Result<ProbeTask, Option<u64>> {
        self.queues.retain(|q| !q.targets.is_empty());
        if self.queues.is_empty() {
            return Err(None);
        }
        if self.cursor >= self.queues.len() {
            self.cursor = 0;
        }

        if now_ms < self.next_global_ms {
            return Err(Some(self.next_global_ms));
        }

        let len = self.queues.len();
        let mut earliest_wait = u64::MAX;
        for step in 0..len {
            let idx = (self.cursor + step) % len;
            let q = &mut self.queues[idx];
            if now_ms >= q.next_allowed_ms {
                if let Some(target_ip) = q.targets.pop_front() {
                    let task = ProbeTask {
                        ifindex: q.ifindex,
                        src_mac: q.src_mac,
                        src_ip: q.src_ip,
                        target_ip,
                    };
                    // Positive jitter (0..=15% of gap) prevents lockstep bursts and never exceeds pps cap.
                    let iface_jitter = jitter_ms(&mut self.rng, self.per_iface_min_gap_ms);
                    let global_jitter = jitter_ms(&mut self.rng, self.global_min_gap_ms);
                    let next_allowed = now_ms
                        .saturating_add(self.per_iface_min_gap_ms)
                        .saturating_add(iface_jitter);
                    for queue in &mut self.queues {
                        if queue.ifindex == task.ifindex {
                            queue.next_allowed_ms = next_allowed;
                        }
                    }
                    self.next_global_ms = now_ms
                        .saturating_add(self.global_min_gap_ms)
                        .saturating_add(global_jitter);
                    self.cursor = (idx + 1) % len;
                    return Ok(task);
                }
            } else {
                earliest_wait = earliest_wait.min(q.next_allowed_ms);
            }
        }

        if earliest_wait == u64::MAX {
            Err(None)
        } else {
            Err(Some(earliest_wait.max(self.next_global_ms)))
        }
    }
}

fn jitter_ms(rng: &mut SplitMix64, base_gap_ms: u64) -> u64 {
    let max_j = (base_gap_ms / 7).max(1);
    rng.next_u64() % (max_j + 1)
}

/// Build a 42-byte Ethernet + IPv4 ARP Request frame (`who-has target_ip tell src_ip`).
#[must_use]
pub fn build_arp_request(
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> [u8; ARP_FRAME_LEN] {
    let mut pkt = [0u8; ARP_FRAME_LEN];
    // Ethernet header (14 bytes)
    pkt[0..6].copy_from_slice(&[0xff; 6]); // dst: broadcast
    pkt[6..12].copy_from_slice(&src_mac.octets()); // src
    pkt[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    // ARP payload (28 bytes)
    pkt[14..16].copy_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    pkt[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
    pkt[18] = 6; // hlen
    pkt[19] = 4; // plen
    pkt[20..22].copy_from_slice(&1u16.to_be_bytes()); // oper: REQUEST (1)
    pkt[22..28].copy_from_slice(&src_mac.octets()); // sha
    pkt[28..32].copy_from_slice(&src_ip.octets()); // spa
                                                   // tha = 00:00:00:00:00:00 (already zeroed)
    pkt[38..42].copy_from_slice(&target_ip.octets()); // tpa
    pkt
}

/// Decoded IPv4 ARP Reply observed on an `AF_PACKET` socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpReply {
    pub ifindex: u32,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
}

/// Parse an Ethernet + ARP frame, returning `Some(ArpReply)` for valid unicast IPv4 ARP replies.
#[must_use]
pub fn parse_arp_reply(frame: &[u8], ifindex: u32) -> Option<ArpReply> {
    if frame.len() < ARP_FRAME_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_ARP {
        return None;
    }
    let htype = u16::from_be_bytes([frame[14], frame[15]]);
    let ptype = u16::from_be_bytes([frame[16], frame[17]]);
    let hlen = frame[18];
    let plen = frame[19];
    let oper = u16::from_be_bytes([frame[20], frame[21]]);
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || oper != 2 {
        return None;
    }
    let sender_mac = MacAddr::new([
        frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    if !sender_mac.is_usable_unicast() {
        return None;
    }
    let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
    if sender_ip.is_unspecified() || sender_ip.is_multicast() || sender_ip.is_broadcast() {
        return None;
    }
    Some(ArpReply {
        ifindex,
        sender_mac,
        sender_ip,
    })
}

/// Non-blocking `AF_PACKET` (`ETH_P_ARP`) raw socket for sending ARP requests and observing replies.
pub struct ArpSocket {
    fd: OwnedFd,
}

impl ArpSocket {
    /// Open a non-blocking `AF_PACKET` socket bound to `ETH_P_ARP`. Requires `CAP_NET_RAW`.
    pub fn open() -> io::Result<Self> {
        let proto = i32::from(ETH_P_ARP.to_be());
        // SAFETY: `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP))` has no pointer preconditions.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                proto,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `libc::sockaddr_ll` is a C POD struct; all-zero initialization is valid.
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = u16::try_from(libc::AF_PACKET).unwrap_or(17);
        sll.sll_protocol = ETH_P_ARP.to_be();
        sll.sll_ifindex = 0; // Receive ARP replies across all interfaces; filter by sll_ifindex.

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

    /// Transmit one ARP Request frame out of `task.ifindex`.
    pub fn send_request(&self, task: &ProbeTask) -> io::Result<()> {
        let frame = build_arp_request(task.src_mac, task.src_ip, task.target_ip);
        // SAFETY: `libc::sockaddr_ll` is a C POD struct; all-zero initialization is valid.
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = u16::try_from(libc::AF_PACKET).unwrap_or(17);
        sll.sll_protocol = ETH_P_ARP.to_be();
        sll.sll_ifindex = i32::try_from(task.ifindex).unwrap_or(0);
        sll.sll_halen = 6;
        sll.sll_addr[0..6].copy_from_slice(&[0xff; 6]);

        // SAFETY: `self.fd`, `frame`, and `sll` are valid for `sendto`.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast::<libc::c_void>(),
                frame.len(),
                0,
                (&raw const sll).cast::<libc::sockaddr>(),
                u32::try_from(std::mem::size_of::<libc::sockaddr_ll>()).unwrap_or(20),
            )
        };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Drain all queued ARP Reply frames currently available on the socket.
    pub fn drain_replies(&self, out: &mut Vec<ArpReply>) -> io::Result<()> {
        let mut buf = [0u8; 256];
        for _ in 0..256 {
            let mut sll = MaybeUninit::<libc::sockaddr_ll>::zeroed();
            let mut sll_len = u32::try_from(std::mem::size_of::<libc::sockaddr_ll>()).unwrap_or(20);
            // SAFETY: `self.fd` is valid; `buf`, `sll`, and `sll_len` are valid stack pointers.
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                    sll.as_mut_ptr().cast::<libc::sockaddr>(),
                    &raw mut sll_len,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let len = usize::try_from(n).unwrap_or(0);
            // SAFETY: `sll` was zero-initialized and populated by `recvfrom`.
            let sll_val = unsafe { sll.assume_init() };
            // Skip outgoing frames echoed back by AF_PACKET.
            if sll_val.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            if let Ok(ifindex) = u32::try_from(sll_val.sll_ifindex) {
                if let Some(reply) = parse_arp_reply(&buf[..len], ifindex) {
                    out.push(reply);
                }
            }
        }
        Ok(())
    }
}

/// Non-blocking `ICMPv4` raw socket used ONLY to send a single liveness echo to already
/// ARP-confirmed hosts (never blind sweeps) for `silent_icmp` findings.
pub struct Icmpv4Socket {
    fd: OwnedFd,
    ident: u16,
    seq: u16,
}

impl Icmpv4Socket {
    /// Open a non-blocking raw `ICMPv4` socket (`CAP_NET_RAW`).
    pub fn open() -> io::Result<Self> {
        // SAFETY: `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` has no pointer preconditions.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMP,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let ident = u16::try_from(std::process::id() & 0xffff).unwrap_or(0x4e54);
        Ok(Self { fd, ident, seq: 1 })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Send one `ICMPv4` Echo Request to `target_ip` using verified non-VIP source `src_ip`
    /// via `IP_PKTINFO` ancillary data so the kernel NEVER chooses a VIP as source.
    pub fn send_echo(
        &mut self,
        src_ip: Ipv4Addr,
        ifindex: u32,
        target_ip: Ipv4Addr,
    ) -> io::Result<u16> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let pkt = build_icmpv4_echo(self.ident, seq);

        // SAFETY: `libc::sockaddr_in` is a C POD struct; all-zero initialization is valid.
        let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        dst.sin_family = u16::try_from(libc::AF_INET).unwrap_or(2);
        dst.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(target_ip.octets()),
        };

        let mut iov = libc::iovec {
            iov_base: pkt.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: pkt.len(),
        };

        // Specify `IP_PKTINFO` with `ipi_spec_dst = src_ip` and `ipi_ifindex = ifindex`
        // so Linux strictly transmits from the verified non-VIP primary address.
        let pktinfo_size = u32::try_from(std::mem::size_of::<libc::in_pktinfo>()).unwrap_or(12);
        // SAFETY: `CMSG_SPACE` and `CMSG_LEN` are pure size arithmetic over `u32`.
        let cmsg_space_u32 = unsafe { libc::CMSG_SPACE(pktinfo_size) };
        let cmsg_len_u32 = unsafe { libc::CMSG_LEN(pktinfo_size) };
        // cmsghdr requires native word alignment on Linux, including 32-bit musl.
        let mut cmsg_buf = [0usize; 16];
        if cmsg_space_u32 as usize > std::mem::size_of_val(&cmsg_buf) || ifindex == 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }

        // SAFETY: `libc::msghdr` is a C POD struct; all-zero initialization is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut dst).cast::<libc::c_void>();
        msg.msg_namelen = u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        #[cfg(target_env = "musl")]
        {
            msg.msg_controllen = cmsg_space_u32;
        }
        #[cfg(not(target_env = "musl"))]
        {
            msg.msg_controllen = cmsg_space_u32 as usize;
        }

        // SAFETY: `msg` has a valid `msg_control` buffer sized with `CMSG_SPACE(sizeof(in_pktinfo))`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            {
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                #[cfg(target_env = "musl")]
                {
                    (*cmsg).cmsg_len = cmsg_len_u32;
                }
                #[cfg(not(target_env = "musl"))]
                {
                    (*cmsg).cmsg_len = cmsg_len_u32 as usize;
                }
                let pktinfo = libc::in_pktinfo {
                    ipi_ifindex: i32::try_from(ifindex).unwrap_or(0),
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(src_ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                std::ptr::copy_nonoverlapping(
                    (&raw const pktinfo).cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    std::mem::size_of::<libc::in_pktinfo>(),
                );
            }
        }

        // SAFETY: `self.fd` and `msg` are valid for `sendmsg`.
        let sent = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &raw const msg, 0) };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(seq)
        }
    }

    /// Drain incoming `ICMPv4` Echo Replies matching our `ident`, pushing responder addresses into `out`.
    pub fn drain_replies(&self, out: &mut Vec<(Ipv4Addr, u16)>) -> io::Result<()> {
        let mut buf = [0u8; 256];
        for _ in 0..128 {
            // SAFETY: `self.fd` is valid and `buf` is valid writable memory.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let len = usize::try_from(n).unwrap_or(0);
            if let Some(ip) = parse_icmpv4_echo_reply(&buf[..len], self.ident) {
                let offset = usize::from(buf[0] & 15) * 4 + 6;
                out.push((ip, u16::from_be_bytes([buf[offset], buf[offset + 1]])));
            }
        }
        Ok(())
    }
}

/// Build an 8-byte `ICMPv4` Echo Request (type 8, code 0) with RFC 1071 checksum.
#[must_use]
pub fn build_icmpv4_echo(ident: u16, seq: u16) -> [u8; 8] {
    let mut pkt = [0u8; 8];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Parse an IPv4 + `ICMPv4` packet from a raw `IPPROTO_ICMP` socket, returning responder IPv4
/// if it is an Echo Reply (type 0, code 0) with matching `expected_ident`.
#[must_use]
pub fn parse_icmpv4_echo_reply(pkt: &[u8], expected_ident: u16) -> Option<Ipv4Addr> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if version != 4 || ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let icmp = &pkt[ihl..];
    if icmp[0] != 0 || icmp[1] != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([icmp[4], icmp[5]]);
    if ident != expected_ident {
        return None;
    }
    Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(u16::try_from(sum & 0xffff).unwrap_or(0))
}

/// Send at most ONE `ICMPv6` Echo Request to `ff02::1` on `ifindex` so IPv6 neighbors populate
/// the kernel NDP table (observed passively via `RTNLGRP_NEIGH`).
pub fn send_ipv6_all_nodes_echo(ifindex: u32) -> io::Result<()> {
    // SAFETY: `socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)` has no pointer preconditions.
    let raw = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly created owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mcast_if = i32::try_from(ifindex).unwrap_or(0);
    // SAFETY: `fd` is valid and `mcast_if` is a valid `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            (&raw const mcast_if).cast::<libc::c_void>(),
            u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        )
    };

    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let all_nodes: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    // SAFETY: `libc::sockaddr_in6` is a C POD struct; all-zero initialization is valid.
    let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    dst.sin6_family = u16::try_from(libc::AF_INET6).unwrap_or(10);
    dst.sin6_addr = libc::in6_addr {
        s6_addr: all_nodes.octets(),
    };
    dst.sin6_scope_id = ifindex;

    // ICMPv6 Echo Request (type 128, code 0); kernel computes ICMPv6 checksum automatically.
    let ident = u16::try_from(std::process::id() & 0xffff).unwrap_or(0x4e54);
    let mut pkt = [0u8; 8];
    pkt[0] = 128;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());

    // SAFETY: `fd`, `pkt`, and `dst` are valid for `sendto`.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            pkt.as_ptr().cast::<libc::c_void>(),
            pkt.len(),
            0,
            (&raw const dst).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_in6>()).unwrap_or(28),
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netifd::NetifdIpv4;
    use crate::netlink::{AddrInfo, LinkInfo, LinkKind, NeighEntry, NeighState};
    use crate::uci::HaClusterUci;

    fn sample_netlink() -> NetlinkState {
        let mut nl = NetlinkState::default();
        nl.links.insert(
            10,
            LinkInfo {
                ifindex: 10,
                name: "br-lan".to_owned(),
                mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, 1])),
                mtu: 1500,
                flags: 0x1 | 0x40, // IFF_UP | IFF_RUNNING
                operstate: 6,
                master_ifindex: None,
                parent_ifindex: None,
                kind: LinkKind::Bridge,
                slave_kind: None,
                vlan_id: None,
            },
        );
        nl.links.insert(
            11,
            LinkInfo {
                ifindex: 11,
                name: "eth0".to_owned(),
                mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, 2])),
                mtu: 1500,
                flags: 0x1 | 0x40,
                operstate: 6,
                master_ifindex: None,
                parent_ifindex: None,
                kind: LinkKind::Ethernet,
                slave_kind: None,
                vlan_id: None,
            },
        );
        nl.addrs.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
            AddrInfo {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                prefix_len: 24,
                scope: 0,
                flags: 0x80,
            },
        );
        nl.addrs.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)), 24),
            AddrInfo {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
                prefix_len: 24,
                scope: 0,
                flags: 0x01, // IFA_F_SECONDARY (VIP)
            },
        );
        nl
    }

    fn sample_zones_and_ha(nl: &NetlinkState) -> (BTreeMap<String, ZoneAssignment>, HaState) {
        let mut zones = BTreeMap::new();
        zones.insert(
            "lan".to_owned(),
            ZoneAssignment {
                zone_name: "lan".to_owned(),
                is_wan: false,
            },
        );
        zones.insert(
            "wan".to_owned(),
            ZoneAssignment {
                zone_name: "wan".to_owned(),
                is_wan: true,
            },
        );
        let ha_uci = HaClusterUci {
            enabled: true,
            configured_role: Some("master".to_owned()),
            peer_addresses: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]),
            vips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))]),
        };
        let mut ha = HaState::default();
        ha.update(Some(&ha_uci), None, nl, 100);
        (zones, ha)
    }

    #[test]
    fn subnets_share_a_single_interface_budget() {
        let plan = |octet: u8| SegmentProbePlan {
            ifindex: 10,
            interface: "lan".into(),
            device: "br-lan".into(),
            segment_id: octet.to_string(),
            src_mac: MacAddr::new([2, 0, 0, 0, 0, 1]),
            src_ip: Ipv4Addr::new(192, 0, octet, 1),
            cidr: Ipv4Cidr::new(Ipv4Addr::new(192, 0, octet, 1), 24).unwrap(),
            targets: vec![Ipv4Addr::new(192, 0, octet, 2)],
        };
        let mut scheduler =
            ProbeScheduler::new(vec![plan(2), plan(3)], 10, 20, 0, SplitMix64::new(1));
        assert!(scheduler.poll_next(0).is_ok());
        assert!(scheduler.poll_next(99).is_err());
        assert!(scheduler.poll_next(120).is_ok());
    }

    #[test]
    fn wan_and_vip_are_never_probed() {
        let nl = sample_netlink();
        let (zones, ha) = sample_zones_and_ha(&nl);
        let cfg = DaemonConfig::default();
        let ctx = ProbeContext {
            interfaces: &[],
            zone_map: &zones,
            has_firewall_zones: true,
            cfg: &cfg,
            netlink: &nl,
            ha: &ha,
        };

        let wan = NetifdInterface {
            name: "wan".to_owned(),
            up: true,
            proto: "dhcp".to_owned(),
            l3_device: Some("eth0".to_owned()),
            device: None,
            metric: None,
            ipv4_addrs: vec![NetifdIpv4 {
                address: Ipv4Addr::new(203, 0, 113, 2),
                mask: 24,
                cidr: Ipv4Cidr::parse("203.0.113.0/24").expect("cidr"),
            }],
            ipv6_addrs: Vec::new(),
            gateway_v4: None,
            gateway_v6: None,
        };
        assert_eq!(
            evaluate_ipv4_segment(
                &wan,
                wan.ipv4_addrs[0].cidr,
                wan.ipv4_addrs[0].address,
                &ctx
            ),
            SegmentEligibility::Skip(ProbeSkipReason::WanZone)
        );

        let lan_vip = NetifdInterface {
            name: "lan".to_owned(),
            up: true,
            proto: "static".to_owned(),
            l3_device: Some("br-lan".to_owned()),
            device: None,
            metric: None,
            ipv4_addrs: vec![NetifdIpv4 {
                address: Ipv4Addr::new(192, 0, 2, 5),
                mask: 24,
                cidr: Ipv4Cidr::parse("192.0.2.0/24").expect("cidr"),
            }],
            ipv6_addrs: Vec::new(),
            gateway_v4: None,
            gateway_v6: None,
        };
        assert_eq!(
            evaluate_ipv4_segment(
                &lan_vip,
                lan_vip.ipv4_addrs[0].cidr,
                lan_vip.ipv4_addrs[0].address,
                &ctx
            ),
            SegmentEligibility::Skip(ProbeSkipReason::NoSafeSourceIp)
        );
    }

    #[test]
    fn primary_ip_builds_filtered_targets_skipping_fresh_and_infra() {
        let mut nl = sample_netlink();
        nl.neighbors.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            NeighEntry {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, 0x10])),
                state: NeighState::Reachable,
                updated_mono_sec: 90,
            },
        );
        nl.neighbors.insert(
            (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))),
            NeighEntry {
                ifindex: 10,
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, 0x11])),
                state: NeighState::Stale,
                updated_mono_sec: 95,
            },
        );
        let (zones, ha) = sample_zones_and_ha(&nl);
        let cfg = DaemonConfig::default();
        let ctx = ProbeContext {
            interfaces: &[],
            zone_map: &zones,
            has_firewall_zones: true,
            cfg: &cfg,
            netlink: &nl,
            ha: &ha,
        };
        let lan = NetifdInterface {
            name: "lan".to_owned(),
            up: true,
            proto: "static".to_owned(),
            l3_device: Some("br-lan".to_owned()),
            device: None,
            metric: None,
            ipv4_addrs: vec![NetifdIpv4 {
                address: Ipv4Addr::new(192, 0, 2, 1),
                mask: 24,
                cidr: Ipv4Cidr::parse("192.0.2.0/24").expect("cidr"),
            }],
            ipv6_addrs: Vec::new(),
            gateway_v4: None,
            gateway_v6: None,
        };
        let mut rng = SplitMix64::new(7);
        let mut other = lan.clone();
        other.name = "wan".into();
        let alias = ProbeContext {
            interfaces: &[other],
            ..ctx
        };
        let missing = ProbeContext {
            has_firewall_zones: false,
            ..ctx
        };
        for unsafe_ctx in [&alias, &missing] {
            assert!(
                build_probe_plans(std::slice::from_ref(&lan), unsafe_ctx, 100, &mut rng).is_empty()
            );
        }
        let plans = build_probe_plans(&[lan], &ctx, 100, &mut rng);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].src_ip, Ipv4Addr::new(192, 0, 2, 1));
        assert!(!plans[0].targets.contains(&Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!plans[0].targets.contains(&Ipv4Addr::new(192, 0, 2, 2)));
        assert!(!plans[0].targets.contains(&Ipv4Addr::new(192, 0, 2, 5)));
        assert!(!plans[0].targets.contains(&Ipv4Addr::new(192, 0, 2, 10)));
        assert!(plans[0].targets.contains(&Ipv4Addr::new(192, 0, 2, 11)));
        assert_eq!(plans[0].targets.len(), 250);
    }

    #[test]
    fn scheduler_enforces_pps_cap_and_aborts_on_link_down() {
        let plan = SegmentProbePlan {
            segment_id: "lan:192.0.2.0/24".to_owned(),
            interface: "lan".to_owned(),
            device: "br-lan".to_owned(),
            ifindex: 10,
            src_mac: MacAddr::new([0x02, 0, 0, 0, 0, 1]),
            src_ip: Ipv4Addr::new(192, 0, 2, 1),
            cidr: Ipv4Cidr::parse("192.0.2.0/24").expect("cidr"),
            targets: (10..30).map(|i| Ipv4Addr::new(192, 0, 2, i)).collect(),
        };
        // 10 pps per iface => >= 100 ms gap => at most 10 packets in 1000 ms.
        let mut sched = ProbeScheduler::new(vec![plan], 10, 20, 0, SplitMix64::new(1));
        let mut sent = 0u32;
        for ms in 0..1000 {
            if sched.poll_next(ms).is_ok() {
                sent += 1;
            }
        }
        assert!(sent <= 10, "rate cap 10 pps violated: sent {sent} in 1s");
        assert!(sent >= 8, "scheduler too slow: sent only {sent}");

        sched.abort_interface(10);
        assert!(sched.is_empty());
    }

    #[test]
    fn arp_packet_and_icmp_echo_roundtrip() {
        let req = build_arp_request(
            MacAddr::new([0x02, 0, 0, 0, 0, 1]),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 10),
        );
        assert_eq!(req.len(), 42);
        // Convert to reply (oper=2) and check parser.
        let mut rep = req;
        rep[20..22].copy_from_slice(&2u16.to_be_bytes());
        rep[22..28].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x10]);
        rep[28..32].copy_from_slice(&[192, 0, 2, 10]);
        let parsed = parse_arp_reply(&rep, 10).expect("valid arp reply");
        assert_eq!(parsed.sender_ip, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(parsed.sender_mac, MacAddr::new([0x02, 0, 0, 0, 0, 0x10]));

        let echo = build_icmpv4_echo(0x1234, 1);
        assert_eq!(internet_checksum(&echo), 0);
        let mut ip_reply = vec![0u8; 28];
        ip_reply[0] = 0x45;
        ip_reply[12..16].copy_from_slice(&[192, 0, 2, 10]);
        ip_reply[20] = 0; // Echo Reply
        ip_reply[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        assert_eq!(
            parse_icmpv4_echo_reply(&ip_reply, 0x1234),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
    }
}
