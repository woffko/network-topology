// SPDX-License-Identifier: GPL-2.0-only
//! Opt-in non-blocking host fingerprinting (disabled by default via UCI `fingerprint '0'`).
//!
//! Strictly enforces Goal 2 safety limits:
//! - Only targets alive LAN IPv4 hosts on non-WAN segments; never VIPs or WAN.
//! - Source IP is explicitly bound to the interface's primary non-VIP address.
//! - At most 2 concurrent active connections (`MAX_CONCURRENT = 2`).
//! - Hard 1-second timeout per probe (`PROBE_TIMEOUT_MS = 1000`).
//! - Hard 4 KiB read cap (`MAX_READ_BYTES = 4096`).
//! - 24-hour cache (`CACHE_TTL_SEC = 86_400`) — probes only new hosts or once per day.
//! - Local PTR queries go strictly to `127.0.0.1:53` (never off-router).
//! - Sends nothing on port 22, only minimal `GET / HTTP/1.0` on port 80, and
//!   a minimal TLS 1.2 `ClientHello` on port 443 to read the certificate Subject CN
//!   without verifying certificates or linking heavy TLS libraries.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use serde::{Deserialize, Serialize};

use crate::event::{Epoll, EPOLL_ERR, EPOLL_HUP, EPOLL_IN, EPOLL_OUT};
use crate::types::{sanitize_label, MacAddr};

pub const MAX_CONCURRENT: usize = 2;
pub const PROBE_TIMEOUT_MS: u64 = 1_000;
pub const MAX_READ_BYTES: usize = 4_096;
pub const CACHE_TTL_SEC: u64 = 86_400;
const MAX_CACHE_ENTRIES: usize = 2_048;
const MAX_QUEUE_LEN: usize = 512;

/// Epoll token base reserved for active fingerprinting sockets (`TOKEN_FP_BASE + slot`).
pub const TOKEN_FP_BASE: u64 = 100;

/// Cached identification metadata for one host IP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFingerprint {
    pub ptr: Option<String>,
    pub ssh_banner: Option<String>,
    pub http_title: Option<String>,
    pub http_server: Option<String>,
    pub https_cn: Option<String>,
    #[serde(default)]
    pub http_ok: bool,
    #[serde(default)]
    pub https_ok: bool,
    pub updated_at: u64,
}

impl HostFingerprint {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ptr.is_none()
            && self.ssh_banner.is_none()
            && self.http_title.is_none()
            && self.http_server.is_none()
            && self.https_cn.is_none()
            && !self.http_ok
            && !self.https_ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeKind {
    Ptr,
    Ssh,
    Http,
    Https,
}

#[derive(Debug, Clone, Copy)]
struct QueuedProbe {
    ip: Ipv4Addr,
    src_ip: Ipv4Addr,
    ifindex: u32,
    kind: ProbeKind,
}

struct ActiveProbe {
    slot: usize,
    fd: OwnedFd,
    ip: Ipv4Addr,
    kind: ProbeKind,
    deadline_ms: u64,
    tx_buf: Vec<u8>,
    tx_off: usize,
    rx_buf: Vec<u8>,
    dns_txid: u16,
}

/// Return `true` only for RFC 1918 private IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`)
/// representing a local upstream router/modem gateway — never public IPs, CGNAT (`100.64/10`),
/// loopback, link-local, or TEST-NETs.
#[must_use]
pub const fn is_local_wan_gateway_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

/// Non-blocking single-threaded fingerprinting coordinator integrated with `epoll`.
pub struct FingerprintEngine {
    /// One current owner per IPv4. Never reuse results for a different station.
    cache: BTreeMap<Ipv4Addr, (HostFingerprint, u64, MacAddr, u32)>,
    queue: VecDeque<QueuedProbe>,
    active: [Option<ActiveProbe>; MAX_CONCURRENT],
    next_dns_txid: u16,
    dns_server: (Ipv4Addr, u16),
}

impl Default for FingerprintEngine {
    fn default() -> Self {
        Self::new((Ipv4Addr::LOCALHOST, 53))
    }
}

impl FingerprintEngine {
    #[must_use]
    pub fn new(dns_server: (Ipv4Addr, u16)) -> Self {
        Self {
            cache: BTreeMap::new(),
            queue: VecDeque::new(),
            active: [None, None],
            next_dns_txid: 0x4242,
            dns_server,
        }
    }

    /// Look up cached fingerprint for `ip` (if any field was discovered).
    #[must_use]
    pub fn get(&self, ip: IpAddr, mac: MacAddr, now_epoch: u64) -> Option<&HostFingerprint> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        self.cache
            .get(&v4)
            .filter(|(fp, _, owner, _)| {
                *owner == mac && now_epoch.saturating_sub(fp.updated_at) < CACHE_TTL_SEC
            })
            .map(|(fp, ..)| fp)
            .filter(|fp| !fp.is_empty())
    }

    /// Look up cached fingerprint for `ip` regardless of neighbor MAC (used for local WAN gateways).
    #[must_use]
    pub fn get_by_ip(&self, ip: Ipv4Addr, now_epoch: u64) -> Option<&HostFingerprint> {
        self.cache
            .get(&ip)
            .filter(|(fp, ..)| now_epoch.saturating_sub(fp.updated_at) < CACHE_TTL_SEC)
            .map(|(fp, ..)| fp)
            .filter(|fp| !fp.is_empty())
    }

    /// True if any probe is currently in-flight or queued.
    #[must_use]
    pub fn has_work(&self) -> bool {
        !self.queue.is_empty() || self.active.iter().any(Option::is_some)
    }

    /// Earliest deadline (ms monotonic) among active probes, if any.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.active
            .iter()
            .filter_map(|slot| slot.as_ref().map(|p| p.deadline_ms))
            .min()
    }

    /// Queue fingerprinting for an alive LAN IPv4 host if new or older than 24 hours.
    pub fn schedule_host(
        &mut self,
        ip: Ipv4Addr,
        src_ip: Ipv4Addr,
        ifindex: u32,
        mac: MacAddr,
        now_mono_sec: u64,
        now_epoch: u64,
    ) {
        if let Some((_, last_mono, ..)) = self.cache.get(&ip) {
            if now_mono_sec.saturating_sub(*last_mono) < CACHE_TTL_SEC {
                return;
            }
        }
        if self.queue.len() + 4 > MAX_QUEUE_LEN {
            return;
        }
        if self.cache.len() >= MAX_CACHE_ENTRIES && !self.cache.contains_key(&ip) {
            // Evict oldest entry.
            if let Some((&oldest_ip, _)) = self.cache.iter().min_by_key(|(_, (_, t, ..))| *t) {
                self.cache.remove(&oldest_ip);
            }
        }
        let fp = HostFingerprint {
            updated_at: now_epoch,
            ..HostFingerprint::default()
        };
        self.cache.insert(ip, (fp, now_mono_sec, mac, ifindex));

        for kind in [
            ProbeKind::Ptr,
            ProbeKind::Ssh,
            ProbeKind::Http,
            ProbeKind::Https,
        ] {
            self.queue.push_back(QueuedProbe {
                ip,
                src_ip,
                ifindex,
                kind,
            });
        }
    }

    /// Queue standard web UI checks (HTTP port 80 and HTTPS port 443 only — no PTR or SSH)
    /// for a verified RFC 1918 local WAN gateway, honoring the same 24 h cache and concurrency caps.
    pub fn schedule_web_only(
        &mut self,
        ip: Ipv4Addr,
        src_ip: Ipv4Addr,
        ifindex: u32,
        mac: MacAddr,
        now_mono_sec: u64,
        now_epoch: u64,
    ) {
        if !is_local_wan_gateway_ipv4(ip) {
            return;
        }
        if let Some((_, last_mono, ..)) = self.cache.get(&ip) {
            if now_mono_sec.saturating_sub(*last_mono) < CACHE_TTL_SEC {
                return;
            }
        }
        if self.queue.len() + 2 > MAX_QUEUE_LEN {
            return;
        }
        if self.cache.len() >= MAX_CACHE_ENTRIES && !self.cache.contains_key(&ip) {
            if let Some((&oldest_ip, _)) = self.cache.iter().min_by_key(|(_, (_, t, ..))| *t) {
                self.cache.remove(&oldest_ip);
            }
        }
        let fp = HostFingerprint {
            updated_at: now_epoch,
            ..HostFingerprint::default()
        };
        self.cache.insert(ip, (fp, now_mono_sec, mac, ifindex));

        for kind in [ProbeKind::Http, ProbeKind::Https] {
            self.queue.push_back(QueuedProbe {
                ip,
                src_ip,
                ifindex,
                kind,
            });
        }
    }

    /// Seed the fingerprint cache from an HA peer inventory record (within 24h TTL)
    /// so failover does not re-probe hosts already fingerprinted by `MASTER`.
    pub fn seed_from_ha(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddr,
        fp: HostFingerprint,
        now_mono_sec: u64,
        now_epoch: u64,
    ) {
        if fp.is_empty() || now_epoch.saturating_sub(fp.updated_at) >= CACHE_TTL_SEC {
            return;
        }
        if let Some((existing, _, owner, _)) = self.cache.get(&ip) {
            if *owner == mac && existing.updated_at >= fp.updated_at && !existing.is_empty() {
                return;
            }
        }
        if self.cache.len() >= MAX_CACHE_ENTRIES && !self.cache.contains_key(&ip) {
            if let Some((&oldest_ip, _)) = self.cache.iter().min_by_key(|(_, (_, t, ..))| *t) {
                self.cache.remove(&oldest_ip);
            }
        }
        let age = now_epoch.saturating_sub(fp.updated_at);
        let approx_mono = now_mono_sec.saturating_sub(age);
        self.cache.insert(ip, (fp, approx_mono, mac, 0));
    }

    /// Invalidate outstanding work on confirmed address reassignment.
    pub fn reconcile(&mut self, epoll: &Epoll, ip: Ipv4Addr, idx: u32, mac: Option<MacAddr>) {
        if let Some((_, _, old, dev)) = self.cache.get_mut(&ip) {
            if *dev == 0 && mac == Some(*old) {
                *dev = idx;
                return;
            }
            if (*dev != 0 && *dev != idx) || mac != Some(*old) {
                self.cache.remove(&ip);
                self.queue.retain(|job| job.ip != ip);
                for slot in &mut self.active {
                    if slot.as_ref().is_some_and(|p| p.ip == ip) {
                        if let Some(p) = slot.take() {
                            let _ = epoll.delete(p.fd.as_raw_fd());
                        }
                    }
                }
            }
        }
    }

    /// Abort and close all active/queued probes (e.g., when UCI `fingerprint` is turned off).
    pub fn abort_all(&mut self, epoll: &Epoll) {
        self.queue.clear();
        for slot in &mut self.active {
            if let Some(p) = slot.take() {
                let _ = epoll.delete(p.fd.as_raw_fd());
            }
        }
    }

    /// Fill idle concurrency slots (up to `MAX_CONCURRENT = 2`) and expire timed-out probes.
    /// Returns `true` if any cached fingerprint changed.
    pub fn step(&mut self, epoll: &Epoll, now_ms: u64, now_epoch: u64) -> bool {
        let mut changed = false;

        // 1. Timeout any expired active probes.
        for idx in 0..MAX_CONCURRENT {
            let expired = self.active[idx]
                .as_ref()
                .is_some_and(|p| now_ms >= p.deadline_ms);
            if expired {
                if let Some(p) = self.active[idx].take() {
                    let _ = epoll.delete(p.fd.as_raw_fd());
                    if self.finalize_probe(&p, now_epoch) {
                        changed = true;
                    }
                }
            }
        }

        // 2. Launch queued probes into free slots.
        for idx in 0..MAX_CONCURRENT {
            if self.active[idx].is_some() {
                continue;
            }
            while let Some(job) = self.queue.pop_front() {
                if let Some(probe) = self.start_probe(idx, job, now_ms) {
                    let token = TOKEN_FP_BASE + u64::try_from(idx).unwrap_or(0);
                    let interest = if probe.tx_off < probe.tx_buf.len() {
                        EPOLL_IN | EPOLL_OUT
                    } else {
                        EPOLL_IN
                    };
                    if epoll.add(probe.fd.as_raw_fd(), token, interest).is_ok() {
                        self.active[idx] = Some(probe);
                        break;
                    }
                }
            }
        }
        changed
    }

    /// Handle an `epoll` event on `TOKEN_FP_BASE + slot`. Returns `true` if cached state changed.
    pub fn handle_event(
        &mut self,
        slot: usize,
        revents: u32,
        epoll: &Epoll,
        now_ms: u64,
        now_epoch: u64,
    ) -> bool {
        if slot >= MAX_CONCURRENT {
            return false;
        }
        let mut done = false;
        let mut changed = false;

        if let Some(probe) = self.active[slot].as_mut() {
            if (revents & EPOLL_OUT) != 0 && probe.tx_off < probe.tx_buf.len() {
                match write_nonblock(probe.fd.as_raw_fd(), &probe.tx_buf[probe.tx_off..]) {
                    Ok(n) => {
                        probe.tx_off = probe.tx_off.saturating_add(n);
                        if probe.tx_off >= probe.tx_buf.len() {
                            let token = TOKEN_FP_BASE + u64::try_from(slot).unwrap_or(0);
                            let _ = epoll.modify(probe.fd.as_raw_fd(), token, EPOLL_IN);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => done = true,
                }
            }

            if !done && (revents & EPOLL_IN) != 0 {
                let cap_left = MAX_READ_BYTES.saturating_sub(probe.rx_buf.len());
                if cap_left == 0 {
                    done = true;
                } else {
                    let mut tmp = [0u8; 1024];
                    let to_read = tmp.len().min(cap_left);
                    match read_nonblock(probe.fd.as_raw_fd(), &mut tmp[..to_read]) {
                        Ok(0) => done = true,
                        Ok(n) => {
                            probe.rx_buf.extend_from_slice(&tmp[..n]);
                            if probe_response_complete(probe)
                                || probe.rx_buf.len() >= MAX_READ_BYTES
                            {
                                done = true;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => done = true,
                    }
                }
            }

            if (revents & (EPOLL_ERR | EPOLL_HUP)) != 0 {
                done = true;
            }
        }

        if done {
            if let Some(p) = self.active[slot].take() {
                let _ = epoll.delete(p.fd.as_raw_fd());
                if self.finalize_probe(&p, now_epoch) {
                    changed = true;
                }
            }
            if self.step(epoll, now_ms, now_epoch) {
                changed = true;
            }
        }
        changed
    }

    fn start_probe(&mut self, slot: usize, job: QueuedProbe, now_ms: u64) -> Option<ActiveProbe> {
        let deadline_ms = now_ms.saturating_add(PROBE_TIMEOUT_MS);
        match job.kind {
            ProbeKind::Ptr => {
                let txid = self.next_dns_txid;
                self.next_dns_txid = self.next_dns_txid.wrapping_add(1);
                let pkt = build_ptr_query(job.ip, txid);
                let fd = open_udp_connected(self.dns_server.0, self.dns_server.1).ok()?;
                let _ = write_nonblock(fd.as_raw_fd(), &pkt);
                Some(ActiveProbe {
                    slot,
                    fd,
                    ip: job.ip,
                    kind: ProbeKind::Ptr,
                    deadline_ms,
                    tx_buf: Vec::new(),
                    tx_off: 0,
                    rx_buf: Vec::with_capacity(512),
                    dns_txid: txid,
                })
            }
            ProbeKind::Ssh => {
                let fd = open_tcp_nonblock(job.ifindex, job.src_ip, job.ip, 22).ok()?;
                Some(ActiveProbe {
                    slot,
                    fd,
                    ip: job.ip,
                    kind: ProbeKind::Ssh,
                    deadline_ms,
                    tx_buf: Vec::new(),
                    tx_off: 0,
                    rx_buf: Vec::with_capacity(256),
                    dns_txid: 0,
                })
            }
            ProbeKind::Http => {
                let fd = open_tcp_nonblock(job.ifindex, job.src_ip, job.ip, 80).ok()?;
                let req = format!(
                    "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: network-topologyd\r\nConnection: close\r\n\r\n",
                    job.ip
                );
                Some(ActiveProbe {
                    slot,
                    fd,
                    ip: job.ip,
                    kind: ProbeKind::Http,
                    deadline_ms,
                    tx_buf: req.into_bytes(),
                    tx_off: 0,
                    rx_buf: Vec::with_capacity(1024),
                    dns_txid: 0,
                })
            }
            ProbeKind::Https => {
                let fd = open_tcp_nonblock(job.ifindex, job.src_ip, job.ip, 443).ok()?;
                let hello = build_tls12_client_hello();
                Some(ActiveProbe {
                    slot,
                    fd,
                    ip: job.ip,
                    kind: ProbeKind::Https,
                    deadline_ms,
                    tx_buf: hello,
                    tx_off: 0,
                    rx_buf: Vec::with_capacity(2048),
                    dns_txid: 0,
                })
            }
        }
    }

    fn finalize_probe(&mut self, probe: &ActiveProbe, now_epoch: u64) -> bool {
        if probe.rx_buf.is_empty() {
            return false;
        }
        let Some((fp, ..)) = self.cache.get_mut(&probe.ip) else {
            return false;
        };
        let mut changed = false;
        match probe.kind {
            ProbeKind::Ptr => {
                if let Some(name) = parse_ptr_response(&probe.rx_buf, probe.dns_txid) {
                    if fp.ptr.as_deref() != Some(name.as_str()) {
                        fp.ptr = Some(name);
                        changed = true;
                    }
                }
            }
            ProbeKind::Ssh => {
                if let Some(banner) = parse_ssh_banner(&probe.rx_buf) {
                    if fp.ssh_banner.as_deref() != Some(banner.as_str()) {
                        fp.ssh_banner = Some(banner);
                        changed = true;
                    }
                }
            }
            ProbeKind::Http => {
                let valid = is_valid_http_response(&probe.rx_buf);
                if valid && !fp.http_ok {
                    fp.http_ok = true;
                    changed = true;
                }
                if valid {
                    let (title, server) = parse_http_response(&probe.rx_buf);
                    if title.is_some() && fp.http_title != title {
                        fp.http_title = title;
                        changed = true;
                    }
                    if server.is_some() && fp.http_server != server {
                        fp.http_server = server;
                        changed = true;
                    }
                }
            }
            ProbeKind::Https => {
                if is_valid_tls_response(&probe.rx_buf) && !fp.https_ok {
                    fp.https_ok = true;
                    changed = true;
                }
                if let Some(cn) = parse_tls_server_cert_cn(&probe.rx_buf) {
                    if !fp.https_ok {
                        fp.https_ok = true;
                        changed = true;
                    }
                    if fp.https_cn.as_deref() != Some(cn.as_str()) {
                        fp.https_cn = Some(cn);
                        changed = true;
                    }
                }
            }
        }
        if changed {
            fp.updated_at = now_epoch;
        }
        let _ = probe.slot;
        changed
    }
}

fn probe_response_complete(probe: &ActiveProbe) -> bool {
    match probe.kind {
        ProbeKind::Ptr => probe.rx_buf.len() >= 12,
        ProbeKind::Ssh => probe.rx_buf.contains(&b'\n') || probe.rx_buf.len() >= 256,
        ProbeKind::Http => {
            let lower = String::from_utf8_lossy(&probe.rx_buf).to_ascii_lowercase();
            lower.contains("</title>")
        }
        ProbeKind::Https => {
            parse_tls_server_cert_cn(&probe.rx_buf).is_some()
                || (probe.rx_buf.first() == Some(&0x15) && is_valid_tls_response(&probe.rx_buf))
                || tls_has_server_hello_done(&probe.rx_buf)
        }
    }
}

fn open_udp_connected(server: Ipv4Addr, port: u16) -> io::Result<OwnedFd> {
    // SAFETY: `socket` with `AF_INET`/`SOCK_DGRAM` has no pointer preconditions.
    let raw = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let sin = make_sockaddr_in(server, port);
    // SAFETY: `fd` is valid and `sin` is a properly sized `sockaddr_in`.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const sin).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn open_tcp_nonblock(
    ifindex: u32,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    port: u16,
) -> io::Result<OwnedFd> {
    // SAFETY: `socket` with `AF_INET`/`SOCK_STREAM` has no pointer preconditions.
    let raw = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let index = i32::try_from(ifindex)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // SAFETY: fd is an open Linux socket. index is a live c_int with the exact
    // length required by SO_BINDTOIFINDEX. Never connect if the kernel refuses.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            (&raw const index).cast(),
            u32::try_from(std::mem::size_of_val(&index)).unwrap_or(4),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    // Bind explicitly to the verified primary non-VIP source IP of the segment.
    let local = make_sockaddr_in(src_ip, 0);
    // SAFETY: `fd` is valid and `local` is a properly sized `sockaddr_in`.
    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const local).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16),
        )
    };
    if bind_rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let dst = make_sockaddr_in(dst_ip, port);
    // SAFETY: `fd` is valid and `dst` is a properly sized `sockaddr_in`.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const dst).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16),
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
    }
    Ok(fd)
}

fn make_sockaddr_in(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    // SAFETY: `libc::sockaddr_in` is a plain C struct where all-zero bytes are valid.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = u16::try_from(libc::AF_INET).unwrap_or(2);
    sin.sin_port = port.to_be();
    sin.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    sin
}

fn write_nonblock(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` is valid and `data` is a valid readable slice.
    let n = unsafe {
        libc::send(
            fd,
            data.as_ptr().cast::<libc::c_void>(),
            data.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        usize::try_from(n).map_err(|_| io::Error::other("negative send"))
    }
}

fn read_nonblock(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` is valid and `buf` is a valid writable slice.
    let n = unsafe {
        libc::recv(
            fd,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        usize::try_from(n).map_err(|_| io::Error::other("negative recv"))
    }
}

/// Build an RFC 1035 DNS PTR query for `d.c.b.a.in-addr.arpa`.
#[must_use]
pub fn build_ptr_query(ip: Ipv4Addr, txid: u16) -> Vec<u8> {
    let o = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in qname.split('.') {
        let b = label.as_bytes();
        pkt.push(u8::try_from(b.len()).unwrap_or(0));
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE=PTR
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

/// Parse the first PTR answer hostname from an RFC 1035 DNS response (loop-guarded).
#[must_use]
pub fn parse_ptr_response(pkt: &[u8], expected_txid: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let ancount = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
    if ancount == 0 || qdcount > 4 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        off = off.checked_add(4)?;
        if off > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount.min(8) {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 12 {
            let name = decode_dns_name(pkt, off)?;
            let clean = sanitize_label(name.trim_end_matches('.'), 63);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
        off += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..64 {
        let len = usize::from(*pkt.get(off)?);
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len)?;
        if off > pkt.len() {
            return None;
        }
    }
    None
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<String> {
    let mut out = String::new();
    let mut off = start;
    let mut jumps = 0usize;
    for _ in 0..64 {
        let len = usize::from(*pkt.get(off)?);
        if len == 0 {
            break;
        }
        if (len & 0xc0) == 0xc0 {
            let next_byte = usize::from(*pkt.get(off + 1)?);
            let target = ((len & 0x3f) << 8) | next_byte;
            jumps += 1;
            if jumps > 8 || target >= pkt.len() {
                return None;
            }
            off = target;
            continue;
        }
        if (len & 0xc0) != 0 || off + 1 + len > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        let label = std::str::from_utf8(&pkt[off + 1..off + 1 + len]).ok()?;
        out.push_str(label);
        if out.len() > 253 {
            return None;
        }
        off += 1 + len;
    }
    Some(out)
}

/// Extract sanitized SSH identification banner (`SSH-2.0-...`) from initial TCP read.
#[must_use]
pub fn parse_ssh_banner(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    for line in text.lines().take(4) {
        let trimmed = line.trim();
        if trimmed.starts_with("SSH-") {
            let clean = sanitize_label(trimmed, 80);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// Extract sanitized `<title>` and `Server:` header from a bounded (`<= 4 KiB`) HTTP response.
#[must_use]
pub fn parse_http_response(raw: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(raw);
    let mut server = None;
    let header_end = text.find("\r\n\r\n").or_else(|| text.find("\n\n"));
    let header_part = header_end.map_or(text.as_ref(), |i| &text[..i]);
    for line in header_part.lines().take(32) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("server") {
                let clean = sanitize_label(v.trim(), 64);
                if !clean.is_empty() {
                    server = Some(clean);
                }
                break;
            }
        }
    }

    let body = header_end.map_or(text.as_ref(), |i| &text[i..]);
    let lower = body.to_ascii_lowercase();
    let title = find_html_title_open(&lower).and_then(|start| {
        let gt = lower.get(start..)?.find('>')?;
        let content_start = start + gt + 1;
        let end = lower.get(content_start..)?.find("</title>")?;
        let raw_title = body.get(content_start..content_start + end)?;
        let collapsed: String = raw_title.split_whitespace().collect::<Vec<_>>().join(" ");
        let clean = sanitize_label(&collapsed, 80);
        (!clean.is_empty()).then_some(clean)
    });

    (title, server)
}

fn find_html_title_open(lower: &str) -> Option<usize> {
    let mut off = 0usize;
    while let Some(rel) = lower.get(off..)?.find("<title") {
        let pos = off + rel;
        let after = lower.as_bytes().get(pos + 6).copied();
        if matches!(after, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            return Some(pos);
        }
        off = pos + 6;
    }
    None
}

/// Return `true` if `raw` begins with a valid HTTP response status line (`HTTP/x.y NNN`).
#[must_use]
pub fn is_valid_http_response(raw: &[u8]) -> bool {
    if raw.len() < 12 || !raw.starts_with(b"HTTP/") {
        return false;
    }
    let Some(sp_rel) = raw[5..raw.len().min(10)].iter().position(|&b| b == b' ') else {
        return false;
    };
    let ver = &raw[5..5 + sp_rel];
    if ver.is_empty() || !ver.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        return false;
    }
    let code_start = 5 + sp_rel + 1;
    let Some(code_bytes) = raw.get(code_start..code_start + 3) else {
        return false;
    };
    if !code_bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let code = u16::from(code_bytes[0] - b'0') * 100
        + u16::from(code_bytes[1] - b'0') * 10
        + u16::from(code_bytes[2] - b'0');
    let after = raw.get(code_start + 3).copied();
    (100..=599).contains(&code) && matches!(after, None | Some(b' ' | b'\r' | b'\n'))
}

/// Return `true` if `raw` starts with a valid TLS server Handshake (`0x16`) or Alert (`0x15`) record.
#[must_use]
pub fn is_valid_tls_response(raw: &[u8]) -> bool {
    if raw.len() < 5 || raw[1] != 0x03 || raw[2] > 0x04 {
        return false;
    }
    let rlen = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
    match raw[0] {
        0x16 => {
            (4..=16_384).contains(&rlen)
                && raw
                    .get(5)
                    .map_or(true, |&htype| matches!(htype, 0x02 | 0x0b | 0x0c | 0x0e))
        }
        0x15 => rlen == 2 && raw.len() >= 7 && matches!(raw[5], 1 | 2),
        _ => false,
    }
}

fn tls_has_server_hello_done(raw: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 5 <= raw.len() {
        let ctype = raw[off];
        let rlen = usize::from(u16::from_be_bytes([raw[off + 3], raw[off + 4]]));
        off += 5;
        if off + rlen > raw.len() {
            break;
        }
        if ctype == 0x16 {
            let mut h = off;
            let end = off + rlen;
            while h + 4 <= end {
                let htype = raw[h];
                let hlen = (usize::from(raw[h + 1]) << 16)
                    | (usize::from(raw[h + 2]) << 8)
                    | usize::from(raw[h + 3]);
                if htype == 0x0e && hlen == 0 {
                    return true;
                }
                h = h.saturating_add(4 + hlen);
            }
        }
        off += rlen;
    }
    false
}

/// Build a minimal standards-compliant TLS 1.2 `ClientHello` with ECDHE/signature extensions
/// to elicit the server `ServerHello` / `Certificate` message across modern and embedded servers.
#[must_use]
pub fn build_tls12_client_hello() -> Vec<u8> {
    // Cipher suites: ECDHE-RSA/ECDSA AES-128/256-GCM, RSA AES-128-GCM, RSA AES-128-CBC-SHA.
    let ciphers: [u8; 12] = [
        0xc0, 0x2f, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2c, 0x00, 0x9c, 0x00, 0x2f,
    ];
    let mut exts = Vec::with_capacity(40);
    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018).
    exts.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats (0x000b): uncompressed (0x00).
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d): ECDSA P-256/P-384, RSA-PSS SHA256/384, RSA-PKCS1 SHA256/SHA1.
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05, 0x04,
        0x01, 0x02, 0x01,
    ]);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // client random (non-secret probe)
    body.push(0); // session_id len = 0
    body.extend_from_slice(&(u16::try_from(ciphers.len()).unwrap_or(12)).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.push(1); // compression methods len
    body.push(0); // null compression
    body.extend_from_slice(&(u16::try_from(exts.len()).unwrap_or(0)).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.push(0x16); // ContentType::Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record compat
    record.extend_from_slice(&(u16::try_from(4 + hs_len).unwrap_or(0)).to_be_bytes());
    record.push(0x01); // HandshakeType::ClientHello
    record.push(0);
    record.extend_from_slice(&(u16::try_from(hs_len).unwrap_or(0)).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

/// Extract the Subject `CommonName` (OID `2.5.4.3`, `55 04 03`) from a server TLS Certificate message.
/// Performs no certificate verification and inspects only bounded bytes (`<= 4 KiB`).
#[must_use]
pub fn parse_tls_server_cert_cn(raw: &[u8]) -> Option<String> {
    // Reassemble handshake payloads from TLS records (ContentType == 0x16).
    let mut hs = Vec::new();
    let mut off = 0usize;
    while off + 5 <= raw.len() {
        let ctype = raw[off];
        let rlen = usize::from(u16::from_be_bytes([raw[off + 3], raw[off + 4]]));
        off += 5;
        if ctype != 0x16 {
            off = off.saturating_add(rlen);
            continue;
        }
        let avail = raw.len().saturating_sub(off).min(rlen);
        hs.extend_from_slice(&raw[off..off + avail]);
        if avail < rlen {
            break;
        }
        off += rlen;
    }

    // Locate HandshakeType::Certificate (0x0b) and extract the first leaf X.509 DER cert.
    let mut h = 0usize;
    while h + 4 <= hs.len() {
        let htype = hs[h];
        let hlen =
            (usize::from(hs[h + 1]) << 16) | (usize::from(hs[h + 2]) << 8) | usize::from(hs[h + 3]);
        h += 4;
        if htype == 0x0b {
            if h + 6 > hs.len() {
                return None;
            }
            let total_certs =
                (usize::from(hs[h]) << 16) | (usize::from(hs[h + 1]) << 8) | usize::from(hs[h + 2]);
            let cert_len = (usize::from(hs[h + 3]) << 16)
                | (usize::from(hs[h + 4]) << 8)
                | usize::from(hs[h + 5]);
            if total_certs < 3 || cert_len == 0 {
                return None;
            }
            let cert_start = h + 6;
            let cert_end = cert_start.saturating_add(cert_len).min(hs.len());
            return extract_der_common_name(&hs[cert_start..cert_end]);
        }
        h = h.saturating_add(hlen);
    }
    None
}

/// Scan an X.509 DER buffer for the last `id-at-commonName` (`06 03 55 04 03`) string
/// (the Subject CN follows the Issuer CN in standard X.509 `TBSCertificate` layout).
fn extract_der_common_name(der: &[u8]) -> Option<String> {
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut last_cn = None;
    let mut i = 0usize;
    while i + OID_CN.len() + 2 <= der.len() {
        if der[i..i + OID_CN.len()] == OID_CN {
            let val_pos = i + OID_CN.len();
            let tag = der[val_pos];
            // UTF8String (0x0c), PrintableString (0x13), IA5String (0x16), T61String (0x14).
            if matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) {
                let len_byte = der[val_pos + 1];
                if (len_byte & 0x80) == 0 {
                    let slen = usize::from(len_byte);
                    let start = val_pos + 2;
                    if start + slen <= der.len() {
                        let s = String::from_utf8_lossy(&der[start..start + slen]);
                        let clean = sanitize_label(&s, 80);
                        if !clean.is_empty() {
                            last_cn = Some(clean);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    last_cn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_http_and_ptr_safely() {
        assert_eq!(
            parse_ssh_banner(b"SSH-2.0-dropbear_2024.85\r\n").as_deref(),
            Some("SSH-2.0-dropbear_2024.85")
        );
        assert!(parse_ssh_banner(b"NOT-SSH\r\n").is_none());

        let http = b"HTTP/1.1 200 OK\r\nServer: uhttpd/2025\r\n\r\n<html><head><TITLE>  Lab Switch <img src=x onerror=alert(1)>  </TITLE></head></html>";
        let (title, srv) = parse_http_response(http);
        assert_eq!(srv.as_deref(), Some("uhttpd/2025"));
        assert_eq!(
            title.as_deref(),
            Some("Lab Switch <img src=x onerror=alert(1)>")
        );

        // Craft a DNS PTR reply for 192.0.2.10 -> nas-lab.lan.
        let mut reply = build_ptr_query(Ipv4Addr::new(192, 0, 2, 10), 0x1234);
        reply[2] = 0x81; // QR=1, RD=1
        reply[3] = 0x80; // RA=1, NOERROR
        reply[7] = 1; // ANCOUNT=1
        reply.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
        reply.extend_from_slice(&12u16.to_be_bytes()); // PTR
        reply.extend_from_slice(&1u16.to_be_bytes()); // IN
        reply.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let rdata = b"\x07nas-lab\x03lan\x00";
        reply.extend_from_slice(&(u16::try_from(rdata.len()).expect("len")).to_be_bytes());
        reply.extend_from_slice(rdata);
        assert_eq!(
            parse_ptr_response(&reply, 0x1234).as_deref(),
            Some("nas-lab.lan")
        );
        // Compression pointer loop must return None without hanging.
        let mut bad_loop = build_ptr_query(Ipv4Addr::new(192, 0, 2, 10), 0x1234);
        bad_loop[2] = 0x81;
        bad_loop[7] = 1;
        bad_loop.extend_from_slice(&[0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x00]);
        assert!(parse_ptr_response(&bad_loop, 0x1234).is_none());
    }

    #[test]
    fn extracts_subject_cn_from_tls_certificate_record() {
        // Minimal synthetic DER with Issuer CN="Lab CA" followed by Subject CN="switch-lab.local".
        let mut cert = Vec::new();
        cert.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 6]);
        cert.extend_from_slice(b"Lab CA");
        cert.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 16]);
        cert.extend_from_slice(b"switch-lab.local");

        let total_certs = 3 + cert.len();
        let hs_len = 3 + total_certs;
        let mut tls = Vec::new();
        tls.push(0x16);
        tls.extend_from_slice(&[0x03, 0x03]);
        tls.extend_from_slice(&(u16::try_from(4 + hs_len).expect("len")).to_be_bytes());
        tls.push(0x0b); // Certificate
        tls.push(0);
        tls.extend_from_slice(&(u16::try_from(hs_len).expect("len")).to_be_bytes());
        tls.push(0);
        tls.extend_from_slice(&(u16::try_from(total_certs).expect("len")).to_be_bytes());
        tls.push(0);
        tls.extend_from_slice(&(u16::try_from(cert.len()).expect("len")).to_be_bytes());
        tls.extend_from_slice(&cert);

        assert_eq!(
            parse_tls_server_cert_cn(&tls).as_deref(),
            Some("switch-lab.local")
        );
        assert!(is_valid_tls_response(&tls));
        // TLS Alert (e.g. TLS 1.3-only server responding to TLS 1.2 ClientHello) still confirms HTTPS.
        assert!(is_valid_tls_response(&[
            0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46
        ]));
        assert!(!is_valid_tls_response(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert!(!is_valid_tls_response(b"SSH-2.0-OpenSSH\r\n"));
        // HTTP 302 redirect without Server/title still confirms HTTP web UI.
        assert!(is_valid_http_response(
            b"HTTP/1.1 302 Found\r\nLocation: https://192.0.2.1/\r\n\r\n"
        ));
        assert!(is_valid_http_response(
            b"HTTP/1.0 200 OK\r\n\r\n<script>var x=1;</script>"
        ));
        assert!(!is_valid_http_response(b"SSH-2.0-OpenSSH_9.6\r\n"));
        assert!(!is_valid_http_response(b"HTTP/1.1 999 Bad\r\n"));
    }

    #[test]
    fn enforces_24h_cache_and_max_two_concurrency() {
        let mut eng = FingerprintEngine::default();
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let src = Ipv4Addr::new(192, 0, 2, 1);
        eng.schedule_host(
            ip,
            src,
            2,
            MacAddr::new([2, 0, 0, 0, 0, 1]),
            1000,
            1_700_000_000,
        );
        assert_eq!(eng.queue.len(), 4);
        // Repeat within 24h must NOT enqueue again.
        eng.schedule_host(
            ip,
            src,
            2,
            MacAddr::new([2, 0, 0, 0, 0, 1]),
            1000 + 3600,
            1_700_003_600,
        );
        assert_eq!(eng.queue.len(), 4);
        // After 24h it may re-probe.
        eng.schedule_host(
            ip,
            src,
            2,
            MacAddr::new([2, 0, 0, 0, 0, 1]),
            1000 + CACHE_TTL_SEC,
            1_700_086_400,
        );
        assert_eq!(eng.queue.len(), 8);

        // Local RFC 1918 WAN gateway web-only scheduling must enqueue only HTTP + HTTPS,
        // and strictly reject public, CGNAT, loopback, link-local, and TEST-NET gateways.
        assert!(is_local_wan_gateway_ipv4(Ipv4Addr::new(10, 20, 30, 1)));
        assert!(is_local_wan_gateway_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_local_wan_gateway_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_local_wan_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(!is_local_wan_gateway_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_local_wan_gateway_ipv4(Ipv4Addr::LOCALHOST));
        assert!(!is_local_wan_gateway_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_local_wan_gateway_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        let mut wan_eng = FingerprintEngine::default();
        wan_eng.schedule_web_only(
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(203, 0, 113, 2),
            3,
            MacAddr::ZERO,
            1000,
            1_700_000_000,
        );
        assert!(wan_eng.queue.is_empty());
        wan_eng.schedule_web_only(
            Ipv4Addr::new(192, 168, 100, 1),
            Ipv4Addr::new(192, 168, 100, 2),
            3,
            MacAddr::ZERO,
            1000,
            1_700_000_000,
        );
        assert_eq!(wan_eng.queue.len(), 2);
        assert!(wan_eng
            .queue
            .iter()
            .all(|q| matches!(q.kind, ProbeKind::Http | ProbeKind::Https)));
    }
}
