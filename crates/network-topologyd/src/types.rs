// SPDX-License-Identifier: GPL-2.0-only
//! Core value types, canonical MAC/CIDR helpers, clocks, and deterministic PRNG.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Canonical 6-byte Ethernet MAC address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const ZERO: Self = Self([0; 6]);
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Construct from raw bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// Raw 6 bytes.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// True if IEEE 802 locally administered bit (bit 1 of octet 0) is set.
    #[must_use]
    pub const fn is_locally_administered(self) -> bool {
        (self.0[0] & 0x02) != 0
    }

    /// True if multicast / broadcast bit (bit 0 of octet 0) is set.
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    /// True if this MAC can identify a unicast host (not zero, not multicast/broadcast).
    #[must_use]
    pub const fn is_usable_unicast(self) -> bool {
        let nonzero = (self.0[0] | self.0[1] | self.0[2] | self.0[3] | self.0[4] | self.0[5]) != 0;
        !self.is_multicast() && nonzero
    }

    /// Parse colon-separated or dash-separated 6-octet hex MAC address.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let s = input.trim();
        let bytes = s.as_bytes();
        if bytes.len() != 17 {
            return None;
        }
        let sep = bytes[2];
        if sep != b':' && sep != b'-' {
            return None;
        }
        let mut out = [0u8; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            let off = i * 3;
            if i > 0 && bytes[off - 1] != sep {
                return None;
            }
            let hi = hex_nibble(bytes[off])?;
            let lo = hex_nibble(bytes[off + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Self(out))
    }

    /// Format as 12 lowercase hex characters without separators (for UCI section names).
    #[must_use]
    pub fn to_compact_hex(self) -> String {
        let mut s = String::with_capacity(12);
        for b in self.0 {
            s.push(HEX_LOWER[(b >> 4) as usize] as char);
            s.push(HEX_LOWER[(b & 0x0f) as usize] as char);
        }
        s
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for MacAddr {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or("invalid MAC address")
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).ok_or_else(|| serde::de::Error::custom("invalid MAC address"))
    }
}

/// IPv4 network prefix (`network/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Create a canonical masked IPv4 CIDR from any address and prefix length (`0..=32`).
    #[must_use]
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = ipv4_mask(prefix_len);
        let net = u32::from_be_bytes(addr.octets()) & mask;
        Some(Self {
            network: Ipv4Addr::from_bits(net),
            prefix_len,
        })
    }

    #[must_use]
    pub const fn network(self) -> Ipv4Addr {
        self.network
    }

    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    #[must_use]
    pub const fn contains(self, addr: Ipv4Addr) -> bool {
        let mask = ipv4_mask(self.prefix_len);
        (addr.to_bits() & mask) == self.network.to_bits()
    }

    /// Parse `a.b.c.d/len`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (ip_str, len_str) = s.trim().split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let len: u8 = len_str.parse().ok()?;
        Self::new(ip, len)
    }

    /// Enumerate unicast host addresses for prefixes `22..=30` (excluding network and broadcast).
    /// Returns `None` if the prefix is larger than `/22` or smaller than `/30` (no scannable hosts).
    #[must_use]
    pub fn scannable_hosts(self) -> Option<Vec<Ipv4Addr>> {
        if self.prefix_len < 22 || self.prefix_len > 30 {
            return None;
        }
        let host_bits = 32 - u32::from(self.prefix_len);
        let total = 1u32 << host_bits;
        let count = usize::try_from(total.saturating_sub(2)).ok()?;
        let base = self.network.to_bits();
        let mut out = Vec::with_capacity(count);
        for offset in 1..(total - 1) {
            out.push(Ipv4Addr::from_bits(base | offset));
        }
        Some(out)
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// IPv6 network prefix (`network/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Cidr {
    #[must_use]
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        let mask = ipv6_mask(prefix_len);
        let net = addr.to_bits() & mask;
        Some(Self {
            network: Ipv6Addr::from_bits(net),
            prefix_len,
        })
    }

    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    #[must_use]
    pub const fn contains(self, addr: Ipv6Addr) -> bool {
        let mask = ipv6_mask(self.prefix_len);
        (addr.to_bits() & mask) == self.network.to_bits()
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (ip_str, len_str) = s.trim().split_once('/')?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let len: u8 = len_str.parse().ok()?;
        Self::new(ip, len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Parsed CIDR of either address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(v4) = Ipv4Cidr::parse(s) {
            return Some(Self::V4(v4));
        }
        Ipv6Cidr::parse(s).map(Self::V6)
    }

    #[must_use]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(a)) => c.contains(a),
            (Self::V6(c), IpAddr::V6(a)) => c.contains(a),
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(v4) => v4.fmt(f),
            Self::V6(v6) => v6.fmt(f),
        }
    }
}

/// Sanitize untrusted hostname or label: strip control chars, trim, cap byte length.
#[must_use]
pub fn sanitize_label(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len().min(max_chars));
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }
    out.trim().to_owned()
}

/// Current UNIX epoch timestamp in whole seconds (`CLOCK_REALTIME`).
#[must_use]
pub fn unix_epoch_secs() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack-allocated `libc::timespec` pointer for `clock_gettime`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &raw mut ts) };
    if rc == 0 && ts.tv_sec > 0 {
        u64::try_from(ts.tv_sec).unwrap_or(0)
    } else {
        0
    }
}

/// Monotonic clock in milliseconds (`CLOCK_MONOTONIC`).
#[must_use]
pub fn monotonic_millis() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack-allocated `libc::timespec` pointer for `clock_gettime`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
        let millis = u64::try_from(ts.tv_nsec / 1_000_000).unwrap_or(0);
        secs.saturating_mul(1000).saturating_add(millis)
    } else {
        0
    }
}

/// Monotonic clock in whole seconds.
#[must_use]
pub fn monotonic_secs() -> u64 {
    monotonic_millis() / 1000
}

/// Lightweight deterministic `SplitMix64` PRNG used for shuffling ARP targets and jitter.
/// Not cryptographic; intended only to avoid sequential subnet sweeps.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Construct with an explicit seed (used in tests for determinism).
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Seed from Linux `getrandom(2)`, falling back to monotonic time + PID.
    #[must_use]
    pub fn from_os_entropy() -> Self {
        let mut buf = [0u8; 8];
        // SAFETY: `buf` is a valid 8-byte writable buffer; `GRND_NONBLOCK` never blocks.
        let rc = unsafe {
            libc::getrandom(
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::GRND_NONBLOCK,
            )
        };
        if rc == 8 {
            return Self::new(u64::from_ne_bytes(buf));
        }
        // Fallback if entropy pool unavailable during very early boot.
        let fallback = monotonic_millis() ^ (u64::from(std::process::id()) << 32);
        Self::new(fallback.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    /// Generate next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Fisher-Yates shuffle in place.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        for i in (1..slice.len()).rev() {
            let bound = u64::try_from(i + 1).unwrap_or(1);
            let j = usize::try_from(self.next_u64() % bound).unwrap_or(0);
            slice.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsing_and_flags() {
        let m = MacAddr::parse("02:AB:cd:00:00:10").expect("valid mac");
        assert_eq!(m.to_string(), "02:ab:cd:00:00:10");
        assert_eq!(m.to_compact_hex(), "02abcd000010");
        assert!(m.is_locally_administered());
        assert!(!m.is_multicast());
        assert!(m.is_usable_unicast());

        let global = MacAddr::parse("00-11-22-33-44-55").expect("dash mac");
        assert!(!global.is_locally_administered());
        assert!(global.is_usable_unicast());

        assert!(!MacAddr::ZERO.is_usable_unicast());
        assert!(!MacAddr::BROADCAST.is_usable_unicast());
        assert!(MacAddr::parse("01:00:5e:00:00:01")
            .expect("mcast")
            .is_multicast());
        assert!(MacAddr::parse("02:00:00:00:00").is_none());
        assert!(MacAddr::parse("02:00:00:00:00:gg").is_none());
        assert!(MacAddr::parse("02:00-00:00:00:01").is_none());
    }

    #[test]
    fn ipv4_cidr_scannable_bounds() {
        let c24 = Ipv4Cidr::parse("192.0.2.42/24").expect("valid /24");
        assert_eq!(c24.to_string(), "192.0.2.0/24");
        assert!(c24.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!c24.contains(Ipv4Addr::new(198, 51, 100, 1)));
        let hosts = c24.scannable_hosts().expect("/24 is scannable");
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 0, 2, 254));

        let c22 = Ipv4Cidr::parse("198.51.100.1/22").expect("valid /22");
        assert_eq!(c22.scannable_hosts().expect("/22 ok").len(), 1022);

        let c21 = Ipv4Cidr::parse("198.51.100.1/21").expect("valid /21");
        assert!(c21.scannable_hosts().is_none(), "/21 must be passive only");

        let c31 = Ipv4Cidr::parse("192.0.2.0/31").expect("valid /31");
        assert!(c31.scannable_hosts().is_none());
    }

    #[test]
    fn shuffle_is_deterministic_with_fixed_seed() {
        let mut a = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let mut b = a.clone();
        SplitMix64::new(42).shuffle(&mut a);
        SplitMix64::new(42).shuffle(&mut b);
        assert_eq!(a, b);
        assert_ne!(a, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn sanitize_strips_control_chars_and_truncates() {
        assert_eq!(sanitize_label("  host\x00\n\rname  ", 40), "hostname");
        assert_eq!(sanitize_label("abcdef", 4), "abcd");
    }
}
