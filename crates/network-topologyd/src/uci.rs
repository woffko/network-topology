// SPDX-License-Identifier: GPL-2.0-only
//! Read-only `OpenWrt` UCI parser (strictly allowlisted keys; never reads secrets)
//! and atomic writer for `/etc/config/network-topology`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::types::{sanitize_label, IpCidr, Ipv4Cidr, MacAddr};

/// Hard read cap for any UCI config file (1 MiB).
const MAX_UCI_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum alias length in Unicode scalar values.
pub const MAX_ALIAS_CHARS: usize = 40;

/// Maximum number of manual topology links per device (`list link_to`).
pub const MAX_DEVICE_LINKS: usize = 256;

/// Maximum configurable switch port count (`option switch_ports`).
pub const MAX_SWITCH_PORTS: u16 = 256;

/// Maximum number of manual physical host / device groups (`config group`).
pub const MAX_DEVICE_GROUPS: usize = 64;

/// Maximum number of member MAC addresses per device group.
pub const MAX_GROUP_MEMBERS: usize = 128;

/// Maximum length of a group UCI section identifier (`[a-z][a-z0-9_]*`).
pub const MAX_GROUP_ID_CHARS: usize = 40;

/// Maximum length (in Unicode scalar values) of a `router:` or `ap:` link target suffix.
const MAX_LINK_TARGET_CHARS: usize = 96;

/// Fixed allowlist of device kinds accepted by `set_alias` and UCI `config device`.
pub const ALLOWED_DEVICE_KINDS: [&str; 19] = [
    "unknown",
    "router",
    "switch",
    "ap",
    "server",
    "nas",
    "vm",
    "pc",
    "laptop",
    "phone",
    "tablet",
    "printer",
    "iot",
    "tv",
    "camera",
    "ups",
    "kvm",
    "phone_voip",
    "other",
];

/// Validate a device kind string (empty string clears kind).
#[must_use]
pub fn is_valid_device_kind(kind: &str) -> bool {
    kind.is_empty() || ALLOWED_DEVICE_KINDS.contains(&kind)
}

/// Validate a user alias string (`<= 40` Unicode scalar values, no control chars).
#[must_use]
pub fn validate_alias(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_ALIAS_CHARS {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validate a UCI-safe physical host group ID (`1..=40` chars, `[a-z][a-z0-9_]*`).
#[must_use]
pub fn validate_group_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_GROUP_ID_CHARS {
        return None;
    }
    let mut bytes = trimmed.bytes();
    if !bytes.next()?.is_ascii_lowercase() {
        return None;
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Generate a deterministic, unique UCI-safe group ID (`g_<slug>`) from a display name.
#[must_use]
pub fn generate_group_id(name: &str, existing: &BTreeMap<String, DeviceGroup>) -> String {
    let mut slug = String::from("g_");
    let mut last_us = true;
    for ch in name.chars() {
        if slug.len() >= 28 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_us = false;
        } else if !last_us {
            slug.push('_');
            last_us = true;
        }
    }
    while slug.ends_with('_') && slug.len() > 2 {
        slug.pop();
    }
    if slug.len() <= 2 {
        slug.push_str("host");
    }
    if !existing.contains_key(&slug) {
        return slug;
    }
    for idx in 2..=9999u32 {
        let cand = format!("{slug}_{idx}");
        if cand.len() <= MAX_GROUP_ID_CHARS && !existing.contains_key(&cand) {
            return cand;
        }
    }
    format!("g_{}", existing.len().saturating_add(1))
}

/// Return the target part of a link entry before any optional `@p<N>` port suffix.
#[must_use]
pub fn link_target_base(link: &str) -> &str {
    if let Some((base, suffix)) = link.rsplit_once("@p") {
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            return base;
        }
    }
    link
}

/// Validate and canonicalize one manual switch link target (`router:<name>`,
/// `ap:<id>`, `group:<id>`, or `dev:<mac>`) with optional `@p<1..=256>` port suffix.
/// Rejects control characters, empty/oversized IDs, out-of-range ports, and non-unicast MACs.
#[must_use]
pub fn validate_link_target(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    let (base, port) = if let Some((head, tail)) = trimmed.rsplit_once("@p") {
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let p = tail.parse::<u16>().ok()?;
            if p == 0 || p > MAX_SWITCH_PORTS {
                return None;
            }
            (head.trim(), Some(p))
        } else {
            (trimmed, None)
        }
    } else {
        (trimmed, None)
    };

    let canon_base = if let Some(rest) = base.strip_prefix("dev:") {
        let mac = MacAddr::parse(rest.trim()).filter(|m| m.is_usable_unicast())?;
        format!("dev:{mac}")
    } else if let Some(rest) = base.strip_prefix("router:") {
        let name = rest.trim();
        if name.is_empty() || name.chars().count() > MAX_LINK_TARGET_CHARS {
            return None;
        }
        format!("router:{name}")
    } else if let Some(rest) = base.strip_prefix("ap:") {
        let id = rest.trim();
        if id.is_empty() || id.chars().count() > MAX_LINK_TARGET_CHARS {
            return None;
        }
        format!("ap:{id}")
    } else {
        let rest = base.strip_prefix("group:")?;
        let gid = validate_group_id(rest)?;
        format!("group:{gid}")
    };

    match port {
        Some(p) => Some(format!("{canon_base}@p{p}")),
        None => Some(canon_base),
    }
}

/// One parsed UCI section (`config <stype> ['<name>']`).
#[derive(Debug, Clone, Default)]
pub struct UciSection {
    pub stype: String,
    pub name: Option<String>,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    /// Collect values from both `option <key>` (whitespace-split if `split_ws`) and `list <key>`.
    #[must_use]
    pub fn multi_values(&self, key: &str, split_ws: bool) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(opt) = self.options.get(key) {
            if split_ws {
                for tok in opt.split_ascii_whitespace() {
                    if !tok.is_empty() {
                        out.push(tok.to_owned());
                    }
                }
            } else if !opt.is_empty() {
                out.push(opt.clone());
            }
        }
        if let Some(lst) = self.lists.get(key) {
            for item in lst {
                if split_ws {
                    for tok in item.split_ascii_whitespace() {
                        if !tok.is_empty() {
                            out.push(tok.to_owned());
                        }
                    }
                } else if !item.is_empty() {
                    out.push(item.clone());
                }
            }
        }
        out
    }
}

/// Read a file up to `MAX_UCI_FILE_BYTES`.
pub fn read_bounded_file(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let mut text = String::new();
    file.take(MAX_UCI_FILE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_UCI_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized configuration",
        ));
    }
    Ok(text)
}

/// Parse UCI text retaining ONLY sections of `allowed_types` and keys in `allowed_keys`.
/// Any unallowlisted option (such as passwords, secrets, or private keys) is never stored.
#[must_use]
pub fn parse_uci_allowlisted(
    text: &str,
    allowed_types: &[&str],
    allowed_keys: &[&str],
) -> Vec<UciSection> {
    let mut sections = Vec::new();
    let mut current: Option<UciSection> = None;

    for raw_line in text.lines() {
        let tokens = tokenize_uci_line(raw_line);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "config" if tokens.len() >= 2 => {
                if let Some(sec) = current.take() {
                    sections.push(sec);
                }
                if allowed_types.contains(&tokens[1].as_str()) {
                    current = Some(UciSection {
                        stype: tokens[1].clone(),
                        name: tokens.get(2).cloned(),
                        options: BTreeMap::new(),
                        lists: BTreeMap::new(),
                    });
                }
            }
            "option" if tokens.len() >= 3 => {
                if let Some(ref mut sec) = current {
                    if allowed_keys.contains(&tokens[1].as_str()) {
                        sec.options.insert(tokens[1].clone(), tokens[2].clone());
                    }
                }
            }
            "list" if tokens.len() >= 3 => {
                if let Some(ref mut sec) = current {
                    if allowed_keys.contains(&tokens[1].as_str()) {
                        sec.lists
                            .entry(tokens[1].clone())
                            .or_default()
                            .push(tokens[2].clone());
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(sec) = current {
        sections.push(sec);
    }
    sections
}

/// Tokenize one UCI configuration line respecting single/double quotes and `#` comments.
fn tokenize_uci_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            break;
        }
        let mut tok = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() || c == '#' {
                break;
            }
            if c == '\'' {
                chars.next();
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        break;
                    }
                    tok.push(sc);
                }
            } else if c == '"' {
                chars.next();
                while let Some(dc) = chars.next() {
                    if dc == '"' {
                        break;
                    }
                    if dc == '\\' {
                        if let Some(esc) = chars.next() {
                            tok.push(esc);
                        }
                    } else {
                        tok.push(dc);
                    }
                }
            } else if c == '\\' {
                chars.next();
                if let Some(ch) = chars.next() {
                    tok.push(ch);
                }
            } else {
                chars.next();
                tok.push(c);
            }
        }
        tokens.push(tok);
    }
    tokens
}

/// Parsed `/etc/config/network-topology` global settings + per-device overrides.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub interval_sec: u64,
    pub rate_per_iface: u32,
    pub total_rate: u32,
    pub exclude: Vec<String>,
    pub ipv6_probe: bool,
    pub fingerprint: bool,
    /// `0.0` means automatic `2.0 * cpu_count()`.
    pub load_limit: f64,
    pub source_hostapd: bool,
    pub source_apcontroller: bool,
    pub source_mwan3: bool,
    pub source_wireguard: bool,
    pub source_lldp: bool,
    pub source_oui: bool,
    /// Enable automatic `MASTER -> BACKUP` inventory export/import when `ha-cluster` is active.
    pub ha_state_sync: bool,
    /// Minimum interval (seconds, clamped `300..=86400`) between `MASTER` exports to flash.
    pub ha_state_sync_interval: u64,
    pub devices: BTreeMap<MacAddr, DeviceOverride>,
    pub groups: BTreeMap<String, DeviceGroup>,
}

/// User-defined physical host / device group persisted in `/etc/config/network-topology`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGroup {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_mac: Option<MacAddr>,
    pub members: Vec<MacAddr>,
}

/// User-defined metadata persisted per MAC in `/etc/config/network-topology`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceOverride {
    pub name: String,
    pub kind: String,
    pub known: bool,
    pub links: Vec<String>,
    pub switch_ports: u16,
    pub switch_only_linked: bool,
}

impl DeviceOverride {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_empty()
            && self.kind.is_empty()
            && !self.known
            && self.links.is_empty()
            && self.switch_ports == 0
            && !self.switch_only_linked
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_sec: 1800,
            rate_per_iface: 10,
            total_rate: 20,
            exclude: Vec::new(),
            ipv6_probe: true,
            fingerprint: false,
            load_limit: 0.0,
            source_hostapd: true,
            source_apcontroller: true,
            source_mwan3: true,
            source_wireguard: true,
            source_lldp: true,
            source_oui: true,
            ha_state_sync: true,
            ha_state_sync_interval: 1800,
            devices: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }
}

impl DaemonConfig {
    /// Effective 1-minute load average limit (`load_limit` if > 0, else `2.0 * nproc`).
    #[must_use]
    pub fn effective_load_limit(&self, nproc: usize) -> f64 {
        if self.load_limit > 0.0 && self.load_limit.is_finite() {
            self.load_limit
        } else {
            #[allow(clippy::cast_precision_loss)]
            let cpus = (nproc.max(1)) as f64;
            cpus * 2.0
        }
    }

    /// Check whether an interface, zone, Linux device, or CIDR matches `exclude`.
    #[must_use]
    pub fn is_excluded(
        &self,
        interface: &str,
        device: &str,
        zone: Option<&str>,
        cidr: Option<IpCidr>,
    ) -> bool {
        for pat in &self.exclude {
            if pat == interface || pat == device || zone == Some(pat.as_str()) {
                return true;
            }
            if let (Some(exc_cidr), Some(seg_cidr)) = (IpCidr::parse(pat), cidr) {
                if exc_cidr == seg_cidr {
                    return true;
                }
            }
        }
        false
    }

    #[must_use]
    pub fn excludes_address(&self, ip: IpAddr) -> bool {
        self.exclude
            .iter()
            .any(|entry| IpCidr::parse(entry).is_some_and(|cidr| cidr.contains(ip)))
    }

    /// Parse `/etc/config/network-topology` text with safe defaults and hard clamping.
    #[must_use]
    pub fn parse_uci(text: &str) -> Self {
        let mut cfg = Self::default();
        let sections = parse_uci_allowlisted(
            text,
            &["global", "device", "group"],
            &[
                "enabled",
                "interval",
                "rate",
                "total_rate",
                "exclude",
                "ipv6_probe",
                "fingerprint",
                "load_limit",
                "source_hostapd",
                "source_apcontroller",
                "source_mwan3",
                "source_wireguard",
                "source_lldp",
                "source_oui",
                "ha_state_sync",
                "ha_state_sync_interval",
                "mac",
                "name",
                "kind",
                "known",
                "link_to",
                "switch_ports",
                "switch_only_linked",
                "switch_sealed",
                "primary_mac",
                "member_mac",
            ],
        );
        let mut assigned_macs = BTreeSet::new();
        for sec in sections {
            if sec.stype == "global" {
                cfg.apply_global_section(&sec);
            } else if sec.stype == "device" {
                cfg.apply_device_section(&sec);
            } else if sec.stype == "group" {
                cfg.apply_group_section(&sec, &mut assigned_macs);
            }
        }
        // Ensure `total_rate >= rate_per_iface` up to hard 50 pps cap.
        if cfg.total_rate < cfg.rate_per_iface {
            cfg.total_rate = cfg.rate_per_iface.min(50);
        }
        cfg
    }

    fn apply_global_section(&mut self, sec: &UciSection) {
        if let Some(v) = sec.options.get("enabled") {
            self.enabled = parse_uci_bool(v, true);
        }
        if let Some(v) = sec
            .options
            .get("interval")
            .and_then(|s| s.parse::<u64>().ok())
        {
            self.interval_sec = v.clamp(600, 86_400);
        }
        if let Some(v) = sec.options.get("rate").and_then(|s| s.parse::<u32>().ok()) {
            self.rate_per_iface = v.clamp(1, 50);
        }
        if let Some(v) = sec
            .options
            .get("total_rate")
            .and_then(|s| s.parse::<u32>().ok())
        {
            self.total_rate = v.clamp(1, 50);
        }
        self.exclude = sec.multi_values("exclude", true);
        if let Some(v) = sec.options.get("ipv6_probe") {
            self.ipv6_probe = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("fingerprint") {
            self.fingerprint = parse_uci_bool(v, false);
        }
        if let Some(v) = sec
            .options
            .get("load_limit")
            .and_then(|s| s.parse::<f64>().ok())
        {
            if v.is_finite() && v >= 0.0 {
                self.load_limit = v;
            }
        }
        if let Some(v) = sec.options.get("source_hostapd") {
            self.source_hostapd = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("source_apcontroller") {
            self.source_apcontroller = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("source_mwan3") {
            self.source_mwan3 = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("source_wireguard") {
            self.source_wireguard = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("source_lldp") {
            self.source_lldp = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("source_oui") {
            self.source_oui = parse_uci_bool(v, true);
        }
        if let Some(v) = sec.options.get("ha_state_sync") {
            self.ha_state_sync = parse_uci_bool(v, true);
        }
        if let Some(v) = sec
            .options
            .get("ha_state_sync_interval")
            .and_then(|s| s.parse::<u64>().ok())
        {
            self.ha_state_sync_interval = v.clamp(300, 86_400);
        }
    }

    fn apply_device_section(&mut self, sec: &UciSection) {
        let Some(mac) = sec.options.get("mac").and_then(|s| MacAddr::parse(s)) else {
            return;
        };
        if !mac.is_usable_unicast() {
            return;
        }
        let name = sec
            .options
            .get("name")
            .map(|s| sanitize_label(s, MAX_ALIAS_CHARS))
            .unwrap_or_default();
        let kind = sec
            .options
            .get("kind")
            .filter(|s| is_valid_device_kind(s))
            .cloned()
            .unwrap_or_default();
        let known = sec
            .options
            .get("known")
            .is_some_and(|s| parse_uci_bool(s, false));
        let mut link_set = BTreeSet::new();
        let own_target = format!("dev:{mac}");
        for raw in sec.multi_values("link_to", false) {
            if link_set.len() >= MAX_DEVICE_LINKS {
                break;
            }
            if let Some(canon) = validate_link_target(&raw) {
                if link_target_base(&canon) != own_target {
                    link_set.insert(canon);
                }
            }
        }
        let links: Vec<String> = link_set.into_iter().collect();
        let switch_ports = sec
            .options
            .get("switch_ports")
            .and_then(|s| s.parse::<u16>().ok())
            .map_or(0, |v| v.min(MAX_SWITCH_PORTS));
        let switch_only_linked = sec
            .options
            .get("switch_only_linked")
            .or_else(|| sec.options.get("switch_sealed"))
            .is_some_and(|s| parse_uci_bool(s, false));
        self.devices.insert(
            mac,
            DeviceOverride {
                name,
                kind,
                known,
                links,
                switch_ports,
                switch_only_linked,
            },
        );
    }

    fn apply_group_section(&mut self, sec: &UciSection, assigned_macs: &mut BTreeSet<MacAddr>) {
        if self.groups.len() >= MAX_DEVICE_GROUPS {
            return;
        }
        let Some(id) = sec.name.as_deref().and_then(validate_group_id) else {
            return;
        };
        let name = sec
            .options
            .get("name")
            .map(|s| sanitize_label(s, MAX_ALIAS_CHARS))
            .unwrap_or_default();
        if name.is_empty() {
            return;
        }
        let kind = sec
            .options
            .get("kind")
            .filter(|s| is_valid_device_kind(s))
            .cloned()
            .unwrap_or_default();
        let primary_mac = sec
            .options
            .get("primary_mac")
            .and_then(|s| MacAddr::parse(s))
            .filter(|m| m.is_usable_unicast() && !assigned_macs.contains(m));
        let mut member_set = BTreeSet::new();
        if let Some(pm) = primary_mac {
            member_set.insert(pm);
        }
        for raw in sec.multi_values("member_mac", true) {
            if member_set.len() >= MAX_GROUP_MEMBERS {
                break;
            }
            if let Some(mac) = MacAddr::parse(&raw).filter(|m| m.is_usable_unicast()) {
                if !assigned_macs.contains(&mac) {
                    member_set.insert(mac);
                }
            }
        }
        if member_set.is_empty() {
            return;
        }
        for &m in &member_set {
            assigned_macs.insert(m);
        }
        let members: Vec<MacAddr> = member_set.into_iter().collect();
        self.groups.insert(
            id.clone(),
            DeviceGroup {
                id,
                name,
                kind,
                primary_mac: primary_mac.filter(|m| members.contains(m)),
                members,
            },
        );
    }

    /// Render canonical UCI representation of `/etc/config/network-topology`.
    #[must_use]
    pub fn render_uci(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("config global 'main'\n");
        let _ = writeln!(out, "\toption enabled '{}'", u8::from(self.enabled));
        let _ = writeln!(out, "\toption interval '{}'", self.interval_sec);
        let _ = writeln!(out, "\toption rate '{}'", self.rate_per_iface);
        let _ = writeln!(out, "\toption total_rate '{}'", self.total_rate);
        let _ = writeln!(out, "\toption ipv6_probe '{}'", u8::from(self.ipv6_probe));
        let _ = writeln!(out, "\toption fingerprint '{}'", u8::from(self.fingerprint));
        if self.load_limit <= 0.0 {
            out.push_str("\toption load_limit '0'\n");
        } else {
            let _ = writeln!(out, "\toption load_limit '{}'", self.load_limit);
        }
        let _ = writeln!(
            out,
            "\toption source_hostapd '{}'",
            u8::from(self.source_hostapd)
        );
        let _ = writeln!(
            out,
            "\toption source_apcontroller '{}'",
            u8::from(self.source_apcontroller)
        );
        let _ = writeln!(
            out,
            "\toption source_mwan3 '{}'",
            u8::from(self.source_mwan3)
        );
        let _ = writeln!(
            out,
            "\toption source_wireguard '{}'",
            u8::from(self.source_wireguard)
        );
        let _ = writeln!(out, "\toption source_lldp '{}'", u8::from(self.source_lldp));
        let _ = writeln!(out, "\toption source_oui '{}'", u8::from(self.source_oui));
        let _ = writeln!(
            out,
            "\toption ha_state_sync '{}'",
            u8::from(self.ha_state_sync)
        );
        let _ = writeln!(
            out,
            "\toption ha_state_sync_interval '{}'",
            self.ha_state_sync_interval
        );
        for ex in &self.exclude {
            if !ex.is_empty() && !ex.chars().any(char::is_control) {
                let _ = writeln!(out, "\tlist exclude '{}'", escape_uci_single(ex));
            }
        }

        for (mac, dev) in &self.devices {
            if dev.is_empty() {
                continue;
            }
            out.push('\n');
            let _ = writeln!(out, "config device 'd_{}'", mac.to_compact_hex());
            let _ = writeln!(out, "\toption mac '{mac}'");
            if !dev.name.is_empty() {
                let _ = writeln!(out, "\toption name '{}'", escape_uci_single(&dev.name));
            }
            if !dev.kind.is_empty() {
                let _ = writeln!(out, "\toption kind '{}'", escape_uci_single(&dev.kind));
            }
            if dev.known {
                out.push_str("\toption known '1'\n");
            }
            if dev.switch_ports > 0 {
                let _ = writeln!(
                    out,
                    "\toption switch_ports '{}'",
                    dev.switch_ports.min(MAX_SWITCH_PORTS)
                );
            }
            if dev.switch_only_linked {
                out.push_str("\toption switch_only_linked '1'\n");
            }
            for link in &dev.links {
                if let Some(canon) = validate_link_target(link) {
                    let _ = writeln!(out, "\tlist link_to '{}'", escape_uci_single(&canon));
                }
            }
        }

        self.render_groups_uci(&mut out);
        out
    }

    fn render_groups_uci(&self, out: &mut String) {
        for grp in self.groups.values() {
            if grp.name.is_empty() || grp.members.is_empty() {
                continue;
            }
            let Some(gid) = validate_group_id(&grp.id) else {
                continue;
            };
            out.push('\n');
            let _ = writeln!(out, "config group '{gid}'");
            let _ = writeln!(out, "\toption name '{}'", escape_uci_single(&grp.name));
            if !grp.kind.is_empty() {
                let _ = writeln!(out, "\toption kind '{}'", escape_uci_single(&grp.kind));
            }
            if let Some(pm) = grp.primary_mac {
                let _ = writeln!(out, "\toption primary_mac '{pm}'");
            }
            for mac in &grp.members {
                let _ = writeln!(out, "\tlist member_mac '{mac}'");
            }
        }
    }

    /// Persist `/etc/config/network-topology` atomically where parent is writable,
    /// or via atomic backup + locked in-place rewrite when bind-mounted inside `ujail`.
    pub fn write_safe(&self, path: &Path, backup_dir: Option<&Path>) -> io::Result<()> {
        let target = resolve_write_target(path)?;
        let rendered = self.render_uci();
        if rendered.len() as u64 > MAX_UCI_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized configuration",
            ));
        }
        write_file_safe(
            &target,
            backup_dir,
            "config.bak",
            rendered.as_bytes(),
            0o640,
        )
    }

    /// Atomically write `/etc/config/network-topology` via temporary file + `fsync` + `rename`.
    pub fn write_atomic(&self, path: &Path) -> io::Result<()> {
        self.write_safe(path, None)
    }
}

/// Write `bytes` to `target` atomically when `target.parent()` is writable; if the parent
/// directory is read-only or `target` is a single-file bind mount (`EACCES`/`EPERM`/`EROFS`/`EBUSY`),
/// write an atomic crash-recovery backup to `backup_dir/backup_name` first, then acquire `flock`
/// and rewrite `target` in place with `fsync`.
pub fn write_file_safe(
    target: &Path,
    backup_dir: Option<&Path>,
    backup_name: &str,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target path has no parent dir")
    })?;
    match atomic_write_bytes(parent, target, bytes, mode) {
        Ok(()) => {
            if let Some(dir) = backup_dir.filter(|d| d.is_dir()) {
                let _ = atomic_write_bytes(dir, &dir.join(backup_name), bytes, mode);
            }
            Ok(())
        }
        Err(e) if is_bind_or_ro_parent_error(&e) => {
            if let Some(dir) = backup_dir.filter(|d| d.is_dir()) {
                atomic_write_bytes(dir, &dir.join(backup_name), bytes, mode)?;
            }
            write_inplace_locked(target, bytes)
        }
        Err(e) => Err(e),
    }
}

fn is_bind_or_ro_parent_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    ) || matches!(
        err.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS | libc::EBUSY | libc::EXDEV)
    )
}

fn write_inplace_locked(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)?;
    // SAFETY: `file` is a valid open file descriptor for the duration of this call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let res = (|| {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    // SAFETY: `file` is still open and locked by us.
    let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    res
}

/// Resolve symlink destination if `path` is a symlink; otherwise return `path` unchanged.
fn resolve_write_target(path: &Path) -> io::Result<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(path),
        Ok(_) => Ok(path.to_path_buf()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(e) => Err(e),
    }
}

/// Write `bytes` atomically to `target` using a temp file in `parent` with `O_NOFOLLOW`, `fsync`, and `rename`.
pub fn atomic_write_bytes(parent: &Path, target: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let pid = std::process::id();
    let nonce = crate::types::monotonic_millis();
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    let mut opened = None;
    let mut tmp_path = PathBuf::new();
    for attempt in 0..8u32 {
        tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nonce}.{attempt}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
        {
            Ok(f) => {
                opened = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let mut file = opened.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp file",
        )
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn escape_uci_single(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn parse_uci_bool(raw: &str, default: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

/// Firewall zone entry parsed from `/etc/config/firewall`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallZone {
    pub name: String,
    pub networks: Vec<String>,
    pub masq: bool,
    pub is_wan: bool,
}

/// Parse `/etc/config/firewall` zones (`config zone`) read-only.
#[must_use]
pub fn parse_firewall_zones(text: &str) -> Vec<FirewallZone> {
    let sections = parse_uci_allowlisted(text, &["zone"], &["name", "network", "masq"]);
    let mut zones = Vec::new();
    for sec in sections {
        let Some(name) = sec.options.get("name").cloned().or(sec.name.clone()) else {
            continue;
        };
        let masq = sec
            .options
            .get("masq")
            .is_some_and(|v| parse_uci_bool(v, false));
        let networks = sec.multi_values("network", true);
        let name_lower = name.to_ascii_lowercase();
        let is_wan =
            masq || name_lower == "wan" || name_lower == "wan6" || name_lower.starts_with("wan");
        zones.push(FirewallZone {
            name,
            networks,
            masq,
            is_wan,
        });
    }
    zones
}

/// Origin of a static DHCP reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StaticHostSource {
    #[default]
    UciDhcp,
    Kea,
}

impl StaticHostSource {
    #[must_use]
    pub const fn source_tag(self) -> &'static str {
        match self {
            Self::UciDhcp => "uci_static",
            Self::Kea => "kea_static",
        }
    }

    #[must_use]
    pub const fn detail_prefix(self) -> &'static str {
        match self {
            Self::UciDhcp => "Static host",
            Self::Kea => "Kea reservation",
        }
    }
}

/// Static host entry parsed from `/etc/config/dhcp` (`config host`) or
/// projected Kea `DHCPv4` reservations (`/tmp/network-topology-ro/kea-reservations`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticHost {
    pub name: String,
    pub macs: Vec<MacAddr>,
    pub ip: Option<IpAddr>,
    pub dns: bool,
    pub source: StaticHostSource,
}

/// Non-secret per-interface DHCP server pool flags from `/etc/config/dhcp` (`config dhcp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpPoolUci {
    pub interface: String,
    pub ignore: bool,
    pub dhcpv4_disabled: bool,
    pub dhcpv6_disabled: bool,
}

/// Parsed subset of `/etc/config/dhcp` (dnsmasq leasefile path, pool flags, and static hosts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpUci {
    pub leasefile: Option<PathBuf>,
    pub pools: Vec<DhcpPoolUci>,
    pub static_hosts: Vec<StaticHost>,
}

impl DhcpUci {
    /// Return `true` if dnsmasq `DHCPv4` appears enabled on at least one pool
    /// (or if no `config dhcp` pool sections were present at all).
    #[must_use]
    pub fn has_enabled_dhcpv4_pool(&self) -> bool {
        self.pools.is_empty() || self.pools.iter().any(|p| !p.ignore && !p.dhcpv4_disabled)
    }

    /// Return `true` if the named `OpenWrt` interface explicitly disables dnsmasq `DHCPv4`.
    #[must_use]
    pub fn is_interface_dhcpv4_disabled(&self, iface: &str) -> bool {
        self.pools
            .iter()
            .any(|p| p.interface == iface && (p.ignore || p.dhcpv4_disabled))
    }
}

/// Parsed subset of projected Kea `DHCPv4` subnets and static reservations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeaReservationsUci {
    pub enabled: bool,
    pub subnets_v4: Vec<Ipv4Cidr>,
    pub static_hosts: Vec<StaticHost>,
}

impl KeaReservationsUci {
    /// Return `true` if `ip` falls inside any Kea-managed IPv4 subnet.
    #[must_use]
    pub fn owns_ipv4(&self, ip: Ipv4Addr) -> bool {
        self.subnets_v4.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Parse `/etc/config/dhcp` read-only (allowlisted keys only).
#[must_use]
pub fn parse_dhcp_uci(text: &str) -> DhcpUci {
    let sections = parse_uci_allowlisted(
        text,
        &["dnsmasq", "dhcp", "host"],
        &[
            "leasefile",
            "interface",
            "ignore",
            "dhcpv4",
            "dhcpv6",
            "name",
            "mac",
            "ip",
            "dns",
        ],
    );
    let mut out = DhcpUci::default();
    for sec in sections {
        if sec.stype == "dnsmasq" {
            if let Some(lf) = sec.options.get("leasefile") {
                if !lf.is_empty() && !lf.chars().any(char::is_control) {
                    out.leasefile = Some(PathBuf::from(lf));
                }
            }
        } else if sec.stype == "dhcp" {
            let interface = sec
                .options
                .get("interface")
                .cloned()
                .or_else(|| sec.name.clone())
                .map(|s| sanitize_label(&s, 63))
                .unwrap_or_default();
            let ignore = sec
                .options
                .get("ignore")
                .is_some_and(|v| parse_uci_bool(v, false));
            let dhcpv4_disabled = sec
                .options
                .get("dhcpv4")
                .is_some_and(|v| v.eq_ignore_ascii_case("disabled"));
            let dhcpv6_disabled = sec
                .options
                .get("dhcpv6")
                .is_some_and(|v| v.eq_ignore_ascii_case("disabled"));
            if !interface.is_empty() || ignore || dhcpv4_disabled || dhcpv6_disabled {
                out.pools.push(DhcpPoolUci {
                    interface,
                    ignore,
                    dhcpv4_disabled,
                    dhcpv6_disabled,
                });
            }
        } else if sec.stype == "host" {
            let macs: Vec<MacAddr> = sec
                .multi_values("mac", true)
                .into_iter()
                .filter_map(|m| MacAddr::parse(&m))
                .filter(|m| m.is_usable_unicast())
                .collect();
            let ip = sec.options.get("ip").and_then(|s| s.parse::<IpAddr>().ok());
            let name = sec
                .options
                .get("name")
                .map(|s| sanitize_label(s, 63))
                .unwrap_or_default();
            let dns = sec
                .options
                .get("dns")
                .map_or(true, |v| parse_uci_bool(v, true));
            if !macs.is_empty() || ip.is_some() {
                out.static_hosts.push(StaticHost {
                    name,
                    macs,
                    ip,
                    dns,
                    source: StaticHostSource::UciDhcp,
                });
            }
        }
    }
    out
}

/// Parse projected Kea `DHCPv4` reservations (`/tmp/network-topology-ro/kea-reservations`).
#[must_use]
pub fn parse_kea_reservations_uci(text: &str) -> KeaReservationsUci {
    let sections = parse_uci_allowlisted(
        text,
        &["kea", "subnet", "host"],
        &["enabled", "cidr", "name", "mac", "ip"],
    );
    let mut out = KeaReservationsUci::default();
    for sec in sections {
        match sec.stype.as_str() {
            "kea" => {
                if let Some(v) = sec.options.get("enabled") {
                    out.enabled = parse_uci_bool(v, false);
                }
            }
            "subnet" => {
                if let Some(cidr) = sec.options.get("cidr").and_then(|s| Ipv4Cidr::parse(s)) {
                    if !out.subnets_v4.contains(&cidr) {
                        out.subnets_v4.push(cidr);
                    }
                }
            }
            "host" => {
                let macs: Vec<MacAddr> = sec
                    .multi_values("mac", true)
                    .into_iter()
                    .filter_map(|m| MacAddr::parse(&m))
                    .filter(|m| m.is_usable_unicast())
                    .collect();
                let ip = sec.options.get("ip").and_then(|s| s.parse::<IpAddr>().ok());
                let name = sec
                    .options
                    .get("name")
                    .map(|s| sanitize_label(s, 63))
                    .unwrap_or_default();
                if !macs.is_empty() || ip.is_some() {
                    out.static_hosts.push(StaticHost {
                        name,
                        macs,
                        ip,
                        dns: true,
                        source: StaticHostSource::Kea,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Merge UCI `/etc/config/dhcp` static hosts with active Kea `DHCPv4` reservations.
///
/// When Kea `DHCPv4` is enabled, stale dnsmasq IPv4 `config host` entries are
/// suppressed for subnets owned by Kea, for interfaces with `dhcpv4='disabled'`
/// or `ignore='1'`, and globally when dnsmasq has no enabled `DHCPv4` pools.
#[must_use]
pub fn resolve_active_static_hosts(
    dhcp: &DhcpUci,
    kea: &KeaReservationsUci,
    iface_v4_cidrs: &[(String, Ipv4Cidr)],
) -> Vec<StaticHost> {
    if !kea.enabled {
        return dhcp.static_hosts.clone();
    }

    let mut out = kea.static_hosts.clone();
    let dnsmasq_v4_active = dhcp.has_enabled_dhcpv4_pool();

    for sh in &dhcp.static_hosts {
        match sh.ip {
            Some(IpAddr::V6(_)) => out.push(sh.clone()),
            Some(IpAddr::V4(v4)) => {
                if kea.owns_ipv4(v4) || !dnsmasq_v4_active {
                    continue;
                }
                let iface_disabled = iface_v4_cidrs.iter().any(|(iface, cidr)| {
                    cidr.contains(v4) && dhcp.is_interface_dhcpv4_disabled(iface)
                });
                if !iface_disabled {
                    out.push(sh.clone());
                }
            }
            None => {
                if dnsmasq_v4_active {
                    out.push(sh.clone());
                }
            }
        }
    }
    out
}

/// Non-secret topology metadata parsed from `/etc/config/ha-cluster` (if installed).
/// Never reads `shared_secret`, passwords, or keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HaClusterUci {
    pub enabled: bool,
    pub configured_role: Option<String>,
    pub peer_addresses: BTreeSet<IpAddr>,
    pub vips: BTreeSet<IpAddr>,
}

/// Parse `/etc/config/ha-cluster` read-only with strict allowlist (zero secret access).
#[must_use]
pub fn parse_ha_cluster_uci(text: &str) -> HaClusterUci {
    let sections = parse_uci_allowlisted(
        text,
        &["ha-cluster", "global", "vrrp", "vip", "peer"],
        &[
            "enabled",
            "role",
            "peer_address",
            "address",
            "address6",
            "virtual_ip",
        ],
    );
    let mut out = HaClusterUci::default();
    for sec in sections {
        if sec.stype == "ha-cluster" || sec.stype == "global" {
            if let Some(v) = sec.options.get("enabled") {
                out.enabled = parse_uci_bool(v, false);
            }
            if let Some(r) = sec.options.get("role") {
                out.configured_role = Some(r.to_ascii_lowercase());
            }
            for addr in sec.multi_values("peer_address", true) {
                if let Some(ip) = parse_ip_or_cidr_host(&addr) {
                    out.peer_addresses.insert(ip);
                }
            }
        } else if sec.stype == "peer" {
            for addr in sec.multi_values("address", true) {
                if let Some(ip) = parse_ip_or_cidr_host(&addr) {
                    out.peer_addresses.insert(ip);
                }
            }
        } else if sec.stype == "vrrp" || sec.stype == "vip" {
            if sec
                .options
                .get("enabled")
                .is_some_and(|v| !parse_uci_bool(v, true))
            {
                continue;
            }
            for key in ["virtual_ip", "address", "address6"] {
                for vip in sec.multi_values(key, true) {
                    if let Some(ip) = parse_ip_or_cidr_host(&vip) {
                        out.vips.insert(ip);
                    }
                }
            }
        }
    }
    out
}

fn parse_ip_or_cidr_host(s: &str) -> Option<IpAddr> {
    let host = s.split('/').next()?.trim();
    host.parse::<IpAddr>().ok()
}

/// Public-only `WireGuard` peer metadata parsed from `/etc/config/network` (or its secret-stripped copy).
/// Never reads `private_key`, `preshared_key`, or external `endpoint_host`/`endpoint_port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardPeerUci {
    pub interface: String,
    pub public_key: String,
    pub description: String,
    pub allowed_ips: Vec<String>,
}

/// Parse `config wireguard_<iface>` sections strictly allowlisting ONLY `description`,
/// `public_key`, and `allowed_ips`. Secrets and external endpoints are never stored.
#[must_use]
pub fn parse_wireguard_uci(text: &str) -> Vec<WireguardPeerUci> {
    let mut peers = Vec::new();
    let mut cur_iface: Option<String> = None;
    let mut cur_pubkey = String::new();
    let mut cur_desc = String::new();
    let mut cur_allowed: Vec<String> = Vec::new();

    let flush = |peers: &mut Vec<WireguardPeerUci>,
                 iface: &mut Option<String>,
                 pubkey: &mut String,
                 desc: &mut String,
                 allowed: &mut Vec<String>| {
        if let Some(ifname) = iface.take() {
            if !pubkey.is_empty() || !allowed.is_empty() {
                peers.push(WireguardPeerUci {
                    interface: ifname,
                    public_key: std::mem::take(pubkey),
                    description: std::mem::take(desc),
                    allowed_ips: std::mem::take(allowed),
                });
            } else {
                pubkey.clear();
                desc.clear();
                allowed.clear();
            }
        }
    };

    for raw_line in text.lines() {
        let tokens = tokenize_uci_line(raw_line);
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "config" if tokens.len() >= 2 => {
                flush(
                    &mut peers,
                    &mut cur_iface,
                    &mut cur_pubkey,
                    &mut cur_desc,
                    &mut cur_allowed,
                );
                if let Some(ifname) = tokens[1].strip_prefix("wireguard_") {
                    if !ifname.is_empty() && ifname.len() <= 32 && peers.len() < 256 {
                        cur_iface = Some(sanitize_label(ifname, 32));
                    }
                }
            }
            "option" | "list" if tokens.len() >= 3 => {
                if cur_iface.is_none() {
                    continue;
                }
                match tokens[1].as_str() {
                    "public_key" => {
                        let k = tokens[2].trim();
                        if k.len() <= 64 && !k.chars().any(char::is_control) {
                            k.clone_into(&mut cur_pubkey);
                        }
                    }
                    "description" => {
                        cur_desc = sanitize_label(&tokens[2], 64);
                    }
                    "allowed_ips" => {
                        for tok in tokens[2].split_ascii_whitespace() {
                            if cur_allowed.len() < 32 && IpCidr::parse(tok).is_some() {
                                cur_allowed.push(tok.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    flush(
        &mut peers,
        &mut cur_iface,
        &mut cur_pubkey,
        &mut cur_desc,
        &mut cur_allowed,
    );
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_clamps_daemon_config_and_roundtrips_atomic() {
        let uci = r"
config global 'main'
	option enabled '1'
	option interval '30'
	option rate '999'
	option total_rate '120'
	option ipv6_probe '0'
	option fingerprint '0'
	option load_limit '3.5'
	list exclude 'guest'
	list exclude '198.51.100.0/24'
	option secret_ignored 'do-not-store'

config device 'd_020000000010'
	option mac '02:00:00:00:00:10'
	option name 'Lab Server'
	option kind 'server'
	option known '1'
";
        let cfg = DaemonConfig::parse_uci(uci);
        assert!(cfg.enabled);
        assert_eq!(cfg.interval_sec, 600, "interval clamped to >= 600s");
        assert_eq!(cfg.rate_per_iface, 50, "rate hard capped at 50 pps");
        assert_eq!(cfg.total_rate, 50, "total_rate hard capped at 50 pps");
        assert!(!cfg.ipv6_probe);
        assert!(!cfg.fingerprint);
        assert!((cfg.load_limit - 3.5).abs() < 0.01);
        assert_eq!(cfg.exclude, vec!["guest", "198.51.100.0/24"]);

        let mac = MacAddr::parse("02:00:00:00:00:10").expect("mac");
        let dev = cfg.devices.get(&mac).expect("device override");
        assert_eq!(dev.name, "Lab Server");
        assert_eq!(dev.kind, "server");
        assert!(dev.known);

        // Atomic write round-trip in temp dir.
        let dir = std::env::temp_dir().join(format!("ntopo-uci-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("network-topology");
        cfg.write_atomic(&path).expect("write atomic");
        let reread = DaemonConfig::parse_uci(&std::fs::read_to_string(&path).expect("read"));
        assert_eq!(reread, cfg);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_firewall_zones_and_identifies_wan() {
        let fw = r"
config zone
	option name 'lan'
	list network 'lan'
	list network 'vlan87'

config zone
	option name 'wan'
	option network 'wan wan6 lte'
	option masq '1'

config zone
	option name 'dmz'
	option network 'dmz'
	option masq '1'
";
        let zones = parse_firewall_zones(fw);
        assert_eq!(zones.len(), 3);
        assert!(!zones[0].is_wan);
        assert_eq!(zones[0].networks, vec!["lan", "vlan87"]);
        assert!(zones[1].is_wan);
        assert_eq!(zones[1].networks, vec!["wan", "wan6", "lte"]);
        assert!(zones[2].is_wan, "masq=1 marks zone as WAN-class");
    }

    #[test]
    fn parses_dhcp_static_hosts_and_leasefile() {
        let dhcp = r"
config dnsmasq
	option leasefile '/tmp/dhcp.leases'

config host
	option name 'nas-lab'
	option mac '02:00:00:00:00:10'
	option ip '192.0.2.10'

config host
	option name 'dual-nic'
	list mac '02:00:00:00:00:20'
	list mac '02:00:00:00:00:21'
	option ip '192.0.2.20'
";
        let parsed = parse_dhcp_uci(dhcp);
        assert_eq!(
            parsed.leasefile.as_deref(),
            Some(Path::new("/tmp/dhcp.leases"))
        );
        assert_eq!(parsed.static_hosts.len(), 2);
        assert_eq!(parsed.static_hosts[1].macs.len(), 2);
        assert_eq!(parsed.static_hosts[0].source, StaticHostSource::UciDhcp);
    }

    #[test]
    fn kea_reservations_override_disabled_dnsmasq_but_preserve_hybrid_pools() {
        let dhcp_all_disabled = parse_dhcp_uci(
            r"
config dhcp 'lan'
	option interface 'lan'
	option dhcpv4 'disabled'

config dhcp 'wan'
	option interface 'wan'
	option ignore '1'

config host
	option name 'stale-pc'
	option mac '02:00:00:00:00:99'
	option ip '192.0.2.3'
",
        );
        assert!(!dhcp_all_disabled.has_enabled_dhcpv4_pool());
        assert!(dhcp_all_disabled.is_interface_dhcpv4_disabled("lan"));

        let kea = parse_kea_reservations_uci(
            r"
config kea
	option enabled '1'

config subnet
	option cidr '192.0.2.0/24'

config host
	option name 'fresh-pc'
	option mac '02:00:00:00:00:10'
	option ip '192.0.2.3'
",
        );
        assert!(kea.enabled);
        assert!(kea.owns_ipv4(Ipv4Addr::new(192, 0, 2, 3)));
        assert_eq!(kea.static_hosts.len(), 1);
        assert_eq!(kea.static_hosts[0].source, StaticHostSource::Kea);

        let resolved = resolve_active_static_hosts(&dhcp_all_disabled, &kea, &[]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "fresh-pc");

        // Hybrid router: Kea serves lan (192.0.2.0/24), dnsmasq still serves guest (198.51.100.0/24).
        let dhcp_hybrid = parse_dhcp_uci(
            r"
config dhcp 'lan'
	option interface 'lan'
	option dhcpv4 'disabled'

config dhcp 'guest'
	option interface 'guest'

config host
	option name 'stale-lan'
	option mac '02:00:00:00:00:99'
	option ip '192.0.2.3'

config host
	option name 'guest-printer'
	option mac '02:00:00:00:00:44'
	option ip '198.51.100.44'
",
        );
        assert!(dhcp_hybrid.has_enabled_dhcpv4_pool());
        let ifaces = vec![
            (
                "lan".to_owned(),
                Ipv4Cidr::parse("192.0.2.0/24").expect("lan"),
            ),
            (
                "guest".to_owned(),
                Ipv4Cidr::parse("198.51.100.0/24").expect("guest"),
            ),
        ];
        let hybrid_resolved = resolve_active_static_hosts(&dhcp_hybrid, &kea, &ifaces);
        assert_eq!(hybrid_resolved.len(), 2);
        assert!(hybrid_resolved.iter().any(|h| h.name == "fresh-pc"));
        assert!(hybrid_resolved.iter().any(|h| h.name == "guest-printer"));
        assert!(!hybrid_resolved.iter().any(|h| h.name == "stale-lan"));

        // When Kea is disabled, all UCI dhcp static hosts apply as usual.
        let disabled_kea = KeaReservationsUci::default();
        let fallback = resolve_active_static_hosts(&dhcp_all_disabled, &disabled_kea, &[]);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].name, "stale-pc");
    }

    #[test]
    fn ha_cluster_uci_ignores_shared_secret() {
        let ha = r"
config ha-cluster 'main'
	option enabled '1'
	option role 'master'
	option shared_secret 'SUPER_SECRET_NEVER_READ'
	option peer_address '192.0.2.2'

config vrrp 'lan'
	option interface 'br-lan'
	option virtual_ip '192.0.2.5/24'
";
        let parsed = parse_ha_cluster_uci(ha);
        assert!(parsed.enabled);
        assert_eq!(parsed.configured_role.as_deref(), Some("master"));
        assert!(parsed
            .peer_addresses
            .contains(&"192.0.2.2".parse::<IpAddr>().expect("ip")));
        assert!(parsed
            .vips
            .contains(&"192.0.2.5".parse::<IpAddr>().expect("vip")));
    }

    #[test]
    fn wireguard_uci_strips_secrets_and_endpoints() {
        let net = r"
config interface 'wg0'
	option proto 'wireguard'
	option private_key 'NEVER_STORE_PRIVATE_KEY'

config wireguard_wg0
	option description 'Lab Phone'
	option public_key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
	option preshared_key 'NEVER_STORE_PSK'
	option endpoint_host '203.0.113.99'
	option endpoint_port '51820'
	list allowed_ips '198.18.0.2/32'
	list allowed_ips 'not-a-cidr'
";
        let peers = parse_wireguard_uci(net);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].interface, "wg0");
        assert_eq!(peers[0].description, "Lab Phone");
        assert_eq!(
            peers[0].public_key,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(peers[0].allowed_ips, vec!["198.18.0.2/32"]);
    }

    #[test]
    fn alias_validation_rejects_control_chars_and_overlong() {
        assert_eq!(
            validate_alias("  Good Name  ").as_deref(),
            Some("Good Name")
        );
        assert!(validate_alias("bad\nname").is_none());
        assert!(validate_alias("bad\x00name").is_none());
        assert!(validate_alias(&"a".repeat(41)).is_none());
        assert!(validate_alias(&"a".repeat(40)).is_some());
    }

    #[test]
    fn quoted_alias_and_fractional_limit_round_trip() {
        let mut cfg = DaemonConfig {
            load_limit: 0.125,
            ha_state_sync: true,
            ha_state_sync_interval: 1800,
            ..DaemonConfig::default()
        };
        let mac = MacAddr::parse("02:00:00:00:00:01").unwrap();
        cfg.devices.entry(mac).or_default().name = "O'Neil \\ дом".into();
        let parsed = DaemonConfig::parse_uci(&cfg.render_uci());
        assert_eq!(parsed.devices[&mac].name, cfg.devices[&mac].name);
        assert_eq!(parsed.load_limit.to_bits(), cfg.load_limit.to_bits());
        assert!(parsed.ha_state_sync);
        assert_eq!(parsed.ha_state_sync_interval, 1800);

        let clamped = DaemonConfig::parse_uci(
            "config global 'main'\n\toption ha_state_sync '0'\n\toption ha_state_sync_interval '10'\n",
        );
        assert!(!clamped.ha_state_sync);
        assert_eq!(clamped.ha_state_sync_interval, 300);
    }

    #[test]
    fn ha_cluster_uci_supports_global_and_vip_sections() {
        let ha = r"
config global 'config'
	option enabled '1'
	option encryption_key 'NEVER_STORE'

config vip 'lan_v4'
	option enabled '1'
	option address '192.0.2.5'

config vip 'lan_v6'
	option enabled '1'
	option address6 '2001:db8::5'

config vip 'disabled_vip'
	option enabled '0'
	option address '192.0.2.99'

config peer
	option address '198.51.100.2'
";
        let parsed = parse_ha_cluster_uci(ha);
        assert!(parsed.enabled);
        assert!(parsed
            .vips
            .contains(&"192.0.2.5".parse::<IpAddr>().unwrap()));
        assert!(parsed
            .vips
            .contains(&"2001:db8::5".parse::<IpAddr>().unwrap()));
        assert!(!parsed
            .vips
            .contains(&"192.0.2.99".parse::<IpAddr>().unwrap()));
        assert!(parsed
            .peer_addresses
            .contains(&"198.51.100.2".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn write_file_safe_falls_back_to_backup_and_inplace_in_ro_dir() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("ntopo-ro-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ro_dir = base.join("etc-config");
        let bak_dir = base.join("backup");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::create_dir_all(&bak_dir).unwrap();
        let target = ro_dir.join("network-topology");
        std::fs::write(&target, b"initial").unwrap();
        // Make parent dir read-only while leaving target file writable (mirrors ujail bind mount).
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let res = write_file_safe(
            &target,
            Some(&bak_dir),
            "config.bak",
            b"updated-via-ha",
            0o640,
        );
        // Restore permissions before assertions so cleanup always succeeds.
        let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));
        res.expect("fallback write should succeed");
        assert_eq!(std::fs::read(&target).unwrap(), b"updated-via-ha");
        assert_eq!(
            std::fs::read(bak_dir.join("config.bak")).unwrap(),
            b"updated-via-ha"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn device_link_to_validates_canonicalizes_and_roundtrips() {
        let sw_mac = MacAddr::parse("02:00:00:00:00:50").unwrap();
        let m1 = MacAddr::parse("02:00:00:00:00:1a").unwrap();
        let m2 = MacAddr::parse("02:00:00:00:00:1b").unwrap();
        let raw = r"
config global 'main'
	option enabled '1'

config device 'd_020000000050'
	option mac '02:00:00:00:00:50'
	option name 'Core Switch'
	option kind 'switch'
	option known '1'
	option switch_ports '8'
	option switch_only_linked '1'
	list link_to 'router:router-primary@p1'
	list link_to 'ap:apcontroller:ap1@p4'
	list link_to 'group:g_proxmox@p2'
	list link_to 'dev:02:00:00:00:00:1A@p2'
	list link_to 'dev:02:00:00:00:00:50@p3'
	list link_to 'dev:ff:ff:ff:ff:ff:ff'
	list link_to 'router:bad@p0'
	list link_to 'router:bad@p999'
	list link_to 'invalid:foo'
	list link_to 'router:router-primary@p1'

config group 'g_proxmox'
	option name 'Proxmox-01'
	option kind 'server'
	option primary_mac '02:00:00:00:00:1a'
	list member_mac '02:00:00:00:00:1a'
	list member_mac '02:00:00:00:00:1b'
";
        let cfg = DaemonConfig::parse_uci(raw);
        let dev = &cfg.devices[&sw_mac];
        assert_eq!(
            dev.links,
            vec![
                "ap:apcontroller:ap1@p4".to_owned(),
                "dev:02:00:00:00:00:1a@p2".to_owned(),
                "group:g_proxmox@p2".to_owned(),
                "router:router-primary@p1".to_owned(),
            ]
        );
        let grp = &cfg.groups["g_proxmox"];
        assert_eq!(grp.name, "Proxmox-01");
        assert_eq!(grp.kind, "server");
        assert_eq!(grp.primary_mac, Some(m1));
        assert_eq!(grp.members, vec![m1, m2]);

        let reparsed = DaemonConfig::parse_uci(&cfg.render_uci());
        assert_eq!(reparsed.devices[&sw_mac], *dev);
        assert_eq!(reparsed.groups["g_proxmox"], *grp);
        assert_eq!(dev.switch_ports, 8);
        assert!(dev.switch_only_linked);
        assert!(validate_link_target("router:bad\nline").is_none());
        assert!(validate_link_target("dev:00:00:00:00:00:00").is_none());
        assert!(validate_link_target("group:BAD-ID").is_none());
        // Legacy switch_sealed remains readable as switch_only_linked
        let legacy = DaemonConfig::parse_uci(
            "config device 'd_020000000050'\n\toption mac '02:00:00:00:00:50'\n\toption switch_sealed '1'\n",
        );
        assert!(legacy.devices[&sw_mac].switch_only_linked);
    }
}
