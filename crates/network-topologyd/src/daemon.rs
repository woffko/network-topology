// SPDX-License-Identifier: GPL-2.0-only
//! Single-threaded `epoll` daemon runtime and `ubus` server for `network-topologyd`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::event::{
    cpu_count, read_loadavg_1m, Epoll, EpollEvent, InotifyEvent, InotifyFd, SignalFd, TimerFd,
    EPOLL_ERR, EPOLL_HUP, EPOLL_IN, EPOLL_OUT,
};
use crate::ha::{parse_ha_cluster_status, HaState, HaStatusPayload};
use crate::leases::{load_dnsmasq_file, load_kea_files, parse_odhcpd_ipv6leases, LeaseTable};
use crate::model::{
    ArpObservation, BuildInputs, ModelCache, PingObservation, ScanState, SnapshotStatus,
    SCHEMA_VERSION,
};
use crate::netifd::{map_interfaces_to_zones, parse_netifd_dump, NetifdInterface, ZoneAssignment};
use crate::netlink::{dump_all, DrainStatus, NetlinkEvent, NetlinkMonitor, NetlinkState};
use crate::probe::{
    build_probe_plans, send_ipv6_all_nodes_echo, ArpSocket, Icmpv4Socket, ProbeContext,
    ProbeScheduler, ICMP_REPLY_TIMEOUT_MS, REFRESH_COOLDOWN_SEC,
};
use crate::syslog::Logger;
use crate::types::{
    monotonic_millis, monotonic_secs, unix_epoch_secs, Ipv4Cidr, MacAddr, SplitMix64,
};
use crate::ubus::{
    read_rpcd_session_id, MethodArg, MethodSpec, UbusConn, UbusError, UbusIncoming,
    BLOBMSG_TYPE_ARRAY, BLOBMSG_TYPE_INT64, BLOBMSG_TYPE_STRING, UBUS_STATUS_INVALID_ARGUMENT,
    UBUS_STATUS_METHOD_NOT_FOUND, UBUS_STATUS_NOT_FOUND, UBUS_STATUS_OK, UBUS_STATUS_UNKNOWN_ERROR,
};
use crate::uci::{
    is_valid_device_kind, parse_dhcp_uci, parse_firewall_zones, parse_ha_cluster_uci,
    read_bounded_file, validate_alias, DaemonConfig, HaClusterUci,
};
use crate::VERSION;

// Epoll dispatch tokens.
const TOKEN_SIGNAL: u64 = 1;
const TOKEN_NETLINK: u64 = 2;
const TOKEN_INOTIFY: u64 = 3;
const TOKEN_UBUS: u64 = 4;
const TOKEN_ARP: u64 = 5;
const TOKEN_ICMP: u64 = 6;
const TOKEN_SCAN_TIMER: u64 = 10;
const TOKEN_PROBE_TICK: u64 = 11;
const TOKEN_SOURCE_TIMER: u64 = 12;
const TOKEN_SNAPSHOT_TIMER: u64 = 13;
const TOKEN_UBUS_RECONNECT: u64 = 14;

const UBUS_TIMEOUT_MS: i32 = 1500;
const INITIAL_SCAN_DELAY_MS: u64 = 5_000;
const SOURCE_POLL_MS: u64 = 60_000;
const MAX_ARP_OBSERVATIONS: usize = 8192;
const MAX_ACK_BATCH: usize = 256;

const UBUS_OBJECT_NAME: &str = "network-topology";

const GET_ARGS: &[MethodArg] = &[MethodArg {
    name: "since",
    blob_type: BLOBMSG_TYPE_INT64,
}];

const SET_ALIAS_ARGS: &[MethodArg] = &[
    MethodArg {
        name: "mac",
        blob_type: BLOBMSG_TYPE_STRING,
    },
    MethodArg {
        name: "name",
        blob_type: BLOBMSG_TYPE_STRING,
    },
    MethodArg {
        name: "kind",
        blob_type: BLOBMSG_TYPE_STRING,
    },
];

const ACK_ARGS: &[MethodArg] = &[MethodArg {
    name: "macs",
    blob_type: BLOBMSG_TYPE_ARRAY,
}];

/// Published ubus method signatures for `network-topology`.
pub const UBUS_METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "status",
        args: &[],
    },
    MethodSpec {
        name: "get",
        args: GET_ARGS,
    },
    MethodSpec {
        name: "refresh",
        args: &[],
    },
    MethodSpec {
        name: "set_alias",
        args: SET_ALIAS_ARGS,
    },
    MethodSpec {
        name: "ack",
        args: ACK_ARGS,
    },
];

/// Configurable filesystem and socket paths for the daemon.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub config: PathBuf,
    pub firewall: PathBuf,
    pub dhcp: PathBuf,
    pub ha_config: PathBuf,
    pub kea_leases: PathBuf,
    pub state_file: PathBuf,
    pub ubus_socket: Option<PathBuf>,
    pub rpcd_session: PathBuf,
}

impl Default for DaemonPaths {
    fn default() -> Self {
        Self {
            config: PathBuf::from("/etc/config/network-topology"),
            firewall: PathBuf::from("/etc/config/firewall"),
            dhcp: PathBuf::from("/etc/config/dhcp"),
            ha_config: PathBuf::from("/etc/config/ha-cluster"),
            kea_leases: PathBuf::from("/var/lib/kea/kea-leases4.csv"),
            state_file: PathBuf::from("/tmp/network-topology/state.json"),
            ubus_socket: None,
            rpcd_session: PathBuf::from("/var/run/network-topology/rpcd-session"),
        }
    }
}

struct PendingIcmp {
    ifindex: u32,
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
}

/// Core daemon state driving the single-threaded `epoll` loop.
pub struct Daemon {
    paths: DaemonPaths,
    logger: Logger,
    start_mono_sec: u64,
    local_hostname: String,
    cfg: DaemonConfig,
    netlink_state: NetlinkState,
    netifd_ifaces: Vec<NetifdInterface>,
    zone_map: BTreeMap<String, ZoneAssignment>,
    has_firewall_zones: bool,
    dnsmasq_leasefile: PathBuf,
    leases: LeaseTable,
    ha_uci: Option<HaClusterUci>,
    ha_ubus_last: Option<HaStatusPayload>,
    ha_state: HaState,
    arp_seen: BTreeMap<IpAddr, ArpObservation>,
    ping_results: BTreeMap<IpAddr, PingObservation>,
    cache: ModelCache,

    // Active probing state
    scan_state: ScanState,
    scheduler: Option<ProbeScheduler>,
    cycle_src_subnets: Vec<(u32, Ipv4Cidr, Ipv4Addr)>,
    icmp_queue: VecDeque<PendingIcmp>,
    icmp_sent_in_cycle: BTreeSet<Ipv4Addr>,
    pending_icmp: BTreeMap<Ipv4Addr, u64>,
    next_icmp_send_ms: u64,
    last_scan_start: Option<u64>,
    last_scan_end: Option<u64>,
    next_scan_mono_sec: Option<u64>,
    last_refresh_mono_sec: Option<u64>,
    rng: SplitMix64,

    // Runtime handles
    epoll: Epoll,
    sigfd: SignalFd,
    netlink_mon: Option<NetlinkMonitor>,
    inotify: Option<InotifyFd>,
    watched_dirs: BTreeMap<i32, PathBuf>,
    ubus: Option<UbusConn>,
    ubus_obj_id: Option<u32>,
    ubus_event_obj_id: Option<u32>,
    ubus_backoff_sec: u64,
    arp_sock: Option<ArpSocket>,
    icmp_sock: Option<Icmpv4Socket>,
    scan_timer: TimerFd,
    probe_timer: TimerFd,
    source_timer: TimerFd,
    snapshot_timer: TimerFd,
    snapshot_timer_armed: bool,
    ubus_reconnect_timer: TimerFd,
    running: bool,
}

impl Daemon {
    /// Construct and initialize all daemon subsystems before entering the `epoll` loop.
    #[allow(clippy::too_many_lines)]
    pub fn init(paths: DaemonPaths, logger: Logger) -> io::Result<Self> {
        let epoll = Epoll::new()?;
        let sigfd = SignalFd::new()?;
        epoll.add(sigfd.as_raw_fd(), TOKEN_SIGNAL, EPOLL_IN)?;

        let scan_timer = TimerFd::new()?;
        let probe_timer = TimerFd::new()?;
        let source_timer = TimerFd::new()?;
        let snapshot_timer = TimerFd::new()?;
        let ubus_reconnect_timer = TimerFd::new()?;

        epoll.add(scan_timer.as_raw_fd(), TOKEN_SCAN_TIMER, EPOLL_IN)?;
        epoll.add(probe_timer.as_raw_fd(), TOKEN_PROBE_TICK, EPOLL_IN)?;
        epoll.add(source_timer.as_raw_fd(), TOKEN_SOURCE_TIMER, EPOLL_IN)?;
        epoll.add(snapshot_timer.as_raw_fd(), TOKEN_SNAPSHOT_TIMER, EPOLL_IN)?;
        epoll.add(
            ubus_reconnect_timer.as_raw_fd(),
            TOKEN_UBUS_RECONNECT,
            EPOLL_IN,
        )?;

        let netlink_mon = match NetlinkMonitor::open() {
            Ok(mon) => {
                epoll.add(mon.as_raw_fd(), TOKEN_NETLINK, EPOLL_IN)?;
                Some(mon)
            }
            Err(e) => {
                logger.warn(&format!("netlink monitor open failed: {e}"));
                None
            }
        };

        let netlink_state = match dump_all() {
            Ok(st) => st,
            Err(e) => {
                logger.warn(&format!("initial netlink dump failed: {e}"));
                NetlinkState::default()
            }
        };

        let arp_sock = match ArpSocket::open() {
            Ok(sock) => {
                epoll.add(sock.as_raw_fd(), TOKEN_ARP, EPOLL_IN)?;
                Some(sock)
            }
            Err(e) => {
                logger.warn(&format!(
                    "AF_PACKET ARP socket unavailable (active ARP disabled): {e}"
                ));
                None
            }
        };

        let icmp_sock = match Icmpv4Socket::open() {
            Ok(sock) => {
                epoll.add(sock.as_raw_fd(), TOKEN_ICMP, EPOLL_IN)?;
                Some(sock)
            }
            Err(e) => {
                logger.debug(&format!("ICMPv4 raw socket unavailable: {e}"));
                None
            }
        };

        let inotify = match InotifyFd::new() {
            Ok(ino) => {
                epoll.add(ino.as_raw_fd(), TOKEN_INOTIFY, EPOLL_IN)?;
                Some(ino)
            }
            Err(e) => {
                logger.warn(&format!("inotify unavailable: {e}"));
                None
            }
        };

        let local_hostname = read_hostname();
        let mut cache = ModelCache::new();
        if cache.load_warm_start(&paths.state_file) {
            logger.info(&format!(
                "loaded warm-start snapshot version {} ({} devices)",
                cache.version(),
                cache.content().devices.len()
            ));
        }

        let mut daemon = Self {
            paths,
            logger,
            start_mono_sec: monotonic_secs(),
            local_hostname,
            cfg: DaemonConfig::default(),
            netlink_state,
            netifd_ifaces: Vec::new(),
            zone_map: BTreeMap::new(),
            has_firewall_zones: false,
            dnsmasq_leasefile: PathBuf::from("/tmp/dhcp.leases"),
            leases: LeaseTable::default(),
            ha_uci: None,
            ha_ubus_last: None,
            ha_state: HaState::default(),
            arp_seen: BTreeMap::new(),
            ping_results: BTreeMap::new(),
            cache,
            scan_state: ScanState::Idle,
            scheduler: None,
            cycle_src_subnets: Vec::new(),
            icmp_queue: VecDeque::new(),
            icmp_sent_in_cycle: BTreeSet::new(),
            pending_icmp: BTreeMap::new(),
            next_icmp_send_ms: 0,
            last_scan_start: None,
            last_scan_end: None,
            next_scan_mono_sec: None,
            last_refresh_mono_sec: None,
            rng: SplitMix64::from_os_entropy(),
            epoll,
            sigfd,
            netlink_mon,
            inotify,
            watched_dirs: BTreeMap::new(),
            ubus: None,
            ubus_obj_id: None,
            ubus_event_obj_id: None,
            ubus_backoff_sec: 1,
            arp_sock,
            icmp_sock,
            scan_timer,
            probe_timer,
            source_timer,
            snapshot_timer,
            snapshot_timer_armed: false,
            ubus_reconnect_timer,
            running: true,
        };

        daemon.reload_all_files();
        daemon.setup_inotify_watches();
        daemon.try_connect_ubus();
        daemon.rebuild_model();
        daemon.arm_scan_timer(INITIAL_SCAN_DELAY_MS);
        let _ = daemon
            .source_timer
            .arm_periodic_ms(SOURCE_POLL_MS, SOURCE_POLL_MS);

        daemon
            .logger
            .info(&format!("network-topologyd {VERSION} started"));
        Ok(daemon)
    }

    /// Run the single-threaded `epoll` event loop until `SIGTERM` or `SIGINT`.
    pub fn run(&mut self) -> io::Result<()> {
        let mut events = [EpollEvent {
            token: 0,
            events: 0,
        }; 32];

        while self.running {
            let n = self.epoll.wait(&mut events, -1)?;
            for ev in &events[..n] {
                self.dispatch_event(*ev);
                if !self.running {
                    break;
                }
            }
            self.sync_ubus_epoll_interest();
        }

        // Flush dirty warm-start snapshot cleanly on shutdown (tmpfs only).
        if let Err(e) = self.cache.maybe_flush_snapshot(
            &self.paths.state_file,
            monotonic_secs(),
            unix_epoch_secs(),
            true,
        ) {
            self.logger
                .warn(&format!("shutdown snapshot flush failed: {e}"));
        }
        self.logger.info("network-topologyd stopped");
        Ok(())
    }

    fn dispatch_event(&mut self, ev: EpollEvent) {
        match ev.token {
            TOKEN_SIGNAL => self.handle_signal(),
            TOKEN_NETLINK => self.handle_netlink(),
            TOKEN_INOTIFY => self.handle_inotify(),
            TOKEN_UBUS => self.handle_ubus_io(ev.events),
            TOKEN_ARP => self.handle_arp_replies(),
            TOKEN_ICMP => self.handle_icmp_replies(),
            TOKEN_SCAN_TIMER => {
                let _ = self.scan_timer.drain();
                self.start_active_cycle(false);
                self.arm_scan_timer(self.cfg.interval_sec.saturating_mul(1000));
            }
            TOKEN_PROBE_TICK => {
                let _ = self.probe_timer.drain();
                self.step_active_probe();
            }
            TOKEN_SOURCE_TIMER => {
                let _ = self.source_timer.drain();
                self.poll_ubus_sources();
            }
            TOKEN_SNAPSHOT_TIMER => {
                let _ = self.snapshot_timer.drain();
                let _ = self.snapshot_timer.disarm();
                self.snapshot_timer_armed = false;
                if let Err(e) = self.cache.maybe_flush_snapshot(
                    &self.paths.state_file,
                    monotonic_secs(),
                    unix_epoch_secs(),
                    false,
                ) {
                    self.logger.warn(&format!("snapshot write failed: {e}"));
                }
            }
            TOKEN_UBUS_RECONNECT => {
                let _ = self.ubus_reconnect_timer.drain();
                self.try_connect_ubus();
            }
            _ => {}
        }
    }

    fn handle_signal(&mut self) {
        while let Ok(Some(sig)) = self.sigfd.read_signal() {
            if sig == libc::SIGHUP {
                self.logger.info("received SIGHUP, reloading configuration");
                self.reload_all_files();
                self.poll_ubus_sources();
                self.rebuild_model();
            } else if sig == libc::SIGTERM || sig == libc::SIGINT {
                self.running = false;
                return;
            }
        }
    }

    fn handle_netlink(&mut self) {
        let mut events = Vec::new();
        let status = match self.netlink_mon.as_mut() {
            Some(mon) => match mon.drain_events(&mut events) {
                Ok(st) => st,
                Err(e) => {
                    self.logger.warn(&format!("netlink recv error: {e}"));
                    return;
                }
            },
            None => return,
        };

        let mut changed = false;
        if status == DrainStatus::OverflowNeedResync {
            self.logger
                .warn("netlink multicast overflow (ENOBUFS), performing full resync");
            if let Ok(fresh) = dump_all() {
                self.netlink_state = fresh;
                changed = true;
            }
        } else {
            for ev in events {
                match &ev {
                    NetlinkEvent::DelLink { ifindex } => {
                        self.abort_interface_probe(*ifindex);
                    }
                    NetlinkEvent::NewLink(link) if !link.is_oper_up() => {
                        self.abort_interface_probe(link.ifindex);
                    }
                    _ => {}
                }
                if self.netlink_state.apply(ev) {
                    changed = true;
                }
            }
        }

        if changed {
            self.refresh_ha_state();
            self.rebuild_model();
        }
    }

    fn abort_interface_probe(&mut self, ifindex: u32) {
        if let Some(sched) = self.scheduler.as_mut() {
            sched.abort_interface(ifindex);
        }
        self.icmp_queue.retain(|p| p.ifindex != ifindex);
        self.cycle_src_subnets.retain(|&(idx, _, _)| idx != ifindex);
    }

    fn abort_all_probes(&mut self) {
        if let Some(sched) = self.scheduler.as_mut() {
            sched.abort_all();
        }
        self.scheduler = None;
        self.icmp_queue.clear();
        self.pending_icmp.clear();
        self.cycle_src_subnets.clear();
        let _ = self.probe_timer.disarm();
        self.update_idle_scan_state();
    }

    fn handle_inotify(&mut self) {
        let mut events: Vec<InotifyEvent> = Vec::new();
        if let Some(ino) = self.inotify.as_ref() {
            let _ = ino.drain_events(&mut events);
        }
        if events.is_empty() {
            return;
        }

        let mut reload_cfg = false;
        let mut reload_fw = false;
        let mut reload_dhcp = false;
        let mut reload_ha = false;
        let mut reload_dnsmasq = false;
        let mut reload_kea = false;

        let cfg_name = file_name_str(&self.paths.config);
        let fw_name = file_name_str(&self.paths.firewall);
        let dhcp_name = file_name_str(&self.paths.dhcp);
        let ha_name = file_name_str(&self.paths.ha_config);
        let dnsmasq_name = file_name_str(&self.dnsmasq_leasefile);
        let kea_name = file_name_str(&self.paths.kea_leases);
        let kea_older_name = kea_name.map(|s| format!("{s}.2"));

        for ev in events {
            let Some(ref name) = ev.name else {
                continue;
            };
            if Some(name.as_str()) == cfg_name {
                reload_cfg = true;
            }
            if Some(name.as_str()) == fw_name {
                reload_fw = true;
            }
            if Some(name.as_str()) == dhcp_name {
                reload_dhcp = true;
            }
            if Some(name.as_str()) == ha_name {
                reload_ha = true;
            }
            if Some(name.as_str()) == dnsmasq_name {
                reload_dnsmasq = true;
            }
            if Some(name.as_str()) == kea_name || kea_older_name.as_deref() == Some(name.as_str()) {
                reload_kea = true;
            }
        }

        if reload_cfg {
            self.load_daemon_config();
            if !self.cfg.enabled {
                self.abort_all_probes();
            }
            self.arm_scan_timer(self.cfg.interval_sec.saturating_mul(1000));
        }
        if reload_fw {
            self.load_firewall_zones();
        }
        if reload_dhcp {
            self.load_dhcp_uci();
            reload_dnsmasq = true;
        }
        if reload_ha {
            self.load_ha_uci();
            self.refresh_ha_state();
            if !self.ha_state.role.allows_active_probe() {
                self.abort_all_probes();
            }
        }
        if reload_dnsmasq {
            self.leases.dnsmasq = load_dnsmasq_file(&self.dnsmasq_leasefile, unix_epoch_secs());
        }
        if reload_kea {
            self.leases.kea = load_kea_files(&self.paths.kea_leases, unix_epoch_secs());
        }

        if reload_cfg || reload_fw || reload_dhcp || reload_ha || reload_dnsmasq || reload_kea {
            self.rebuild_model();
        }
    }

    fn handle_arp_replies(&mut self) {
        let mut replies = Vec::new();
        if let Some(sock) = self.arp_sock.as_ref() {
            if let Err(e) = sock.drain_replies(&mut replies) {
                self.logger.debug(&format!("ARP socket recv error: {e}"));
                return;
            }
        }
        if replies.is_empty() {
            return;
        }

        let now_epoch = unix_epoch_secs();
        let mut changed = false;
        for r in replies {
            let ip = IpAddr::V4(r.sender_ip);
            let prev = self.arp_seen.get(&ip).copied();
            if self.arp_seen.len() < MAX_ARP_OBSERVATIONS || prev.is_some() {
                self.arp_seen.insert(
                    ip,
                    ArpObservation {
                        mac: r.sender_mac,
                        ifindex: r.ifindex,
                        last_seen_epoch: now_epoch,
                    },
                );
                if prev.map_or(true, |p| p.mac != r.sender_mac || p.ifindex != r.ifindex) {
                    changed = true;
                }
            }
            // Queue ONE single ICMPv4 liveness check using the matching subnet's safe non-VIP source IP.
            if self.icmp_sock.is_some() && !self.icmp_sent_in_cycle.contains(&r.sender_ip) {
                if let Some(src_ip) =
                    select_cycle_source_ip(&self.cycle_src_subnets, r.ifindex, r.sender_ip)
                {
                    if self.icmp_queue.len() < 1024 {
                        self.icmp_sent_in_cycle.insert(r.sender_ip);
                        self.icmp_queue.push_back(PendingIcmp {
                            ifindex: r.ifindex,
                            src_ip,
                            target_ip: r.sender_ip,
                        });
                        if self.scheduler.is_none() {
                            let _ = self.probe_timer.arm_oneshot_ms(50);
                        }
                    }
                }
            }
        }

        if changed {
            self.rebuild_model();
        }
    }

    fn handle_icmp_replies(&mut self) {
        let mut responders = Vec::new();
        if let Some(sock) = self.icmp_sock.as_ref() {
            if let Err(e) = sock.drain_replies(&mut responders) {
                self.logger.debug(&format!("ICMP recv error: {e}"));
                return;
            }
        }
        if responders.is_empty() {
            return;
        }
        let now_epoch = unix_epoch_secs();
        let mut changed = false;
        for ip_v4 in responders {
            let ip = IpAddr::V4(ip_v4);
            self.pending_icmp.remove(&ip_v4);
            let prev = self.ping_results.insert(
                ip,
                PingObservation {
                    ok: true,
                    updated_epoch: now_epoch,
                },
            );
            if prev.map_or(true, |p| !p.ok) {
                changed = true;
            }
        }
        if changed {
            self.rebuild_model();
        }
    }

    fn start_active_cycle(&mut self, manual: bool) -> (bool, &'static str) {
        if !self.cfg.enabled {
            self.scan_state = ScanState::Disabled;
            return (false, "disabled");
        }
        if !self.ha_state.role.allows_active_probe() {
            self.scan_state = ScanState::StandbyBackup;
            return (false, "standby_backup");
        }
        if self.scheduler.is_some() {
            return (false, "already_probing");
        }
        let now_mono = monotonic_secs();
        if manual {
            if let Some(prev) = self.last_refresh_mono_sec {
                if now_mono.saturating_sub(prev) < REFRESH_COOLDOWN_SEC {
                    return (false, "cooldown");
                }
            }
        }
        let limit = self.cfg.effective_load_limit(cpu_count());
        if let Some(load) = read_loadavg_1m() {
            if load > limit {
                self.scan_state = ScanState::DeferredLoad;
                self.logger.info(&format!(
                    "active scan deferred: loadavg {load:.2} exceeds limit {limit:.2}"
                ));
                return (false, "deferred_load");
            }
        }

        // Refresh netifd & HA before planning so source IPs and HA role are fresh.
        self.poll_ubus_sources();
        if !self.ha_state.role.allows_active_probe() {
            self.scan_state = ScanState::StandbyBackup;
            return (false, "standby_backup");
        }

        let ctx = ProbeContext {
            zone_map: &self.zone_map,
            has_firewall_zones: self.has_firewall_zones,
            cfg: &self.cfg,
            netlink: &self.netlink_state,
            ha: &self.ha_state,
        };
        let plans = build_probe_plans(&self.netifd_ifaces, &ctx, now_mono, &mut self.rng);
        if plans.is_empty() || self.arp_sock.is_none() {
            self.update_idle_scan_state();
            return (false, "no_eligible_segments");
        }

        self.cycle_src_subnets.clear();
        self.icmp_queue.clear();
        self.icmp_sent_in_cycle.clear();
        self.pending_icmp.clear();

        // Record verified safe non-VIP source IP per (ifindex, subnet) and optionally emit 1 IPv6 ff02::1 echo.
        let mut v6_probed = BTreeSet::new();
        for p in &plans {
            self.cycle_src_subnets.push((p.ifindex, p.cidr, p.src_ip));
            if self.cfg.ipv6_probe && v6_probed.insert(p.ifindex) {
                let _ = send_ipv6_all_nodes_echo(p.ifindex);
            }
        }

        let now_ms = monotonic_millis();
        let total_targets: usize = plans.iter().map(|p| p.targets.len()).sum();
        let sched = ProbeScheduler::new(
            plans,
            self.cfg.rate_per_iface,
            self.cfg.total_rate,
            now_ms,
            SplitMix64::new(self.rng.next_u64()),
        );
        self.scheduler = Some(sched);
        self.scan_state = ScanState::Probing;
        self.last_scan_start = Some(unix_epoch_secs());
        if manual {
            self.last_refresh_mono_sec = Some(now_mono);
        }
        self.logger.info(&format!(
            "starting active ARP cycle ({total_targets} targets, rate {}/{} pps)",
            self.cfg.rate_per_iface, self.cfg.total_rate
        ));
        let _ = self.probe_timer.arm_oneshot_ms(10);
        (true, "started")
    }

    fn step_active_probe(&mut self) {
        if !self.cfg.enabled || !self.ha_state.role.allows_active_probe() {
            self.abort_all_probes();
            return;
        }
        let now_ms = monotonic_millis();

        // 1. Send next paced ARP probe if scheduler is active.
        if let Some(sched) = self.scheduler.as_mut() {
            match sched.poll_next(now_ms) {
                Ok(task) => {
                    if let Some(sock) = self.arp_sock.as_ref() {
                        if let Err(e) = sock.send_request(&task) {
                            self.logger.debug(&format!(
                                "ARP send on ifindex {} failed: {e}",
                                task.ifindex
                            ));
                        }
                    }
                    // Also respect global gap for any queued ICMP echoes.
                    let gap = u64::from(1000u32.div_ceil(self.cfg.total_rate.clamp(1, 50)));
                    self.next_icmp_send_ms = now_ms.saturating_add(gap);
                    if let Some(next_ms) = sched.next_wake_ms() {
                        let delay = next_ms.saturating_sub(now_ms).max(1);
                        let _ = self.probe_timer.arm_oneshot_ms(delay);
                        return;
                    }
                    self.scheduler = None;
                }
                Err(Some(next_ms)) => {
                    let delay = next_ms.saturating_sub(now_ms).max(1);
                    let _ = self.probe_timer.arm_oneshot_ms(delay);
                    return;
                }
                Err(None) => {
                    self.scheduler = None;
                }
            }
        }

        // 2. Once ARP sweep completes, send queued single ICMPv4 liveness echoes paced under total_rate.
        if let Some(pending) = self.icmp_queue.front() {
            if now_ms < self.next_icmp_send_ms {
                let _ = self
                    .probe_timer
                    .arm_oneshot_ms(self.next_icmp_send_ms - now_ms);
                return;
            }
            let target_ip = pending.target_ip;
            let src_ip = pending.src_ip;
            let ifindex = pending.ifindex;
            self.icmp_queue.pop_front();
            if let Some(sock) = self.icmp_sock.as_mut() {
                if sock.send_echo(src_ip, ifindex, target_ip).is_ok() {
                    self.pending_icmp.insert(target_ip, now_ms);
                }
            }
            let gap = u64::from(1000u32.div_ceil(self.cfg.total_rate.clamp(1, 50)));
            self.next_icmp_send_ms = now_ms.saturating_add(gap);
            let _ = self.probe_timer.arm_oneshot_ms(gap);
            return;
        }

        // 3. Finalize expired pending ICMP checks (marking silent_icmp hosts).
        let mut timed_out = Vec::new();
        let mut earliest_deadline = u64::MAX;
        for (&ip, &sent_ms) in &self.pending_icmp {
            let deadline = sent_ms.saturating_add(ICMP_REPLY_TIMEOUT_MS);
            if now_ms >= deadline {
                timed_out.push(ip);
            } else {
                earliest_deadline = earliest_deadline.min(deadline);
            }
        }
        if !timed_out.is_empty() {
            let now_epoch = unix_epoch_secs();
            for ip in timed_out {
                self.pending_icmp.remove(&ip);
                self.ping_results.insert(
                    IpAddr::V4(ip),
                    PingObservation {
                        ok: false,
                        updated_epoch: now_epoch,
                    },
                );
            }
            self.rebuild_model();
        }

        if earliest_deadline < u64::MAX {
            let _ = self
                .probe_timer
                .arm_oneshot_ms(earliest_deadline.saturating_sub(now_ms).max(1));
        } else {
            // Cycle completely finished; disarm probe timer for zero idle CPU.
            let _ = self.probe_timer.disarm();
            self.last_scan_end = Some(unix_epoch_secs());
            self.cycle_src_subnets.clear();
            self.update_idle_scan_state();
            self.logger.info("active ARP cycle completed");
        }
    }

    fn try_connect_ubus(&mut self) {
        self.disconnect_ubus();
        match UbusConn::connect(self.paths.ubus_socket.as_deref()) {
            Ok(mut conn) => {
                match conn.add_object(UBUS_OBJECT_NAME, UBUS_METHODS, UBUS_TIMEOUT_MS) {
                    Ok(obj_id) => {
                        self.ubus_obj_id = Some(obj_id);
                        self.logger.info(&format!(
                            "registered ubus object '{UBUS_OBJECT_NAME}' (id {obj_id})"
                        ));
                    }
                    Err(e) => {
                        self.logger
                            .warn(&format!("ubus add_object '{UBUS_OBJECT_NAME}' failed: {e}"));
                        self.schedule_ubus_reconnect();
                        return;
                    }
                }
                match conn.register_event_listener("network.interface*", UBUS_TIMEOUT_MS) {
                    Ok(ev_id) => self.ubus_event_obj_id = Some(ev_id),
                    Err(e) => self
                        .logger
                        .debug(&format!("ubus event listener register skipped: {e}")),
                }
                if let Err(e) = self.epoll.add(conn.as_raw_fd(), TOKEN_UBUS, EPOLL_IN) {
                    self.logger.warn(&format!("epoll add ubus failed: {e}"));
                    self.schedule_ubus_reconnect();
                    return;
                }
                self.ubus = Some(conn);
                self.ubus_backoff_sec = 1;
                let _ = self.ubus_reconnect_timer.disarm();
                self.poll_ubus_sources();
            }
            Err(e) => {
                self.logger.debug(&format!("ubus connect failed: {e}"));
                self.schedule_ubus_reconnect();
            }
        }
    }

    fn disconnect_ubus(&mut self) {
        if let Some(conn) = self.ubus.take() {
            let _ = self.epoll.delete(conn.as_raw_fd());
        }
        self.ubus_obj_id = None;
        self.ubus_event_obj_id = None;
    }

    fn schedule_ubus_reconnect(&mut self) {
        let delay_ms = self.ubus_backoff_sec.saturating_mul(1000);
        let _ = self.ubus_reconnect_timer.arm_oneshot_ms(delay_ms);
        self.ubus_backoff_sec = (self.ubus_backoff_sec.saturating_mul(2)).min(10);
    }

    fn sync_ubus_epoll_interest(&mut self) {
        if let Some(ref conn) = self.ubus {
            let mut flags = EPOLL_IN;
            if conn.has_pending_writes() {
                flags |= EPOLL_OUT;
            }
            let _ = self.epoll.modify(conn.as_raw_fd(), TOKEN_UBUS, flags);
        }
    }

    fn handle_ubus_io(&mut self, revents: u32) {
        if (revents & EPOLL_OUT) != 0 {
            if let Some(conn) = self.ubus.as_mut() {
                if let Err(e) = conn.flush_writes() {
                    self.logger.warn(&format!("ubus write error: {e}"));
                    self.disconnect_ubus();
                    self.schedule_ubus_reconnect();
                    return;
                }
            }
        }

        if (revents & (EPOLL_ERR | EPOLL_HUP)) != 0 && (revents & EPOLL_IN) == 0 {
            self.logger.warn("ubus socket hangup; scheduling reconnect");
            self.disconnect_ubus();
            self.schedule_ubus_reconnect();
            return;
        }

        if (revents & EPOLL_IN) != 0 {
            let incoming = match self.ubus.as_mut() {
                Some(conn) => match conn.poll_incoming() {
                    Ok(list) => list,
                    Err(e) => {
                        self.logger.warn(&format!("ubus read error: {e}"));
                        self.disconnect_ubus();
                        self.schedule_ubus_reconnect();
                        return;
                    }
                },
                None => return,
            };
            for msg in incoming {
                self.handle_ubus_message(msg);
            }
        }
    }

    fn handle_ubus_message(&mut self, msg: UbusIncoming) {
        let UbusIncoming::Invoke {
            seq,
            peer,
            objid,
            method,
            data,
            no_reply,
            ..
        } = msg
        else {
            return;
        };

        // Event notification from `network.interface*`?
        if self.ubus_event_obj_id == Some(objid) {
            if !no_reply {
                if let Some(conn) = self.ubus.as_mut() {
                    let _ = conn.send_status(peer, seq, objid, UBUS_STATUS_OK);
                }
            }
            if self.poll_netifd() {
                self.rebuild_model();
            }
            return;
        }

        if self.ubus_obj_id != Some(objid) {
            if !no_reply {
                if let Some(conn) = self.ubus.as_mut() {
                    let _ = conn.send_status(peer, seq, objid, UBUS_STATUS_NOT_FOUND);
                }
            }
            return;
        }

        let (reply_opt, status) = if data.is_null() {
            (None, UBUS_STATUS_INVALID_ARGUMENT)
        } else {
            match method.as_str() {
                "status" => (Some(self.rpc_status()), UBUS_STATUS_OK),
                "get" => (Some(self.rpc_get(&data)), UBUS_STATUS_OK),
                "refresh" => (Some(self.rpc_refresh()), UBUS_STATUS_OK),
                "set_alias" => self.rpc_set_alias(&data),
                "ack" => self.rpc_ack(&data),
                _ => (None, UBUS_STATUS_METHOD_NOT_FOUND),
            }
        };

        if !no_reply {
            if let Some(conn) = self.ubus.as_mut() {
                if let Some(reply) = reply_opt {
                    if let Err(e) = conn.send_reply(peer, seq, objid, &reply) {
                        self.logger.warn(&format!("ubus send_reply failed: {e}"));
                        return;
                    }
                }
                if let Err(e) = conn.send_status(peer, seq, objid, status) {
                    self.logger.warn(&format!("ubus send_status failed: {e}"));
                }
            }
        }
    }

    fn rpc_status(&self) -> Map<String, Value> {
        let now_mono = monotonic_secs();
        let next_in = if self.cfg.enabled && self.ha_state.role.allows_active_probe() {
            self.next_scan_mono_sec.map(|t| t.saturating_sub(now_mono))
        } else {
            None
        };
        let cooldown = self.refresh_cooldown_remaining(now_mono);

        let mut map = Map::new();
        map.insert("schema_version".to_owned(), Value::from(SCHEMA_VERSION));
        map.insert("daemon_version".to_owned(), Value::from(VERSION));
        map.insert("version".to_owned(), Value::from(self.cache.version()));
        map.insert(
            "uptime_sec".to_owned(),
            Value::from(now_mono.saturating_sub(self.start_mono_sec)),
        );
        map.insert("enabled".to_owned(), Value::from(self.cfg.enabled));
        map.insert(
            "ha_role".to_owned(),
            Value::from(self.ha_state.role.as_str()),
        );
        map.insert(
            "scan_state".to_owned(),
            Value::from(self.scan_state.as_str()),
        );
        map.insert(
            "last_scan_start".to_owned(),
            self.last_scan_start.map_or(Value::Null, Value::from),
        );
        map.insert(
            "last_scan_end".to_owned(),
            self.last_scan_end.map_or(Value::Null, Value::from),
        );
        map.insert(
            "next_scan_in_sec".to_owned(),
            next_in.map_or(Value::Null, Value::from),
        );
        map.insert("refresh_cooldown_sec".to_owned(), Value::from(cooldown));
        map.insert(
            "device_count".to_owned(),
            Value::from(self.cache.content().devices.len()),
        );
        map.insert(
            "segment_count".to_owned(),
            Value::from(self.cache.content().segments.len()),
        );
        map.insert(
            "finding_count".to_owned(),
            Value::from(self.cache.content().findings.len()),
        );
        map
    }

    fn rpc_get(&self, args: &Value) -> Map<String, Value> {
        let since = args.get("since").and_then(Value::as_u64);
        let status = SnapshotStatus {
            enabled: self.cfg.enabled,
            ha_role: self.ha_state.role,
            scan_state: self.scan_state,
            last_scan_start: self.last_scan_start,
            last_scan_end: self.last_scan_end,
        };
        self.cache.render_get_response(since, &status)
    }

    fn rpc_refresh(&mut self) -> Map<String, Value> {
        let (accepted, reason) = self.start_active_cycle(true);
        let cooldown = self.refresh_cooldown_remaining(monotonic_secs());
        let mut map = Map::new();
        map.insert("accepted".to_owned(), Value::Bool(accepted));
        map.insert("reason".to_owned(), Value::from(reason));
        map.insert("cooldown_sec".to_owned(), Value::from(cooldown));
        map
    }

    fn rpc_set_alias(&mut self, args: &Value) -> (Option<Map<String, Value>>, u32) {
        let Some(mac_str) = args.get("mac").and_then(Value::as_str) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };
        let Some(mac) = MacAddr::parse(mac_str).filter(|m| m.is_usable_unicast()) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };
        let raw_name = args.get("name").and_then(Value::as_str).unwrap_or("");
        let Some(name) = validate_alias(raw_name) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };
        let kind = args
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if !is_valid_device_kind(kind) {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        }

        let prev_entry = self.cfg.devices.get(&mac).cloned();
        let entry = self.cfg.devices.entry(mac).or_default();
        entry.name.clone_from(&name);
        kind.clone_into(&mut entry.kind);
        if entry.name.is_empty() && entry.kind.is_empty() && !entry.known {
            self.cfg.devices.remove(&mac);
        }

        if let Err(e) = self.cfg.write_atomic(&self.paths.config) {
            // Roll back in-memory mutation if persistence failed.
            if let Some(prev) = prev_entry {
                self.cfg.devices.insert(mac, prev);
            } else {
                self.cfg.devices.remove(&mac);
            }
            self.logger
                .warn(&format!("set_alias UCI write failed: {e}"));
            return (None, UBUS_STATUS_UNKNOWN_ERROR);
        }

        self.rebuild_model();

        let mut map = Map::new();
        map.insert("ok".to_owned(), Value::Bool(true));
        map.insert("mac".to_owned(), Value::from(mac.to_string()));
        map.insert("name".to_owned(), Value::from(name));
        map.insert("kind".to_owned(), Value::from(kind));
        map.insert("version".to_owned(), Value::from(self.cache.version()));
        (Some(map), UBUS_STATUS_OK)
    }

    fn rpc_ack(&mut self, args: &Value) -> (Option<Map<String, Value>>, u32) {
        let Some(arr) = args.get("macs").and_then(Value::as_array) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };
        if arr.is_empty() || arr.len() > MAX_ACK_BATCH {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        }
        let mut parsed_macs = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return (None, UBUS_STATUS_INVALID_ARGUMENT);
            };
            let Some(mac) = MacAddr::parse(s).filter(|m| m.is_usable_unicast()) else {
                return (None, UBUS_STATUS_INVALID_ARGUMENT);
            };
            parsed_macs.push(mac);
        }

        let prev_devices = self.cfg.devices.clone();
        for &mac in &parsed_macs {
            self.cfg.devices.entry(mac).or_default().known = true;
        }
        if let Err(e) = self.cfg.write_atomic(&self.paths.config) {
            self.cfg.devices = prev_devices;
            self.logger.warn(&format!("ack UCI write failed: {e}"));
            return (None, UBUS_STATUS_UNKNOWN_ERROR);
        }

        self.rebuild_model();

        let mut map = Map::new();
        map.insert("ok".to_owned(), Value::Bool(true));
        map.insert("acknowledged".to_owned(), Value::from(parsed_macs.len()));
        map.insert("version".to_owned(), Value::from(self.cache.version()));
        (Some(map), UBUS_STATUS_OK)
    }

    fn refresh_cooldown_remaining(&self, now_mono: u64) -> u64 {
        let Some(prev) = self.last_refresh_mono_sec else {
            return 0;
        };
        let elapsed = now_mono.saturating_sub(prev);
        REFRESH_COOLDOWN_SEC.saturating_sub(elapsed)
    }

    fn poll_ubus_sources(&mut self) {
        let mut changed = false;
        if self.poll_netifd() {
            changed = true;
        }
        if self.poll_odhcpd() {
            changed = true;
        }
        if self.poll_ha_cluster() {
            changed = true;
        }
        if self.refresh_ha_state() {
            changed = true;
        }
        if changed {
            self.rebuild_model();
        }
    }

    fn poll_netifd(&mut self) -> bool {
        let Some(conn) = self.ubus.as_mut() else {
            return false;
        };
        match conn.call("network.interface", "dump", &Map::new(), UBUS_TIMEOUT_MS) {
            Ok(val) => {
                let parsed = parse_netifd_dump(&val);
                if parsed == self.netifd_ifaces {
                    false
                } else {
                    self.netifd_ifaces = parsed;
                    true
                }
            }
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => false,
            Err(e) => {
                self.logger
                    .debug(&format!("network.interface dump failed: {e}"));
                false
            }
        }
    }

    fn poll_odhcpd(&mut self) -> bool {
        let Some(conn) = self.ubus.as_mut() else {
            return false;
        };
        match conn.call("dhcp", "ipv6leases", &Map::new(), UBUS_TIMEOUT_MS) {
            Ok(val) => {
                let parsed = parse_odhcpd_ipv6leases(&val, unix_epoch_secs());
                let same = parsed.len() == self.leases.odhcpd.len()
                    && parsed.iter().zip(self.leases.odhcpd.iter()).all(
                        |((ip_a, a), (ip_b, b))| {
                            ip_a == ip_b && a.mac == b.mac && a.hostname == b.hostname
                        },
                    );
                self.leases.odhcpd = parsed;
                !same
            }
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => {
                if self.leases.odhcpd.is_empty() {
                    false
                } else {
                    self.leases.odhcpd.clear();
                    true
                }
            }
            Err(e) => {
                self.logger.debug(&format!("dhcp ipv6leases failed: {e}"));
                false
            }
        }
    }

    fn poll_ha_cluster(&mut self) -> bool {
        let Some(conn) = self.ubus.as_mut() else {
            return self.ha_ubus_last.take().is_some();
        };
        let mut args = Map::new();
        if let Some(sid) = read_rpcd_session_id(&self.paths.rpcd_session) {
            args.insert("ubus_rpc_session".to_owned(), Value::String(sid));
        }
        let next = match conn.call("ha-cluster", "status", &args, UBUS_TIMEOUT_MS) {
            Ok(val) => parse_ha_cluster_status(&val),
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => None,
            Err(e) => {
                self.logger.debug(&format!("ha-cluster status failed: {e}"));
                None
            }
        };
        if next == self.ha_ubus_last {
            false
        } else {
            self.ha_ubus_last = next;
            true
        }
    }

    fn refresh_ha_state(&mut self) -> bool {
        let prev_role = self.ha_state.role;
        let prev_vips = self.ha_state.vips.clone();
        let prev_peers = self.ha_state.peers.clone();
        let prev_peer_addrs = self.ha_state.peer_addresses.clone();
        self.ha_state.update(
            self.ha_uci.as_ref(),
            self.ha_ubus_last.as_ref(),
            &self.netlink_state,
            monotonic_secs(),
        );
        if prev_role != self.ha_state.role {
            self.logger.info(&format!(
                "HA role transition: {} -> {}",
                prev_role.as_str(),
                self.ha_state.role.as_str()
            ));
            if self.ha_state.role.allows_active_probe() {
                self.update_idle_scan_state();
            } else {
                self.abort_all_probes();
            }
        }
        prev_role != self.ha_state.role
            || prev_vips != self.ha_state.vips
            || prev_peers != self.ha_state.peers
            || prev_peer_addrs != self.ha_state.peer_addresses
    }

    fn reload_all_files(&mut self) {
        self.load_daemon_config();
        self.load_firewall_zones();
        self.load_dhcp_uci();
        self.load_ha_uci();
        let now_epoch = unix_epoch_secs();
        self.leases.dnsmasq = load_dnsmasq_file(&self.dnsmasq_leasefile, now_epoch);
        self.leases.kea = load_kea_files(&self.paths.kea_leases, now_epoch);
        self.refresh_ha_state();
        self.update_idle_scan_state();
    }

    fn load_daemon_config(&mut self) {
        match read_bounded_file(&self.paths.config) {
            Ok(text) => self.cfg = DaemonConfig::parse_uci(&text),
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read config {}: {e}",
                        self.paths.config.display()
                    ));
                }
                self.cfg = DaemonConfig::default();
            }
        }
    }

    fn load_firewall_zones(&mut self) {
        match read_bounded_file(&self.paths.firewall) {
            Ok(text) => {
                let zones = parse_firewall_zones(&text);
                self.has_firewall_zones = !zones.is_empty();
                self.zone_map = map_interfaces_to_zones(&zones);
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read firewall {}: {e}",
                        self.paths.firewall.display()
                    ));
                }
                self.has_firewall_zones = false;
                self.zone_map.clear();
            }
        }
    }

    fn load_dhcp_uci(&mut self) {
        match read_bounded_file(&self.paths.dhcp) {
            Ok(text) => {
                let parsed = parse_dhcp_uci(&text);
                self.leases.static_hosts = parsed.static_hosts;
                if let Some(lf) = parsed.leasefile {
                    self.dnsmasq_leasefile = lf;
                }
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read dhcp UCI {}: {e}",
                        self.paths.dhcp.display()
                    ));
                }
                self.leases.static_hosts.clear();
            }
        }
    }

    fn load_ha_uci(&mut self) {
        match read_bounded_file(&self.paths.ha_config) {
            Ok(text) => self.ha_uci = Some(parse_ha_cluster_uci(&text)),
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read ha-cluster UCI {}: {e}",
                        self.paths.ha_config.display()
                    ));
                }
                self.ha_uci = None;
            }
        }
    }

    fn setup_inotify_watches(&mut self) {
        let Some(ref ino) = self.inotify else {
            return;
        };
        let mut dirs = BTreeSet::new();
        for p in [
            &self.paths.config,
            &self.paths.firewall,
            &self.paths.dhcp,
            &self.paths.ha_config,
            &self.dnsmasq_leasefile,
            &self.paths.kea_leases,
        ] {
            if let Some(parent) = p.parent() {
                dirs.insert(parent.to_path_buf());
            }
            if let Ok(real) = std::fs::canonicalize(p) {
                if let Some(parent) = real.parent() {
                    dirs.insert(parent.to_path_buf());
                }
            }
        }
        for dir in dirs {
            if let Ok(wd) = ino.add_watch(&dir) {
                self.watched_dirs.insert(wd, dir);
            }
        }
    }

    fn rebuild_model(&mut self) {
        let inputs = BuildInputs {
            local_hostname: &self.local_hostname,
            cfg: &self.cfg,
            netlink: &self.netlink_state,
            netifd: &self.netifd_ifaces,
            zone_map: &self.zone_map,
            has_firewall_zones: self.has_firewall_zones,
            leases: &self.leases,
            ha: &self.ha_state,
            arp_seen: &self.arp_seen,
            ping_results: &self.ping_results,
            now_epoch: unix_epoch_secs(),
        };
        if self.cache.rebuild(&inputs) && !self.snapshot_timer_armed {
            let delay_sec = self.cache.next_flush_delay_sec(monotonic_secs()).max(1);
            if self
                .snapshot_timer
                .arm_oneshot_ms(delay_sec.saturating_mul(1000))
                .is_ok()
            {
                self.snapshot_timer_armed = true;
            }
        }
    }

    fn arm_scan_timer(&mut self, delay_ms: u64) {
        let ms = delay_ms.max(1000);
        let _ = self.scan_timer.arm_oneshot_ms(ms);
        self.next_scan_mono_sec = Some(monotonic_secs().saturating_add(ms / 1000));
    }

    fn update_idle_scan_state(&mut self) {
        if self.scheduler.is_some() {
            self.scan_state = ScanState::Probing;
        } else if !self.cfg.enabled {
            self.scan_state = ScanState::Disabled;
        } else if !self.ha_state.role.allows_active_probe() {
            self.scan_state = ScanState::StandbyBackup;
        } else {
            self.scan_state = ScanState::Idle;
        }
    }
}

fn select_cycle_source_ip(
    subnets: &[(u32, Ipv4Cidr, Ipv4Addr)],
    ifindex: u32,
    target_ip: Ipv4Addr,
) -> Option<Ipv4Addr> {
    subnets
        .iter()
        .find(|&&(idx, cidr, _)| idx == ifindex && cidr.contains(target_ip))
        .map(|&(_, _, src_ip)| src_ip)
}

fn file_name_str(path: &Path) -> Option<&str> {
    path.file_name().and_then(|s| s.to_str())
}

fn read_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or_else(|| "openwrt".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ubus_methods_match_api_spec() {
        let names: Vec<&str> = UBUS_METHODS.iter().map(|m| m.name).collect();
        assert_eq!(names, vec!["status", "get", "refresh", "set_alias", "ack"]);
    }

    #[test]
    fn multi_subnet_bridge_selects_matching_subnet_source_ip() {
        let subnets = vec![
            (
                10,
                Ipv4Cidr::parse("192.0.2.0/24").expect("cidr1"),
                Ipv4Addr::new(192, 0, 2, 1),
            ),
            (
                10,
                Ipv4Cidr::parse("198.51.100.0/24").expect("cidr2"),
                Ipv4Addr::new(198, 51, 100, 1),
            ),
        ];
        assert_eq!(
            select_cycle_source_ip(&subnets, 10, Ipv4Addr::new(192, 0, 2, 10)),
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            select_cycle_source_ip(&subnets, 10, Ipv4Addr::new(198, 51, 100, 16)),
            Some(Ipv4Addr::new(198, 51, 100, 1))
        );
        assert_eq!(
            select_cycle_source_ip(&subnets, 10, Ipv4Addr::new(203, 0, 113, 5)),
            None
        );
    }
}
