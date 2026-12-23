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
use crate::fingerprint::{FingerprintEngine, MAX_CONCURRENT as FP_MAX_CONCURRENT, TOKEN_FP_BASE};
use crate::ha::{parse_ha_cluster_status, HaRole, HaState, HaStatusPayload};
use crate::ha_sync::{
    build_ha_inventory, build_ha_peer_node, load_ha_peer_file, load_ha_state_file,
    write_ha_peer_file, write_ha_state_file, HaDeviceRecord, HaNodeSnapshot, HaUplinkSnapshot,
};
use crate::leases::{load_dnsmasq_file, load_kea_files, parse_odhcpd_ipv6leases, LeaseTable};
use crate::lldp::{parse_lldp_tlvs, parse_lldp_ubus_json, LldpNeighbor, LldpSocket, LldpTable};
use crate::model::{
    ArpObservation, BuildInputs, ModelCache, PingObservation, ScanState, SnapshotStatus,
    SCHEMA_VERSION,
};
use crate::netifd::{map_interfaces_to_zones, parse_netifd_dump, NetifdInterface, ZoneAssignment};
use crate::netlink::{dump_all, DrainStatus, LinkKind, NetlinkEvent, NetlinkMonitor, NetlinkState};
use crate::probe::{
    build_probe_plans, evaluate_ipv4_segment, send_ipv6_all_nodes_echo, ArpSocket, Icmpv4Socket,
    ProbeContext, ProbeScheduler, SegmentEligibility, ICMP_REPLY_TIMEOUT_MS, REFRESH_COOLDOWN_SEC,
};
use crate::sources::{
    parse_apcontroller_status, parse_hostapd_bss, parse_mwan3_status, AccessPointInfo,
    Mwan3InterfaceStatus, OuiCache, WifiClientInfo, WifiSnapshot, DEFAULT_OUI_PATH,
};
use crate::syslog::Logger;
use crate::types::{
    monotonic_millis, monotonic_secs, unix_epoch_secs, Ipv4Cidr, MacAddr, SplitMix64,
};
use crate::ubus::{
    read_rpcd_session_id, MethodArg, MethodSpec, UbusConn, UbusError, UbusIncoming,
    BLOBMSG_TYPE_ARRAY, BLOBMSG_TYPE_INT32, BLOBMSG_TYPE_INT64, BLOBMSG_TYPE_INT8,
    BLOBMSG_TYPE_STRING, UBUS_STATUS_INVALID_ARGUMENT, UBUS_STATUS_METHOD_NOT_FOUND,
    UBUS_STATUS_NOT_FOUND, UBUS_STATUS_OK, UBUS_STATUS_UNKNOWN_ERROR,
};
use crate::uci::{
    generate_group_id, is_valid_device_kind, link_target_base, parse_dhcp_uci,
    parse_firewall_zones, parse_ha_cluster_uci, parse_kea_reservations_uci, parse_wireguard_uci,
    read_bounded_file, resolve_active_static_hosts, validate_alias, validate_group_id,
    validate_link_target, DaemonConfig, DeviceGroup, DeviceOverride, DhcpUci, HaClusterUci,
    KeaReservationsUci, WireguardPeerUci, MAX_DEVICE_GROUPS, MAX_DEVICE_LINKS, MAX_GROUP_MEMBERS,
    MAX_SWITCH_PORTS,
};
use crate::wireguard::{
    merge_wireguard_state, query_wireguard_devices, RawWgDevice, WireguardInterfaceView,
};
use crate::VERSION;

// Epoll dispatch tokens.
const TOKEN_SIGNAL: u64 = 1;
const TOKEN_NETLINK: u64 = 2;
const TOKEN_INOTIFY: u64 = 3;
const TOKEN_UBUS: u64 = 4;
const TOKEN_ARP: u64 = 5;
const TOKEN_ICMP: u64 = 6;
const TOKEN_LLDP: u64 = 7;
const TOKEN_SCAN_TIMER: u64 = 10;
const TOKEN_PROBE_TICK: u64 = 11;
const TOKEN_SOURCE_TIMER: u64 = 12;
const TOKEN_SNAPSHOT_TIMER: u64 = 13;
const TOKEN_UBUS_RECONNECT: u64 = 14;
const TOKEN_FP_TIMER: u64 = 15;
const TOKEN_PUBLISH: u64 = 16;

const UBUS_TIMEOUT_MS: i32 = 1500;
const INITIAL_SCAN_DELAY_MS: u64 = 5_000;
const SOURCE_POLL_MS: u64 = 60_000;
const APCONTROLLER_POLL_SEC: u64 = 120;
const HA_INITIAL_EXPORT_DELAY_SEC: u64 = 60;
const HA_PEER_INITIAL_EXPORT_DELAY_SEC: u64 = 15;
const MAX_ARP_OBSERVATIONS: usize = 8192;
const MAX_ACK_BATCH: usize = 256;

const UBUS_OBJECT_NAME: &str = "network-topology";

const GET_ARGS: &[MethodArg] = &[
    MethodArg {
        name: "since",
        blob_type: BLOBMSG_TYPE_INT64,
    },
    MethodArg {
        name: "cursor",
        blob_type: BLOBMSG_TYPE_INT64,
    },
    MethodArg {
        name: "snapshot_version",
        blob_type: BLOBMSG_TYPE_INT64,
    },
];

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
    MethodArg {
        name: "links",
        blob_type: BLOBMSG_TYPE_ARRAY,
    },
    MethodArg {
        name: "switch_ports",
        blob_type: BLOBMSG_TYPE_INT32,
    },
    MethodArg {
        name: "switch_only_linked",
        blob_type: BLOBMSG_TYPE_INT8,
    },
];

const SET_GROUP_ARGS: &[MethodArg] = &[
    MethodArg {
        name: "id",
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
    MethodArg {
        name: "primary_mac",
        blob_type: BLOBMSG_TYPE_STRING,
    },
    MethodArg {
        name: "members",
        blob_type: BLOBMSG_TYPE_ARRAY,
    },
    MethodArg {
        name: "delete",
        blob_type: BLOBMSG_TYPE_INT8,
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
    MethodSpec {
        name: "sync_state",
        args: &[],
    },
    MethodSpec {
        name: "set_group",
        args: SET_GROUP_ARGS,
    },
];

/// Configurable filesystem and socket paths for the daemon.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub config: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub ha_state_file: PathBuf,
    pub ha_peer_file: PathBuf,
    pub firewall: PathBuf,
    pub dhcp: PathBuf,
    pub ha_config: PathBuf,
    pub wg_config: PathBuf,
    pub oui_file: PathBuf,
    pub kea_leases: PathBuf,
    pub kea_reservations: PathBuf,
    pub state_file: PathBuf,
    pub ubus_socket: Option<PathBuf>,
    pub rpcd_session: PathBuf,
}

impl Default for DaemonPaths {
    fn default() -> Self {
        Self {
            config: PathBuf::from("/etc/config/network-topology"),
            backup_dir: Some(PathBuf::from("/etc/network-topology")),
            ha_state_file: PathBuf::from("/etc/config/network-topology_state"),
            ha_peer_file: PathBuf::from("/etc/config/network-topology_peer"),
            firewall: PathBuf::from("/etc/config/firewall"),
            dhcp: PathBuf::from("/etc/config/dhcp"),
            ha_config: PathBuf::from("/etc/config/ha-cluster"),
            wg_config: PathBuf::from("/etc/config/network"),
            oui_file: PathBuf::from(DEFAULT_OUI_PATH),
            kea_leases: PathBuf::from("/var/lib/kea/kea-leases4.csv"),
            kea_reservations: PathBuf::from("/tmp/network-topology-ro/kea-reservations"),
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
#[allow(clippy::struct_excessive_bools)]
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
    dhcp_uci: DhcpUci,
    kea_reservations: KeaReservationsUci,
    leases: LeaseTable,
    ha_uci: Option<HaClusterUci>,
    ha_ubus_last: Option<HaStatusPayload>,
    ha_sample_sec: Option<u64>,
    ha_rpc_valid: bool,
    synced: bool,
    last_mwan_sec: Option<u64>,
    publish_timer: TimerFd,
    batch_start: Option<u64>,
    diagnostic_dirty: bool,
    sent_arp: BTreeSet<(u32, Ipv4Addr)>,
    ha_state: HaState,
    arp_seen: BTreeMap<IpAddr, ArpObservation>,
    ping_results: BTreeMap<IpAddr, PingObservation>,
    // Optional Goal 2 sources
    hostapd_snap: WifiSnapshot,
    apcontroller_snap: WifiSnapshot,
    last_apcontroller_mono_sec: Option<u64>,
    mwan3_status: BTreeMap<String, Mwan3InterfaceStatus>,
    wg_uci_peers: Vec<WireguardPeerUci>,
    wg_kernel_devs: Vec<RawWgDevice>,
    wg_genl_permitted: bool,
    wg_views: Vec<WireguardInterfaceView>,
    lldp_table: LldpTable,
    lldp_ubus_neighbors: Vec<LldpNeighbor>,
    oui_cache: OuiCache,
    fingerprints: FingerprintEngine,
    ha_peer_inventory: BTreeMap<MacAddr, HaDeviceRecord>,
    ha_peer_exported_at: Option<u64>,
    ha_state_node: Option<HaNodeSnapshot>,
    ha_state_uplinks: Vec<HaUplinkSnapshot>,
    ha_peer_file_node: Option<HaNodeSnapshot>,
    ha_peer_file_uplinks: Vec<HaUplinkSnapshot>,
    last_ha_loaded_digest: Option<u64>,
    last_ha_export_digest: Option<u64>,
    last_ha_export_mono_sec: Option<u64>,
    last_ha_export_epoch: Option<u64>,
    last_ha_peer_loaded_digest: Option<u64>,
    last_ha_peer_export_digest: Option<u64>,
    last_ha_peer_export_mono_sec: Option<u64>,
    last_ha_peer_export_epoch: Option<u64>,
    cache: ModelCache,

    // Active probing state
    scan_state: ScanState,
    scheduler: Option<ProbeScheduler>,
    cycle_src_subnets: Vec<(u32, Ipv4Cidr, Ipv4Addr)>,
    icmp_queue: VecDeque<PendingIcmp>,
    icmp_sent_in_cycle: BTreeSet<Ipv4Addr>,
    pending_icmp: BTreeMap<Ipv4Addr, (u64, u16)>,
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
    ubus_hostapd_sub_id: Option<u32>,
    subscribed_hostapd_ids: BTreeSet<u32>,
    ubus_backoff_sec: u64,
    arp_sock: Option<ArpSocket>,
    icmp_sock: Option<Icmpv4Socket>,
    lldp_sock: Option<LldpSocket>,
    scan_timer: TimerFd,
    probe_timer: TimerFd,
    source_timer: TimerFd,
    snapshot_timer: TimerFd,
    snapshot_timer_armed: bool,
    ubus_reconnect_timer: TimerFd,
    fp_timer: TimerFd,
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
        let fp_timer = TimerFd::new()?;

        epoll.add(scan_timer.as_raw_fd(), TOKEN_SCAN_TIMER, EPOLL_IN)?;
        epoll.add(probe_timer.as_raw_fd(), TOKEN_PROBE_TICK, EPOLL_IN)?;
        epoll.add(source_timer.as_raw_fd(), TOKEN_SOURCE_TIMER, EPOLL_IN)?;
        epoll.add(snapshot_timer.as_raw_fd(), TOKEN_SNAPSHOT_TIMER, EPOLL_IN)?;
        epoll.add(
            ubus_reconnect_timer.as_raw_fd(),
            TOKEN_UBUS_RECONNECT,
            EPOLL_IN,
        )?;
        epoll.add(fp_timer.as_raw_fd(), TOKEN_FP_TIMER, EPOLL_IN)?;

        let publish_timer = TimerFd::new()?;
        epoll.add(publish_timer.as_raw_fd(), TOKEN_PUBLISH, EPOLL_IN)?;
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

        let (netlink_state, synced) = match dump_all() {
            Ok(st) => (st, netlink_mon.is_some()),
            Err(e) => {
                logger.warn(&format!("initial netlink dump failed: {e}"));
                (NetlinkState::default(), false)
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

        let lldp_sock = match LldpSocket::open() {
            Ok(sock) => {
                epoll.add(sock.as_raw_fd(), TOKEN_LLDP, EPOLL_IN)?;
                Some(sock)
            }
            Err(e) => {
                logger.debug(&format!("passive LLDP AF_PACKET socket unavailable: {e}"));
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

        let oui_cache = OuiCache::new(paths.oui_file.clone());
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
            dhcp_uci: DhcpUci::default(),
            kea_reservations: KeaReservationsUci::default(),
            leases: LeaseTable::default(),
            ha_uci: None,
            ha_ubus_last: None,
            ha_sample_sec: None,
            ha_rpc_valid: false,
            synced,
            last_mwan_sec: None,
            publish_timer,
            batch_start: None,
            diagnostic_dirty: false,
            sent_arp: BTreeSet::new(),
            ha_state: HaState::default(),
            arp_seen: BTreeMap::new(),
            ping_results: BTreeMap::new(),
            hostapd_snap: WifiSnapshot::default(),
            apcontroller_snap: WifiSnapshot::default(),
            last_apcontroller_mono_sec: None,
            mwan3_status: BTreeMap::new(),
            wg_uci_peers: Vec::new(),
            wg_kernel_devs: Vec::new(),
            wg_genl_permitted: true,
            wg_views: Vec::new(),
            lldp_table: LldpTable::default(),
            lldp_ubus_neighbors: Vec::new(),
            oui_cache,
            fingerprints: FingerprintEngine::default(),
            ha_peer_inventory: BTreeMap::new(),
            ha_peer_exported_at: None,
            ha_state_node: None,
            ha_state_uplinks: Vec::new(),
            ha_peer_file_node: None,
            ha_peer_file_uplinks: Vec::new(),
            last_ha_loaded_digest: None,
            last_ha_export_digest: None,
            last_ha_export_mono_sec: None,
            last_ha_export_epoch: None,
            last_ha_peer_loaded_digest: None,
            last_ha_peer_export_digest: None,
            last_ha_peer_export_mono_sec: None,
            last_ha_peer_export_epoch: None,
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
            ubus_hostapd_sub_id: None,
            subscribed_hostapd_ids: BTreeSet::new(),
            ubus_backoff_sec: 1,
            arp_sock,
            icmp_sock,
            lldp_sock,
            scan_timer,
            probe_timer,
            source_timer,
            snapshot_timer,
            snapshot_timer_armed: false,
            ubus_reconnect_timer,
            fp_timer,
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
            self.drain_deferred_ubus();
            self.sync_ubus_epoll_interest();
            if !self.running {
                break;
            }
            let n = self.epoll.wait(&mut events, -1)?;
            for ev in &events[..n] {
                self.dispatch_event(*ev);
                if !self.running {
                    break;
                }
            }
            self.drain_deferred_ubus();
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
        // Flush HA inventory on MASTER if meaningful changes occurred since last export.
        let _ = self.maybe_export_ha_state(true);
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
            TOKEN_LLDP => self.handle_lldp_frames(),
            TOKEN_SCAN_TIMER => {
                let _ = self.scan_timer.drain();
                self.start_active_cycle(false);
                self.arm_scan_timer(self.cfg.interval_sec.saturating_mul(1000));
            }
            TOKEN_PROBE_TICK => {
                let _ = self.probe_timer.drain();
                self.step_active_probe();
            }
            TOKEN_PUBLISH => {
                let _ = self.publish_timer.drain();
                if self.batch_start.take().is_some() {
                    self.rebuild_model();
                }
            }
            TOKEN_SOURCE_TIMER => {
                let _ = self.source_timer.drain();
                if !self.synced && self.netlink_mon.is_some() {
                    self.resync_netlink();
                }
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
            TOKEN_FP_TIMER => {
                let _ = self.fp_timer.drain();
                self.step_fingerprinting();
            }
            t if t >= TOKEN_FP_BASE
                && t < TOKEN_FP_BASE + u64::try_from(FP_MAX_CONCURRENT).unwrap_or(2) =>
            {
                let slot = usize::try_from(t - TOKEN_FP_BASE).unwrap_or(0);
                self.handle_fp_socket_event(slot, ev.events);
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
                    self.synced = false;
                    self.abort_all_probes();
                    return;
                }
            },
            None => return,
        };

        if status == DrainStatus::OverflowNeedResync {
            self.resync_netlink();
            return;
        }
        let mut changed = false;
        let mut addr_or_del_changed = false;
        let mut abort_ifindices: BTreeSet<u32> = BTreeSet::new();
        for ev in events {
            let link_abort_ifindex = match &ev {
                NetlinkEvent::NewLink(link) => {
                    self.netlink_state.links.get(&link.ifindex).and_then(|old| {
                        let affects_probe = !link.is_oper_up()
                            || old.name != link.name
                            || old.mac != link.mac
                            || old.master_ifindex != link.master_ifindex;
                        affects_probe.then_some(link.ifindex)
                    })
                }
                NetlinkEvent::DelLink { ifindex } => Some(*ifindex),
                _ => None,
            };
            let is_addr = matches!(&ev, NetlinkEvent::NewAddr(_) | NetlinkEvent::DelAddr { .. });
            if let NetlinkEvent::NewNeigh(n) = &ev {
                if let IpAddr::V4(ip) = n.ip {
                    if n.state.is_active() {
                        self.fingerprints
                            .reconcile(&self.epoll, ip, n.ifindex, n.mac);
                        if self
                            .arp_seen
                            .get(&n.ip)
                            .is_some_and(|o| Some(o.mac) != n.mac || o.ifindex != n.ifindex)
                        {
                            self.arp_seen.remove(&n.ip);
                            self.ping_results.remove(&n.ip);
                            self.pending_icmp.remove(&ip);
                            self.icmp_queue.retain(|q| q.target_ip != ip);
                            changed = true;
                        }
                    }
                }
                self.diagnostic_dirty = true;
            }
            if self.netlink_state.apply(ev) {
                addr_or_del_changed |= is_addr;
                if let Some(idx) = link_abort_ifindex {
                    abort_ifindices.insert(idx);
                }
                changed = true;
            }
        }
        if addr_or_del_changed {
            self.abort_all_probes();
            self.refresh_ha_state();
        } else if !abort_ifindices.is_empty() {
            let touches_active_probe = abort_ifindices.iter().any(|&idx| {
                self.cycle_src_subnets.iter().any(|&(c, _, _)| c == idx)
                    || self.icmp_queue.iter().any(|q| q.ifindex == idx)
            });
            if touches_active_probe {
                self.abort_all_probes();
            }
            self.refresh_ha_state();
        }
        if changed {
            self.defer_publication();
        }
    }

    fn resync_netlink(&mut self) {
        self.abort_all_probes();
        self.synced = false;
        if let Ok(state) = dump_all() {
            self.netlink_state = state;
            self.synced = true;
            self.refresh_ha_state();
            self.rebuild_model();
        }
    }

    fn defer_publication(&mut self) {
        let now = monotonic_millis();
        let start = *self.batch_start.get_or_insert(now);
        let delay = 1000_u64.saturating_sub(now.saturating_sub(start)).min(250);
        if delay == 0 || self.publish_timer.arm_oneshot_ms(delay).is_err() {
            self.rebuild_model();
        }
    }

    fn active_allowed(&self) -> bool {
        self.cfg.enabled
            && self.synced
            && self.ubus.is_some()
            && self.ha_rpc_valid
            && self.ha_state.role.allows_active_probe()
            && (!self.ha_state.ha_present
                || self
                    .ha_sample_sec
                    .is_some_and(|ts| monotonic_secs().saturating_sub(ts) <= 90))
    }

    fn target_allowed(&self, idx: u32, src: Ipv4Addr, target: Ipv4Addr) -> bool {
        let ip = IpAddr::V4(target);
        self.active_allowed()
            && !self.cfg.excludes_address(ip)
            && !self.ha_state.vips.contains(&ip)
            && !self.ha_state.peer_addresses.contains(&ip)
            && !self.netlink_state.addrs.values().any(|a| a.ip == ip)
            && !self
                .ha_state
                .is_forbidden_probe_source(IpAddr::V4(src), idx, &self.netlink_state)
    }

    fn abort_all_probes(&mut self) {
        self.sent_arp.clear();
        self.fingerprints.abort_all(&self.epoll);
        let _ = self.fp_timer.disarm();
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

    #[allow(clippy::too_many_lines)]
    fn handle_inotify(&mut self) {
        let mut events: Vec<InotifyEvent> = Vec::new();
        if let Some(ino) = self.inotify.as_ref() {
            let _ = ino.drain_events(&mut events);
        }
        if events.is_empty() {
            return;
        }

        let mut reload_cfg = false;
        let mut reload_ha_state = false;
        let mut reload_ha_peer = false;
        let mut reload_fw = false;
        let mut reload_dhcp = false;
        let mut reload_ha = false;
        let mut reload_wg = false;
        let mut reload_oui = false;
        let mut reload_dnsmasq = false;
        let mut reload_kea = false;
        let mut reload_kea_res = false;

        let cfg_name = file_name_str(&self.paths.config);
        let ha_state_name = file_name_str(&self.paths.ha_state_file);
        let ha_peer_name = file_name_str(&self.paths.ha_peer_file);
        let fw_name = file_name_str(&self.paths.firewall);
        let dhcp_name = file_name_str(&self.paths.dhcp);
        let ha_name = file_name_str(&self.paths.ha_config);
        let wg_name = file_name_str(&self.paths.wg_config);
        let oui_name = file_name_str(&self.paths.oui_file);
        let dnsmasq_name = file_name_str(&self.dnsmasq_leasefile);
        let kea_name = file_name_str(&self.paths.kea_leases);
        let kea_older_name = kea_name.map(|s| format!("{s}.2"));
        let kea_res_name = file_name_str(&self.paths.kea_reservations);

        for ev in events {
            let Some(ref name) = ev.name else {
                continue;
            };
            if Some(name.as_str()) == cfg_name {
                reload_cfg = true;
            }
            if Some(name.as_str()) == ha_state_name {
                reload_ha_state = true;
            }
            if Some(name.as_str()) == ha_peer_name {
                reload_ha_peer = true;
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
            if Some(name.as_str()) == wg_name {
                reload_wg = true;
            }
            if Some(name.as_str()) == oui_name {
                reload_oui = true;
            }
            if Some(name.as_str()) == dnsmasq_name {
                reload_dnsmasq = true;
            }
            if Some(name.as_str()) == kea_name || kea_older_name.as_deref() == Some(name.as_str()) {
                reload_kea = true;
            }
            if Some(name.as_str()) == kea_res_name {
                reload_kea_res = true;
            }
        }

        if reload_cfg || reload_fw || reload_ha {
            self.abort_all_probes();
        }
        if reload_cfg {
            self.load_daemon_config();
            if !self.cfg.enabled {
                self.abort_all_probes();
            }
            if !self.cfg.fingerprint {
                self.fingerprints.abort_all(&self.epoll);
                let _ = self.fp_timer.disarm();
            }
            self.arm_scan_timer(self.cfg.interval_sec.saturating_mul(1000));
            reload_ha_state = true;
            reload_ha_peer = true;
        }
        let ha_state_changed = (reload_ha_state && self.load_ha_state_file())
            | (reload_ha_peer && self.load_ha_peer_file());
        if reload_fw {
            self.load_firewall_zones();
        }
        if reload_dhcp {
            self.load_dhcp_uci();
            reload_dnsmasq = true;
        }
        if reload_kea_res {
            self.load_kea_reservations();
        }
        if reload_dhcp || reload_kea_res {
            self.recompute_static_hosts();
        }
        if reload_ha {
            self.load_ha_uci();
            self.refresh_ha_state();
            if !self.ha_state.role.allows_active_probe() {
                self.abort_all_probes();
            }
        }
        if reload_wg {
            self.load_wg_uci();
            self.refresh_wireguard_views();
        }
        if reload_oui {
            self.oui_cache.invalidate();
        }
        if reload_dnsmasq {
            self.leases.dnsmasq = load_dnsmasq_file(&self.dnsmasq_leasefile, unix_epoch_secs());
        }
        if reload_kea {
            self.leases.kea = load_kea_files(&self.paths.kea_leases, unix_epoch_secs());
        }

        if reload_cfg
            || ha_state_changed
            || reload_fw
            || reload_dhcp
            || reload_ha
            || reload_wg
            || reload_oui
            || reload_dnsmasq
            || reload_kea
            || reload_kea_res
        {
            if reload_cfg {
                self.poll_ubus_sources();
            }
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
            if !self.sent_arp.remove(&(r.ifindex, r.sender_ip)) {
                continue;
            }
            let Some(src_ip) =
                select_cycle_source_ip(&self.cycle_src_subnets, r.ifindex, r.sender_ip)
            else {
                continue;
            };
            if !self.target_allowed(r.ifindex, src_ip, r.sender_ip) {
                continue;
            }
            self.fingerprints
                .reconcile(&self.epoll, r.sender_ip, r.ifindex, Some(r.sender_mac));
            let prev = self.arp_seen.get(&ip).copied();
            if self.arp_seen.len() >= MAX_ARP_OBSERVATIONS && prev.is_none() {
                continue;
            }
            {
                self.arp_seen.insert(
                    ip,
                    ArpObservation {
                        mac: r.sender_mac,
                        ifindex: r.ifindex,
                        last_seen_epoch: now_epoch,
                    },
                );
                if prev.map_or(true, |p| p.mac != r.sender_mac || p.ifindex != r.ifindex) {
                    self.ping_results.remove(&ip);
                    changed = true;
                }
            }
            if self.icmp_sock.is_some()
                && !self.icmp_sent_in_cycle.contains(&r.sender_ip)
                && self.icmp_queue.len() < 1024
            {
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

        if changed {
            self.defer_publication();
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
        for (ip_v4, seq) in responders {
            if !self
                .pending_icmp
                .get(&ip_v4)
                .is_some_and(|&(_, expected)| expected == seq)
            {
                continue;
            }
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
            self.defer_publication();
        }
    }

    fn handle_lldp_frames(&mut self) {
        let mut frames = Vec::new();
        if let Some(sock) = self.lldp_sock.as_ref() {
            if let Err(e) = sock.drain_frames(&mut frames) {
                self.logger.debug(&format!("LLDP recv error: {e}"));
                return;
            }
        }
        if !self.cfg.source_lldp || frames.is_empty() {
            return;
        }
        let now_mono = monotonic_secs();
        let now_epoch = unix_epoch_secs();
        let mut changed = false;
        for (ifindex, payload) in frames {
            let local_if = self
                .netlink_state
                .link_name(ifindex)
                .map_or_else(|| format!("if{ifindex}"), str::to_owned);
            if let Some(neighbor) = parse_lldp_tlvs(&payload, &local_if, now_epoch) {
                if self.lldp_table.upsert(neighbor, now_mono) {
                    changed = true;
                }
            }
        }
        if changed {
            self.defer_publication();
        }
    }

    fn handle_fp_socket_event(&mut self, slot: usize, revents: u32) {
        if !self.cfg.fingerprint || !self.active_allowed() {
            self.fingerprints.abort_all(&self.epoll);
            let _ = self.fp_timer.disarm();
            return;
        }
        let now_ms = monotonic_millis();
        let now_epoch = unix_epoch_secs();
        let changed = self
            .fingerprints
            .handle_event(slot, revents, &self.epoll, now_ms, now_epoch);
        self.arm_fp_timer(now_ms);
        if changed {
            self.rebuild_model();
        }
    }

    fn step_fingerprinting(&mut self) {
        if !self.cfg.fingerprint || !self.active_allowed() {
            self.fingerprints.abort_all(&self.epoll);
            let _ = self.fp_timer.disarm();
            return;
        }
        let now_ms = monotonic_millis();
        let now_epoch = unix_epoch_secs();
        let changed = self.fingerprints.step(&self.epoll, now_ms, now_epoch);
        self.arm_fp_timer(now_ms);
        if changed {
            self.rebuild_model();
        }
    }

    fn arm_fp_timer(&self, now_ms: u64) {
        if let Some(deadline) = self.fingerprints.next_deadline_ms() {
            let delay = deadline.saturating_sub(now_ms).max(20);
            let _ = self.fp_timer.arm_oneshot_ms(delay);
        } else {
            let _ = self.fp_timer.disarm();
        }
    }

    fn schedule_fingerprints_for_alive_hosts(&mut self) {
        if !self.cfg.fingerprint || !self.active_allowed() {
            return;
        }
        let ctx = ProbeContext {
            interfaces: &self.netifd_ifaces,
            zone_map: &self.zone_map,
            has_firewall_zones: self.has_firewall_zones,
            cfg: &self.cfg,
            netlink: &self.netlink_state,
            ha: &self.ha_state,
        };
        // Collect verified primary non-VIP source IP for each eligible non-WAN IPv4 segment.
        let mut eligible_subnets: Vec<(Ipv4Cidr, Ipv4Addr, u32)> = Vec::new();
        for iface in &self.netifd_ifaces {
            for v4 in &iface.ipv4_addrs {
                if let SegmentEligibility::Eligible {
                    src_ip, ifindex, ..
                } = evaluate_ipv4_segment(iface, v4.cidr, v4.address, &ctx)
                {
                    eligible_subnets.push((v4.cidr, src_ip, ifindex));
                }
            }
        }
        let now_mono = monotonic_secs();
        let now_epoch = unix_epoch_secs();
        if !eligible_subnets.is_empty() {
            let mut candidates = BTreeMap::new();
            for n in self.netlink_state.neighbors.values() {
                if let (IpAddr::V4(ip), Some(mac)) = (n.ip, n.mac) {
                    if n.state.is_active() && mac.is_usable_unicast() {
                        candidates
                            .entry(ip)
                            .and_modify(|owner| *owner = None)
                            .or_insert(Some((n.ifindex, mac)));
                    }
                }
            }
            for (&ip, obs) in &self.arp_seen {
                if let IpAddr::V4(ip) = ip {
                    let owner = Some((obs.ifindex, obs.mac));
                    candidates
                        .entry(ip)
                        .and_modify(|o| {
                            if *o != owner {
                                *o = None;
                            }
                        })
                        .or_insert(owner);
                }
            }
            for (ip, owner) in candidates {
                let Some((idx, mac)) = owner else { continue };
                let mut matching = eligible_subnets
                    .iter()
                    .filter(|(cidr, _, dev)| *dev == idx && cidr.contains(ip));
                if let Some(&(_, src, _)) = matching.next() {
                    if matching.next().is_none() && self.target_allowed(idx, src, ip) {
                        self.fingerprints
                            .schedule_host(ip, src, idx, mac, now_mono, now_epoch);
                    }
                }
            }
        }
        self.schedule_local_wan_gateway_web_probes(now_mono, now_epoch);
        if self.fingerprints.has_work() {
            self.step_fingerprinting();
        }
    }

    /// Schedule standard HTTP (80) / HTTPS (443) web UI checks strictly for active WAN
    /// interfaces whose `gateway_v4` is a private RFC 1918 address (e.g. upstream ISP router
    /// or LTE/ONT modem). Public gateways, CGNAT, VIPs, excluded targets, and HA `BACKUP`
    /// nodes are never probed.
    fn schedule_local_wan_gateway_web_probes(&mut self, now_mono: u64, now_epoch: u64) {
        if !self.cfg.fingerprint || !self.active_allowed() || !self.has_firewall_zones {
            return;
        }
        let local_ips: Vec<IpAddr> = self.netlink_state.addrs.values().map(|a| a.ip).collect();
        for iface in &self.netifd_ifaces {
            if !iface.up || !crate::netifd::is_interface_wan(&iface.name, &self.zone_map) {
                continue;
            }
            let Some(gw_ip) = iface.gateway_v4 else {
                continue;
            };
            if !crate::fingerprint::is_local_wan_gateway_ipv4(gw_ip) {
                continue;
            }
            let Some(dev_name) = iface.effective_device() else {
                continue;
            };
            let zone_name = self.zone_map.get(&iface.name).map(|z| z.zone_name.as_str());
            if self.cfg.is_excluded(&iface.name, dev_name, zone_name, None)
                || self.cfg.excludes_address(IpAddr::V4(gw_ip))
                || self
                    .ha_state
                    .is_infrastructure_ip(IpAddr::V4(gw_ip), &local_ips)
            {
                continue;
            }
            let Some(link) = self.netlink_state.link_by_name(dev_name) else {
                continue;
            };
            if !link.is_oper_up() || link.ifindex == 0 {
                continue;
            }
            let Some(src_ip) = iface.ipv4_addrs.iter().find_map(|v4| {
                let ip_addr = IpAddr::V4(v4.address);
                if !v4.cidr.contains(gw_ip) || self.ha_state.vips.contains(&ip_addr) {
                    return None;
                }
                let primary_ok = self
                    .netlink_state
                    .addrs
                    .values()
                    .any(|a| a.ifindex == link.ifindex && a.ip == ip_addr && !a.is_secondary());
                primary_ok.then_some(v4.address)
            }) else {
                continue;
            };
            let gw_mac = self
                .netlink_state
                .neighbors
                .get(&(link.ifindex, IpAddr::V4(gw_ip)))
                .and_then(|n| n.mac)
                .filter(|m| m.is_usable_unicast())
                .unwrap_or(MacAddr::ZERO);
            self.fingerprints.schedule_web_only(
                gw_ip,
                src_ip,
                link.ifindex,
                gw_mac,
                now_mono,
                now_epoch,
            );
        }
    }

    fn start_active_cycle(&mut self, manual: bool) -> (bool, &'static str) {
        if !self.cfg.enabled {
            self.scan_state = ScanState::Disabled;
            return (false, "disabled");
        }
        if !self.active_allowed() {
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
        if !self.active_allowed() {
            self.scan_state = ScanState::StandbyBackup;
            return (false, "standby_backup");
        }

        let ctx = ProbeContext {
            interfaces: &self.netifd_ifaces,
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
        self.sent_arp.clear();
        self.icmp_queue.clear();
        self.icmp_sent_in_cycle.clear();
        self.pending_icmp.clear();

        // Record verified safe non-VIP source IP per (ifindex, subnet) and optionally emit 1 IPv6 ff02::1 echo.
        let mut v6_probed = BTreeSet::new();
        for p in &plans {
            self.cycle_src_subnets.push((p.ifindex, p.cidr, p.src_ip));
            if self.cfg.ipv6_probe
                && !self
                    .cfg
                    .exclude
                    .iter()
                    .any(|v| crate::types::Ipv6Cidr::parse(v).is_some())
                && v6_probed.insert(p.ifindex)
            {
                let _ = send_ipv6_all_nodes_echo(p.ifindex);
            }
        }

        let now_epoch = unix_epoch_secs();
        self.credit_fresh_reachable_neighbors(now_mono, now_epoch);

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
        self.last_scan_start = Some(now_epoch);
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

    /// Record kernel-verified `REACHABLE`/`PERMANENT` LAN neighbors skipped by `build_probe_plans`
    /// into `arp_seen` and the ICMP reachability queue so live hosts never flip offline when Linux
    /// ages `REACHABLE -> STALE` moments later.
    fn credit_fresh_reachable_neighbors(&mut self, now_mono: u64, now_epoch: u64) {
        let fresh: Vec<(u32, Ipv4Addr, MacAddr)> = self
            .netlink_state
            .neighbors
            .values()
            .filter_map(|n| {
                let (IpAddr::V4(ip), Some(mac)) = (n.ip, n.mac) else {
                    return None;
                };
                if n.state.is_probe_fresh()
                    && mac.is_usable_unicast()
                    && now_mono.saturating_sub(n.updated_mono_sec) < self.cfg.interval_sec
                {
                    Some((n.ifindex, ip, mac))
                } else {
                    None
                }
            })
            .collect();
        let mut changed = false;
        for (ifindex, target_ip, mac) in fresh {
            let Some(src_ip) = select_cycle_source_ip(&self.cycle_src_subnets, ifindex, target_ip)
            else {
                continue;
            };
            if !self.target_allowed(ifindex, src_ip, target_ip) {
                continue;
            }
            let ip = IpAddr::V4(target_ip);
            let prev = self.arp_seen.get(&ip).copied();
            if self.arp_seen.len() >= MAX_ARP_OBSERVATIONS && prev.is_none() {
                continue;
            }
            self.arp_seen.insert(
                ip,
                ArpObservation {
                    mac,
                    ifindex,
                    last_seen_epoch: now_epoch,
                },
            );
            if prev.map_or(true, |p| p.mac != mac || p.ifindex != ifindex) {
                self.ping_results.remove(&ip);
                changed = true;
            }
            if self.icmp_sock.is_some()
                && !self.icmp_sent_in_cycle.contains(&target_ip)
                && self.icmp_queue.len() < 1024
            {
                self.icmp_sent_in_cycle.insert(target_ip);
                self.icmp_queue.push_back(PendingIcmp {
                    ifindex,
                    src_ip,
                    target_ip,
                });
            }
        }
        if changed {
            self.defer_publication();
        }
    }

    fn step_active_probe(&mut self) {
        if !self.active_allowed() {
            self.abort_all_probes();
            return;
        }
        let now_ms = monotonic_millis();

        // 1. Send next paced ARP probe if scheduler is active.
        if let Some(next) = self.scheduler.as_mut().map(|s| s.poll_next(now_ms)) {
            match next {
                Ok(task) => {
                    if !self.target_allowed(task.ifindex, task.src_ip, task.target_ip) {
                        self.abort_all_probes();
                        return;
                    }
                    if let Some(sock) = self.arp_sock.as_ref() {
                        if let Err(e) = sock.send_request(&task) {
                            self.logger.debug(&format!(
                                "ARP send on ifindex {} failed: {e}",
                                task.ifindex
                            ));
                        } else if self.sent_arp.len() < MAX_ARP_OBSERVATIONS {
                            self.sent_arp.insert((task.ifindex, task.target_ip));
                        }
                    }
                    // Also respect global gap for any queued ICMP echoes.
                    let gap = u64::from(1000u32.div_ceil(self.cfg.total_rate.clamp(1, 50)));
                    self.next_icmp_send_ms = now_ms.saturating_add(gap);
                    if let Some(next_ms) = self
                        .scheduler
                        .as_ref()
                        .and_then(ProbeScheduler::next_wake_ms)
                    {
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
            if !self.target_allowed(ifindex, src_ip, target_ip) {
                self.abort_all_probes();
                return;
            }
            if let Some(sock) = self.icmp_sock.as_mut() {
                if let Ok(seq) = sock.send_echo(src_ip, ifindex, target_ip) {
                    self.pending_icmp.insert(target_ip, (now_ms, seq));
                }
            }
            let gap = u64::from(1000u32.div_ceil(self.cfg.total_rate.clamp(1, 50)));
            self.next_icmp_send_ms = now_ms.saturating_add(gap);
            let _ = self.probe_timer.arm_oneshot_ms(gap);
            return;
        }

        self.finish_pending_icmp(now_ms);
    }

    fn finish_pending_icmp(&mut self, now_ms: u64) {
        // 3. Finalize expired pending ICMP checks (marking silent_icmp hosts).
        let mut timed_out = Vec::new();
        let mut earliest_deadline = u64::MAX;
        for (&ip, &(sent_ms, _)) in &self.pending_icmp {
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
            self.sent_arp.clear();
            self.last_scan_end = Some(unix_epoch_secs());
            self.cycle_src_subnets.clear();
            self.update_idle_scan_state();
            self.logger.info("active ARP cycle completed");
            self.schedule_fingerprints_for_alive_hosts();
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
        self.abort_all_probes();
        self.ha_rpc_valid = false;
        self.ha_ubus_last = None;
        self.refresh_ha_state();
        if let Some(conn) = self.ubus.take() {
            let _ = self.epoll.delete(conn.as_raw_fd());
        }
        self.ubus_obj_id = None;
        self.ubus_event_obj_id = None;
        self.ubus_hostapd_sub_id = None;
        self.subscribed_hostapd_ids.clear();
    }

    fn schedule_ubus_reconnect(&mut self) {
        let delay_ms = self.ubus_backoff_sec.saturating_mul(1000);
        let _ = self.ubus_reconnect_timer.arm_oneshot_ms(delay_ms);
        self.ubus_backoff_sec = (self.ubus_backoff_sec.saturating_mul(2)).min(10);
    }

    fn drain_deferred_ubus(&mut self) {
        loop {
            let pending = match self.ubus.as_mut() {
                Some(conn) if conn.has_deferred_incoming() => conn.take_deferred_incoming(),
                _ => break,
            };
            for msg in pending {
                self.handle_ubus_message(msg);
            }
        }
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

        // Subscription notification from `hostapd.*` (client assoc/disassoc/deauth)?
        if self.ubus_hostapd_sub_id == Some(objid) {
            if !no_reply {
                if let Some(conn) = self.ubus.as_mut() {
                    let _ = conn.send_status(peer, seq, objid, UBUS_STATUS_OK);
                }
            }
            if self.poll_hostapd() {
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
                "get" => match self.rpc_get(&data) {
                    Some(page) => (Some(page), UBUS_STATUS_OK),
                    None => (None, UBUS_STATUS_INVALID_ARGUMENT),
                },
                "refresh" => (Some(self.rpc_refresh()), UBUS_STATUS_OK),
                "set_alias" => self.rpc_set_alias(&data),
                "ack" => self.rpc_ack(&data),
                "sync_state" => (Some(self.rpc_sync_state()), UBUS_STATUS_OK),
                "set_group" => self.rpc_set_group(&data),
                _ => (None, UBUS_STATUS_METHOD_NOT_FOUND),
            }
        };

        if !no_reply {
            if let Some(conn) = self.ubus.as_mut() {
                if let Some(reply) = reply_opt {
                    if let Err(e) = conn.send_reply(peer, seq, objid, &reply) {
                        self.logger.warn(&format!("ubus send_reply failed: {e}"));
                        let _ = conn.send_status(peer, seq, objid, UBUS_STATUS_UNKNOWN_ERROR);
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
        map.insert(
            "ha_state_sync".to_owned(),
            Value::from(self.cfg.ha_state_sync),
        );
        map.insert(
            "ha_state_sync_active".to_owned(),
            Value::from(self.cfg.ha_state_sync && self.ha_state.ha_present),
        );
        map.insert(
            "ha_state_sync_interval".to_owned(),
            Value::from(self.cfg.ha_state_sync_interval),
        );
        map.insert(
            "ha_state_last_export".to_owned(),
            self.last_ha_export_epoch.map_or(Value::Null, Value::from),
        );
        map.insert(
            "ha_state_peer_devices".to_owned(),
            Value::from(self.ha_peer_inventory.len()),
        );
        map.insert(
            "ha_state_peer_exported_at".to_owned(),
            self.ha_peer_exported_at.map_or(Value::Null, Value::from),
        );
        map.insert(
            "ha_peer_last_export".to_owned(),
            self.last_ha_peer_export_epoch
                .map_or(Value::Null, Value::from),
        );
        map.insert(
            "ha_peer_info_loaded".to_owned(),
            Value::from(self.ha_peer_file_node.is_some() || self.ha_state_node.is_some()),
        );
        map
    }

    fn rpc_get(&self, args: &Value) -> Option<Map<String, Value>> {
        let cursor = match args.get("cursor") {
            Some(value) => Some(usize::try_from(value.as_u64()?).ok()?),
            None => None,
        };
        if cursor.unwrap_or_default() > 0
            && args.get("snapshot_version").and_then(Value::as_u64) != Some(self.cache.version())
        {
            return Some(Map::from_iter([("restart".into(), Value::Bool(true))]));
        }
        let since = args.get("since").and_then(Value::as_u64);
        if cursor.unwrap_or_default() > 0 && since.unwrap_or_default() != 0 {
            return None;
        }
        let status = SnapshotStatus {
            enabled: self.cfg.enabled,
            ha_role: self.ha_state.role,
            scan_state: self.scan_state,
            last_scan_start: self.last_scan_start,
            last_scan_end: self.last_scan_end,
        };
        self.cache.get_page(since, &status, cursor)
    }

    fn rpc_refresh(&mut self) -> Map<String, Value> {
        if self.refresh_dhcp_and_leases() {
            self.rebuild_model();
        }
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
        if ["name", "kind"]
            .iter()
            .any(|key| args.get(key).is_some_and(|v| !v.is_string()))
        {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        }
        let previous = self.cfg.devices.get(&mac).cloned().unwrap_or_default();
        let raw_name = args
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&previous.name);
        let Some(name) = validate_alias(raw_name) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };
        let kind = args
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or(&previous.kind)
            .trim();
        if !is_valid_device_kind(kind) {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        }

        let Some((links, switch_ports, switch_only_linked)) =
            parse_switch_args(args, mac, &previous)
        else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };

        let prev_entry = self.cfg.devices.get(&mac).cloned();
        let entry = self.cfg.devices.entry(mac).or_default();
        entry.name.clone_from(&name);
        kind.clone_into(&mut entry.kind);
        entry.links.clone_from(&links);
        entry.switch_ports = switch_ports;
        entry.switch_only_linked = switch_only_linked;
        if entry.is_empty() {
            self.cfg.devices.remove(&mac);
        }

        if let Err(e) = self
            .cfg
            .write_safe(&self.paths.config, self.paths.backup_dir.as_deref())
        {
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
        map.insert(
            "links".to_owned(),
            Value::Array(links.into_iter().map(Value::String).collect()),
        );
        map.insert("switch_ports".to_owned(), Value::from(switch_ports));
        map.insert(
            "switch_only_linked".to_owned(),
            Value::Bool(switch_only_linked),
        );
        map.insert("version".to_owned(), Value::from(self.cache.version()));
        (Some(map), UBUS_STATUS_OK)
    }

    fn rpc_set_group(&mut self, args: &Value) -> (Option<Map<String, Value>>, u32) {
        let delete = match args.get("delete") {
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return (None, UBUS_STATUS_INVALID_ARGUMENT),
            },
            None => false,
        };
        let raw_id = match args.get("id") {
            Some(v) => match v.as_str() {
                Some(s) => s.trim(),
                None => return (None, UBUS_STATUS_INVALID_ARGUMENT),
            },
            None => "",
        };

        let prev_groups = self.cfg.groups.clone();
        let prev_devices = self.cfg.devices.clone();

        if delete {
            let Some(gid) = validate_group_id(raw_id) else {
                return (None, UBUS_STATUS_INVALID_ARGUMENT);
            };
            self.cfg.groups.remove(&gid);
            strip_group_links(&mut self.cfg.devices, &gid);
            if let Err(e) = self
                .cfg
                .write_safe(&self.paths.config, self.paths.backup_dir.as_deref())
            {
                self.cfg.groups = prev_groups;
                self.cfg.devices = prev_devices;
                self.logger
                    .warn(&format!("set_group delete UCI write failed: {e}"));
                return (None, UBUS_STATUS_UNKNOWN_ERROR);
            }
            self.rebuild_model();
            let mut map = Map::new();
            map.insert("ok".to_owned(), Value::Bool(true));
            map.insert("id".to_owned(), Value::from(gid));
            map.insert("deleted".to_owned(), Value::Bool(true));
            map.insert("version".to_owned(), Value::from(self.cache.version()));
            return (Some(map), UBUS_STATUS_OK);
        }

        let Some(parsed) = parse_group_upsert(args, raw_id, &self.cfg.groups) else {
            return (None, UBUS_STATUS_INVALID_ARGUMENT);
        };

        if parsed.members.is_empty() {
            self.cfg.groups.remove(&parsed.id);
            strip_group_links(&mut self.cfg.devices, &parsed.id);
        } else {
            let mut emptied = Vec::new();
            for (other_id, grp) in &mut self.cfg.groups {
                if other_id == &parsed.id {
                    continue;
                }
                grp.members.retain(|m| !parsed.members.contains(m));
                if grp.primary_mac.is_some_and(|pm| !grp.members.contains(&pm)) {
                    grp.primary_mac = None;
                }
                if grp.members.is_empty() {
                    emptied.push(other_id.clone());
                }
            }
            for dead_id in emptied {
                self.cfg.groups.remove(&dead_id);
                strip_group_links(&mut self.cfg.devices, &dead_id);
            }
            self.cfg.groups.insert(parsed.id.clone(), parsed.clone());
        }

        if let Err(e) = self
            .cfg
            .write_safe(&self.paths.config, self.paths.backup_dir.as_deref())
        {
            self.cfg.groups = prev_groups;
            self.cfg.devices = prev_devices;
            self.logger
                .warn(&format!("set_group UCI write failed: {e}"));
            return (None, UBUS_STATUS_UNKNOWN_ERROR);
        }

        self.rebuild_model();

        let mut map = Map::new();
        map.insert("ok".to_owned(), Value::Bool(true));
        map.insert("id".to_owned(), Value::from(parsed.id.clone()));
        map.insert("deleted".to_owned(), Value::Bool(parsed.members.is_empty()));
        map.insert("name".to_owned(), Value::from(parsed.name));
        map.insert("kind".to_owned(), Value::from(parsed.kind));
        map.insert(
            "members".to_owned(),
            Value::Array(
                parsed
                    .members
                    .iter()
                    .map(|m| Value::String(m.to_string()))
                    .collect(),
            ),
        );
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
        if let Err(e) = self
            .cfg
            .write_safe(&self.paths.config, self.paths.backup_dir.as_deref())
        {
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

    fn rpc_sync_state(&mut self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert(
            "ha_role".to_owned(),
            Value::from(self.ha_state.role.as_str()),
        );
        if !self.cfg.ha_state_sync {
            map.insert("ok".to_owned(), Value::Bool(false));
            map.insert("reason".to_owned(), Value::from("disabled"));
            return map;
        }
        if !self.ha_state.ha_present {
            map.insert("ok".to_owned(), Value::Bool(false));
            map.insert("reason".to_owned(), Value::from("standalone"));
            return map;
        }
        if self.ha_state.role == HaRole::Master {
            let reloaded_peer = self.load_ha_peer_file();
            if reloaded_peer {
                self.rebuild_model();
            }
            let (exported, devices, reason) = self.export_ha_state_now(true);
            map.insert(
                "ok".to_owned(),
                Value::Bool(exported || reason == "unchanged"),
            );
            map.insert("exported".to_owned(), Value::Bool(exported));
            map.insert("reloaded_peer".to_owned(), Value::Bool(reloaded_peer));
            map.insert("devices".to_owned(), Value::from(devices));
            map.insert("reason".to_owned(), Value::from(reason));
            map.insert(
                "last_export".to_owned(),
                self.last_ha_export_epoch.map_or(Value::Null, Value::from),
            );
            return map;
        }
        if self.ha_state.role == HaRole::Backup {
            let reloaded = self.load_ha_state_file();
            if reloaded {
                self.rebuild_model();
            }
            let (exported_peer, peer_reason) = self.export_ha_peer_now(true);
            map.insert(
                "ok".to_owned(),
                Value::Bool(exported_peer || peer_reason == "unchanged"),
            );
            map.insert("exported".to_owned(), Value::Bool(exported_peer));
            map.insert("reloaded".to_owned(), Value::Bool(reloaded));
            map.insert(
                "peer_devices".to_owned(),
                Value::from(self.ha_peer_inventory.len()),
            );
            map.insert("reason".to_owned(), Value::from(peer_reason));
            map.insert(
                "last_peer_export".to_owned(),
                self.last_ha_peer_export_epoch
                    .map_or(Value::Null, Value::from),
            );
            return map;
        }
        // Unknown HA role: import only, never export.
        let changed = self.load_ha_state_file() | self.load_ha_peer_file();
        if changed {
            self.rebuild_model();
        }
        map.insert("ok".to_owned(), Value::Bool(true));
        map.insert("exported".to_owned(), Value::Bool(false));
        map.insert("reloaded".to_owned(), Value::Bool(changed));
        map.insert(
            "peer_devices".to_owned(),
            Value::from(self.ha_peer_inventory.len()),
        );
        map.insert("reason".to_owned(), Value::from("standby_import"));
        map
    }

    fn refresh_cooldown_remaining(&self, now_mono: u64) -> u64 {
        let Some(prev) = self.last_refresh_mono_sec else {
            return 0;
        };
        let elapsed = now_mono.saturating_sub(prev);
        REFRESH_COOLDOWN_SEC.saturating_sub(elapsed)
    }

    fn poll_ubus_sources(&mut self) {
        let mut changed = self.diagnostic_dirty;
        let now = unix_epoch_secs();
        for table in [
            &mut self.leases.dnsmasq,
            &mut self.leases.kea,
            &mut self.leases.odhcpd,
        ] {
            let n = table.len();
            table.retain(|_, l| l.expires_at == 0 || l.expires_at > now);
            changed |= n != table.len();
        }
        let before = self.arp_seen.len();
        let arp_ttl = self.cfg.interval_sec.saturating_add(300);
        self.arp_seen
            .retain(|_, o| now.saturating_sub(o.last_seen_epoch) <= arp_ttl);
        self.ping_results
            .retain(|ip, _| self.arp_seen.contains_key(ip));
        changed |= before != self.arp_seen.len();
        if self.poll_netifd() {
            self.recompute_static_hosts();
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
        if self.poll_hostapd() {
            changed = true;
        }
        if self.poll_apcontroller() {
            changed = true;
        }
        if self.poll_mwan3() {
            changed = true;
        }
        if self.poll_wireguard() {
            changed = true;
        }
        if self.poll_lldp() {
            changed = true;
        }
        if changed {
            self.rebuild_model();
        }
        if self.cfg.fingerprint && self.active_allowed() {
            self.schedule_fingerprints_for_alive_hosts();
        }
        let _ = self.maybe_export_ha_state(false);
    }

    fn poll_hostapd(&mut self) -> bool {
        if !self.cfg.source_hostapd {
            if self.hostapd_snap.aps.is_empty() && self.hostapd_snap.clients.is_empty() {
                return false;
            }
            self.hostapd_snap = WifiSnapshot::default();
            return true;
        }
        let Some(conn) = self.ubus.as_mut() else {
            return false;
        };
        let objects = match conn.lookup_prefix("hostapd.*", UBUS_TIMEOUT_MS) {
            Ok(list) => list,
            Err(e) => {
                self.logger.debug(&format!("hostapd lookup failed: {e}"));
                return false;
            }
        };
        if !objects.is_empty() && self.ubus_hostapd_sub_id.is_none() {
            if let Ok(sub_id) = conn.add_anonymous_object(UBUS_TIMEOUT_MS) {
                self.ubus_hostapd_sub_id = Some(sub_id);
            }
        }
        let mut snap = WifiSnapshot::default();
        let empty = Map::new();
        for (path, id) in objects {
            if let Some(sub_id) = self.ubus_hostapd_sub_id {
                if !self.subscribed_hostapd_ids.contains(&id)
                    && conn.subscribe(sub_id, id, UBUS_TIMEOUT_MS).is_ok()
                {
                    self.subscribed_hostapd_ids.insert(id);
                }
            }
            let status_val = conn
                .call_by_id(id, "get_status", &empty, UBUS_TIMEOUT_MS)
                .unwrap_or(Value::Null);
            let clients_val = conn
                .call_by_id(id, "get_clients", &empty, UBUS_TIMEOUT_MS)
                .unwrap_or(Value::Null);
            let (ap, clients) = parse_hostapd_bss(&path, &status_val, &clients_val);
            for c in clients {
                snap.clients.insert(c.mac, c);
            }
            snap.aps.push(ap);
        }
        snap.aps.sort_by(|a, b| a.id.cmp(&b.id));
        if snap == self.hostapd_snap {
            false
        } else {
            self.hostapd_snap = snap;
            true
        }
    }

    fn poll_apcontroller(&mut self) -> bool {
        if !self.cfg.source_apcontroller {
            if self.apcontroller_snap.aps.is_empty() && self.apcontroller_snap.clients.is_empty() {
                return false;
            }
            self.apcontroller_snap = WifiSnapshot::default();
            return true;
        }
        let now_mono = monotonic_secs();
        if let Some(prev) = self.last_apcontroller_mono_sec {
            if now_mono.saturating_sub(prev) < APCONTROLLER_POLL_SEC {
                return false;
            }
        }
        let Some(conn) = self.ubus.as_mut() else {
            return false;
        };
        self.last_apcontroller_mono_sec = Some(now_mono);
        let mut args = Map::new();
        if let Some(sid) = read_rpcd_session_id(&self.paths.rpcd_session) {
            args.insert("ubus_rpc_session".to_owned(), Value::String(sid));
        }
        let next = match conn.call("apcontroller", "status", &args, UBUS_TIMEOUT_MS) {
            Ok(val) => parse_apcontroller_status(&val),
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => WifiSnapshot::default(),
            Err(e) => {
                self.logger
                    .debug(&format!("apcontroller status failed: {e}"));
                return false;
            }
        };
        if next == self.apcontroller_snap {
            false
        } else {
            self.apcontroller_snap = next;
            true
        }
    }

    fn poll_mwan3(&mut self) -> bool {
        if !self.cfg.source_mwan3 {
            if self.mwan3_status.is_empty() {
                return false;
            }
            self.mwan3_status.clear();
            return true;
        }
        let Some(conn) = self.ubus.as_mut() else {
            return false;
        };
        let now = monotonic_secs();
        if self
            .last_mwan_sec
            .is_some_and(|t| now.saturating_sub(t) < 55)
        {
            return false;
        }
        self.last_mwan_sec = Some(now);
        let mut args = Map::new();
        args.insert("section".to_owned(), Value::String("interfaces".to_owned()));
        if let Some(sid) = read_rpcd_session_id(&self.paths.rpcd_session) {
            args.insert("ubus_rpc_session".to_owned(), Value::String(sid));
        }
        let next = match conn.call("mwan3", "status", &args, UBUS_TIMEOUT_MS) {
            Ok(val) => parse_mwan3_status(&val),
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => BTreeMap::new(),
            Err(e) => {
                self.logger.debug(&format!("mwan3 status failed: {e}"));
                return false;
            }
        };
        if next == self.mwan3_status {
            false
        } else {
            self.mwan3_status = next;
            true
        }
    }

    fn poll_wireguard(&mut self) -> bool {
        if !self.cfg.source_wireguard {
            if self.wg_views.is_empty() {
                return false;
            }
            self.wg_kernel_devs.clear();
            self.wg_views.clear();
            return true;
        }
        let route_ifaces = self.wireguard_route_ifaces();
        if self.wg_genl_permitted && !route_ifaces.is_empty() {
            match query_wireguard_devices(&route_ifaces) {
                Ok(devs) => self.wg_kernel_devs = devs,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.wg_genl_permitted = false;
                    self.wg_kernel_devs.clear();
                    self.logger.debug(
                        "WireGuard genl query denied (CAP_NET_ADMIN not granted); using UCI metadata",
                    );
                }
                Err(_) => self.wg_kernel_devs.clear(),
            }
        } else if route_ifaces.is_empty() {
            self.wg_kernel_devs.clear();
        }
        self.refresh_wireguard_views()
    }

    fn wireguard_route_ifaces(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for link in self.netlink_state.links.values() {
            if link.kind == LinkKind::Wireguard {
                set.insert(link.name.clone());
            }
        }
        for p in &self.wg_uci_peers {
            set.insert(p.interface.clone());
        }
        set.into_iter().collect()
    }

    fn refresh_wireguard_views(&mut self) -> bool {
        if !self.cfg.source_wireguard {
            if self.wg_views.is_empty() {
                return false;
            }
            self.wg_views.clear();
            return true;
        }
        let route_ifaces = self.wireguard_route_ifaces();
        let next = merge_wireguard_state(
            &route_ifaces,
            &self.wg_kernel_devs,
            &self.wg_uci_peers,
            unix_epoch_secs(),
        );
        if next == self.wg_views {
            false
        } else {
            self.wg_views = next;
            true
        }
    }

    fn poll_lldp(&mut self) -> bool {
        if !self.cfg.source_lldp {
            let had =
                !self.lldp_ubus_neighbors.is_empty() || !self.lldp_table.snapshot().is_empty();
            self.lldp_ubus_neighbors.clear();
            self.lldp_table = LldpTable::default();
            return had;
        }
        let mut changed = self.lldp_table.prune_expired(monotonic_secs());
        if let Some(conn) = self.ubus.as_mut() {
            let next = match conn.call("lldpd", "status", &Map::new(), UBUS_TIMEOUT_MS) {
                Ok(val) => parse_lldp_ubus_json(&val, unix_epoch_secs()),
                Err(_) => Vec::new(),
            };
            if next != self.lldp_ubus_neighbors {
                self.lldp_ubus_neighbors = next;
                changed = true;
            }
        }
        changed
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
                    self.abort_all_probes();
                    self.netifd_ifaces = parsed;
                    true
                }
            }
            Err(e) => {
                self.logger
                    .debug(&format!("network.interface dump failed: {e}"));
                self.abort_all_probes();
                !std::mem::take(&mut self.netifd_ifaces).is_empty()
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
        self.ha_rpc_valid = false;
        let next = match conn.call("ha-cluster", "status", &args, UBUS_TIMEOUT_MS) {
            Ok(val) => {
                let result = parse_ha_cluster_status(&val);
                if result.is_some() {
                    self.ha_sample_sec = Some(monotonic_secs());
                    self.ha_rpc_valid = true;
                }
                result
            }
            Err(UbusError::Status(UBUS_STATUS_NOT_FOUND)) => {
                self.ha_rpc_valid = true;
                None
            }
            Err(e) => {
                self.logger.debug(&format!("ha-cluster status failed: {e}"));
                None
            }
        };
        if !self.ha_rpc_valid {
            self.abort_all_probes();
        }
        if next == self.ha_ubus_last {
            false
        } else {
            self.ha_ubus_last = next;
            true
        }
    }

    fn refresh_ha_state(&mut self) -> bool {
        let prev_role = self.ha_state.role;
        let prev_state = self.ha_state.cluster_state.clone();
        let prev_sync = self.ha_state.config_last_sync;
        let prev_instances = self.ha_state.instances.clone();
        let prev_uplinks = self.ha_state.uplinks.clone();
        let prev_vips = self.ha_state.vips.clone();
        let prev_peers = self.ha_state.peers.clone();
        let prev_peer_addrs = self.ha_state.peer_addresses.clone();
        self.ha_state.update(
            self.ha_uci.as_ref(),
            self.ha_ubus_last.as_ref(),
            &self.netlink_state,
            if self.ha_ubus_last.is_some() {
                self.ha_sample_sec.unwrap_or_default()
            } else {
                monotonic_secs()
            },
        );
        if prev_vips != self.ha_state.vips || prev_peer_addrs != self.ha_state.peer_addresses {
            self.abort_all_probes();
        }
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
            || prev_state != self.ha_state.cluster_state
            || prev_sync != self.ha_state.config_last_sync
            || prev_instances != self.ha_state.instances
            || prev_uplinks != self.ha_state.uplinks
            || prev_vips != self.ha_state.vips
            || prev_peers != self.ha_state.peers
            || prev_peer_addrs != self.ha_state.peer_addresses
    }

    fn reload_all_files(&mut self) {
        self.abort_all_probes();
        self.load_daemon_config();
        let _ = self.load_ha_state_file();
        let _ = self.load_ha_peer_file();
        self.load_firewall_zones();
        self.load_dhcp_uci();
        self.load_kea_reservations();
        self.recompute_static_hosts();
        self.load_ha_uci();
        self.load_wg_uci();
        let now_epoch = unix_epoch_secs();
        self.leases.dnsmasq = load_dnsmasq_file(&self.dnsmasq_leasefile, now_epoch);
        self.leases.kea = load_kea_files(&self.paths.kea_leases, now_epoch);
        self.refresh_ha_state();
        self.refresh_wireguard_views();
        self.update_idle_scan_state();
    }

    fn load_ha_state_file(&mut self) -> bool {
        if !self.cfg.ha_state_sync {
            let had = !self.ha_peer_inventory.is_empty()
                || self.ha_peer_exported_at.is_some()
                || self.ha_state_node.is_some();
            self.ha_peer_inventory.clear();
            self.ha_peer_exported_at = None;
            self.ha_state_node = None;
            self.ha_state_uplinks.clear();
            self.last_ha_loaded_digest = None;
            return had;
        }
        match load_ha_state_file(&self.paths.ha_state_file) {
            Ok(Some(payload)) => {
                let digest = payload.semantic_digest();
                if self.last_ha_loaded_digest == Some(digest) {
                    return false;
                }
                let exported_at = payload.exported_at;
                let count = payload.devices.len();
                let node = payload.node.clone();
                let uplinks = payload.uplinks.clone();
                let map = payload.into_map();
                let now_mono = monotonic_secs();
                let now_epoch = unix_epoch_secs();
                for (&mac, rec) in &map {
                    if !rec.web_checked {
                        continue;
                    }
                    if let Some(fp) = &rec.fingerprint {
                        for a in &rec.addresses {
                            if let Ok(IpAddr::V4(v4)) = a.ip.parse::<IpAddr>() {
                                self.fingerprints.seed_from_ha(
                                    v4,
                                    mac,
                                    fp.clone(),
                                    now_mono,
                                    now_epoch,
                                );
                            }
                        }
                    }
                }
                self.cache.merge_ha_history(&map);
                self.ha_peer_inventory = map;
                self.ha_peer_exported_at = Some(exported_at);
                self.ha_state_node = node;
                self.ha_state_uplinks = uplinks;
                self.last_ha_loaded_digest = Some(digest);
                if self.last_ha_export_digest.is_none() {
                    self.last_ha_export_digest = Some(digest);
                }
                self.logger.info(&format!(
                    "loaded HA peer inventory ({count} devices, exported_at={exported_at})"
                ));
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.logger.warn(&format!(
                    "failed to load HA state {}: {e}",
                    self.paths.ha_state_file.display()
                ));
                false
            }
        }
    }

    fn load_ha_peer_file(&mut self) -> bool {
        if !self.cfg.ha_state_sync {
            let had = self.ha_peer_file_node.is_some() || !self.ha_peer_file_uplinks.is_empty();
            self.ha_peer_file_node = None;
            self.ha_peer_file_uplinks.clear();
            self.last_ha_peer_loaded_digest = None;
            return had;
        }
        match load_ha_peer_file(&self.paths.ha_peer_file) {
            Ok(Some(payload)) => {
                let digest = payload.semantic_digest();
                if self.last_ha_peer_loaded_digest == Some(digest) {
                    return false;
                }
                let host = payload.node.hostname.clone();
                self.ha_peer_file_node = Some(payload.node);
                self.ha_peer_file_uplinks = payload.uplinks;
                self.last_ha_peer_loaded_digest = Some(digest);
                if self.last_ha_peer_export_digest.is_none() {
                    self.last_ha_peer_export_digest = Some(digest);
                }
                self.logger
                    .info(&format!("loaded HA peer node metadata ({host})"));
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.logger.warn(&format!(
                    "failed to load HA peer file {}: {e}",
                    self.paths.ha_peer_file.display()
                ));
                false
            }
        }
    }

    fn should_export_ha_state(&self) -> bool {
        self.cfg.ha_state_sync
            && self.ha_state.ha_present
            && self.ha_state.role == HaRole::Master
            && self.synced
            && self.ha_rpc_valid
    }

    fn should_export_ha_peer(&self) -> bool {
        self.cfg.ha_state_sync
            && self.ha_state.ha_present
            && self.ha_state.role == HaRole::Backup
            && self.synced
            && self.ha_rpc_valid
    }

    fn maybe_export_ha_state(&mut self, shutdown: bool) -> bool {
        let now_mono = monotonic_secs();
        if self.should_export_ha_state() {
            if now_mono.saturating_sub(self.start_mono_sec) < HA_INITIAL_EXPORT_DELAY_SEC {
                return false;
            }
            if !shutdown {
                if let Some(prev) = self.last_ha_export_mono_sec {
                    if now_mono.saturating_sub(prev) < self.cfg.ha_state_sync_interval {
                        return false;
                    }
                }
            }
            let (exported, _, _) = self.export_ha_state_now(false);
            return exported;
        }
        if self.should_export_ha_peer() {
            if now_mono.saturating_sub(self.start_mono_sec) < HA_PEER_INITIAL_EXPORT_DELAY_SEC {
                return false;
            }
            if !shutdown {
                if let Some(prev) = self.last_ha_peer_export_mono_sec {
                    if now_mono.saturating_sub(prev) < self.cfg.ha_state_sync_interval {
                        return false;
                    }
                }
            }
            let (exported, _) = self.export_ha_peer_now(false);
            return exported;
        }
        false
    }

    fn export_ha_peer_now(&mut self, force: bool) -> (bool, &'static str) {
        let now_epoch = unix_epoch_secs();
        let now_mono = monotonic_secs();
        let Some(payload) = build_ha_peer_node(self.cache.content(), now_epoch) else {
            return (false, "empty");
        };
        let digest = payload.semantic_digest();
        if !force && self.last_ha_peer_export_digest == Some(digest) {
            return (false, "unchanged");
        }
        match write_ha_peer_file(
            &self.paths.ha_peer_file,
            self.paths.backup_dir.as_deref(),
            &payload,
        ) {
            Ok(()) => {
                self.last_ha_peer_export_digest = Some(digest);
                self.last_ha_peer_loaded_digest = Some(digest);
                self.last_ha_peer_export_mono_sec = Some(now_mono);
                self.last_ha_peer_export_epoch = Some(now_epoch);
                self.logger.info(&format!(
                    "exported HA peer node metadata ({})",
                    payload.node.hostname
                ));
                (true, "exported")
            }
            Err(e) => {
                self.logger.warn(&format!(
                    "failed to export HA peer {}: {e}",
                    self.paths.ha_peer_file.display()
                ));
                (false, "write_error")
            }
        }
    }

    fn export_ha_state_now(&mut self, force: bool) -> (bool, usize, &'static str) {
        let now_epoch = unix_epoch_secs();
        let now_mono = monotonic_secs();
        let payload = build_ha_inventory(self.cache.content(), &self.local_hostname, now_epoch);
        let count = payload.devices.len();
        if count == 0 {
            return (false, 0, "empty");
        }
        let digest = payload.semantic_digest();
        if !force && self.last_ha_export_digest == Some(digest) {
            return (false, count, "unchanged");
        }
        match write_ha_state_file(
            &self.paths.ha_state_file,
            self.paths.backup_dir.as_deref(),
            &payload,
        ) {
            Ok(()) => {
                self.last_ha_export_digest = Some(digest);
                self.last_ha_loaded_digest = Some(digest);
                self.last_ha_export_mono_sec = Some(now_mono);
                self.last_ha_export_epoch = Some(now_epoch);
                self.logger
                    .info(&format!("exported HA inventory ({count} LAN devices)"));
                (true, count, "exported")
            }
            Err(e) => {
                self.logger.warn(&format!(
                    "failed to export HA state {}: {e}",
                    self.paths.ha_state_file.display()
                ));
                (false, count, "write_error")
            }
        }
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
                self.cfg = DaemonConfig {
                    enabled: false,
                    ..DaemonConfig::default()
                };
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
                if let Some(ref lf) = parsed.leasefile {
                    self.dnsmasq_leasefile.clone_from(lf);
                }
                self.dhcp_uci = parsed;
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read dhcp UCI {}: {e}",
                        self.paths.dhcp.display()
                    ));
                }
                self.dhcp_uci = DhcpUci::default();
            }
        }
    }

    fn load_kea_reservations(&mut self) {
        match read_bounded_file(&self.paths.kea_reservations) {
            Ok(text) => {
                self.kea_reservations = parse_kea_reservations_uci(&text);
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.warn(&format!(
                        "failed to read Kea reservations {}: {e}",
                        self.paths.kea_reservations.display()
                    ));
                }
                self.kea_reservations = KeaReservationsUci::default();
            }
        }
    }

    fn recompute_static_hosts(&mut self) -> bool {
        let iface_cidrs: Vec<(String, Ipv4Cidr)> = self
            .netifd_ifaces
            .iter()
            .flat_map(|iface| {
                iface
                    .ipv4_addrs
                    .iter()
                    .map(move |v4| (iface.name.clone(), v4.cidr))
            })
            .collect();
        let next =
            resolve_active_static_hosts(&self.dhcp_uci, &self.kea_reservations, &iface_cidrs);
        if self.leases.static_hosts == next {
            false
        } else {
            self.leases.static_hosts = next;
            true
        }
    }

    fn refresh_dhcp_and_leases(&mut self) -> bool {
        self.load_dhcp_uci();
        self.load_kea_reservations();
        let static_changed = self.recompute_static_hosts();
        let now_epoch = unix_epoch_secs();
        let dnsmasq = load_dnsmasq_file(&self.dnsmasq_leasefile, now_epoch);
        let kea = load_kea_files(&self.paths.kea_leases, now_epoch);
        let leases_changed = self.leases.dnsmasq != dnsmasq || self.leases.kea != kea;
        self.leases.dnsmasq = dnsmasq;
        self.leases.kea = kea;
        static_changed || leases_changed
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
                self.ha_uci = (e.kind() != io::ErrorKind::NotFound).then(|| HaClusterUci {
                    enabled: true,
                    ..HaClusterUci::default()
                });
            }
        }
    }

    fn load_wg_uci(&mut self) {
        match read_bounded_file(&self.paths.wg_config) {
            Ok(text) => self.wg_uci_peers = parse_wireguard_uci(&text),
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.logger.debug(&format!(
                        "WireGuard UCI {} unavailable: {e}",
                        self.paths.wg_config.display()
                    ));
                }
                self.wg_uci_peers.clear();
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
            &self.paths.ha_state_file,
            &self.paths.ha_peer_file,
            &self.paths.firewall,
            &self.paths.dhcp,
            &self.paths.ha_config,
            &self.paths.wg_config,
            &self.paths.oui_file,
            &self.dnsmasq_leasefile,
            &self.paths.kea_leases,
            &self.paths.kea_reservations,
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
        self.diagnostic_dirty = false;
        if self.batch_start.take().is_some() {
            let _ = self.publish_timer.disarm();
        }
        let mut access_points: Vec<AccessPointInfo> = Vec::new();
        let mut wifi_clients: BTreeMap<MacAddr, WifiClientInfo> = BTreeMap::new();
        if self.cfg.source_hostapd {
            access_points.extend(self.hostapd_snap.aps.iter().cloned());
            for (&mac, c) in &self.hostapd_snap.clients {
                wifi_clients.insert(mac, c.clone());
            }
        }
        if self.cfg.source_apcontroller {
            access_points.extend(self.apcontroller_snap.aps.iter().cloned());
            for (&mac, c) in &self.apcontroller_snap.clients {
                wifi_clients.entry(mac).or_insert_with(|| c.clone());
            }
        }
        access_points.sort_by(|a, b| a.id.cmp(&b.id));

        let mut lldp_neighbors: Vec<LldpNeighbor> = if self.cfg.source_lldp {
            let mut list = self.lldp_table.snapshot();
            for n in &self.lldp_ubus_neighbors {
                if !list.iter().any(|x| {
                    x.local_interface == n.local_interface
                        && x.chassis_id == n.chassis_id
                        && x.port_id == n.port_id
                }) {
                    list.push(n.clone());
                }
            }
            list.sort_by(|a, b| {
                a.local_interface
                    .cmp(&b.local_interface)
                    .then_with(|| a.chassis_id.cmp(&b.chassis_id))
                    .then_with(|| a.port_id.cmp(&b.port_id))
            });
            list
        } else {
            Vec::new()
        };
        lldp_neighbors.truncate(256);

        if self.cfg.source_oui {
            let macs: Vec<MacAddr> = self
                .netlink_state
                .neighbors
                .values()
                .filter_map(|n| n.mac)
                .chain(self.arp_seen.values().map(|a| a.mac))
                .chain(self.leases.all_dynamic().filter_map(|l| l.mac))
                .chain(wifi_clients.keys().copied())
                .collect();
            self.oui_cache.resolve_missing(macs);
        }

        let mut ha_peer_candidates: Vec<(&HaNodeSnapshot, &[HaUplinkSnapshot])> = Vec::new();
        if self.cfg.ha_state_sync {
            if let Some(node) = self.ha_peer_file_node.as_ref() {
                ha_peer_candidates.push((node, self.ha_peer_file_uplinks.as_slice()));
            }
            if let Some(node) = self.ha_state_node.as_ref() {
                ha_peer_candidates.push((node, self.ha_state_uplinks.as_slice()));
            }
        }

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
            mwan3: &self.mwan3_status,
            access_points: &access_points,
            wifi_clients: &wifi_clients,
            wireguard: &self.wg_views,
            lldp_neighbors: &lldp_neighbors,
            oui: self.cfg.source_oui.then_some(&self.oui_cache),
            fingerprints: self.cfg.fingerprint.then_some(&self.fingerprints),
            ha_peer_inventory: (self.cfg.ha_state_sync && !self.ha_peer_inventory.is_empty())
                .then_some(&self.ha_peer_inventory),
            ha_peer_candidates: &ha_peer_candidates,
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

fn parse_switch_args(
    args: &Value,
    mac: MacAddr,
    previous: &DeviceOverride,
) -> Option<(Vec<String>, u16, bool)> {
    let links: Vec<String> = if let Some(links_val) = args.get("links") {
        let arr = links_val.as_array()?;
        if arr.len() > MAX_DEVICE_LINKS {
            return None;
        }
        let own_target = format!("dev:{mac}");
        let mut set = BTreeSet::new();
        for item in arr {
            let s = item.as_str()?;
            let canon = validate_link_target(s)?;
            if link_target_base(&canon) == own_target {
                return None;
            }
            set.insert(canon);
        }
        set.into_iter().collect()
    } else {
        previous.links.clone()
    };

    let switch_ports: u16 = if let Some(v) = args.get("switch_ports") {
        let n = v.as_u64()?;
        let p = u16::try_from(n).ok()?;
        if p > MAX_SWITCH_PORTS {
            return None;
        }
        p
    } else {
        previous.switch_ports
    };

    let switch_only_linked: bool = if let Some(v) = args
        .get("switch_only_linked")
        .or_else(|| args.get("switch_sealed"))
    {
        v.as_bool()?
    } else {
        previous.switch_only_linked
    };

    Some((links, switch_ports, switch_only_linked))
}

fn parse_group_upsert(
    args: &Value,
    raw_id: &str,
    existing: &BTreeMap<String, DeviceGroup>,
) -> Option<DeviceGroup> {
    if ["name", "kind", "primary_mac"]
        .iter()
        .any(|k| args.get(k).is_some_and(|v| !v.is_string()))
    {
        return None;
    }
    let existing_grp = if raw_id.is_empty() {
        None
    } else {
        let gid = validate_group_id(raw_id)?;
        existing.get(&gid)
    };
    let raw_name = args
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| existing_grp.map(|g| g.name.as_str()))?;
    let name = validate_alias(raw_name)?;
    if name.is_empty() {
        return None;
    }
    let id = if raw_id.is_empty() {
        if existing.len() >= MAX_DEVICE_GROUPS {
            return None;
        }
        generate_group_id(&name, existing)
    } else {
        let gid = validate_group_id(raw_id)?;
        if !existing.contains_key(&gid) && existing.len() >= MAX_DEVICE_GROUPS {
            return None;
        }
        gid
    };
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .or_else(|| existing_grp.map(|g| g.kind.as_str()))
        .unwrap_or("")
        .trim();
    if !is_valid_device_kind(kind) {
        return None;
    }
    let primary_mac = match args.get("primary_mac").and_then(Value::as_str) {
        Some(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(MacAddr::parse(t).filter(|m| m.is_usable_unicast())?)
            }
        }
        None => existing_grp.and_then(|g| g.primary_mac),
    };
    let mut member_set = BTreeSet::new();
    if let Some(members_val) = args.get("members") {
        let arr = members_val.as_array()?;
        if arr.len() > MAX_GROUP_MEMBERS {
            return None;
        }
        for item in arr {
            let s = item.as_str()?;
            let mac = MacAddr::parse(s).filter(|m| m.is_usable_unicast())?;
            member_set.insert(mac);
        }
    } else if let Some(prev) = existing_grp {
        for &m in &prev.members {
            member_set.insert(m);
        }
    }
    if let Some(pm) = primary_mac {
        if !member_set.is_empty() || args.get("members").is_none() || existing_grp.is_none() {
            member_set.insert(pm);
        }
    }
    if existing_grp.is_none() && member_set.is_empty() {
        return None;
    }
    let members: Vec<MacAddr> = member_set.into_iter().collect();
    let final_primary = primary_mac.filter(|pm| members.contains(pm));
    Some(DeviceGroup {
        id,
        name,
        kind: kind.to_owned(),
        primary_mac: final_primary,
        members,
    })
}

fn strip_group_links(devices: &mut BTreeMap<MacAddr, DeviceOverride>, group_id: &str) {
    let target = format!("group:{group_id}");
    devices.retain(|_, dev| {
        dev.links.retain(|l| link_target_base(l) != target);
        !dev.is_empty()
    });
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
        assert_eq!(
            names,
            vec![
                "status",
                "get",
                "refresh",
                "set_alias",
                "ack",
                "sync_state",
                "set_group"
            ]
        );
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
