// SPDX-License-Identifier: GPL-2.0-only
//! CLI entry point for `network-topologyd`.

use std::path::PathBuf;

use network_topologyd::daemon::{Daemon, DaemonPaths};
use network_topologyd::syslog::Logger;
use network_topologyd::{self_test, VERSION};

#[allow(clippy::too_many_lines)]
fn main() {
    let mut paths = DaemonPaths::default();
    let mut foreground = false;
    let mut verbose = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("network-topologyd {VERSION}");
                return;
            }
            "--self-test" => {
                if self_test() {
                    println!("network-topologyd {VERSION}: self-test ok");
                    return;
                }
                eprintln!("network-topologyd {VERSION}: self-test FAILED");
                std::process::exit(1);
            }
            "--foreground" | "-f" => foreground = true,
            "--verbose" | "-v" => verbose = true,
            "--config" => {
                if let Some(v) = args.next() {
                    paths.config = PathBuf::from(v);
                }
            }
            "--backup-dir" => {
                if let Some(v) = args.next() {
                    paths.backup_dir = (!v.is_empty()).then(|| PathBuf::from(v));
                }
            }
            "--ha-state-file" => {
                if let Some(v) = args.next() {
                    paths.ha_state_file = PathBuf::from(v);
                }
            }
            "--ha-peer-file" => {
                if let Some(v) = args.next() {
                    paths.ha_peer_file = PathBuf::from(v);
                }
            }
            "--firewall" => {
                if let Some(v) = args.next() {
                    paths.firewall = PathBuf::from(v);
                }
            }
            "--dhcp" => {
                if let Some(v) = args.next() {
                    paths.dhcp = PathBuf::from(v);
                }
            }
            "--ha-config" => {
                if let Some(v) = args.next() {
                    paths.ha_config = PathBuf::from(v);
                }
            }
            "--wg-config" => {
                if let Some(v) = args.next() {
                    paths.wg_config = PathBuf::from(v);
                }
            }
            "--oui-file" => {
                if let Some(v) = args.next() {
                    paths.oui_file = PathBuf::from(v);
                }
            }
            "--kea-leases" => {
                if let Some(v) = args.next() {
                    paths.kea_leases = PathBuf::from(v);
                }
            }
            "--kea-reservations" => {
                if let Some(v) = args.next() {
                    paths.kea_reservations = PathBuf::from(v);
                }
            }
            "--state-file" => {
                if let Some(v) = args.next() {
                    paths.state_file = PathBuf::from(v);
                }
            }
            "--ubus-socket" => {
                if let Some(v) = args.next() {
                    paths.ubus_socket = Some(PathBuf::from(v));
                }
            }
            "--rpcd-session" => {
                if let Some(v) = args.next() {
                    paths.rpcd_session = PathBuf::from(v);
                }
            }
            "--help" | "-h" => {
                print_help();
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_help();
                std::process::exit(2);
            }
        }
    }

    let logger = if foreground {
        Logger::new_stderr(verbose)
    } else {
        Logger::new_syslog("network-topologyd", verbose)
    };

    let mut daemon = match Daemon::init(paths, logger) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("network-topologyd init failed: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = daemon.run() {
        eprintln!("network-topologyd exited with error: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "Usage: network-topologyd [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 -f, --foreground          Log to stderr instead of syslog\n\
         \x20 -v, --verbose             Enable debug logging\n\
         \x20 --config <PATH>           UCI config path (default /etc/config/network-topology)\n\
         \x20 --backup-dir <PATH>       Crash-recovery backup dir (default /etc/network-topology)\n\
         \x20 --ha-state-file <PATH>    HA synced inventory UCI path (default /etc/config/network-topology_state)\n\
         \x20 --ha-peer-file <PATH>     HA synced peer node UCI path (default /etc/config/network-topology_peer)\n\
         \x20 --firewall <PATH>         Firewall UCI path (default /etc/config/firewall)\n\
         \x20 --dhcp <PATH>             DHCP UCI path (default /etc/config/dhcp)\n\
         \x20 --ha-config <PATH>        HA cluster UCI path (default /etc/config/ha-cluster)\n\
         \x20 --wg-config <PATH>        Secret-stripped WireGuard UCI path (default /etc/config/network)\n\
         \x20 --oui-file <PATH>         IEEE OUI database path (default /usr/share/arp-scan/ieee-oui.txt)\n\
         \x20 --kea-leases <PATH>       Kea CSV path (default /var/lib/kea/kea-leases4.csv)\n\
         \x20 --kea-reservations <PATH> Projected Kea reservations path (default /tmp/network-topology-ro/kea-reservations)\n\
         \x20 --state-file <PATH>       Warm-start snapshot path (default /tmp/network-topology/state.json)\n\
         \x20 --ubus-socket <PATH>      Override ubusd Unix socket path\n\
         \x20 --rpcd-session <PATH>     Optional rpcd session ID file\n\
         \x20 --self-test               Run built-in parser and wire-protocol self-test\n\
         \x20 -V, --version             Print version and exit"
    );
}
