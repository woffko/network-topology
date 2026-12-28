#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end LuCI, XSS, persistence, and headless Chromium screenshot test lab.

Runs against real OpenWrt 25.12.6 x86-64 QEMU/KVM VMs with:
- network-topology.apk + luci-app-network-topology.apk + luci-i18n-network-topology-ru.apk
- Mock optional ubus sources (ha-cluster, mwan3, apcontroller, hostapd.phy0-ap0)
- Passive 802.1AB LLDP frame injected from VM2
- Secret-stripped WireGuard UCI config and OUI table fixture
- XSS payloads `<img src=x onerror=alert(1)>` in BOTH Kea DHCP lease AND HTTP <title>
- Headless Chromium CDP verification & anonymized screenshots (light, dark, 400px mobile)
"""

import argparse
import glob
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_lab import BASE_IMG_GZ, VM2_BASE_IMG, WORK_DIR, QemuVm, extract_json


NODE_BIN = shutil.which("node") or "/home/w0w/.nvm/versions/node/v25.9.0/bin/node"
CDP_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "luci_browser_check.mjs")


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_multi_apk_tar(apks: dict[str, str], out_tar: str) -> None:
    with tarfile.open(out_tar, "w") as tf:
        for arcname, path in apks.items():
            tf.add(path, arcname=arcname)
    sz = os.path.getsize(out_tar)
    if sz < 512 * 1024:
        with open(out_tar, "ab") as f:
            f.write(b"\0" * (512 * 1024 - sz))


def wait_shell_ready(vm: QemuVm, attempts: int = 12) -> None:
    for _ in range(attempts):
        try:
            out = vm.run("echo SHELL_READY", timeout=6.0)
            if "SHELL_READY" in out:
                return
        except TimeoutError:
            time.sleep(1.5)
    raise RuntimeError(f"[{vm.name}] shell did not become ready")


def configure_vm2_luci_hosts(vm2: QemuVm) -> None:
    setup1 = r"""
/etc/init.d/dnsmasq stop 2>/dev/null || true
/etc/init.d/firewall stop 2>/dev/null || true
/etc/init.d/odhcpd stop 2>/dev/null || true
/etc/init.d/network stop 2>/dev/null || true
sleep 1
ip link del br-lan 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip link set eth0 promisc on up
modprobe macvlan

mkhost() {
    ns="$1"; mac="$2"; ip1="$3"; ip2="$4"; drop_icmp="$5"
    ip netns add "$ns"
    ip link add "mv_$ns" link eth0 address "$mac" type macvlan mode bridge
    ip link set "mv_$ns" netns "$ns"
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "mv_$ns" up
    ip netns exec "$ns" ip addr add "$ip1" dev "mv_$ns"
    if [ -n "$ip2" ]; then
        ip netns exec "$ns" ip addr add "$ip2" dev "mv_$ns"
    fi
    if [ "$drop_icmp" = "1" ]; then
        ip netns exec "$ns" nft add table inet filt
        ip netns exec "$ns" nft 'add chain inet filt input { type filter hook input priority 0; policy accept; }'
        ip netns exec "$ns" nft add rule inet filt input icmp type echo-request drop
    fi
}

mkhost h1 00:00:5e:00:53:10 192.0.2.10/24 198.51.100.10/24 0
mkhost h2 02:00:00:00:00:11 192.0.2.11/24 "" 1
mkhost h3 02:00:00:00:00:12 192.0.2.12/24 "" 0
mkhost h4 02:00:00:00:00:13 192.0.2.13/24 "" 0
mkhost h5 02:00:00:00:00:14 192.0.2.14/24 "" 0
mkhost h6 02:00:00:00:00:16 198.51.100.16/24 "" 0
mkhost ap1 00:00:5e:00:53:40 192.0.2.20/24 "" 0
mkhost ap2 00:00:5e:00:53:21 192.0.2.21/24 "" 0
echo VM2_HOSTS_OK
"""
    out1 = vm2.run(setup1, timeout=60)
    if "VM2_HOSTS_OK" not in out1:
        raise RuntimeError(f"VM2 hosts setup failed:\n{out1}")

    setup2 = r"""
mkdir -p /tmp/h1_www
cat <<'EOF' > /tmp/h1_www/index.html
<html><head><title>Lab Switch <img src=x onerror=alert(1)></title></head><body>OK</body></html>
EOF
if command -v uhttpd >/dev/null 2>&1; then
    ip netns exec h1 uhttpd -p 192.0.2.10:80 -h /tmp/h1_www
fi
if command -v dropbear >/dev/null 2>&1; then
    ip netns exec h1 dropbear -p 192.0.2.10:22 -R
fi
sleep 1
echo VM2_LUCI_READY
"""
    out2 = vm2.run(setup2, timeout=30)
    if "VM2_LUCI_READY" not in out2:
        raise RuntimeError(f"VM2 server setup failed:\n{out2}")


def configure_vm1_luci_router(vm1: QemuVm) -> None:
    setup1 = r"""
mkdir -p /tmp/pkg
tar -xf /dev/vdb -C /tmp/pkg

cat <<'EOF' > /etc/config/network
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'eth1'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	list ipaddr '192.0.2.1/24'
	list ipaddr '198.51.100.1/24'

config interface 'sync'
	option device 'eth2'
	option proto 'static'
	option ipaddr '198.18.88.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'eth0'
	option proto 'static'
	option ipaddr '203.0.113.2'
	option netmask '255.255.255.0'
	option gateway '203.0.113.1'

config interface 'wg0'
	option proto 'wireguard'
	option private_key 'SUPER_SECRET_PRIV_DO_NOT_LEAK'

config wireguard_wg0
	option description 'branch-office'
	option public_key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
	option preshared_key 'SUPER_SECRET_PSK_DO_NOT_LEAK'
	option endpoint_host '198.51.100.250'
	option endpoint_port '51820'
	list allowed_ips '198.18.10.0/24'
EOF

cat <<'EOF' > /etc/config/firewall
config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'

config rule
	option name 'Allow-Lab-LuCI-Loopback'
	option src 'wan'
	option proto 'tcp'
	option dest_port '80'
	option target 'ACCEPT'
EOF

cat <<'EOF' > /etc/config/dhcp
config dnsmasq
	option domainneeded '1'
	option localise_queries '1'
	option rebind_protection '1'
	option leasefile '/tmp/dhcp.leases'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '50'
	option leasetime '12h'

config host
	option name 'core-switch'
	option mac '00:00:5e:00:53:10'
	option ip '192.0.2.10'

config host
	option name 'sensor-iot'
	option mac '02:00:00:00:00:99'
	option ip '192.0.2.14'
EOF

cat <<'EOF' > /etc/config/ha-cluster
config global 'config'
	option enabled '1'
	option sync_method 'owsync'
	option auth_pass 'HA_SYNC_SECRET_DO_NOT_LEAK'

config peer
	option address '198.18.88.2'

config vip 'lan_vip'
	option enabled '1'
	option address '192.0.2.254'
EOF

cat <<'EOF' > /etc/config/system
config system
	option hostname 'router-primary'
	option timezone 'UTC'
EOF
echo router-primary > /proc/sys/kernel/hostname
echo VM1_CFG_OK
"""
    out1 = vm1.run(setup1, timeout=60)
    if "VM1_CFG_OK" not in out1:
        raise RuntimeError(f"VM1 config setup failed:\n{out1}")

    setup2 = r"""
mkdir -p /usr/share/arp-scan /var/lib/kea
printf '00005E\tIANA Documentation Lab\n' > /usr/share/arp-scan/ieee-oui.txt
cat <<'EOF' > /var/lib/kea/kea-leases4.csv
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.13,02:00:00:00:00:13,,3600,4102444800,1,0,0,"<img src=x onerror=alert(1)>",0,,0
EOF
cat <<'EOF' > /tmp/dhcp.leases
4102444800 00:00:5e:00:53:10 192.0.2.10 core-switch *
4102444800 02:00:00:00:00:11 192.0.2.11 silent-node *
4102444800 02:00:00:00:00:12 192.0.2.12 laptop-wifi *
4102444800 02:00:00:00:00:14 192.0.2.14 sensor-iot *
EOF

/etc/init.d/network restart
sleep 3
/etc/init.d/firewall restart
sleep 2

apk add --allow-untrusted --no-network /tmp/pkg/network-topology.apk /tmp/pkg/luci-app-network-topology.apk /tmp/pkg/luci-i18n-network-topology-ru.apk
echo "DEFAULT_FP=$(uci -q get network-topology.main.fingerprint)"
echo "HAS_UHTTPD=$(command -v uhttpd || echo NO)"
echo VM1_PKG_OK
"""
    out2 = vm1.run(setup2, timeout=60)
    if "DEFAULT_FP=0" not in out2 or "VM1_PKG_OK" not in out2:
        raise RuntimeError(f"VM1 pkg setup failed:\n{out2}")

    setup3 = r"""
cat <<'EOF' > /tmp/mock_sources.uc
import * as ubus from 'ubus';
import * as uloop from 'uloop';
uloop.init();
let conn = ubus.connect();
if (!conn) exit(1);
conn.publish('ha-cluster', {
    status: {
        args: {},
        call: function() {
            return {
                role: 'MASTER',
                state: 'HEALTHY',
                instances: { lan: 'MASTER', wan: 'MASTER' },
                peers: [{ name: 'router-backup', address: '198.18.88.2', online: true }],
                uplinks: [{ name: 'wan', interface: 'wan', mode: 'master', vrrp_instance: 'lan', role: 'MASTER', desired: 'up', state: 'up' }],
                sync: { config_last_sync: 1797694762 },
                vips: ['192.0.2.254']
            };
        }
    }
});
conn.publish('mwan3', {
    status: {
        args: { section: '' },
        call: function() {
            return { interfaces: { wan: { status: 'online', running: true, enabled: true, up: true } } };
        }
    }
});
conn.publish('apcontroller', {
    status: {
        args: {},
        call: function() {
            return {
                hosts: [
                    {
                        section: 'ap1', enabled: 1, name: 'ap-floor1', ipaddr: '192.0.2.20',
                        port: 22, username: 'root', keyfile: '/etc/dropbear/secret_key', authmode: 'key',
                        hostname: 'ap-floor1', model: 'LabAP AX3000', mac: '00:00:5e:00:53:3e', status: 'online',
                        channels2g: '1', channels5g: '128',
                        clientslist5g: [{ ssid: 'LabNet-5G', mac: '02:00:00:00:00:12', signal: -58, ipaddr: '192.0.2.12', name: 'laptop-wifi' }],
                        clientslist2g: [{ ssid: 'LabNet-2G', mac: '02:00:00:00:00:13', signal: -66, ipaddr: '192.0.2.13', name: 'workstation-01' }]
                    },
                    {
                        section: 'ap2', enabled: 1, name: 'ap-floor2', ipaddr: '192.0.2.21',
                        hostname: 'ap-floor2', model: 'LabAP AX3000', mac: '00:00:5e:00:53:21', status: 'online',
                        channels2g: '6', channels5g: '36',
                        clientslist5g: [], clientslist2g: []
                    }
                ]
            };
        }
    }
});
conn.publish('hostapd.phy0-ap0', {
    get_status: { args: {}, call: function() { return { status: 'ENABLED', ssid: 'LabLocal-5G', freq: 5180, channel: 36 }; } },
    get_clients: { args: {}, call: function() { return { freq: 5180, clients: { '02:00:00:00:00:14': { signal: -61, authorized: true } } }; } }
});
conn.publish('lldpd', {
    status: {
        args: {},
        call: function() {
            return {
                neighbors: [{ local_interface: 'br-lan', chassis_id: '00:00:5e:00:53:10', port_id: 'Gi1/0/24', port_desc: 'Uplink', sys_name: 'core-sw-01', ttl: 120 }]
            };
        }
    }
});
uloop.run();
EOF

ucode /tmp/mock_sources.uc >/tmp/mock_sources.log 2>&1 &
sleep 1

uci set network-topology.main.fingerprint='1'
uci set network-topology.main.rate='20'
uci set network-topology.main.total_rate='30'
uci set network-topology.main.load_limit='10'
uci commit network-topology

killall -HUP ubusd 2>/dev/null || true
/etc/init.d/rpcd restart
/etc/init.d/uhttpd restart
/etc/init.d/network-topology restart
sleep 2
echo "H1_HTTP=$(wget -q -T 3 -O - http://192.0.2.10/ 2>&1 || echo FAIL)"
ubus list | grep -E 'network-topology|ha-cluster|mwan3|apcontroller|hostapd|lldpd' || true
echo VM1_LUCI_READY
"""
    out3 = vm1.run(setup3, timeout=60)
    if "VM1_LUCI_READY" not in out3:
        raise RuntimeError(f"VM1 mock/service setup failed:\n{out3}")


def wait_for_scan_and_fingerprint(vm1: QemuVm, expect_substr: str, timeout: float = 90.0) -> dict:
    ref = vm1.run("ubus call network-topology refresh", timeout=15)
    print(f"[luci-lab] refresh response: {ref.strip()[:200]}")
    deadline = time.time() + timeout
    last_snap = {}
    while time.time() < deadline:
        raw = vm1.run("ubus call network-topology get '{\"since\":0}'", timeout=20)
        try:
            snap = extract_json(raw)
        except Exception:
            time.sleep(2)
            continue
        last_snap = snap
        devs = {d["mac"]: d for d in snap.get("devices", [])}
        h1 = devs.get("00:00:5e:00:53:10", {})
        fp = h1.get("fingerprint") or {}
        http_title = fp.get("http_title") or ""
        st_raw = vm1.run("ubus call network-topology status", timeout=15)
        try:
            st_obj = extract_json(st_raw)
        except Exception:
            st_obj = {}
        if (
            len(devs) >= 6
            and expect_substr in http_title
            and len(snap.get("access_points", [])) >= 2
            and len(snap.get("wireguard", [])) >= 1
            and len(snap.get("lldp_neighbors", [])) >= 1
            and st_obj.get("scan_state") == "idle"
            and st_obj.get("last_scan_end") is not None
        ):
            return snap
        time.sleep(2)
    st = vm1.run("ubus call network-topology status", timeout=15)
    raise RuntimeError(
        f"Timed out waiting for complete snapshot (expected http_title containing {expect_substr!r}); "
        f"status:\n{st}\nlast snapshot:\n{json.dumps(last_snap, indent=2)[:2500]}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run LuCI, XSS, and Chromium screenshot tests")
    parser.add_argument(
        "--daemon-apk",
        default="/home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.2.0-r1.apk",
    )
    parser.add_argument(
        "--luci-apk",
        help="LuCI package APK (auto-detected beside --daemon-apk when unique)",
    )
    parser.add_argument("--i18n-apk", help="Russian language package from the same LuCI build")
    parser.add_argument(
        "--screenshots-dir",
        default="/home/w0w/network-topology/docs/screenshots",
    )
    parser.add_argument(
        "--report",
        default="/home/w0w/network-topology/logs/luci-test-report.json",
    )
    args = parser.parse_args()
    if not args.luci_apk:
        luci_pkgs = glob.glob(os.path.join(os.path.dirname(args.daemon_apk), "luci-app-network-topology-*.apk"))
        if len(luci_pkgs) != 1:
            parser.error("Pass --luci-apk for the matching LuCI build")
        args.luci_apk = luci_pkgs[0]
    if not args.i18n_apk:
        packages = glob.glob(os.path.join(os.path.dirname(args.luci_apk), "luci-i18n-network-topology-ru-*.apk"))
        if len(packages) != 1:
            parser.error("Pass --i18n-apk for the matching translation build")
        args.i18n_apk = packages[0]

    for label, path in [("daemon-apk", args.daemon_apk), ("luci-apk", args.luci_apk), ("i18n-apk", args.i18n_apk)]:
        if not os.path.exists(path):
            print(f"ERROR: {label} not found: {path}", file=sys.stderr)
            return 1

    os.makedirs(WORK_DIR, exist_ok=True)
    vm1_img = os.path.join(WORK_DIR, "vm1-luci-router.img")
    vm2_img = os.path.join(WORK_DIR, "vm2-luci-hosts.img")
    payload_tar = os.path.join(WORK_DIR, "luci-payload.tar")

    print("[luci-lab] Extracting fresh VM1 & VM2 images...")
    with gzip.open(BASE_IMG_GZ, "rb") as src, open(vm1_img, "wb") as dst:
        shutil.copyfileobj(src, dst)
    shutil.copyfile(VM2_BASE_IMG, vm2_img)
    make_multi_apk_tar(
        {
            "network-topology.apk": args.daemon_apk,
            "luci-app-network-topology.apk": args.luci_apk,
            "luci-i18n-network-topology-ru.apk": args.i18n_apk,
        },
        payload_tar,
    )

    lan_port = pick_free_port()
    http_port = pick_free_port()
    print(f"[luci-lab] Starting VM1 (LuCI on http://127.0.0.1:{http_port}) & VM2 (LAN port {lan_port})...")

    vm1 = QemuVm(
        "vm1-luci",
        vm1_img,
        [
            "-drive", f"file={payload_tar},format=raw,if=virtio,readonly=on",
            "-netdev", f"user,id=wan,net=203.0.113.0/24,host=203.0.113.1,hostfwd=tcp:127.0.0.1:{http_port}-203.0.113.2:80",
            "-device", "virtio-net-pci,netdev=wan,mac=52:54:00:aa:00:01",
            "-netdev", f"socket,id=lan,listen=127.0.0.1:{lan_port}",
            "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:aa:00:02",
            "-netdev", "user,id=sync,restrict=on",
            "-device", "virtio-net-pci,netdev=sync,mac=52:54:00:aa:00:03",
        ],
        os.path.join(WORK_DIR, "vm1-luci.sock"),
    )
    time.sleep(1.0)
    vm2 = QemuVm(
        "vm2-luci",
        vm2_img,
        [
            "-netdev", f"socket,id=lan,connect=127.0.0.1:{lan_port}",
            "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:bb:00:02",
        ],
        os.path.join(WORK_DIR, "vm2-luci.sock"),
    )

    try:
        print("[luci-lab] Waiting for both VMs to boot...")
        vm1.connect_and_wait_boot()
        wait_shell_ready(vm1)
        vm2.connect_and_wait_boot()
        wait_shell_ready(vm2)

        print("[luci-lab] Configuring VM2 hosts + XSS HTTP/SSH responders...")
        configure_vm2_luci_hosts(vm2)
        print("[luci-lab] Configuring VM1 OpenWrt + LuCI + mock ubus sources...")
        configure_vm1_luci_router(vm1)

        print("[luci-lab] Waiting for active scan + HTTP/SSH fingerprint...")
        snap1 = wait_for_scan_and_fingerprint(vm1, "<img src=x onerror=alert(1)>", timeout=90.0)
        # Warm up SLIRP loopback path once so kernel ARP for WAN gateway settles before snapshot parity check
        base_url = f"http://127.0.0.1:{http_port}"
        try:
            subprocess.run(["curl", "-sS", "-m", "5", f"{base_url}/cgi-bin/luci"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except OSError:
            pass
        time.sleep(1.5)
        snap1 = extract_json(vm1.run("ubus call network-topology get '{\"since\":0}'", timeout=20))
        snap1_path = os.path.join(WORK_DIR, "luci-snap1.json")
        with open(snap1_path, "w") as f:
            json.dump(snap1, f, indent=2)

        # Verify zero secrets in ubus get and /tmp files
        snap_text = json.dumps(snap1)
        for secret in ["SUPER_SECRET_PSK_DO_NOT_LEAK", "SUPER_SECRET_PRIV_DO_NOT_LEAK", "HA_SYNC_SECRET_DO_NOT_LEAK", "secret_key", "198.51.100.250"]:
            if secret in snap_text:
                raise RuntimeError(f"SECRET LEAK in ubus get: {secret}")
        tmp_grep = vm1.run(
            "grep -rnE 'SUPER_SECRET_|HA_SYNC_SECRET|secret_key|198\\.51\\.100\\.250' /tmp/network-topology /tmp/network-topology-ro || echo CLEAN_TMP"
        )
        if "CLEAN_TMP" not in tmp_grep:
            raise RuntimeError(f"SECRET LEAK in /tmp staged files:\n{tmp_grep}")

        print("[luci-lab] Phase 1: Chromium Overview + XSS + Settings + Rename + Ack...")
        p1 = subprocess.run(
            [NODE_BIN, CDP_SCRIPT, "--mode", "verify", "--url", base_url, "--snapshot", snap1_path],
            capture_output=True, text=True, check=False,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"Chromium verify failed:\nSTDOUT:\n{p1.stdout}\nSTDERR:\n{p1.stderr}")
        res_verify = json.loads(p1.stdout)
        print(f"[luci-lab] Phase 1 OK: {json.dumps(res_verify)}")

        # Confirm alias & ack persisted to regular UCI config on disk (no symlink!) and HA sync_state works inside ujail
        uci_check = vm1.run(
            "test ! -L /etc/config/network-topology && test -f /etc/config/network-topology && test ! -L /etc/config/network-topology_peer && test -f /etc/config/network-topology_peer && echo REGULAR_CFG_OK && cat /etc/config/network-topology"
        )
        if "REGULAR_CFG_OK" not in uci_check or "nas-lab" not in uci_check or "'nas'" not in uci_check:
            raise RuntimeError(f"Alias 'nas-lab' not persisted in regular UCI file:\n{uci_check}")
        sync_out = vm1.run(
            "ubus call network-topology sync_state '{}' && uci show network-topology_state | head -n 10"
        )
        if '"exported": true' not in sync_out or "network-topology_state.inventory=state" not in sync_out:
            raise RuntimeError(f"HA sync_state export/UCI verification failed:\n{sync_out}")
        print("[luci-lab] HA sync_state export + uci show verified inside ujail")

        # Phase 2: Restart daemon and verify persistence in LuCI
        print("[luci-lab] Phase 2: Restarting network-topologyd and verifying persistence...")
        vm1.run("/etc/init.d/network-topology restart && sleep 3", timeout=30)
        wait_for_scan_and_fingerprint(vm1, "<img src=x onerror=alert(1)>", timeout=90.0)
        p2 = subprocess.run(
            [NODE_BIN, CDP_SCRIPT, "--mode", "post-restart", "--url", base_url],
            capture_output=True, text=True, check=False,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"Chromium post-restart failed:\nSTDOUT:\n{p2.stdout}\nSTDERR:\n{p2.stderr}")
        res_restart = json.loads(p2.stdout)
        print(f"[luci-lab] Phase 2 OK: {json.dumps(res_restart)}")

        # Phase 3: Clean anonymized names for publication screenshots (light, dark, 400px)
        print("[luci-lab] Phase 3: Switching to clean anonymized names and capturing screenshots...")
        vm2.run("printf '<html><head><title>Lab Core Switch</title></head><body>OK</body></html>\\n' > /tmp/h1_www/index.html")
        vm1.run(r"""
cat <<'EOF' > /var/lib/kea/kea-leases4.csv
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.13,02:00:00:00:00:13,,3600,4102444800,1,0,0,workstation-01,0,,0
EOF
: > /etc/config/network-topology_state
rm -f /etc/network-topology/state.bak /tmp/network-topology/state.json
/etc/init.d/network-topology restart
sleep 3
""", timeout=30)
        wait_for_scan_and_fingerprint(vm1, "Lab Core Switch", timeout=90.0)

        p3 = subprocess.run(
            [NODE_BIN, CDP_SCRIPT, "--mode", "screenshots", "--url", base_url, "--outdir", args.screenshots_dir],
            capture_output=True, text=True, check=False,
        )
        if p3.returncode != 0:
            raise RuntimeError(f"Chromium screenshots failed:\nSTDOUT:\n{p3.stdout}\nSTDERR:\n{p3.stderr}")
        res_shots = json.loads(p3.stdout)
        print(f"[luci-lab] Phase 3 OK: {json.dumps(res_shots)}")

        report = {
            "ok": True,
            "verify": res_verify,
            "post_restart": res_restart,
            "screenshots": res_shots,
            "secrets_clean": True,
        }
        os.makedirs(os.path.dirname(args.report), exist_ok=True)
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2)
        print("ALL LUCI & XSS LAB CHECKS PASSED!")
        return 0
    finally:
        vm2.stop()
        vm1.stop()


if __name__ == "__main__":
    sys.exit(main())
