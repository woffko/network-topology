#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two-VM rootless QEMU/KVM functional verification lab for network-topologyd.

VM1: OpenWrt 25.12.6 x86-64 router (1 vCPU, 256 MiB) running network-topology.apk
     as non-root user `ntopo` with CAP_NET_RAW.
VM2: OpenWrt 25.12.6 x86-64 hosts VM with isolated network namespaces + macvlan
     interfaces (distinct MACs, nft drop-ICMP rules, multi-IP MAC, unnamed host,
     second subnet on br-lan) and tcpdump packet captures on both LAN and WAN.
"""

import argparse
import collections
import gzip
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time

BASE_IMG_GZ = "/home/w0w/build/network-topology-sdk/x86_64/download/openwrt-25.12.6-x86-64-generic-squashfs-combined.img.gz"
WORK_DIR = "/home/w0w/network-topology/tests/lab/work"
VM2_BASE_IMG = os.path.join(WORK_DIR, "vm2-hosts-base.img")


class QemuVm:
    def __init__(self, name: str, img_path: str, args: list[str], sock_path: str) -> None:
        self.name = name
        self.sock_path = sock_path
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        kvm = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.R_OK | os.W_OK) else []
        cmd = [
            "qemu-system-x86_64",
            *kvm,
            "-smp", "1",
            "-m", "256",
            "-nographic",
            "-no-reboot",
            "-drive", f"file={img_path},format=raw,if=virtio",
            *args,
            "-serial", f"unix:{sock_path},server,nowait",
            "-monitor", "none",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.sock: socket.socket | None = None

    def connect_and_wait_boot(self, timeout: float = 45.0) -> None:
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.1)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.sock_path)
        s.settimeout(0.5)
        self.sock = s

        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if chunk:
                    buf += chunk
                    if b"Please press Enter" in buf or b"procd: - init complete -" in buf:
                        break
            except socket.timeout:
                s.sendall(b"\n")
                if b"root@" in buf:
                    break
        time.sleep(2.0)
        s.sendall(b"\n")
        time.sleep(0.5)
        self._drain()

    def _drain(self) -> None:
        assert self.sock is not None
        while True:
            try:
                if not self.sock.recv(4096):
                    break
            except socket.timeout:
                break

    def run(self, cmd: str, timeout: float = 45.0) -> str:
        assert self.sock is not None
        self._drain()
        nonce = f"{int(time.time() * 1000) % 10000000}_{os.getpid()}"
        start_tag = f"__BEGIN_{nonce}__"
        end_tag = f"__FINISH_{nonce}__"
        sh = len(start_tag) // 2
        eh = len(end_tag) // 2
        # For multiline commands, write line-by-line to avoid serial UART FIFO drops.
        lines = [
            f"printf '{start_tag[:sh]}''{start_tag[sh:]}\\n'",
            *cmd.splitlines(),
            f"printf '{end_tag[:eh]}''{end_tag[eh:]}\\n'",
        ]
        for line in lines:
            self.sock.sendall((line + "\n").encode("utf-8"))
            if len(lines) > 5:
                time.sleep(0.01)
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(8192)
                if chunk:
                    buf += chunk
                    if end_tag.encode("utf-8") in buf:
                        text = buf.decode("utf-8", errors="replace")
                        if start_tag in text:
                            text = text.split(start_tag, 1)[1]
                        text = text.split(end_tag, 1)[0]
                        return text.strip()
            except socket.timeout:
                pass
        raise TimeoutError(
            f"[{self.name}] timeout waiting for {end_tag}; tail:\n{buf.decode('utf-8', errors='replace')[-1500:]}"
        )

    def stop(self) -> None:
        if self.sock is not None:
            try:
                self.sock.sendall(b"poweroff\n")
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)


def extract_json(raw: str) -> dict:
    # Skip echoed command lines; ubus formats JSON responses starting with '{' on column 0.
    m = re.search(r"(?m)^\{", raw)
    if not m:
        raise ValueError(f"No JSON object found in output:\n{raw}")
    start = m.start()
    end = raw.rfind("}")
    if end <= start:
        raise ValueError(f"No closing brace found in output:\n{raw}")
    return json.loads(raw[start : end + 1])


def make_payload_tar(apk_path: str, out_tar: str) -> None:
    with tarfile.open(out_tar, "w") as tf:
        tf.add(apk_path, arcname="network-topology.apk")
    # Pad to 512 KiB minimum so virtio-blk sees a cleanly sized raw block device.
    sz = os.path.getsize(out_tar)
    if sz < 512 * 1024:
        with open(out_tar, "ab") as f:
            f.write(b"\0" * (512 * 1024 - sz))


def configure_vm2_hosts(vm2: QemuVm) -> None:
    setup = r"""
/etc/init.d/dnsmasq stop 2>/dev/null || true
/etc/init.d/firewall stop 2>/dev/null || true
/etc/init.d/odhcpd stop 2>/dev/null || true
/etc/init.d/network stop 2>/dev/null || true
sleep 1
ip link del br-lan 2>/dev/null || true
ip addr flush dev eth0 2>/dev/null || true
ip addr flush dev eth1 2>/dev/null || true
ip link set eth0 promisc on up
ip link set eth1 up
ip addr add 203.0.113.1/24 dev eth1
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

# 6 virtual hosts with distinct locally-administered MACs (RFC 5737 networks)
mkhost h1 02:00:00:00:00:10 192.0.2.10/24 198.51.100.10/24 0
mkhost h2 02:00:00:00:00:11 192.0.2.11/24 "" 1
mkhost h3 02:00:00:00:00:12 192.0.2.12/24 "" 0
mkhost h4 02:00:00:00:00:13 192.0.2.13/24 "" 0
mkhost h5 02:00:00:00:00:14 192.0.2.14/24 "" 1
mkhost h6 02:00:00:00:00:16 198.51.100.16/24 "" 0

rm -f /tmp/lan.cap /tmp/wan.cap
tcpdump -i eth0 -n -tt -e -l 'arp or icmp' > /tmp/lan.cap 2>/dev/null &
echo $! > /tmp/tcpdump_lan.pid
tcpdump -i eth1 -n -tt -e -l 'arp or icmp' > /tmp/wan.cap 2>/dev/null &
echo $! > /tmp/tcpdump_wan.pid
sleep 1
echo VM2_READY
"""
    out = vm2.run(setup, timeout=60)
    if "VM2_READY" not in out:
        raise RuntimeError(f"VM2 setup failed:\n{out}")


def configure_vm1_router(vm1: QemuVm) -> None:
    setup = r"""
mkdir -p /tmp/pkg
tar -xf /dev/vdb -C /tmp/pkg

# Configure OpenWrt network: eth0=wan (203.0.113.2/24), br-lan(eth1)=192.0.2.1/24 + 198.51.100.1/24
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

config interface 'wan'
	option device 'eth0'
	option proto 'static'
	option ipaddr '203.0.113.2'
	option netmask '255.255.255.0'
	option gateway '203.0.113.1'
EOF

cat <<'EOF' > /etc/config/firewall
config defaults
	option input 'ACCEPT'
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
EOF

# Static hosts with intentional mismatches + empty dnsmasq leasefile
cat <<'EOF' > /etc/config/dhcp
config dnsmasq
	option leasefile '/tmp/dhcp.leases'

config host
	option name 'nas-lab'
	option mac '02:00:00:00:00:10'
	option ip '192.0.2.10'

config host
	option name 'wrong-mac-box'
	option mac '02:00:00:00:00:99'
	option ip '192.0.2.12'

config host
	option name 'moved-box'
	option mac '02:00:00:00:00:13'
	option ip '192.0.2.99'
EOF

: > /tmp/dhcp.leases

# Kea memfile CSV leases (including a deleted/released lease with valid_lifetime=0)
mkdir -p /var/lib/kea
cat <<'EOF' > /var/lib/kea/kea-leases4.csv
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.10,02:00:00:00:00:10,,3600,4102444800,1,0,0,nas-lab,0,,0
192.0.2.11,02:00:00:00:00:11,,3600,4102444800,1,0,0,silent-box,0,,0
192.0.2.15,02:00:00:00:00:15,,3600,4102444800,1,0,0,released-host,0,,0
192.0.2.15,02:00:00:00:00:15,,0,4102444800,1,0,0,released-host,0,,0
EOF

# HA cluster UCI (non-secret metadata: VIP 192.0.2.5 and peer 192.0.2.2)
cat <<'EOF' > /etc/config/ha-cluster
config ha-cluster 'main'
	option enabled '1'
	option role 'master'
	option peer_address '192.0.2.2'

config vrrp 'lan'
	option interface 'br-lan'
	option virtual_ip '192.0.2.5/24'
EOF

# Mock ha-cluster ubus object via rpcd exec returning MASTER role, peer, and VIP
mkdir -p /usr/libexec/rpcd
cat <<'EOF' > /usr/libexec/rpcd/ha-cluster
#!/bin/sh
case "$1" in
	list) echo '{"status":{}}' ;;
	call) echo '{"role":"MASTER","instances":{"lan":"MASTER"},"peers":[{"name":"router-backup","address":"192.0.2.2","online":true}],"vips":["192.0.2.5/24"]}' ;;
esac
EOF
chmod +x /usr/libexec/rpcd/ha-cluster
/etc/init.d/rpcd restart 2>/dev/null || true

/etc/init.d/network restart
sleep 3
# Add VRRP VIP as secondary address on br-lan
ip addr add 192.0.2.5/24 dev br-lan
ip -4 addr show br-lan

# Install our SDK-built network-topology apk
apk add --no-network --allow-untrusted /tmp/pkg/network-topology.apk
echo INSTALL_RC=$?
# Use 10 pps per iface, 20 pps total (defaults)
/etc/init.d/network-topology start
sleep 2
ps w | grep network-topologyd | grep -v grep
PID=$(pidof network-topologyd)
grep -E '^(Uid|Gid|NoNewPrivs|CapEff|CapPrm|CapAmb):' /proc/$PID/status
apk info 2>/dev/null | grep -i procd || true
ubus list | grep network-topology
echo VM1_READY
"""
    out = vm1.run(setup, timeout=60)
    print("=== VM1 Setup Output ===\n" + out)
    if "INSTALL_RC=0" not in out or "VM1_READY" not in out:
        raise RuntimeError(f"VM1 setup failed:\n{out}")


def analyze_captures(lan_cap: str, wan_cap: str) -> dict:
    # Analyze WAN capture: ZERO ARP/ICMP from VM1 (203.0.113.2 or 52:54:00:aa:00:01)
    wan_lines = [l for l in wan_cap.splitlines() if l.strip()]
    wan_from_vm1 = [
        l for l in wan_lines
        if "203.0.113.2" in l or "52:54:00:aa:00:01" in l
    ]

    lan_lines = [l for l in lan_cap.splitlines() if l.strip()]
    arp_req_sources: set[str] = set()
    icmp_req_sources: set[str] = set()
    arp_per_sec: collections.Counter[int] = collections.Counter()
    all_probe_per_sec: collections.Counter[int] = collections.Counter()
    vip_packets: list[str] = []

    re_ts = re.compile(r"^(\d+)\.\d+\s+")
    re_arp_req = re.compile(r"Request who-has ([0-9.]+) tell ([0-9.]+)")
    re_icmp_req = re.compile(r"(?:IP|length \d+:)\s+([0-9.]+) > ([0-9.]+): ICMP echo request")

    for line in lan_lines:
        m_ts = re_ts.match(line)
        sec = int(m_ts.group(1)) if m_ts else 0

        # Strictly guard against VIP source across all frames.
        m_arp = re_arp_req.search(line)
        if m_arp and m_arp.group(2) == "192.0.2.5":
            vip_packets.append(line)
        m_icmp = re_icmp_req.search(line)
        if m_icmp and m_icmp.group(1) == "192.0.2.5":
            vip_packets.append(line)

        # Measure source IPs and packet rates strictly for frames transmitted by VM1.
        if "52:54:00:aa:00:02 >" not in line:
            continue

        if m_arp:
            src = m_arp.group(2)
            arp_req_sources.add(src)
            arp_per_sec[sec] += 1
            all_probe_per_sec[sec] += 1
            continue

        if m_icmp:
            src = m_icmp.group(1)
            icmp_req_sources.add(src)
            all_probe_per_sec[sec] += 1

    peak_arp_pps = max(arp_per_sec.values(), default=0)
    peak_total_pps = max(all_probe_per_sec.values(), default=0)
    return {
        "wan_total_lines": len(wan_lines),
        "wan_from_vm1_count": len(wan_from_vm1),
        "wan_from_vm1_sample": wan_from_vm1[:5],
        "lan_arp_req_count": sum(arp_per_sec.values()),
        "arp_req_sources": sorted(arp_req_sources),
        "icmp_req_sources": sorted(icmp_req_sources),
        "vip_source_packets": len(vip_packets),
        "peak_arp_pps": peak_arp_pps,
        "peak_total_pps": peak_total_pps,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", required=True, help="Path to built network-topology-*.apk")
    parser.add_argument("--report-json", default="", help="Optional path to save lab results JSON")
    args = parser.parse_args()

    if not os.path.exists(VM2_BASE_IMG):
        print(f"Missing {VM2_BASE_IMG}; run prepare_hosts_image.py first", file=sys.stderr)
        return 1

    os.makedirs(WORK_DIR, exist_ok=True)
    vm1_img = os.path.join(WORK_DIR, "lab-vm1.img")
    vm2_img = os.path.join(WORK_DIR, "lab-vm2.img")
    payload_tar = os.path.join(WORK_DIR, "payload.tar")

    with gzip.open(BASE_IMG_GZ, "rb") as fin, open(vm1_img, "wb") as fout:
        shutil.copyfileobj(fin, fout)
    shutil.copyfile(VM2_BASE_IMG, vm2_img)
    make_payload_tar(args.apk, payload_tar)

    lan_port = 29101
    wan_port = 29102

    vm1 = QemuVm(
        "vm1-router",
        vm1_img,
        [
            "-drive", f"file={payload_tar},format=raw,if=virtio,readonly=on",
            "-netdev", f"socket,id=wan,listen=127.0.0.1:{wan_port}",
            "-device", "virtio-net-pci,netdev=wan,mac=52:54:00:aa:00:01",
            "-netdev", f"socket,id=lan,listen=127.0.0.1:{lan_port}",
            "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:aa:00:02",
        ],
        os.path.join(WORK_DIR, "vm1.console.sock"),
    )
    time.sleep(0.5)
    vm2 = QemuVm(
        "vm2-hosts",
        vm2_img,
        [
            "-netdev", f"socket,id=lan,connect=127.0.0.1:{lan_port}",
            "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:bb:00:02",
            "-netdev", f"socket,id=wan,connect=127.0.0.1:{wan_port}",
            "-device", "virtio-net-pci,netdev=wan,mac=52:54:00:bb:00:01",
        ],
        os.path.join(WORK_DIR, "vm2.console.sock"),
    )

    try:
        vm1.connect_and_wait_boot()
        vm2.connect_and_wait_boot()

        configure_vm2_hosts(vm2)
        configure_vm1_router(vm1)

        # Wait for the initial active ARP + ICMP cycle to complete on VM1.
        print("Waiting for active ARP + ICMP cycle on VM1...")
        scan_status = None
        deadline = time.time() + 120.0
        while time.time() < deadline:
            raw = vm1.run("ubus call network-topology status")
            st = extract_json(raw)
            if st.get("last_scan_end") is not None and st.get("scan_state") == "idle":
                scan_status = st
                break
            time.sleep(2.0)

        if scan_status is None:
            raw = vm1.run("ubus call network-topology status; logread | tail -n 30")
            raise RuntimeError(f"Active scan did not finish within 120s:\n{raw}")

        print("Scan status:", json.dumps(scan_status, indent=2))

        # Fetch full topology snapshot via ubus get and verify `get {since: ver}` returns compact unchanged response.
        # Retry up to 3 times in case Linux kernel transitions a fresh NDP neighbor REACHABLE->STALE between calls.
        full_snap = extract_json(vm1.run("ubus call network-topology get"))
        unchanged = None
        for _ in range(3):
            ver = full_snap["version"]
            resp = extract_json(vm1.run(f"ubus call network-topology get '{{\"since\":{ver}}}'"))
            if resp.get("unchanged") is True:
                unchanged = resp
                break
            full_snap = resp
        assert unchanged is not None and unchanged.get("unchanged") is True, (
            f"Expected unchanged:true, got {full_snap}"
        )

        # Verify firewall zones and WAN exclusion in segments
        segs_by_id = {s["id"]: s for s in full_snap["segments"]}
        assert "wan:203.0.113.0/24" in segs_by_id, f"Missing WAN segment: {segs_by_id.keys()}"
        wan_seg = segs_by_id["wan:203.0.113.0/24"]
        assert wan_seg["zone"] == "wan" and wan_seg["is_wan"] is True, f"Bad WAN seg: {wan_seg}"
        assert wan_seg["probe_eligible"] is False and wan_seg["probe_skip_reason"] == "wan_zone", f"WAN must not be eligible: {wan_seg}"
        for lan_id in ("lan:192.0.2.0/24", "lan:198.51.100.0/24"):
            assert lan_id in segs_by_id, f"Missing LAN segment {lan_id}: {segs_by_id.keys()}"
            assert segs_by_id[lan_id]["zone"] == "lan" and segs_by_id[lan_id]["probe_eligible"] is True

        # Verify all 6 test hosts discovered
        devices_by_mac = {d["mac"]: d for d in full_snap["devices"]}
        expected_macs = [
            "02:00:00:00:00:10",
            "02:00:00:00:00:11",
            "02:00:00:00:00:12",
            "02:00:00:00:00:13",
            "02:00:00:00:00:14",
            "02:00:00:00:00:16",
        ]
        missing = [m for m in expected_macs if m not in devices_by_mac]
        assert not missing, f"Missing expected test hosts: {missing}; found: {list(devices_by_mac.keys())}"

        # Deleted Kea lease (02:00:00:00:00:15) MUST NOT appear
        assert "02:00:00:00:00:15" not in devices_by_mac, "Released Kea lease should not appear"

        # VIP 192.0.2.5 and peer 192.0.2.2 MUST NOT appear in devices
        all_device_ips = {a["ip"] for d in full_snap["devices"] for a in d["addresses"]}
        assert "192.0.2.5" not in all_device_ips, "VIP 192.0.2.5 leaked into devices!"
        assert "192.0.2.2" not in all_device_ips, "HA peer 192.0.2.2 leaked into devices!"
        assert "192.0.2.5" in full_snap["nodes"][0]["vips"], "VIP missing from self node"

        # Multi-IP MAC merge check (h1 has both 192.0.2.10 and 198.51.100.10, plus optional IPv6 fe80::)
        h1_addrs = devices_by_mac["02:00:00:00:00:10"]["addresses"]
        h1_v4_ips = sorted(a["ip"] for a in h1_addrs if a["family"] == "ipv4")
        h1_v6_ips = sorted(a["ip"] for a in h1_addrs if a["family"] == "ipv6")
        assert h1_v4_ips == ["192.0.2.10", "198.51.100.10"], f"Expected multi-IPv4 merge for h1, got {h1_v4_ips}"
        assert any(ip.startswith("fe80::") for ip in h1_v6_ips), f"Expected IPv6 ff02::1 NDP discovery for h1, got {h1_v6_ips}"

        # Static UCI hostname applied to h4 (02:00:00:00:00:13 -> moved-box)
        h4_dev = devices_by_mac["02:00:00:00:00:13"]
        assert h4_dev["hostname"] == "moved-box" and "uci_static" in h4_dev["sources"], (
            f"Expected static host 'moved-box' for h4, got {h4_dev}"
        )

        # Findings check
        findings = full_snap["findings"]
        def has_finding(kind: str, **kw: str) -> bool:
            for f in findings:
                if f.get("kind") != kind:
                    continue
                if all(f.get(k) == v for k, v in kw.items()):
                    return True
            return False

        assert has_finding("silent_icmp", mac="02:00:00:00:00:11", ip="192.0.2.11"), f"Missing silent_icmp for h2; findings={findings}"
        assert has_finding("silent_icmp", mac="02:00:00:00:00:14", ip="192.0.2.14"), f"Missing silent_icmp for h5; findings={findings}"
        assert not has_finding("silent_icmp", mac="02:00:00:00:00:16", ip="198.51.100.16"), f"h6 answers ICMP and must not be silent_icmp; findings={findings}"
        assert has_finding("static_mismatch_mac", mac="02:00:00:00:00:12", ip="192.0.2.12"), f"Missing static_mismatch_mac for h3; findings={findings}"
        assert has_finding("static_mismatch_ip", mac="02:00:00:00:00:13", ip="192.0.2.13"), f"Missing static_mismatch_ip for h4; findings={findings}"
        assert has_finding("unnamed", mac="02:00:00:00:00:14"), "Missing unnamed finding for h5"

        # Verify refresh cooldown
        ref1 = extract_json(vm1.run("ubus call network-topology refresh"))
        assert ref1.get("accepted") is True, f"First manual refresh should be accepted: {ref1}"
        # Wait 1s and immediately issue second refresh -> must be denied (already_probing or cooldown)
        time.sleep(1.0)
        ref2 = extract_json(vm1.run("ubus call network-topology refresh"))
        assert ref2.get("accepted") is False, f"Second immediate refresh must be rejected: {ref2}"

        # Wait until refresh scan completes or check cooldown after completion
        deadline = time.time() + 120.0
        while time.time() < deadline:
            st = extract_json(vm1.run("ubus call network-topology status"))
            if st.get("scan_state") == "idle":
                break
            time.sleep(2.0)
        ref3 = extract_json(vm1.run("ubus call network-topology refresh"))
        assert ref3.get("accepted") is False and ref3.get("reason") == "cooldown", f"Expected cooldown rejection: {ref3}"

        # Verify set_alias + ack atomic UCI persistence across daemon restart
        set_res = extract_json(vm1.run(
            "ubus call network-topology set_alias '{\"mac\":\"02:00:00:00:00:10\",\"name\":\"Core Lab NAS\",\"kind\":\"nas\"}'"
        ))
        assert set_res.get("ok") is True
        ack_res = extract_json(vm1.run(
            "ubus call network-topology ack '{\"macs\":[\"02:00:00:00:00:10\"]}'"
        ))
        assert ack_res.get("ok") is True

        # Verify invalid alias input is rejected by ubus
        bad_out = vm1.run(
            "ubus call network-topology set_alias '{\"mac\":\"02:00:00:00:00:10\",\"name\":\"too-long-alias-name-exceeding-forty-characters-12345\",\"kind\":\"nas\"}' 2>&1; echo RC=$?"
        )
        assert "RC=0" not in bad_out, f"Overlong alias must fail: {bad_out}"

        # Restart daemon and confirm alias + known survived via UCI
        vm1.run("/etc/init.d/network-topology restart && sleep 2")
        after_restart = extract_json(vm1.run("ubus call network-topology get"))
        h1_after = {d["mac"]: d for d in after_restart["devices"]}["02:00:00:00:00:10"]
        assert h1_after["alias"] == "Core Lab NAS", f"Alias did not survive restart: {h1_after}"
        assert h1_after["kind"] == "nas"
        assert h1_after["known"] is True

        # Stop tcpdump on VM2 and inspect captures
        vm2.run("kill $(cat /tmp/tcpdump_lan.pid /tmp/tcpdump_wan.pid) 2>/dev/null || true; sleep 1")
        lan_cap = vm2.run("cat /tmp/lan.cap", timeout=30)
        wan_cap = vm2.run("cat /tmp/wan.cap", timeout=30)
        cap_stats = analyze_captures(lan_cap, wan_cap)
        print("Capture stats:", json.dumps(cap_stats, indent=2))

        assert cap_stats["wan_from_vm1_count"] == 0, f"WAN was probed!! {cap_stats}"
        assert cap_stats["vip_source_packets"] == 0, f"VIP used as source IP!! {cap_stats}"
        assert cap_stats["lan_arp_req_count"] > 0, "Expected ARP probes on LAN"
        assert len(cap_stats["icmp_req_sources"]) > 0, f"Expected ICMP probes from VM1: {cap_stats}"
        assert cap_stats["peak_total_pps"] <= 20, f"Peak rate exceeded 20 pps limit: {cap_stats}"
        assert set(cap_stats["arp_req_sources"]).issubset({"192.0.2.1", "198.51.100.1"}), (
            f"Unexpected ARP source IPs: {cap_stats['arp_req_sources']}"
        )
        assert set(cap_stats["icmp_req_sources"]).issubset({"192.0.2.1", "198.51.100.1"}), (
            f"Unexpected ICMP source IPs: {cap_stats['icmp_req_sources']}"
        )

        # Verify runtime privilege isolation: non-root ntopo, CAP_NET_RAW only, NoNewPrivs=1, jailed rootfs
        priv_info = vm1.run(
            "PID=$(pidof network-topologyd); "
            "grep -E '^(Uid|Gid|NoNewPrivs|Seccomp|CapEff|CapPrm|CapAmb):' /proc/$PID/status; "
            "ls -la /proc/$PID/root/etc/config/ 2>&1 || true; "
            "apk info 2>/dev/null | grep -i procd || true"
        )
        print("Privilege & ujail verification:\n" + priv_info)
        assert "Uid:\t32768\t32768\t32768\t32768" in priv_info, f"Expected non-root ntopo uid:\n{priv_info}"
        assert "NoNewPrivs:\t1" in priv_info, f"Expected NoNewPrivs=1 in ujail:\n{priv_info}"
        assert "CapEff:\t0000000000002000" in priv_info, f"Expected ONLY CAP_NET_RAW (0x2000):\n{priv_info}"
        assert "CapPrm:\t0000000000002000" in priv_info, f"Expected ONLY CAP_NET_RAW in CapPrm:\n{priv_info}"
        assert "CapAmb:\t0000000000002000" in priv_info, f"Expected ONLY CAP_NET_RAW in CapAmb:\n{priv_info}"
        assert "network" not in [
            line.split()[-1] for line in priv_info.splitlines() if "etc/config" not in line and line.strip().startswith("-")
        ], f"/etc/config/network should NOT be visible inside ujail!\n{priv_info}"

        result = {
            "passed": True,
            "scan_status": scan_status,
            "expected_hosts": len(expected_macs),
            "found_hosts": len(expected_macs) - len(missing),
            "devices": full_snap["devices"],
            "findings_count": len(findings),
            "findings_kinds": sorted({f["kind"] for f in findings}),
            "capture": cap_stats,
            "refresh": {"first": ref1, "second": ref2, "after_cooldown_check": ref3},
            "privilege_check": priv_info,
        }
        if args.report_json:
            with open(args.report_json, "w") as f:
                json.dump(result, f, indent=2)
        print("ALL LAB CHECKS PASSED!")
        return 0
    finally:
        vm1.stop()
        vm2.stop()
        for p in (vm1_img, vm2_img, payload_tar):
            if os.path.exists(p):
                os.unlink(p)


if __name__ == "__main__":
    sys.exit(main())
