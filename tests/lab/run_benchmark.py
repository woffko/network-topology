#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resource budget benchmark for network-topologyd in a 1 vCPU / 256 MiB OpenWrt 25.12.6 KVM VM.

Measures:
- Stripped binary size
- RSS (VmRSS / VmHWM) at 500 generated devices
- /tmp/network-topology/state.json size
- Full /24 active ARP cycle duration at default 10 pps/iface
- `get {since}` unchanged latency and payload size
- 1-hour (3600 s) idle CPU time from /proc/<pid>/stat
- 1-hour background flash write check across / and /overlay
"""

import argparse
import gzip
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_lab import BASE_IMG_GZ, WORK_DIR, QemuVm, extract_json, make_payload_tar


def generate_500_kea_leases_script(mixed_oui: bool = False) -> str:
    # Generate 500 anonymized leases in RFC 2544 benchmark space (198.18.0.0/16).
    # When mixed_oui=True, half use non-locally-administered benchmark MACs (00:xx:yy:...)
    # to exercise OUI vendor cache alongside locally-administered random MACs (02:00:01:...).
    if mixed_oui:
        return r"""
mkdir -p /var/lib/kea
awk 'BEGIN {
  print "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id"
  for (i = 0; i < 500; i++) {
    o3 = int(i / 250)
    o4 = (i % 250) + 2
    if (i < 250) {
      printf "198.18.%d.%d,00:00:%02x:00:%02x:%02x,,3600,4102444800,1,0,0,bench-host-%03d,0,,0\n",
        o3, o4, (i % 64) + 1, int(i / 256), i % 256, i
    } else {
      printf "198.18.%d.%d,02:00:01:%02x:%02x:%02x,,3600,4102444800,1,0,0,bench-host-%03d,0,,0\n",
        o3, o4, int(i / 256), i % 256, (i * 7) % 256, i
    }
  }
}' > /var/lib/kea/kea-leases4.csv
"""
    return r"""
mkdir -p /var/lib/kea
awk 'BEGIN {
  print "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id"
  for (i = 0; i < 500; i++) {
    o3 = int(i / 250)
    o4 = (i % 250) + 2
    printf "198.18.%d.%d,02:00:01:%02x:%02x:%02x,,3600,4102444800,1,0,0,bench-host-%03d,0,,0\n",
      o3, o4, int(i / 256), i % 256, (i * 7) % 256, i
  }
}' > /var/lib/kea/kea-leases4.csv
"""


def setup_goal2_sources_script() -> str:
    return r"""
# Generate a full-scale 36,000-entry OUI database (~1.4 MiB) to verify streaming OuiCache RSS.
mkdir -p /usr/share/arp-scan
awk 'BEGIN {
  for (i = 0; i < 36000; i++) {
    printf "%06X\tSynthetic Benchmark Vendor %05d\n", i, i
  }
}' > /usr/share/arp-scan/ieee-oui.txt

cat <<'EOF' >> /etc/config/network

config wireguard_wg0
	option description 'bench-peer-1'
	option public_key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
	list allowed_ips '198.18.200.0/24'
EOF

cat <<'EOF' > /tmp/bench_sources.uc
import * as ubus from 'ubus';
import * as uloop from 'uloop';

uloop.init();
let conn = ubus.connect();
if (!conn) exit(1);

let ap_clients = [];
for (let i = 0; i < 30; i++) {
    push(ap_clients, {
        ssid: 'BenchNet-5G',
        mac: sprintf('02:00:01:01:%02x:%02x', i, (i * 7) % 256),
        signal: -55 - (i % 20),
        ipaddr: sprintf('198.18.1.%d', i + 2),
        name: sprintf('bench-host-%03d', 250 + i)
    });
}

conn.publish('mwan3', {
    status: {
        args: { section: '' },
        call: function() { return { interfaces: { wan: { status: 'online', enabled: true, up: true } } }; }
    }
});

conn.publish('apcontroller', {
    status: {
        args: {},
        call: function() {
            return {
                hosts: [
                    { section: 'ap1', enabled: 1, name: 'ap-bench-1', ipaddr: '192.0.2.20', status: 'online', model: 'BenchAP', clientslist5g: ap_clients, clientslist2g: [] },
                    { section: 'ap2', enabled: 1, name: 'ap-bench-2', ipaddr: '192.0.2.21', status: 'online', model: 'BenchAP', clientslist5g: [], clientslist2g: [] }
                ]
            };
        }
    }
});

conn.publish('hostapd.phy0-ap0', {
    get_status: { args: {}, call: function() { return { status: 'ENABLED', ssid: 'BenchLocal', freq: 5180, channel: 36 }; } },
    get_clients: { args: {}, call: function() { return { freq: 5180, clients: { '02:00:01:00:fa:00': { signal: -60, authorized: true } } }; } }
});

conn.publish('lldpd', {
    status: {
        args: {},
        call: function() {
            return {
                neighbors: [
                    { local_interface: 'br-lan', chassis_id: '00:00:5e:00:53:01', port_id: 'Gi1/0/1', sys_name: 'bench-sw-01', ttl: 120 }
                ]
            };
        }
    }
});

uloop.run();
EOF

ucode /tmp/bench_sources.uc >/tmp/bench_sources.log 2>&1 &
sleep 1
echo GOAL2_SOURCES_READY
"""


def run_int(vm: QemuVm, expr: str) -> int:
    raw = vm.run(f'echo "__INT__=$({expr})"')
    for line in raw.splitlines():
        m = re.match(r"^__INT__=(\d+)\s*$", line.strip())
        if m:
            return int(m.group(1))
    raise ValueError(f"Failed to parse integer from:\n{raw}")


def run_stat_line(vm: QemuVm, pid: int) -> str:
    raw = vm.run(f"cat /proc/{pid}/stat")
    prefix = f"{pid} ("
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith(prefix):
            return s
    raise ValueError(f"Failed to find /proc/{pid}/stat line in:\n{raw}")


def filter_cmd_output(raw: str) -> list[str]:
    out = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("root@OpenWrt:") or "__FINISH_" in s or "__BEGIN_" in s:
            continue
        out.append(s)
    return out


def parse_proc_stat_ticks(stat_line: str) -> tuple[int, int]:
    # Format: pid (comm) state ppid ... field14=utime field15=stime (1-indexed after comm).
    rparen = stat_line.rfind(")")
    fields = stat_line[rparen + 2 :].split()
    # fields[0] is field 3 (state), so field 14 is index 11, field 15 is index 12.
    utime = int(fields[11])
    stime = int(fields[12])
    return utime, stime


def parse_proc_status_kb(status_text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in status_text.splitlines():
        for key in ("VmRSS", "VmHWM", "VmSize", "RssAnon", "RssFile"):
            if line.startswith(key + ":"):
                parts = line.split()
                if len(parts) >= 2:
                    out[key] = int(parts[1])
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", required=True, help="Path to network-topology-*.apk")
    parser.add_argument("--idle-seconds", type=int, default=3600, help="Idle measurement duration (default 3600)")
    parser.add_argument("--with-goal2-sources", action="store_true", help="Enable all Goal 2 optional sources + 36k OUI table")
    parser.add_argument("--fingerprint", action="store_true", help="Enable opt-in host fingerprinting (fingerprint=1)")
    parser.add_argument("--report-json", required=True, help="Path to write benchmark results JSON")
    args = parser.parse_args()

    os.makedirs(WORK_DIR, exist_ok=True)
    vm1_img = os.path.join(WORK_DIR, "bench-vm1.img")
    payload_tar = os.path.join(WORK_DIR, "bench-payload.tar")

    with gzip.open(BASE_IMG_GZ, "rb") as fin, open(vm1_img, "wb") as fout:
        shutil.copyfileobj(fin, fout)
    make_payload_tar(args.apk, payload_tar)

    vm1 = QemuVm(
        "vm1-bench",
        vm1_img,
        [
            "-drive", f"file={payload_tar},format=raw,if=virtio,readonly=on",
            "-netdev", "user,id=lan0,restrict=on",
            "-device", "virtio-net-pci,netdev=lan0,mac=52:54:00:cc:00:01",
        ],
        os.path.join(WORK_DIR, "bench-vm1.console.sock"),
    )

    try:
        vm1.connect_and_wait_boot()

        # 1. Install package and configure a clean single /24 LAN interface (192.0.2.1/24)
        setup = r"""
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
	list ports 'eth0'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.0.2.1'
	option netmask '255.255.255.0'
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
EOF

: > /tmp/dhcp.leases
/etc/init.d/network restart
sleep 3
apk add --no-network --allow-untrusted /tmp/pkg/network-topology.apk
# Set interval=7200 so the 1-hour idle phase stays strictly idle after the initial /24 cycle.
uci set network-topology.main.interval='7200'
uci commit network-topology
/etc/init.d/network-topology restart
sleep 2
ls -l /usr/sbin/network-topologyd
echo BENCH_SETUP_OK
"""
        out = vm1.run(setup, timeout=60)
        if "BENCH_SETUP_OK" not in out:
            raise RuntimeError(f"Benchmark setup failed:\n{out}")

        bin_bytes = run_int(vm1, "wc -c < /usr/sbin/network-topologyd")

        # 2. Measure initial full /24 ARP cycle duration at default 10 pps/iface
        print("Waiting for /24 active ARP cycle to finish...")
        deadline = time.time() + 120.0
        cycle_status = None
        while time.time() < deadline:
            st = extract_json(vm1.run("ubus call network-topology status"))
            if st.get("last_scan_end") is not None and st.get("scan_state") == "idle":
                cycle_status = st
                break
            time.sleep(1.0)
        if cycle_status is None:
            raise RuntimeError("Initial /24 active cycle did not complete in 120s")
        cycle_duration_sec = cycle_status["last_scan_end"] - cycle_status["last_scan_start"]
        print(f"Full /24 cycle completed in {cycle_duration_sec} s")

        # 3. Generate 500 devices via Kea leases (and optional Goal 2 sources) and reload
        if args.with_goal2_sources:
            g2_out = vm1.run(setup_goal2_sources_script(), timeout=60)
            if "GOAL2_SOURCES_READY" not in g2_out:
                raise RuntimeError(f"Goal 2 sources setup failed:\n{g2_out}")
        if args.fingerprint:
            vm1.run("uci set network-topology.main.fingerprint='1' && uci commit network-topology")
        vm1.run(generate_500_kea_leases_script(mixed_oui=args.with_goal2_sources))
        vm1.run("/etc/init.d/network-topology reload && sleep 2")
        st_500 = extract_json(vm1.run("ubus call network-topology status"))
        dev_count = st_500["device_count"]
        print(f"Loaded device_count={dev_count}")
        assert dev_count >= 500, f"Expected >= 500 devices, got {dev_count}"

        # Wait until the post-reload initial /24 cycle completes AND state.json flushes (60s throttle)
        print("Waiting for post-reload scan to settle and state.json to flush...")
        deadline = time.time() + 120.0
        while time.time() < deadline:
            st = extract_json(vm1.run("ubus call network-topology status"))
            if st.get("last_scan_end") is not None and st.get("scan_state") == "idle":
                st_500 = st
                break
            time.sleep(2.0)
        time.sleep(62.0)

        # Exercise a full `get` and `get {since}` unchanged calls to measure peak RSS and latency
        full_get_bytes = run_int(vm1, "ubus call network-topology get | wc -c")
        st_500 = extract_json(vm1.run("ubus call network-topology status"))
        ver = st_500["version"]
        unchanged_obj = extract_json(vm1.run(f"ubus call network-topology get '{{\"since\":{ver}}}'"))
        assert unchanged_obj.get("unchanged") is True, f"Expected unchanged:true, got {unchanged_obj}"
        unchanged_bytes = len(json.dumps(unchanged_obj, separators=(",", ":")).encode("utf-8"))

        # Measure 100 consecutive `ubus call network-topology get {"since":V}` CLI calls
        lat_out = vm1.run(
            f"""
T0=$(awk '{{print int($1*1000)}}' /proc/uptime)
i=0
while [ $i -lt 100 ]; do
  ubus call network-topology get '{{"since":{ver}}}' >/dev/null
  i=$((i+1))
done
T1=$(awk '{{print int($1*1000)}}' /proc/uptime)
echo "ELAPSED_MS=$((T1 - T0))"
""",
            timeout=60,
        )
        elapsed_ms = 0
        for line in lat_out.splitlines():
            m = re.match(r"^ELAPSED_MS=(\d+)\s*$", line.strip())
            if m:
                elapsed_ms = int(m.group(1))
        avg_cli_ms = elapsed_ms / 100.0

        # Measure 500 consecutive in-process ubus RPC calls via ucode (pure daemon+ubusd RTT, no fork+exec)
        rpc_out = vm1.run(
            f"""
ucode -e '
import * as ubus from "ubus";
let c = ubus.connect();
let t0 = clock(true);
for (let i = 0; i < 500; i++) {{
    let r = c.call("network-topology", "get", {{ since: {ver} }});
    if (!r || !r.unchanged) die("bad reply");
}}
let t1 = clock(true);
let us = (t1[0] - t0[0]) * 1000000 + int((t1[1] - t0[1]) / 1000);
printf("RPC_TOTAL_US=%d\\n", us);
'
""",
            timeout=60,
        )
        rpc_total_us = 0
        for line in rpc_out.splitlines():
            m = re.match(r"^RPC_TOTAL_US=(\d+)\s*$", line.strip())
            if m:
                rpc_total_us = int(m.group(1))
        avg_rpc_ms = (rpc_total_us / 500.0) / 1000.0

        # Check /tmp/network-topology size after 500-device state.json flush
        state_json_bytes = run_int(vm1, "wc -c < /tmp/network-topology/state.json")
        assert state_json_bytes > 50_000, f"Expected full 500-device state.json (>50 KiB), got {state_json_bytes} B"
        assert state_json_bytes <= 1024 * 1024, f"state.json exceeded 1 MiB budget: {state_json_bytes} B"
        tmp_bytes = run_int(
            vm1,
            "ls -la /tmp/network-topology/ | awk 'NR>1 && $9 != \".\" && $9 != \"..\" {s+=$5} END{print s+0}'",
        )
        assert tmp_bytes <= 1024 * 1024, f"/tmp/network-topology exceeded 1 MiB budget: {tmp_bytes} B"
        tmp_files = "\n".join(filter_cmd_output(vm1.run("ls -la /tmp/network-topology/")))

        # Capture RSS & /proc/<pid>/stat & /overlay + / + diskstats BEFORE idle window
        pid = run_int(vm1, "pidof network-topologyd")
        status_before = parse_proc_status_kb(vm1.run(f"cat /proc/{pid}/status"))
        stat_before = run_stat_line(vm1, pid)
        utime_before, stime_before = parse_proc_stat_ticks(stat_before)
        clk_tck = 100

        # Create marker file in /tmp (tmpfs) and record /proc/diskstats for vda before idle window
        vm1.run("sync; sleep 2; touch /tmp/idle_marker")
        diskstats_before = filter_cmd_output(vm1.run("grep -E ' vda[0-9]? ' /proc/diskstats || true"))
        overlay_ls_before = filter_cmd_output(vm1.run("ls -lR /overlay 2>/dev/null || true"))

        print(f"Entering {args.idle_seconds}s idle window (PID={pid}, RSS={status_before.get('VmRSS')} KiB, state.json={state_json_bytes} B, rpc={avg_rpc_ms:.3f} ms, cli={avg_cli_ms:.2f} ms)...")
        t_idle_start = time.monotonic()
        remaining = args.idle_seconds
        while remaining > 0:
            step = min(remaining, 300)
            time.sleep(step)
            remaining -= step
        idle_elapsed = time.monotonic() - t_idle_start

        # Capture AFTER idle window
        pid_after = run_int(vm1, "pidof network-topologyd")
        assert pid_after == pid, f"Daemon PID changed during idle window: {pid} -> {pid_after}"
        st_after_idle = extract_json(vm1.run("ubus call network-topology status"))
        ver_after_idle = st_after_idle["version"]
        unchanged_after_idle = extract_json(vm1.run(f"ubus call network-topology get '{{\"since\":{ver}}}'"))
        status_after = parse_proc_status_kb(vm1.run(f"cat /proc/{pid}/status"))
        stat_after = run_stat_line(vm1, pid)
        utime_after, stime_after = parse_proc_stat_ticks(stat_after)

        newer_overlay = [
            l for l in filter_cmd_output(vm1.run("find /overlay -xdev -newer /tmp/idle_marker 2>/dev/null || true"))
            if l.startswith("/")
        ]
        newer_root = [
            l for l in filter_cmd_output(vm1.run("find / -xdev -newer /tmp/idle_marker 2>/dev/null || true"))
            if l.startswith("/")
        ]
        diskstats_after = filter_cmd_output(vm1.run("grep -E ' vda[0-9]? ' /proc/diskstats || true"))
        overlay_ls_after = filter_cmd_output(vm1.run("ls -lR /overlay 2>/dev/null || true"))
        overlay_changed = sorted(set(overlay_ls_after) - set(overlay_ls_before))

        cpu_ticks = (utime_after - utime_before) + (stime_after - stime_before)
        cpu_sec = cpu_ticks / float(clk_tck)
        cpu_pct = (cpu_sec / idle_elapsed) * 100.0 if idle_elapsed > 0 else 0.0

        report = {
            "with_goal2_sources": args.with_goal2_sources,
            "fingerprint_enabled": args.fingerprint,
            "binary_bytes": bin_bytes,
            "device_count": dev_count,
            "full_get_bytes": full_get_bytes,
            "unchanged_get_bytes": unchanged_bytes,
            "unchanged_get_avg_cli_ms": round(avg_cli_ms, 2),
            "unchanged_get_avg_rpc_ms": round(avg_rpc_ms, 3),
            "slash24_cycle_duration_sec": cycle_duration_sec,
            "tmp_dir_bytes": tmp_bytes,
            "state_json_bytes": state_json_bytes,
            "tmp_files": tmp_files,
            "rss_500_before_kb": status_before,
            "rss_500_after_kb": status_after,
            "idle_duration_sec": round(idle_elapsed, 1),
            "version_before_idle": ver,
            "version_after_idle": ver_after_idle,
            "unchanged_after_idle": unchanged_after_idle.get("unchanged") is True,
            "idle_cpu_ticks": cpu_ticks,
            "idle_cpu_sec": round(cpu_sec, 3),
            "idle_cpu_percent": round(cpu_pct, 5),
            "newer_overlay_during_idle": newer_overlay,
            "newer_root_during_idle": newer_root,
            "overlay_ls_diff_during_idle": overlay_changed,
            "diskstats_before": diskstats_before,
            "diskstats_after": diskstats_after,
        }
        with open(args.report_json, "w") as f:
            json.dump(report, f, indent=2)
        print(json.dumps(report, indent=2))
        return 0
    finally:
        vm1.stop()
        for p in (vm1_img, payload_tar):
            if os.path.exists(p):
                os.unlink(p)


if __name__ == "__main__":
    sys.exit(main())
