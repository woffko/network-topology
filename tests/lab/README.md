# QEMU Laboratory and Resource Benchmarks

Rootless two-VM QEMU/KVM test harness for `network-topologyd`. All tests run
strictly over isolated QEMU user-space sockets (`127.0.0.1`) and never touch
the host's production LAN.

## Scripts

- `prepare_hosts_image.py` — downloads nothing from the LAN; boots an isolated
  OpenWrt 25.12.6 `x86-64` image with QEMU user-mode NAT once to install
  `kmod-macvlan`, `ip-full`, and `tcpdump-mini` into
  `tests/lab/work/vm2-hosts-base.img`.
- `run_lab.py --apk <path> [--report-json <path>]` — boots VM1 (OpenWrt
  25.12.6 router with `network-topology.apk`, multi-subnet `br-lan`, WAN
  zone, VRRP VIP, Kea CSV leases, static DHCP hosts with mismatches) and VM2
  (6 isolated `macvlan` + `netns` virtual hosts, 2 dropping ICMP via `nft`,
  1 sharing one MAC across two subnets, plus `tcpdump` on both LAN and WAN).
  Verifies host discovery, ARP-only discovery, multi-IP merging, findings,
  zero VIP source packets, zero WAN probes, packet rate cap, `refresh`
  cooldown, `get {since}`, `set_alias`/`ack` persistence across restart, and
  `ujail` compatibility.
- `run_benchmark.py --apk <path> --report-json <path> [--idle-seconds 3600]` —
  measures stripped binary size, `/24` ARP cycle duration, RSS at 500
  generated devices, `get {since}` latency, `/tmp` size, 1-hour idle CPU
  (`/proc/<pid>/stat`), and zero background flash writes across `/` and
  `/overlay` on a 1 vCPU / 256 MiB VM.
