# Testing Guide

All automated tests run locally or inside isolated rootless QEMU/KVM virtual
machines using RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
and RFC 2544 (`198.18.0.0/16`) test addresses with locally administered or IANA
documentation MACs. No test ever touches a production LAN or router.

## 1. Host Rust Unit, Integration, and Security Tests

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Coverage includes:

- 57 unit tests across all daemon modules (`netlink`, `netifd`, `uci`, `leases`,
  `ha`, `probe`, `model`, `ubus`, `sources`, `wireguard`, `lldp`, `fingerprint`,
  `event`, `identify`, `daemon`).
- `tests/security_audit.rs` — malformed/oversized JSON, secret non-disclosure
  (`WireGuard`, `apcontroller`, `ha-cluster`), IEEE 802.1AB Chassis/Port subtype
  separation, DNS/HTTP/TLS edge cases, lease/alias abuse rejection.
- `tests/ubus_server.rs` — end-to-end mock `ubusd` server testing `status`,
  paged `get`, `get {since}`, `set_alias`, and `ack` with atomic UCI persistence.
  It loads 500 generated leases and checks snapshot continuation and restart.

### Offline browser and init checks

Set `LUCI_RESOURCES` to the LuCI base resources directory containing
`luci.js`, `ui.js` and `form.js`. Set `OPENWRT_FUNCTIONS` to the OpenWrt
base-files copy of `lib/functions.sh`. Use the installed Playwright module and
Chromium, with `PLAYWRIGHT_MODULE` and `CHROMIUM_PATH` when installed outside
the default locations. Run from the repository root.

```sh
bash tests/lab/projection.sh
node tests/lab/overview_offline.mjs
msgfmt --check -o /dev/null openwrt/luci-app-network-topology/po/ru/network-topology.po
```

The init check uses temporary files, mocked UCI sections and a stub for chown.
The offline browser check uses a synthetic RPC service. It exercises paging,
retry, permissions, two languages, 360–1280 px viewports, keyboard selection,
a multi-address device, draft retention and text-only rendering. Set
`NTOPO_SCREENSHOTS` to an existing output directory to capture the synthetic
views. Full LuCI permissions, form validation and procd still require the VM lab.

## 2. Two-VM Functional Lab (`tests/lab/run_lab.py`)

Prepares once (if `tests/lab/work/vm2-hosts-base.img` does not yet exist):

```sh
python3 tests/lab/prepare_hosts_image.py
```

Runs the full two-VM OpenWrt 25.12.6 functional verification (VM1 router + VM2
isolated `macvlan`/`netns` hosts + `tcpdump` on LAN and WAN):

```sh
python3 tests/lab/run_lab.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r2.apk \
  --report-json logs/lab-report.json
```

Checks performed:

- Non-root `ntopo:ntopo`, `CapEff = 0x2000` (`CAP_NET_RAW` only), `NoNewPrivs = 1`, `ujail` confinement.
- Active discovery of all 6 virtual hosts, including 2 ICMP-silent (ARP-only) hosts.
- Merging of a single MAC present across two subnets on `br-lan`.
- Static DHCP mismatch, silent-ICMP, unnamed, and new-device findings.
- Packet capture invariants: zero packets sourced from VRRP VIP, zero WAN probes, strict pps cap.
- `refresh` 300 s cooldown, `get {since}` returning `unchanged: true`, and `set_alias`/`ack` persistence across daemon restart.

## 3. LuCI, XSS, and Headless Chromium Lab (`tests/lab/run_luci_test.py`)

Verifies `network-topology.apk` + `luci-app-network-topology.apk` +
`luci-i18n-network-topology-ru.apk` in a two-VM lab with mock optional `ubus`
sources (`ha-cluster`, `mwan3`, `apcontroller`, `hostapd.phy0-ap0`, `lldpd`),
secret-stripped `WireGuard` UCI, OUI database fixture, and live HTTP/SSH
fingerprinting targets:

```sh
python3 tests/lab/run_luci_test.py \
  --daemon-apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r2.apk \
  --luci-apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/luci-app-network-topology-0.1.0-r2.apk \
  --screenshots-dir docs/screenshots \
  --report logs/luci-test-report.json
```

Checks performed via headless Chromium CDP (`tests/lab/luci_browser_check.mjs`):

- Default installation keeps `fingerprint = '0'`.
- Overview SVG and device list match `ubus call network-topology get`.
- XSS payload `<img src=x onerror=alert(1)>` in both a Kea DHCP lease and a live
  HTTP `<title>` renders as literal text with zero dialogs and zero injected DOM
  nodes.
- Zero leaked secrets (`WireGuard` keys/endpoints, `apcontroller` keyfile,
  `ha-cluster` secrets) in `get`, `/tmp`, or LuCI DOM.
- Interactive rename (`set_alias`) persists in UCI across daemon restart; "This
  is mine" (`ack`) clears `new_device`.
- Settings view renders both UCI tabs cleanly.
- Captures anonymized screenshots (`overview-light.png`, `overview-dark.png`,
  `overview-mobile-400px.png`) and asserts zero horizontal page overflow at
  400 px width.

## 4. Resource Budget Benchmarks (`tests/lab/run_benchmark.py`)

Runs inside a 1 vCPU / 256 MiB OpenWrt 25.12.6 KVM VM with 500 generated devices:

```sh
# Baseline (Stage 1 sources only, 1-hour idle window)
python3 tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r2.apk \
  --idle-seconds 3600 \
  --report-json logs/benchmark-1h.json

# Goal 2: all optional sources + 36,000-entry OUI table (fingerprint off)
python3 tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r2.apk \
  --with-goal2-sources \
  --idle-seconds 300 \
  --report-json logs/benchmark-goal2-fp-off.json

# Goal 2: all optional sources + fingerprinting enabled (fingerprint=1)
python3 tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r2.apk \
  --with-goal2-sources \
  --fingerprint \
  --idle-seconds 300 \
  --report-json logs/benchmark-goal2-fp-on.json
```

## 5. Multi-Architecture Binary Self-Test (`qemu-user`) & OpenWrt `test.sh`

Every compiled Rust binary includes an embedded `--self-test` suite verifying
all core and Goal 2 parsers directly on the target instruction set (passing the
SDK musl sysroot for OpenWrt's standard dynamically linked musl binaries), and
`openwrt/network-topology/test.sh` exercises both `--version` and `--self-test`
for OpenWrt CI:

```sh
/home/w0w/build/qemu-user-static/qemu-aarch64-static -L /path/to/aarch64/root-mediatek /path/to/aarch64/network-topologyd --self-test
/home/w0w/build/qemu-user-static/qemu-mipsel-static  -L /path/to/mipsel/root-ramips   /path/to/mipsel/network-topologyd  --self-test
```
