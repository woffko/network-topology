# Resource Budget Measurements

This document records empirical resource measurements for `network-topologyd`
against the hard resource budget defined in `docs/DESIGN.md`, comparing Stage 1
(core daemon) against Stage 2 (all 6 optional sources + 36,000-entry OUI table
with `fingerprint=0` and `fingerprint=1`), plus stripped binary sizes across all
three official OpenWrt 25.12.6 target architectures.

## Test Environment

- **Guest OS:** Official OpenWrt `25.12.6` `x86/64`
  (`openwrt-25.12.6-x86-64-generic-squashfs-combined.img.gz`)
- **Hypervisor:** Rootless QEMU/KVM (`qemu-system-x86_64 -enable-kvm -cpu host`),
  isolated networking (`-netdev user,id=lan0,restrict=on`)
- **VM Resources:** `1 vCPU`, `256 MiB` RAM
- **Runtime Isolation:** `procd` + `ujail` (`requirejail ronly ubus log procfs`),
  user/group `ntopo:ntopo`, `CAP_NET_RAW` only (`0x2000`), `NoNewPrivs=1`
- **Harness:** `tests/lab/run_benchmark.py`

## Before vs. After Resource Budget Comparison

Stage 1 baseline: `network-topology-0.1.0-r1.apk` (commit `25a29ff`, 500 devices,
3600 s idle).
Stage 2 final: `network-topology-0.1.0-r1.apk` (commit `cd21429`, 501 devices,
all 6 optional sources active — `hostapd`, `apcontroller` with 2 APs / 30 Wi-Fi
clients, `mwan3`, `WireGuard` UCI, `lldpd`, plus a full 36,000-entry
`ieee-oui.txt` — measured over 300 s idle with `fingerprint=0` and `fingerprint=1`).

| Metric | Budget Limit | Stage 1 (Core, 1 h) | Stage 2 (All Sources, `fp=0`) | Stage 2 (All Sources, `fp=1`) | Status |
|---|---|---|---|---|---|
| Installed binary size (`x86_64`, `sstrip -z`) | `<= 2 MiB` (`2,097,152 B`) | `858,851 B` (`0.82 MiB`) | `1,063,651 B` (`1.01 MiB`) | `1,063,651 B` (`1.01 MiB`) | PASS |
| Steady RSS (`VmRSS`) at 500+ devices | `<= 10 MiB` (`10,240 KiB`) | `2,408 -> 2,544 KiB` (`2.48 MiB`) | `3,040 -> 3,076 KiB` (`3.00 MiB`) | `3,036 -> 3,112 KiB` (`3.04 MiB`) | PASS |
| Peak RSS (`VmHWM`) at 500+ devices | `<= 10 MiB` (`10,240 KiB`) | `5,348 KiB` (`5.22 MiB`) | `5,984 KiB` (`5.84 MiB`) | `5,988 KiB` (`5.85 MiB`) | PASS |
| Idle CPU (`utime + stime`) | `~0` (event/timer driven) | `17` ticks / `3600 s` (`0.00472%`) | `5` ticks / `300 s` (`0.01667%`) | `6` ticks / `300 s` (`0.02000%`) | PASS |
| Full `/24` ARP cycle duration (10 pps/iface) | Default 10 pps/iface + jitter | `27 s` | `27 s` | `27 s` | PASS |
| Background flash writes (`/` & `/overlay`) | `0` | `0` files, `0` sectors (`vda2`) | `0` files, `0` sectors (`vda2`) | `0` files, `0` sectors (`vda2`) | PASS |
| `/tmp/network-topology/` (`state.json`) | `<= 1 MiB` (`1,048,576 B`) | `375,671 B` (`366.9 KiB`) | `407,820 B` (`398.3 KiB`) | `407,820 B` (`398.3 KiB`) | PASS |
| `get {since}` unchanged latency | `< 5 ms`, minimal payload | `0.154 ms` RPC / `1.70 ms` CLI (`30 B`) | `0.149 ms` RPC / `1.70 ms` CLI (`30 B`) | `0.148 ms` RPC / `1.60 ms` CLI (`30 B`) | PASS |
| Active probe rate cap (2-VM lab) | `<= 50` pps hard cap (20 pps default) | Peak `19 pps` | Peak `19 pps` | Peak `19 pps` | PASS |

Note on streaming OUI memory efficiency: even with a full-scale 36,000-entry
`/usr/share/arp-scan/ieee-oui.txt` (~1.4 MiB on disk) and 250 non-random IEEE
MACs active, `OuiCache` scans on demand and caches only queried 3-byte OUIs,
keeping total RSS growth across all 6 optional sources under `+0.56 MiB`
(`2.48 MiB -> 3.04 MiB`, leaving ~70% headroom beneath the `10 MiB` limit).

## Multi-Architecture Binary & Package Sizes (OpenWrt 25.12.6, Commit `cd21429`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | `--self-test` |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r1.apk` | `x86/64` (`x86_64`) | `1,063,651 B` (`1.01 MiB`) | `525,127 B` | `a7a159647a307e3071d80a50b80f877f7c58f9f48fb467c37435f00dc72db265` | Native: `ok` |
| `network-topology-0.1.0-r1.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `920,275 B` (`0.88 MiB`) | `508,717 B` | `2f832d195e0e6313b0e63b84ae05cb9a10b846c10b3fc0a11fcb5bdafd2cdc71` | `qemu-aarch64-static`: `ok` |
| `network-topology-0.1.0-r1.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,247,107 B` (`1.19 MiB`) | `575,528 B` | `0c9d9f9a0300f9251297622afc648237e8a83f3b8082d44cdd9fe2498e350a89` | `qemu-mipsel-static`: `ok` |
| `luci-app-network-topology-0.1.0-r1.apk` | `noarch` (`all`) | — | `12,807 B` | `4b5c94bd5af6d32a72a494c7aa48a16e862fde4078e494b6bd6703206b146a5a` | LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.353.40531~5ea6b74.apk` | `noarch` (`all`) | — | `5,296 B` | `90e44095aa0e4424ba3944b4c6de57a875491c12b12866268591af9a9ca718fc` | Installed + `.lmo` verified |

## Detailed Stage 2 Memory & Disk Observations

### Memory Breakdown at 501 Devices (All Optional Sources)

| Field | Goal 2 `fp=0` (Before -> After 300 s) | Goal 2 `fp=1` (Before -> After 300 s) |
|---|---|---|
| `VmSize` | `3,300 -> 3,336 KiB` | `3,312 -> 3,380 KiB` |
| `VmRSS` | `3,040 -> 3,076 KiB` (`3.00 MiB`) | `3,036 -> 3,112 KiB` (`3.04 MiB`) |
| `RssAnon` | `2,072 -> 2,108 KiB` | `2,068 -> 2,144 KiB` |
| `RssFile` | `968 -> 968 KiB` | `968 -> 968 KiB` |
| `VmHWM` (peak) | `5,884 -> 5,984 KiB` (`5.84 MiB`) | `5,872 -> 5,988 KiB` (`5.85 MiB`) |

### Zero Background Flash Writes Verification

Comparing `/proc/diskstats` across the 300 s idle window in both Stage 2 runs:

- `fp=0`: `vda` writes `282 -> 282`, sectors `228,782 -> 228,782`; `vda2` (`/overlay`) writes `272 -> 272`, sectors `228,758 -> 228,758`; files newer than `/tmp/idle_marker`: `0`.
- `fp=1`: `vda` writes `296 -> 296`, sectors `228,832 -> 228,832`; `vda2` (`/overlay`) writes `286 -> 286`, sectors `228,808 -> 228,808`; files newer than `/tmp/idle_marker`: `0`.

## Release `0.1.0-r2` Measurements (OpenWrt 25.12.6, Commit `1837c1c`)

Measured with `tests/lab/run_benchmark.py --with-goal2-sources --idle-seconds 300`
(501 devices, all 6 optional sources, 36,000-entry external `ieee-oui.txt` plus
4,024-prefix built-in OUI fallback, device classifier, and paged `ubus get`):

| Metric | Budget Limit | `0.1.0-r2` (All Sources, `fp=0`) | Status |
|---|---|---|---|
| Installed binary size (`x86_64`, `sstrip -z`) | `<= 2 MiB` (`2,097,152 B`) | `1,159,224 B` (`1.11 MiB`) | PASS |
| Steady RSS (`VmRSS`) at 501 devices | `<= 10 MiB` (`10,240 KiB`) | `3,248 -> 3,288 KiB` (`3.21 MiB`) | PASS |
| Peak RSS (`VmHWM`) at 501 devices | `<= 10 MiB` (`10,240 KiB`) | `6,184 KiB` (`6.04 MiB`) | PASS |
| Idle CPU (`utime + stime`) | `~0` | `12` ticks / `300 s` (`0.04%`) | PASS |
| Full `/24` ARP cycle duration (10 pps/iface) | Default 10 pps/iface + jitter | `27 s` | PASS |
| Background flash writes (`/` & `/overlay`) | `0` | `0` files, `0` sectors (`vda`/`vda2`) | PASS |
| `/tmp/network-topology/` (`state.json`) | `<= 1 MiB` (`1,048,576 B`) | `413,338 B` (`403.6 KiB`, cap `480 KiB`) | PASS |
| `get {since}` unchanged latency | `< 5 ms` | `0.180 ms` RPC / `1.80 ms` CLI (`30 B`) | PASS |
| Active probe rate cap (2-VM lab) | `<= 50` pps hard cap | Peak `11` ARP / `18` total pps (`0` WAN, `0` VIP) | PASS |

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r2.apk` | `x86/64` (`x86_64`) | `1,159,224 B` (`1.11 MiB`) | `574,261 B` | `a69780069290ce0357e5e09a01a2df5273ef01b4b0928807abe89fe8ab3ed83b` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r2.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `987,176 B` (`0.94 MiB`) | `555,789 B` | `75b6c1956dd5b0626d86ac10945d0fbc78de35735fd6d10c68a344f90f7b94d9` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r2.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,379,516 B` (`1.32 MiB`) | `624,801 B` | `ac6cd121818f24209715314f31fafccad6755d626bb841050cebb8ecfa8a7f1e` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r2.apk` | `noarch` (`all`) | — | `18,499 B` | `9c41429c1dbe2f997386a7cebd52ff97cb16fb4951656dacbd67acb4b51e0320` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.353.70632~02a35f1.apk` | `noarch` (`all`) | — | `6,187 B` | `e910a5b15ee125cfd794e64331cbff17a266677a2f284355f74bc2170a02b90f` | Installed + `msgfmt` 200/200 verified |

## Release `0.1.0-r3` Packages (OpenWrt 25.12.6, Commit `55f6657`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r3.apk` | `x86/64` (`x86_64`) | `1,171,512 B` (`1.12 MiB`) | `582,246 B` | `2a81ceaf450d3aa01d301224494619940967c1431e683a5fedcd6038cb4d5403` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r3.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `987,176 B` (`0.94 MiB`) | `563,278 B` | `c4520b1c6fe607c49ce7a52bb7f1ba08809dd47fac73883e23dbcdff6b5e6e9c` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r3.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,379,516 B` (`1.32 MiB`) | `633,014 B` | `758bcaa4b98cac44280af489dc13b1fdaa8a1a481b4c4e0bc9dd916c4ede90a3` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r3.apk` | `noarch` (`all`) | — | `21,912 B` | `27ad1a32b78dd80349b6dbd17b26d30570cf33bcb8a87e914a3e4240c0024eb2` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.20510~55f6657.apk` | `noarch` (`all`) | — | `6,652 B` | `d1f842f8f5ad2dacad332a50bc9f63382b884c42a9e43b2a691b6d648a4d91ef` | Installed + `msgfmt` verified |

## Release `0.1.0-r4` Packages (OpenWrt 25.12.6, Commit `2fe8177`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r4.apk` | `x86/64` (`x86_64`) | `1,261,624 B` (`1.20 MiB`) | `624,202 B` | `04d7935daaff09e1851c4092ec5290ae972e4ee3b0995f23a1d35871c8e36b64` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r4.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,052,712 B` (`1.00 MiB`) | `601,118 B` | `f3bd5c704523c27c9a354c90a65b7a7e68936803e2f099f069b466fc019b94b7` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r4.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,445,056 B` (`1.38 MiB`) | `677,040 B` | `407537d10384c1b89e9fe40cef1dfe4c1607fdb340e2552422144760aaa4dbd1` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r4.apk` | `noarch` (`all`) | — | `23,509 B` | `6f9c409e8d5254caa91bfaa788fc7b74f2ff41ee7db7f6d4a2556da4ab60d267` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.28973~2fe8177.apk` | `noarch` (`all`) | — | `6,961 B` | `f2cb57e4e7af6857d1d5f0deb19b207b62027c2dba0fbf591810cf1c46e4be43` | Installed + `msgfmt` verified |

## Release `0.1.0-r5` Packages (OpenWrt 25.12.6, Commit `bc9054c`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r5.apk` | `x86/64` (`x86_64`) | `1,318,968 B` (`1.26 MiB`) | `651,826 B` | `dfec74577f27731ec255eba80d37326fa50aa3d85d8b39605c7b8d3d2742a8e9` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r5.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,052,712 B` (`1.00 MiB`) | `626,693 B` | `2685be44c67f2c1f503b4439c4cbf4880704191c63a7cb3ebe717ab8374719f6` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r5.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,510,596 B` (`1.44 MiB`) | `704,629 B` | `f3ae0df702031d203542296cef8c3b661b92fbb618c4264a1b0d027d26b805da` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r5.apk` | `noarch` (`all`) | — | `28,993 B` | `7ac67671149b9083589fa7ab4981e075f0684262c0d7dfa5b5ca69521c1523a6` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-app-network-topology-0.1.0-r6.apk` | `noarch` (`all`) | — | `29,118 B` | `3c4257cd0f5190c4cb5f1cdeba0f4870314fce40f162d2e47e2aae2bd4b4ae90` | Offline Playwright + live HA UI: `ok` |
| `luci-i18n-network-topology-ru-26.354.33869~bc9054c.apk` | `noarch` (`all`) | — | `7,569 B` | `b430754ec4a2c4e400f551dca24413f20f274baa7e061a9573482ef7323b29ca` | Installed + `msgfmt` 253/253 verified |

## Release `0.1.0-r7` Packages (OpenWrt 25.12.6, Commit `db6eb5a`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r7.apk` | `x86/64` (`x86_64`) | `1,355,832 B` (`1.29 MiB`) | `668,769 B` | `c8b6a8e1b54e90ca6f1ed73f32c75cefa3522546b6dc1931221fc230d370e5f1` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r7.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,118,248 B` (`1.07 MiB`) | `641,940 B` | `65c40e7e1caae8230be75eb51756b517652b60a404b963a9b4bc2021ca2e6035` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r7.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,576,136 B` (`1.50 MiB`) | `720,678 B` | `ee16269d53f84c083f46f113b2d1e26e6bc20105e8c742b2c1395c1feefc0ec6` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r7.apk` | `noarch` (`all`) | — | `34,650 B` | `485f7f49bd25f3012c2575143bd6f8086b20215198c49c98b85a5f0b9f76925c` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.40542~db6eb5a.apk` | `noarch` (`all`) | — | `8,347 B` | `35a135121e998f3b91f77e9ecd75539848835a332a1c4aa0c68ad86a1efb9095` | Installed + `msgfmt` 282/282 verified |
| `luci-app-network-topology-0.1.0-r8.apk` | `noarch` (`all`) | — | `35,257 B` | `491b5bb720825d619b80632bd6dbbca609dbe9f00a98fb0447c91868142dd3d8` | Offline Playwright + live HA UI: `ok` |
| `luci-i18n-network-topology-ru-26.354.53488~a2bcaab.apk` | `noarch` (`all`) | — | `8,372 B` | `e4f6266529f4ea372af9c31d2f4a2c55329124948925cd1287cd817748faae1d` | Installed + `msgfmt` 284/284 verified |

## Release `0.1.0-r9` Packages (OpenWrt 25.12.6, Commit `f29d9d0`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r9.apk` | `x86/64` (`x86_64`) | `1,388,600 B` (`1.32 MiB`) | `683,609 B` | `bcbd200df94df902f48409121710be346be5040f79232ee2d39b8852a5964f4c` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r9.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,118,248 B` (`1.07 MiB`) | `654,202 B` | `47ddc236c59eeedcaad81a3f7be319b9349b9851f928e048aa901fef337971c4` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r9.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,576,140 B` (`1.50 MiB`) | `735,828 B` | `ee116da82212a9dbdb8b6c81920e3a5e2a537c1e318b647e828389a9165708ef` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r9.apk` | `noarch` (`all`) | — | `37,040 B` | `21c224a1bd340704b75b6066da267060a0ed9dbd8a9e6a9aca1f6098b2fd663a` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.54416~f29d9d0.apk` | `noarch` (`all`) | — | `8,456 B` | `f79e884474ae86073e2fab93ba4baf1e74e7a145257f8888441b7ce2a1ff555d` | Installed + `msgfmt` 288/288 verified |
| `luci-app-network-topology-0.1.0-r10.apk` | `noarch` (`all`) | — | `36,919 B` | `40bf759eed19cc4f06cccc82013abe43318f58c8829b05148acd33f7bd0fa9d0` | Offline Playwright + live HA UI: `ok` |

## Release `0.1.0-r11` Packages (OpenWrt 25.12.6, Commit `cfd7c17`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r11.apk` | `x86/64` (`x86_64`) | `1,392,696 B` (`1.33 MiB`) | `686,967 B` | `302024600502326bfecde2788cee8ea0bc05102494140d30fcf2a4b2be39c1ac` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r11.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,118,248 B` (`1.07 MiB`) | `656,527 B` | `b41dbadbda51b96e1ec8c0756b4879975dc5625d65aeb8faafb403c711b6e12f` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r11.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,641,676 B` (`1.57 MiB`) | `738,314 B` | `cdec6c1191bae07b86572c246ea74015e35e301865d562ac64ef32820c2518d8` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r11.apk` | `noarch` (`all`) | — | `38,482 B` | `62697b8c8106f2b3f05fe11a8078eb55d5f9999793dd516ec687b1b489eb5e16` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.60301~cfd7c17.apk` | `noarch` (`all`) | — | `8,485 B` | `b3e3e890b454fc9c3e7f8a4d1a95d031479837cc08bdad947d340227363272c5` | Installed + `msgfmt` 290/290 verified |

## Release `0.1.0-r12` Packages (OpenWrt 25.12.6, Commit `6057b2b`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r12.apk` | `x86/64` (`x86_64`) | `1,400,888 B` (`1.34 MiB`) | `690,357 B` | `2e6e2401d5cc3410dc6067bcc519ba8c79cdd4d04c10e672671f29967f0f1910` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r12.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,118,248 B` (`1.07 MiB`) | `659,842 B` | `e78ab5bb5e6023135673b540ffa29c8143d83e8b290d1f2383ba4351d6688bdb` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r12.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,641,676 B` (`1.57 MiB`) | `742,598 B` | `b347e4f25e2b181794138c48aeac35643eac0af538db1196e9fe67776a024151` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r12.apk` | `noarch` (`all`) | — | `38,627 B` | `d6bac27c75fac67fe519c0443aee5d3ccdfd4d610a39bb37502efe666370ec7e` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.354.60301~cfd7c17.apk` | `noarch` (`all`) | — | `8,485 B` | `5e1bcd71554363a397e0092f636433b685ecce60f80cf25eb1222c32f1c784a0` | Installed + `msgfmt` 290/290 verified |

## Release `0.1.0-r13` Packages (OpenWrt 25.12.6, Commit `4d2a7ce`)

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.1.0-r13.apk` | `x86/64` (`x86_64`) | `1,409,080 B` (`1.34 MiB`) | `695,751 B` | `f46d0fe10215ff9c8eb997b1b3d3a13ce72181f820bc6a82b50d0c1e22ecde50` | Native `--self-test` + QEMU labs: `ok` |
| `network-topology-0.1.0-r13.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,118,248 B` (`1.07 MiB`) | `665,402 B` | `effd1903d7477775297312ad2e78555d5e2cec45b4df0f3c148e6b24105d9325` | `qemu-aarch64-static --self-test`: `ok` |
| `network-topology-0.1.0-r13.apk` | `ramips/mt7621` (`mipsel_24kc`) | `1,641,676 B` (`1.57 MiB`) | `748,270 B` | `3591765d842ff240dbaef63d3bb9bd6446142244a4fdd982ac85e8c4af000525` | `qemu-mipsel-static --self-test`: `ok` |
| `luci-app-network-topology-0.1.0-r13.apk` | `noarch` (`all`) | — | `38,698 B` | `cce01f9e17d6ce22bb4a962371a12e029fcbfe19c6678ca7399d7934e00d9fe1` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.357.60594~4d2a7ce.apk` | `noarch` (`all`) | — | `8,515 B` | `fe640f4bdf25fd871f78c331cfa2bcbe1c830245e78f948be1ee6a35662afa51` | Installed + `msgfmt` 307/307 verified |

## Release `0.1.0-r14` LuCI Packages (OpenWrt 25.12.6, Commit `88a72f4`)

*(Daemon unchanged from `0.1.0-r13`.)*

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `luci-app-network-topology-0.1.0-r14.apk` | `noarch` (`all`) | — | `41,378 B` | `a110d949bfdbd8be4ba73ebe697db6ec2d8f5fd446de18c508fc224df6bef126` | Real QEMU LuCI/Chromium lab (`1280px` & `400px`): `ok` |
| `luci-i18n-network-topology-ru-26.361.55088~88a72f4.apk` | `noarch` (`all`) | — | `8,686 B` | `88b5584cacb7913293a92f2ab93899a8ed305122f0f26f50ac010d9dcd2b66b5` | Installed + `msgfmt` 316/316 verified |

## Release `0.2.0-r1` Packages (OpenWrt 25.12.6, Tag `v0.2.0` / Commit `51feb7c`)

*(Standard OpenWrt dynamic musl linkage against `libc.so` + `libgcc_s.so.1` via `rust-values.mk`; LuCI packages auto-versioned by `luci.mk`.)*

| Package | Target / Arch | Installed Stripped Binary (`sstrip -z`) | `.apk` Size | SHA-256 | Verification |
|---|---|---:|---:|---|---|
| `network-topology-0.2.0-r1.apk` | `x86/64` (`x86_64`) | `1,593,896 B` (`1.52 MiB`) | `771,747 B` | `a8980a533b296b925c7a03169dd1b7c74547cbad7aca82c7186b6bfb6eda1ec6` | `ld-musl` `--self-test` + QEMU labs: `ok` |
| `network-topology-0.2.0-r1.apk` | `mediatek/filogic` (`aarch64_cortex-a53`) | `1,380,880 B` (`1.32 MiB`) | `744,339 B` | `f05c3cface771a91a49f096ae6c85f0ca5a5b07f3b9f155b3846af0180a1e7e6` | `qemu-aarch64-static -L` `--self-test`: `ok` |
| `network-topology-0.2.0-r1.apk` | `ramips/mt7621` (`mipsel_24kc`) | `2,035,416 B` (`1.94 MiB`) | `889,340 B` | `c44c237db00fd49e52d2b980ccd95c5cb6111a8bcbb0b1d7a9eb5d6afc254ffc` | `qemu-mipsel-static -L` `--self-test`: `ok` |
| `luci-app-network-topology-26.362.21155~51feb7c.apk` | `noarch` (`all`) | — | `41,457 B` | `caf67fa58b6c1a70029a48e01550d9e66b0aa4f3268991dc0bbe7bec728ed71e` | Real QEMU LuCI/Chromium lab: `ok` |
| `luci-i18n-network-topology-ru-26.361.55088~88a72f4.apk` | `noarch` (`all`) | — | `8,655 B` | `b0ae22aade28620db745182bf23ce9ab64ae194ca5fd8f8e5a5125e5ec3d0356` | Installed + `msgfmt` 316/316 verified |

## Reproducing the Benchmarks

```sh
# Stage 1 baseline (1 hour)
python3 -u tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r1.apk \
  --idle-seconds 3600 \
  --report-json logs/benchmark-1h.json

# Stage 2 (all optional sources + 36,000-entry OUI table, fingerprint off / on)
python3 -u tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r1.apk \
  --with-goal2-sources --idle-seconds 300 \
  --report-json logs/benchmark-goal2-fp-off.json

python3 -u tests/lab/run_benchmark.py \
  --apk /home/w0w/build/network-topology-sdk/x86_64/sdk/bin/packages/x86_64/networktopology/network-topology-0.1.0-r1.apk \
  --with-goal2-sources --fingerprint --idle-seconds 300 \
  --report-json logs/benchmark-goal2-fp-on.json
```
