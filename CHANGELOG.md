# Changelog

All notable changes to `network-topology` and `luci-app-network-topology` are documented in this file.

## [0.1.0] - 2026-12-19

### Stage 1 — Core Daemon, OpenWrt Packaging, and QEMU Verification
- Added single-threaded static-musl Rust daemon (`network-topologyd`) with zero external command execution and zero dynamic `libubus`/`libubox` linkage.
- Implemented passive discovery via `NETLINK_ROUTE` (links, bridges, VLANs, bonds, addresses, ARP/NDP neighbors, bridge FDB), `netifd` (`network.interface`), firewall zones, DHCP leases (`dnsmasq`, `odhcpd`, Kea memfile CSV, UCI static hosts), and `ha-cluster` role/VIP/peer state.
- Implemented gentle, rate-limited active IPv4 ARP prober (`AF_PACKET`, hard cap 50 pps, randomized target order, strict WAN/VIP/HA-backup exclusion, loadavg deferral) and optional IPv6 `ff02::1` echo.
- Published `network-topology` `ubus` object (`status`, `get`, `refresh`, `set_alias`, `ack`) with cached `since` change detection and atomic UCI alias/acknowledgement persistence.
- Packaged `network-topology` (`GPL-2.0-only`) with `ujail` (`ronly`, `requirejail`), non-root `ntopo:ntopo`, `CAP_NET_RAW`-only capabilities, `NoNewPrivs=1`, and rootless two-VM QEMU/KVM functional and 1-hour resource benchmarks.

### Stage 2 — Optional Sources, Opt-In Fingerprinting, LuCI UI, Security Audit, and Multi-Arch Builds
- Added auto-detected, individually toggleable optional daemon sources:
  - `hostapd.*` local Wi-Fi AP/client discovery with `ubus` subscriptions;
  - `apcontroller` remote AP/client polling (<= 1/2 min, credentials/keyfiles ignored);
  - `mwan3` uplink enrichment (<= 1/min);
  - `WireGuard` public-only peer visibility (`NETLINK_GENERIC` with volatile buffer zeroization + secret-stripped UCI fallback, never exposing keys or external endpoints);
  - Passive IEEE 802.1AB LLDP (`AF_PACKET` `0x88cc`) listener and optional `lldpd` `ubus` parser;
  - Streaming on-demand OUI vendor lookup (`/usr/share/arp-scan/ieee-oui.txt`) tagging locally administered MACs as random.
- Added opt-in non-blocking host fingerprinting (`fingerprint '0'` default: local `127.0.0.1:53` PTR, SSH banner, HTTP `<title>`/`Server`, TLS certificate Subject CN; alive LAN hosts only, 24 h cache, max 2 concurrent, 1 s timeout, 4 KiB read cap).
- Added `luci-app-network-topology` (`Apache-2.0`, `arch: noarch`) and `luci-i18n-network-topology-ru` with client-side SVG topology map, per-segment device list, search/filter, edit/ack actions, Settings form, light/dark LuCI theme support, and responsive `>= 360 px` mobile layout.
- Completed security audit (`docs/SECURITY.md`), fixing 7 findings (F-01..F-07), including `LuCI.dom.append()` bare-string `innerHTML` XSS hardening verified in headless Chromium against `<img src=x onerror=alert(1)>` in both DHCP leases and HTTP `<title>`.
- Added portable `libc::time_t`/`c_long` timer handling for 32-bit musl and built verified `.apk` packages across three official OpenWrt 25.12.6 SDK architectures (`x86_64`, `aarch64_cortex-a53`, `mipsel_24kc`), verifying `--self-test` natively on `x86_64` and via `qemu-user-static` on `aarch64` and `mipsel`.
