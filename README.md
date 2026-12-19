# network-topology

Lightweight network topology discovery daemon (`network-topologyd`) and OpenWrt
packaging for OpenWrt 25.12.x.

## Status

Stage 1 complete: static-musl Rust daemon (`network-topologyd`), OpenWrt
25.12.6 `x86_64` package (`network-topology`), two-VM rootless QEMU functional
lab, and 1-hour resource budget verification (`docs/RESOURCES.md`). Stage 2
(LuCI UI, optional integrations, multi-architecture builds) is planned next.

## Overview

`network-topologyd` is a single-threaded, static-musl Rust daemon that collects
local network topology passively via Linux netlink, `netifd`, firewall zones,
DHCP lease sources (`dnsmasq`, `odhcpd`, Kea memfile CSV, UCI static hosts),
and optional `ha-cluster` status, supplemented by a gentle, strictly bounded
active IPv4 ARP prober (`AF_PACKET`) and optional IPv6 link-local probe.

State is exposed over the OpenWrt `ubus` socket (`network-topology` object)
without dynamically linking `libubus` or `libubox`, and without invoking
external programs or a shell.

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — architecture, data model, resource budget,
  and threat model
- [docs/API.md](docs/API.md) — `ubus` object API, JSON schemas, and UCI
  configuration
- [docs/BUILD.md](docs/BUILD.md) — OpenWrt 25.12.6 SDK setup, versions, and
  build instructions
- [docs/RESOURCES.md](docs/RESOURCES.md) — resource measurements in the QEMU
  laboratory

## License

- Daemon (`crates/network-topologyd`, `openwrt/network-topology`):
  `GPL-2.0-only` (see [LICENSE](LICENSE)).
