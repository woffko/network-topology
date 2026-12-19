# Verification for the r2 changes

The daemon package pins the Rust sources in `2e07a40`. LuCI uses the files
from the checkout. The SDK must be able to clone the pinned commit from
`NTOPO_REPO`. Keep that commit reachable or regenerate the pin and mirror hash
after a squash or rebase. The archive filename includes the revision to keep
different versions out of the same download cache entry.

## Local checks

The [test guide](TESTING.md) covers the test entry points. The host checks
passed with 57 Rust unit tests, five security tests and one mock ubus test.
The init check uses the OpenWrt shell helper functions on synthetic UCI sections.
It checks list handling, field filtering, repeat installation and conflicts.

The following measurements come from one Linux x86-64 run of the static musl
release binary. The local Unix socket harness loaded 500 synthetic Kea leases.
Kernel state supplied one more device. Active discovery was disabled.

| Measurement | Result |
|---|---:|
| Stripped executable | 1,198,864 B |
| Snapshot | 501 devices in 3 pages |
| RSS after paged reads | 2,180 KiB |
| High-water RSS at that sample | 3,088 KiB |
| Unchanged round trip, 100 requests, p50 / p95 / max | 94 / 160 / 201 µs |
| Warm file at shutdown | 390,460 B |

Reproduce on an x86-64 Rust host with the musl target and bundled linker.

```sh
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
export RUSTFLAGS="-Ctarget-feature=+crt-static -Crelocation-model=static -Cforce-unwind-tables=no"
cargo test --frozen --release --target x86_64-unknown-linux-musl --test ubus_server -- --nocapture
target/x86_64-unknown-linux-musl/release/network-topologyd --self-test
```

Offline Chromium exercised the LuCI DOM, modal, notification and form code with
mock RPC and UCI. Two synthetic screenshots show the third AP selected on
[desktop](screenshots/audit-branch-desktop.png) and
[mobile](screenshots/audit-branch-mobile.png). The harness uses a minimal
page without a full LuCI theme. Form validators are stubbed.

## Scope of the results

- The [r1 package measurements](RESOURCES.md) belong to the previous release.
  Rebuild r2 in the target SDKs before running the VM matrix, real rpcd access
  checks, procd upgrade tests, packet capture, HA transitions and hour-long CPU,
  flash and tmpfs measurements.
- Controller 6 GHz fields use the same naming pattern as 2.4 and 5 GHz in a
  synthetic fixture. Verify them against a controller that exports 6 GHz.
- Wired filtering requires both a bridge port and LLDP evidence. Uncertain
  connections have a separate group. Two distinct IP addresses on a single MAC
  can appear in separate groups. A repeated identical IP on different VLANs
  is still ambiguous in the accumulation model.
- Type hints use existing observations. There are no new multicast listeners
  or DHCP packet capture paths. The optional fingerprint engine stays off by
  default. The compact MA-L fallback has 4,096 prefixes and 128 labels. The
  generator in `tools/compact-oui.py` accepts a local hwdata 0.412 `oui.txt`.
  The generated file records its input digest. No build-time download is needed.
- Synchronous upstream ubus requests can delay event processing. The 1 s timer
  limit applies to batching and does not guarantee end-to-end response latency
  under upstream timeouts. Netlink churn tests exercise the local state machine.
  Production version rates have not been measured on the changed code.
