# Build Guide

This document records the exact OpenWrt 25.12.6 SDK artifacts, verification
metadata, feed revisions, and local build commands for `network-topology`.

## Official OpenWrt 25.12.6 SDK (`x86/64`)

- Release: OpenWrt `25.12.6`
- Target / subtarget: `x86/64` (GCC `14.3.0`, musl)
- Local SDK directory: `/home/w0w/build/network-topology-sdk/x86_64/sdk`
- Upstream base URL: `https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/`

### Verified Artifacts

| Artifact | SHA-256 |
|---|---|
| `openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst` | `1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc` |
| `openwrt-25.12.6-x86-64-generic-squashfs-combined.img.gz` (QEMU lab image) | `56cf27d6f76aa582eea4c5ea18bc5f76065df48e87bf3d84e1dec82ab7f7ead4` |

### Signature Verification

`sha256sums` was verified against `sha256sums.asc` with GPG using the OpenWrt
Build System signing key:

- UID: `OpenWrt Build System (Nitrokey3) <contact@openwrt.org>`
- Primary key fingerprint: `8A8B C12F 46B8 36C0 F9CD B36F 1D53 D187 7742 E911`
- Signing subkey fingerprint: `92C5 61DE 55AE 6552 F3C7 36B8 2B01 5109 0606 D1D9`

### SDK Feeds

Only `base` and `packages` feeds are enabled in `feeds.conf` (plus a local
`src-link` for `openwrt/` when compiling the package):

- `base`: `https://git.openwrt.org/openwrt/openwrt.git^64900e756efa667774214f9c6b17c113222e01f7`
- `packages`: `https://git.openwrt.org/feed/packages.git^093d551675b1119a06ef224d419905e8d6b2af1a`

### Rust Toolchain Versions

- SDK `lang/rust` (`rust/host`): `1.96.0` (release `2`,
  `PKG_HASH=b99ce16cdf0ecfc761b585ac84d131b46733465a02f8ecd0ff2de9713c62ee09`)
- Host development toolchain: `rustc 1.98.1`, `cargo 1.98.1`

## Local Host Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Building the OpenWrt Package (`x86_64`)

On WSL2 hosts, sanitize `PATH` first so Windows entries containing spaces do
not break OpenWrt's `find -execdir`:

```sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022
```

1. Link the local `openwrt/` directory into the SDK `feeds.conf`:

   ```sh
   echo 'src-link networktopology /home/w0w/network-topology/openwrt' >> feeds.conf
   ./scripts/feeds update networktopology
   ./scripts/feeds install -p networktopology network-topology
   make defconfig
   ```

2. Build `rust/host` once (if not already built):

   ```sh
   make package/feeds/packages/rust/host/compile -j"$(nproc)"
   ```

3. Build the package:

   ```sh
   make package/network-topology/{clean,compile} V=s
   ```

The resulting `.apk` is placed under
`bin/packages/x86_64/networktopology/network-topology-*.apk`.
