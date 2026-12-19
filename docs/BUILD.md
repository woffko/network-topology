# Build Guide

This document records the exact OpenWrt 25.12.6 SDK artifacts, signature
verification metadata, feed revisions, and build commands for
`network-topology` (three target architectures) and `luci-app-network-topology`
(`noarch`).

## Official OpenWrt 25.12.6 SDKs

All three SDK tarballs were downloaded from `downloads.openwrt.org`, verified
with GPG against `sha256sums.asc`, and checked with `sha256sum -c`:

- GPG UID: `OpenWrt Build System (Nitrokey3) <contact@openwrt.org>`
- Primary key fingerprint: `8A8B C12F 46B8 36C0 F9CD B36F 1D53 D187 7742 E911`
- Signing subkey fingerprint: `92C5 61DE 55AE 6552 F3C7 36B8 2B01 5109 0606 D1D9`

### Verified SDK & Lab Artifacts

| Target / Subtarget | Package Arch | Local SDK Path | Artifact | SHA-256 |
|---|---|---|---|---|
| `x86/64` | `x86_64` | `/home/w0w/build/network-topology-sdk/x86_64/sdk` | `openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst` | `1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc` |
| `mediatek/filogic` | `aarch64_cortex-a53` | `/home/w0w/build/network-topology-sdk/aarch64_cortex-a53/sdk` | `openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst` | `1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e` |
| `ramips/mt7621` | `mipsel_24kc` | `/home/w0w/build/network-topology-sdk/mipsel_24kc/sdk` | `openwrt-sdk-25.12.6-ramips-mt7621_gcc-14.3.0_musl.Linux-x86_64.tar.zst` | `e4e3f25962ddf3ed55207fed456ecd1d6e55f3482c976b3183a640df6ef0adf0` |
| `x86/64` (QEMU lab) | `x86_64` | `/home/w0w/build/network-topology-sdk/x86_64/download` | `openwrt-25.12.6-x86-64-generic-squashfs-combined.img.gz` | `56cf27d6f76aa582eea4c5ea18bc5f76065df48e87bf3d84e1dec82ab7f7ead4` |

### Pinned SDK Feeds (OpenWrt 25.12.6)

- `base`: `https://git.openwrt.org/openwrt/openwrt.git^64900e756efa667774214f9c6b17c113222e01f7`
- `packages`: `https://git.openwrt.org/feed/packages.git^093d551675b1119a06ef224d419905e8d6b2af1a`
- `luci` (enabled in `x86_64` SDK for `luci.mk` / `po2lmo`): `https://git.openwrt.org/project/luci.git^75a306df84a020c57a631ef5b4c02ace56d93387`
- Local package feed: `src-link networktopology /home/w0w/network-topology/openwrt`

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

## Building Packages in the OpenWrt SDK

On WSL2 hosts, sanitize `PATH` first so Windows entries containing spaces do
not break OpenWrt's `find -execdir`:

```sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 022
```

1. Configure `feeds.conf` (add `luci` in the SDK where you build `luci-app-network-topology`), update, and install:

   ```sh
   ./scripts/feeds update base packages networktopology
   ./scripts/feeds install -p packages rust
   ./scripts/feeds install -p networktopology network-topology
   make defconfig
   ```

2. Build `rust/host` once per target SDK:

   ```sh
   make package/feeds/packages/rust/host/compile -j"$(nproc)"
   ```

3. Build `network-topology` cleanly (using `NO_DEPS=1` once host tools are built avoids repackaging unrelated kernel modules):

   ```sh
   make package/network-topology/{clean,compile} NO_DEPS=1 V=s
   ```

4. Build `luci-app-network-topology` and `luci-i18n-network-topology-ru` (`arch: noarch`, built in `x86_64` SDK with `luci` feed enabled and `CONFIG_LUCI_LANG_ru=y`):

   ```sh
   make package/feeds/luci/luci-base/host/compile \
        package/feeds/luci/csstidy/host/compile \
        package/feeds/packages/luasrcdiet/host/compile NO_DEPS=1 -j"$(nproc)"
   make package/luci-app-network-topology/{clean,compile} NO_DEPS=1 V=s
   ```

## Built `.apk` Packages (Commit `cd21429` / LuCI `658edfa`)

| Package | Arch | Binary Size | `.apk` Size | SHA-256 |
|---|---|---:|---:|---|
| `network-topology-0.1.0-r1.apk` | `x86_64` | `1,063,651 B` (`1.01 MiB`) | `525,127 B` | `a7a159647a307e3071d80a50b80f877f7c58f9f48fb467c37435f00dc72db265` |
| `network-topology-0.1.0-r1.apk` | `aarch64_cortex-a53` | `920,275 B` (`0.88 MiB`) | `508,717 B` | `2f832d195e0e6313b0e63b84ae05cb9a10b846c10b3fc0a11fcb5bdafd2cdc71` |
| `network-topology-0.1.0-r1.apk` | `mipsel_24kc` | `1,247,107 B` (`1.19 MiB`) | `575,528 B` | `0c9d9f9a0300f9251297622afc648237e8a83f3b8082d44cdd9fe2498e350a89` |
| `luci-app-network-topology-0.1.0-r1.apk` | `noarch` | — | `12,807 B` | `4b5c94bd5af6d32a72a494c7aa48a16e862fde4078e494b6bd6703206b146a5a` |
| `luci-i18n-network-topology-ru-26.353.40531~5ea6b74.apk` | `noarch` | — | `5,296 B` | `90e44095aa0e4424ba3944b4c6de57a875491c12b12866268591af9a9ca718fc` |
