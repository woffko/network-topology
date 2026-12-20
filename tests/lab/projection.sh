#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the OpenWrt section helpers on fixtures, without procd or /etc writes.
set -e
IPKG_INSTROOT=/unused
source "${OPENWRT_FUNCTIONS:?Set OPENWRT_FUNCTIONS to OpenWrt lib/functions.sh}"
source openwrt/network-topology/files/network-topology.init
config_load() {
	case "$1" in
		firewall)
			config zone lan
			list network lab
			list network lab6
			option comment 'must-not-copy'
			;;
		ha-cluster)
			config global config
			option enabled 1
			option encryption_key 'must-not-copy'
			option shared_secret 'must-not-copy'
			config vip lan_v4
			option enabled 1
			option address 192.0.2.5
			config vip lan_v6
			option enabled 1
			option address6 2001:db8::5
			config vrrp group
			list virtual_ip 192.0.2.6/24
			config peer
			option address 198.51.100.2
			;;
		network)
			config interface lab
			option private_key 'must-not-copy'
			config wireguard_lab peer
			option description "quoted ' text"
			list allowed_ips 192.0.2.1/32
			list allowed_ips 2001:db8::1/128
			option endpoint_host 'must-not-copy'
			option preshared_key 'must-not-copy'
			;;
		dhcp)
			config host fixture
			option name $'host\nconfig another'
			option ip 192.0.2.8
			;;
	esac
}

projected=$(for src in firewall ha-cluster network dhcp; do write_projection "$src" || exit 1; done)
for expected in "name 'lan'" "network 'lab lab6'" "enabled '1'" "address '192.0.2.5'" \
	"address6 '2001:db8::5'" "virtual_ip '192.0.2.6/24'" "address '198.51.100.2'" \
	"allowed_ips '192.0.2.1/32 2001:db8::1/128'" "ip '192.0.2.8'"; do
	[[ $projected == *"$expected"* ]]
done
[[ $projected != *must-not-copy* && $projected != *another* && $projected != *quoted* ]]

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
STATE_DIR="$root/state"
CFG_DIR="$root/etc-ntopo"
CFG_LEGACY="$CFG_DIR/network-topology"
CFG_FILE="$root/network-topology"
HA_STATE_FILE="$root/network-topology_state"
HA_PEER_FILE="$root/network-topology_peer"
chown() { :; }
stage_ro_uci() { :; }

# 1. Pre-r4 symlink migration converts symlink to regular file for owsync compatibility.
mkdir -p "$CFG_DIR"
printf '%s\n' 'legacy-config' > "$CFG_LEGACY"
ln -s "$CFG_LEGACY" "$CFG_FILE"
prepare_storage
[[ ! -L $CFG_FILE && -f $CFG_FILE && $(cat "$CFG_FILE") == legacy-config ]]
[[ ! -e $CFG_LEGACY && $(cat "$CFG_DIR/config.bak") == legacy-config ]]
[[ ! -L $HA_STATE_FILE && -f $HA_STATE_FILE ]]
[[ ! -L $HA_PEER_FILE && -f $HA_PEER_FILE ]]

# 2. Regular file updated by owsync / uci commit is accepted and backed up.
printf '%s\n' 'synced-from-peer' > "$CFG_FILE"
prepare_storage
[[ $(cat "$CFG_FILE") == synced-from-peer && $(cat "$CFG_DIR/config.bak") == synced-from-peer ]]

# 3. Empty/truncated CFG_FILE recovers automatically from config.bak.
: > "$CFG_FILE"
prepare_storage
[[ $(cat "$CFG_FILE") == synced-from-peer ]]

# 4. Unexpected symlink target is rejected cleanly.
rm -f "$CFG_FILE"
ln -s /etc/passwd "$CFG_FILE"
if prepare_storage; then exit 1; fi
rm -f "$CFG_FILE"
printf '%s\n' 'ok' > "$CFG_FILE"
rm -f "$HA_STATE_FILE"
ln -s /etc/passwd "$HA_STATE_FILE"
if prepare_storage; then exit 1; fi
rm -f "$HA_STATE_FILE"
printf '%s\n' '# stub' > "$HA_STATE_FILE"
rm -f "$HA_PEER_FILE"
ln -s /etc/passwd "$HA_PEER_FILE"
if prepare_storage; then exit 1; fi

echo 'PASS UCI field projection, symlink migration, backup recovery and HA state storage checks'
