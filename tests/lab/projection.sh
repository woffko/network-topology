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
			config ha-cluster main
			option enabled 1
			option shared_secret 'must-not-copy'
			config vrrp group
			list virtual_ip 192.0.2.5/24
			list virtual_ip 2001:db8::5/64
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
for expected in "name 'lan'" "network 'lab lab6'" "enabled '1'" "virtual_ip '192.0.2.5/24 2001:db8::5/64'" \
	"allowed_ips '192.0.2.1/32 2001:db8::1/128'" "ip '192.0.2.8'"; do
	[[ $projected == *"$expected"* ]]
done
[[ $projected != *must-not-copy* && $projected != *another* && $projected != *quoted* ]]

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
STATE_DIR="$root/state"
CFG_DIR="$root/config"
CFG_REAL="$CFG_DIR/main"
CFG_LINK="$root/uci"
chown() { :; }
stage_ro_uci() { :; }
printf '%s\n' 'existing' > "$CFG_LINK"
prepare_storage
for _ in 1 2; do
	[[ -L $CFG_LINK && $(cat "$CFG_LINK") == existing ]]
	rm "$CFG_LINK"
	echo incoming > "$CFG_LINK"
	prepare_storage
done
[[ $(cat "$CFG_REAL") == existing && $(cat "$CFG_REAL.incoming") == incoming ]]
rm "$CFG_LINK"
echo different > "$CFG_LINK"
if prepare_storage; then exit 1; fi
[[ $(cat "$CFG_REAL") == existing && $(cat "$CFG_LINK") == different ]]
echo 'PASS UCI field projection, list preservation, reinstall and conflict handling'
