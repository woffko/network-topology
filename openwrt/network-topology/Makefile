# SPDX-License-Identifier: GPL-2.0-only
#
# OpenWrt package Makefile for network-topology (network-topologyd).

include $(TOPDIR)/rules.mk

PKG_NAME:=network-topology
PKG_VERSION:=0.1.0
PKG_RELEASE:=3

NTOPO_REPO ?= /home/w0w/network-topology
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=file://$(NTOPO_REPO)
PKG_SOURCE_VERSION:=55f66576def2c8de0d58315e7550a322b79e6a0e
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION)-$(PKG_SOURCE_VERSION).tar.zst
PKG_MIRROR_HASH:=30b025b165359525e6f31db76737db3201aa7ecec5918e3423bed13ede3876af

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

MAKE_PATH:=crates/network-topologyd

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Static musl binary without dynamic libubus/libubox linkage; abort on panic
# and omit unwind tables to stay well within the 2 MiB binary size budget.
CARGO_RUSTFLAGS += -Ctarget-feature=+crt-static -Crelocation-model=static -Cforce-unwind-tables=no
CARGO_PKG_VARS += CARGO_PROFILE_RELEASE_PANIC=abort

define Package/network-topology
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lightweight network topology discovery daemon
  URL:=https://github.com/woffko/network-topology
  USERID:=ntopo:ntopo
  DEPENDS:=$(RUST_ARCH_DEPENDS) +ubusd +procd-ujail
endef

define Package/network-topology/description
  Single-threaded static-musl Rust daemon (network-topologyd) that passively
  collects local network topology from netlink, netifd, firewall zones,
  DHCP leases (dnsmasq, odhcpd, Kea CSV, UCI static hosts), and optional
  ha-cluster status, supplemented by a gentle, rate-limited active IPv4 ARP
  prober and optional link-local IPv6 probe. Exposes topology state over
  ubus (network-topology) without invoking external programs or a shell.
endef

define Package/network-topology/conffiles
/etc/config/network-topology
/etc/network-topology/network-topology
endef

define Package/network-topology/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/network-topologyd $(1)/usr/sbin/network-topologyd
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/network-topology.init $(1)/etc/init.d/network-topology
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/network-topology.config $(1)/etc/config/network-topology
	$(INSTALL_DIR) $(1)/etc/capabilities
	$(INSTALL_DATA) ./files/network-topology.capabilities $(1)/etc/capabilities/network-topology.json
	$(INSTALL_DIR) $(1)/usr/share/acl.d
	$(INSTALL_DATA) ./files/network-topology.acl $(1)/usr/share/acl.d/network-topology.json
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/network-topology.keep $(1)/lib/upgrade/keep.d/network-topology
endef

define Package/network-topology/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
killall -HUP ubusd >/dev/null 2>&1 || true
if [ -x /etc/init.d/network-topology ] && /etc/init.d/network-topology running >/dev/null 2>&1; then
	/etc/init.d/network-topology restart >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/network-topology/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ] && [ -x /etc/init.d/network-topology ]; then
	/etc/init.d/network-topology stop >/dev/null 2>&1 || true
fi
exit 0
endef

$(eval $(call BuildPackage,network-topology))
