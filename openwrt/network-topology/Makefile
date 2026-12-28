# SPDX-License-Identifier: GPL-2.0-only
#
# OpenWrt package Makefile for network-topology (network-topologyd).

include $(TOPDIR)/rules.mk

PKG_NAME:=network-topology
PKG_VERSION:=0.2.0
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/woffko/network-topology/tar.gz/v$(PKG_VERSION)?
PKG_HASH:=b444b5d9c442248b19e98f1313e0d1e3bd2c611d6d869752aa3a30ff4de747f1

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

MAKE_PATH:=crates/network-topologyd

include $(INCLUDE_DIR)/package.mk
include $(if $(wildcard ../../lang/rust/rust-package.mk),../../lang/rust/rust-package.mk,$(TOPDIR)/feeds/packages/lang/rust/rust-package.mk)

define Package/network-topology
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Lightweight network topology discovery daemon
  URL:=https://github.com/woffko/network-topology
  USERID:=ntopo:ntopo
  DEPENDS:=$(RUST_ARCH_DEPENDS) +ubusd +procd-ujail
endef

define Package/network-topology/description
  Single-threaded Rust daemon (network-topologyd) that passively collects local
  network topology from netlink, netifd, firewall zones, DHCP leases and static
  reservations (dnsmasq, odhcpd, Kea), and optional ha-cluster status,
  supplemented by a gentle, rate-limited active IPv4 ARP prober and optional
  link-local IPv6 probe. Exposes topology state over ubus (network-topology)
  without invoking external programs or a shell.
endef

define Package/network-topology/conffiles
/etc/config/network-topology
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
if [ -z "$${IPKG_INSTROOT}" ]; then
	killall -HUP ubusd >/dev/null 2>&1 || true
fi
exit 0
endef

$(eval $(call BuildPackage,network-topology))
