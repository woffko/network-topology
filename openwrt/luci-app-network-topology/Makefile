# SPDX-License-Identifier: Apache-2.0
#
# LuCI web interface for network-topology (network-topologyd).

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for network-topology
LUCI_DEPENDS:=+luci-base +network-topology
LUCI_PKGARCH:=all

PKG_VERSION:=0.1.0
PKG_RELEASE:=11
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
