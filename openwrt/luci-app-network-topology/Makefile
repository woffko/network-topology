# SPDX-License-Identifier: Apache-2.0
#
# LuCI web interface for network-topology (network-topologyd).

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for network-topology
LUCI_DESCRIPTION:=Interactive LuCI topology map, device inventory, switch port wiring, physical host grouping, HA status, and settings for network-topologyd.
LUCI_DEPENDS:=+luci-base +network-topology
LUCI_URL:=https://github.com/woffko/network-topology
LUCI_MAINTAINER:=woffko <woffko@users.noreply.github.com>

PKG_LICENSE:=Apache-2.0

include $(if $(wildcard ../../luci.mk),../../luci.mk,$(TOPDIR)/feeds/luci/luci.mk)

# call BuildPackage - OpenWrt buildroot signature
