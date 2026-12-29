# OpenWrt package Makefile for iptv-gateway.
# Place this directory as package/iptv-gateway/ in an OpenWrt buildroot
# (with ../files copied alongside as ./files), then:
#   make menuconfig   # Network -> iptv-gateway
#   make package/iptv-gateway/compile
include $(TOPDIR)/rules.mk

PKG_NAME:=iptv-gateway
PKG_VERSION:=1.3.2
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=iptv-gateway

include $(INCLUDE_DIR)/package.mk

define Package/iptv-gateway
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Beijing Unicom IPTV gateway (multicast + catchup + EPG)
  DEPENDS:=+python3 +openssl-util
  PKGARCH:=all
endef

define Package/iptv-gateway/description
  Simulated-STB login gateway for Beijing Unicom IPTV on OpenWrt:
  automatic multicast acquisition and relay, signed catchup playback,
  operator EPG, APTV playlist and a LAN-only web admin UI.
endef

define Package/iptv-gateway/conffiles
/etc/iptv-gateway/iptv-gateway.conf
endef

define Build/Compile
endef

define Package/iptv-gateway/install
	$(INSTALL_DIR) $(1)/usr/lib/iptv-gateway $(1)/usr/bin \
		$(1)/etc/init.d $(1)/etc/iptv-gateway $(1)/var/lib/iptv-gateway \
		$(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d \
		$(1)/www/luci-static/resources/view
	$(INSTALL_BIN) ./files/usr/lib/iptv-gateway/iptv_gateway.py $(1)/usr/lib/iptv-gateway/
	$(INSTALL_BIN) ./files/usr/bin/iptv-gateway $(1)/usr/bin/
	$(INSTALL_BIN) ./files/etc/init.d/iptv-gateway $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/iptv-gateway/iptv-gateway.conf.example $(1)/etc/iptv-gateway/
	$(INSTALL_DATA) ./files/usr/share/luci/menu.d/luci-app-iptv-gateway.json \
		$(1)/usr/share/luci/menu.d/
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/luci-app-iptv-gateway.json \
		$(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DATA) ./files/www/luci-static/resources/view/iptv-gateway.js \
		$(1)/www/luci-static/resources/view/
endef

define Package/iptv-gateway/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	mkdir -p /etc/iptv-gateway /var/lib/iptv-gateway
	if [ ! -f /etc/iptv-gateway/iptv-gateway.conf ] && [ -f /etc/bj-iptv/bj-iptv.conf ]; then
		umask 077
		cp /etc/bj-iptv/bj-iptv.conf /etc/iptv-gateway/iptv-gateway.conf
	fi
	if [ ! -f /etc/iptv-gateway/iptv-gateway.conf ]; then
		umask 077
		cp /etc/iptv-gateway/iptv-gateway.conf.example /etc/iptv-gateway/iptv-gateway.conf
	fi
	sed -i "s|^DATA_DIR=/var/lib/bj-iptv|DATA_DIR=/var/lib/iptv-gateway|" /etc/iptv-gateway/iptv-gateway.conf 2>/dev/null || true
chmod 600 /etc/iptv-gateway/iptv-gateway.conf 2>/dev/null || true
	rm -f /tmp/luci-indexcache* 2>/dev/null || true
	if [ -e /etc/init.d/bj-iptv ]; then
		/etc/init.d/bj-iptv stop 2>/dev/null || true
		/etc/init.d/bj-iptv disable 2>/dev/null || true
	fi
	/etc/init.d/iptv-gateway enable 2>/dev/null || true
	/etc/init.d/iptv-gateway restart 2>/dev/null || true
	echo "iptv-gateway installed. Run: iptv-gateway setup  (or open the web UI on port 7090)"
}
exit 0
endef

define Package/iptv-gateway/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/iptv-gateway stop 2>/dev/null || true
	/etc/init.d/iptv-gateway disable 2>/dev/null || true
}
exit 0
endef

define Package/iptv-gateway/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache* 2>/dev/null || true
}
exit 0
endef

$(eval $(call BuildPackage,iptv-gateway))
