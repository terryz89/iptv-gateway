# OpenWrt package Makefile for bj-iptv.
# Place this directory as package/bj-iptv/ in an OpenWrt buildroot
# (with ../files copied alongside as ./files), then:
#   make menuconfig   # Network -> bj-iptv
#   make package/bj-iptv/compile
include $(TOPDIR)/rules.mk

PKG_NAME:=bj-iptv
PKG_VERSION:=1.1.4
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=bj-iptv

include $(INCLUDE_DIR)/package.mk

define Package/bj-iptv
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Beijing Unicom IPTV gateway (multicast + catchup + EPG)
  DEPENDS:=+python3 +openssl-util
  PKGARCH:=all
endef

define Package/bj-iptv/description
  Simulated-STB login gateway for Beijing Unicom IPTV on OpenWrt:
  automatic multicast acquisition and relay, signed catchup playback,
  operator EPG, APTV playlist and a LAN-only web admin UI.
endef

define Package/bj-iptv/conffiles
/etc/bj-iptv/bj-iptv.conf
endef

define Build/Compile
endef

define Package/bj-iptv/install
	$(INSTALL_DIR) $(1)/usr/lib/bj-iptv $(1)/usr/bin \
		$(1)/etc/init.d $(1)/etc/bj-iptv $(1)/var/lib/bj-iptv \
		$(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d \
		$(1)/www/luci-static/resources/view
	$(INSTALL_BIN) ./files/usr/lib/bj-iptv/bj_iptv.py $(1)/usr/lib/bj-iptv/
	$(INSTALL_BIN) ./files/usr/bin/bj-iptv $(1)/usr/bin/
	$(INSTALL_BIN) ./files/etc/init.d/bj-iptv $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/bj-iptv/bj-iptv.conf.example $(1)/etc/bj-iptv/
	$(INSTALL_DATA) ./files/usr/share/luci/menu.d/luci-app-bj-iptv.json \
		$(1)/usr/share/luci/menu.d/
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/luci-app-bj-iptv.json \
		$(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DATA) ./files/www/luci-static/resources/view/bj-iptv.js \
		$(1)/www/luci-static/resources/view/
endef

define Package/bj-iptv/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	mkdir -p /etc/bj-iptv /var/lib/bj-iptv
	if [ ! -f /etc/bj-iptv/bj-iptv.conf ]; then
		umask 077
		cp /etc/bj-iptv/bj-iptv.conf.example /etc/bj-iptv/bj-iptv.conf
	fi
	chmod 600 /etc/bj-iptv/bj-iptv.conf 2>/dev/null || true
	rm -f /tmp/luci-indexcache* 2>/dev/null || true
	/etc/init.d/bj-iptv enable 2>/dev/null || true
	/etc/init.d/bj-iptv restart 2>/dev/null || true
	echo "bj-iptv installed. Run: bj-iptv setup  (or open the web UI on port 7090)"
}
exit 0
endef

define Package/bj-iptv/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/bj-iptv stop 2>/dev/null || true
	/etc/init.d/bj-iptv disable 2>/dev/null || true
}
exit 0
endef

define Package/bj-iptv/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache* 2>/dev/null || true
}
exit 0
endef

$(eval $(call BuildPackage,bj-iptv))
