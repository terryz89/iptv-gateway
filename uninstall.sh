#!/bin/sh
# iptv-gateway uninstaller. Keeps configuration unless --purge is given.
set -eu
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if [ -e /etc/init.d/iptv-gateway ]; then
	/etc/init.d/iptv-gateway stop 2>/dev/null || true
	/etc/init.d/iptv-gateway disable 2>/dev/null || true
fi
rm -f /etc/init.d/iptv-gateway /usr/bin/iptv-gateway \
	/www/luci-static/resources/view/iptv-gateway.js \
	/usr/share/luci/menu.d/luci-app-iptv-gateway.json \
	/usr/share/rpcd/acl.d/luci-app-iptv-gateway.json
rm -f /tmp/luci-indexcache* 2>/dev/null || true
rm -rf /usr/lib/iptv-gateway
if [ "$PURGE" -eq 1 ]; then
	rm -rf /etc/iptv-gateway /var/lib/iptv-gateway
	echo "iptv-gateway 已卸载，配置与缓存已删除"
else
	echo "iptv-gateway 已卸载；配置保留在 /etc/iptv-gateway（如需删除：./uninstall.sh --purge）"
fi
