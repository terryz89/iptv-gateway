#!/bin/sh
# bj-iptv uninstaller. Keeps configuration unless --purge is given.
set -eu
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if [ -e /etc/init.d/bj-iptv ]; then
	/etc/init.d/bj-iptv stop 2>/dev/null || true
	/etc/init.d/bj-iptv disable 2>/dev/null || true
fi
rm -f /etc/init.d/bj-iptv /usr/bin/bj-iptv \
	/www/luci-static/resources/view/bj-iptv.js \
	/usr/share/luci/menu.d/luci-app-bj-iptv.json \
	/usr/share/rpcd/acl.d/luci-app-bj-iptv.json
rm -f /tmp/luci-indexcache* 2>/dev/null || true
rm -rf /usr/lib/bj-iptv
if [ "$PURGE" -eq 1 ]; then
	rm -rf /etc/bj-iptv /var/lib/bj-iptv
	echo "bj-iptv 已卸载，配置与缓存已删除"
else
	echo "bj-iptv 已卸载；配置保留在 /etc/bj-iptv（如需删除：./uninstall.sh --purge）"
fi
