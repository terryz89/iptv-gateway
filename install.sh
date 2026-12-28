#!/bin/sh
# iptv-gateway installer for OpenWrt soft routers.
# Usage: ./install.sh [--destdir DIR] [--no-start] [--no-deps] [--replace-old]
set -eu

DESTDIR=""
NO_START=0
NO_DEPS=0
REPLACE_OLD=0
while [ $# -gt 0 ]; do
	case "$1" in
		--destdir) DESTDIR="$2"; shift 2 ;;
		--no-start) NO_START=1; shift ;;
		--no-deps) NO_DEPS=1; shift ;;
		--replace-old) REPLACE_OLD=1; shift ;;
		*) echo "未知参数: $1" >&2; exit 2 ;;
	esac
done

SRC="$(cd "$(dirname "$0")" && pwd)/files"
CONF="$DESTDIR/etc/iptv-gateway/iptv-gateway.conf"

get_conf() {
	[ -f "$CONF" ] || return 0
	grep "^$1=" "$CONF" 2>/dev/null | head -n 1 | cut -d= -f2- || true
}

set_conf() {
	# set_conf KEY VALUE -- rewrite one line, keep file 600, never print value
	_key="$1"; _val="$2"
	_tmp="$CONF.tmp.$$"
	umask 077
	if grep -q "^$_key=" "$CONF" 2>/dev/null; then
		awk -v k="$_key" -v v="$_val" \
			'BEGIN{FS=OFS="="} $1==k{$0=k"="v} {print}' "$CONF" > "$_tmp"
	else
		cat "$CONF" > "$_tmp"
		printf '%s=%s\n' "$_key" "$_val" >> "$_tmp"
	fi
	chmod 600 "$_tmp"
	mv "$_tmp" "$CONF"
}

echo "== IPTV Gateway 安装 =="

# --- dependencies -------------------------------------------------------
if [ -z "$DESTDIR" ] && [ "$NO_DEPS" -eq 0 ]; then
	need=""
	command -v python3 >/dev/null 2>&1 || need="$need python3"
	command -v openssl >/dev/null 2>&1 || need="$need openssl-util"
	if [ -n "$need" ]; then
		echo "缺少依赖:$need，尝试安装…"
		if command -v apk >/dev/null 2>&1; then
			apk add $need
		elif command -v opkg >/dev/null 2>&1; then
			opkg update && opkg install $need
		else
			echo "未找到 apk/opkg，请手动安装:$need" >&2
			exit 1
		fi
	fi
fi

# --- program files --------------------------------------------------------
mkdir -p "$DESTDIR/usr/lib/iptv-gateway" "$DESTDIR/usr/bin" \
	"$DESTDIR/etc/init.d" "$DESTDIR/etc/iptv-gateway" "$DESTDIR/var/lib/iptv-gateway"
cp "$SRC/usr/lib/iptv-gateway/iptv_gateway.py" "$DESTDIR/usr/lib/iptv-gateway/iptv_gateway.py"
cp "$SRC/usr/bin/iptv-gateway" "$DESTDIR/usr/bin/iptv-gateway"
cp "$SRC/etc/init.d/iptv-gateway" "$DESTDIR/etc/init.d/iptv-gateway"
cp "$SRC/etc/iptv-gateway/iptv-gateway.conf.example" \
	"$DESTDIR/etc/iptv-gateway/iptv-gateway.conf.example"
# LuCI page (Services -> 北京联通 IPTV), when LuCI is present
if [ -d "$DESTDIR/www/luci-static/resources" ] || [ -z "$DESTDIR" ]; then
	mkdir -p "$DESTDIR/www/luci-static/resources/view" \
		"$DESTDIR/usr/share/luci/menu.d" \
		"$DESTDIR/usr/share/rpcd/acl.d"
	cp "$SRC/www/luci-static/resources/view/iptv-gateway.js" \
		"$DESTDIR/www/luci-static/resources/view/iptv-gateway.js"
	cp "$SRC/usr/share/luci/menu.d/luci-app-iptv-gateway.json" \
		"$DESTDIR/usr/share/luci/menu.d/luci-app-iptv-gateway.json"
	cp "$SRC/usr/share/rpcd/acl.d/luci-app-iptv-gateway.json" \
		"$DESTDIR/usr/share/rpcd/acl.d/luci-app-iptv-gateway.json"
	rm -f "$DESTDIR"/tmp/luci-indexcache* 2>/dev/null || true
	echo "已安装 LuCI 页面：服务 -> IPTV Gateway"
fi
chmod 755 "$DESTDIR/usr/lib/iptv-gateway/iptv_gateway.py" \
	"$DESTDIR/usr/bin/iptv-gateway" "$DESTDIR/etc/init.d/iptv-gateway"
echo "程序文件已安装到 /usr/lib/iptv-gateway、/usr/bin/iptv-gateway、/etc/init.d/iptv-gateway"

# --- configuration ----------------------------------------------------------
# Migrate the pre-rename bj-iptv configuration (v1.1.x) if present.
if [ ! -f "$CONF" ] && [ -f "$DESTDIR/etc/bj-iptv/bj-iptv.conf" ]; then
	umask 077
	cp "$DESTDIR/etc/bj-iptv/bj-iptv.conf" "$CONF"
	chmod 600 "$CONF"
	echo "已迁移旧版 bj-iptv 配置到 $CONF"
fi
FRESH=0
if [ ! -f "$CONF" ]; then
	FRESH=1
	umask 077
	cp "$SRC/etc/iptv-gateway/iptv-gateway.conf.example" "$CONF"
	chmod 600 "$CONF"
	echo "已生成配置 $CONF（600）"
	# If rtp2httpd is already present, keep live on it for FCC fast
	# channel change; catchup still defaults to the built-in relay
	# with rtp2httpd fallback.
	if [ -e "$DESTDIR/etc/init.d/rtp2httpd" ]; then
		set_conf LIVE_MODE rtp2httpd
		echo "检测到已有 rtp2httpd：直播模式设为 rtp2httpd（保留 FCC 快换台），可在管理页改回 builtin"
	fi
fi

# Migrate the previous hand-deployed gateway (values stay on-device,
# nothing is printed): account/token from /root/iptv-gateway.conf,
# STBID/MAC from /root/bj-gateway.py.
OLD_CONF="$DESTDIR/root/bj-iptv.conf"
OLD_PY="$DESTDIR/root/bj-gateway.py"
if [ -f "$OLD_CONF" ] || [ -f "$OLD_PY" ]; then
	migrated=""
	for key in USERID PASS TOKEN; do
		if [ -z "$(get_conf "$key")" ] && [ -f "$OLD_CONF" ]; then
			val="$(grep "^$key=" "$OLD_CONF" 2>/dev/null | head -n 1 | cut -d= -f2- || true)"
			if [ -n "$val" ]; then
				set_conf "$key" "$val"
				migrated="$migrated $key"
			fi
		fi
	done
	if [ -f "$OLD_PY" ]; then
		for key in STBID MAC; do
			if [ -z "$(get_conf "$key")" ]; then
				val="$(sed -n "s/.*$key *= *\"\([^\"]*\)\".*/\1/p" "$OLD_PY" | head -n 1)"
				if [ -n "$val" ]; then
					set_conf "$key" "$val"
					migrated="$migrated $key"
				fi
			fi
		done
	fi
	[ -n "$migrated" ] && echo "已从旧网关迁移配置项（值未显示）:$migrated"
fi

if [ -z "$(get_conf TOKEN)" ]; then
	token="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
	set_conf TOKEN "$token"
	echo "已生成外网访问令牌（在 Web 管理页查看；外网订阅地址需带 ?token=）"
fi
chmod 600 "$CONF"

# --- service ------------------------------------------------------------------
if [ -n "$DESTDIR" ] || [ "$NO_START" -eq 1 ]; then
	echo "跳过启动（destdir/--no-start）"
	exit 0
fi

if [ -e /etc/init.d/bj-gateway ] && [ "$REPLACE_OLD" -eq 0 ]; then
	echo "检测到旧网关服务 bj-gateway（同样占用 7090 端口），未启动新服务，避免冲突。"
	echo "确认切换后运行：./install.sh --replace-old"
	echo "（旧服务会停用但文件保留，随时可切回）"
	exit 0
fi
if [ -e /etc/init.d/bj-gateway ] && [ "$REPLACE_OLD" -eq 1 ]; then
	echo "停用旧网关 bj-gateway…"
	/etc/init.d/bj-gateway stop 2>/dev/null || true
	/etc/init.d/bj-gateway disable 2>/dev/null || true
fi

if [ -e /etc/init.d/bj-iptv ]; then
	echo "停用旧版 bj-iptv 服务（文件保留，可回滚）…"
	/etc/init.d/bj-iptv stop 2>/dev/null || true
	/etc/init.d/bj-iptv disable 2>/dev/null || true
fi
/etc/init.d/iptv-gateway enable
/etc/init.d/iptv-gateway restart
sleep 2
PORT="$(get_conf PORT)"; PORT="${PORT:-7090}"
if [ -z "$(get_conf USERID)" ]; then
	echo "服务已启动但尚未填账号。运行 iptv-gateway setup，或打开管理页填写："
else
	echo "服务已启动。管理页："
fi
echo "  http://<软路由IP>:$PORT/"
echo "订阅（家里用）：http://<软路由IP>:$PORT/playlist.m3u"
echo "状态检查：iptv-gateway status；日志：logread | grep iptv-gateway"
