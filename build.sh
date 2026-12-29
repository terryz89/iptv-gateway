#!/bin/sh
# Build release artifacts into ../dist (or $1):
#   iptv-gateway-1.3.1.tar.gz        source + installer (recommended)
#   iptv-gateway-1.3.1-r1.apk        apk package (new OpenWrt / Alpine apk)
#   iptv-gateway_1.3.1_all.ipk       opkg package (older OpenWrt)
#   SHA256SUMS
#
# The apk is built with `apk mkpkg`. Set APK_BIN to an apk-tools
# binary that provides mkpkg if it is not on PATH, for example:
#   APK_BIN=/path/to/apk.static ./build.sh
set -eu
cd "$(dirname "$0")"
VERSION=1.3.1
RELEASE=1
OUT="${1:-../dist}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

normalize_tree() {
	# Workspace file modes can be 660/770; packages must ship
	# world-readable files and executable entry points.
	find "$1" -type d -exec chmod 755 {} +
	find "$1" -type f -exec chmod 644 {} +
	for f in \
		"$1/install.sh" \
		"$1/uninstall.sh" \
		"$1/build.sh" \
		"$1/files/usr/bin/iptv-gateway" \
		"$1/files/etc/init.d/iptv-gateway" \
		"$1/files/usr/lib/iptv-gateway/iptv_gateway.py" \
		"$1/usr/bin/iptv-gateway" \
		"$1/etc/init.d/iptv-gateway" \
		"$1/usr/lib/iptv-gateway/iptv_gateway.py"
	do
		if [ -f "$f" ]; then
			chmod 755 "$f"
		fi
	done
	return 0
}

write_postinst() {
	cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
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
echo "iptv-gateway installed. Run: iptv-gateway setup (or open http://<router>:7090/)"
exit 0
EOF
	chmod 755 "$1"
}

write_prerm() {
	cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/iptv-gateway stop 2>/dev/null || true
/etc/init.d/iptv-gateway disable 2>/dev/null || true
exit 0
EOF
	chmod 755 "$1"
}

write_postrm() {
	cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache* 2>/dev/null || true
exit 0
EOF
	chmod 755 "$1"
}

# --- tarball ---------------------------------------------------------------
mkdir -p "$WORK/iptv-gateway-$VERSION"
cp -r files openwrt tests install.sh uninstall.sh build.sh \
	README.md 使用教程.md LICENSE "$WORK/iptv-gateway-$VERSION/"
find "$WORK/iptv-gateway-$VERSION" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
normalize_tree "$WORK/iptv-gateway-$VERSION"
tar -czf "$OUT/iptv-gateway-$VERSION.tar.gz" -C "$WORK" "iptv-gateway-$VERSION"

# --- shared payload ----------------------------------------------------------
mkdir -p "$WORK/payload"
cp -r files/* "$WORK/payload/"
find "$WORK/payload" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
normalize_tree "$WORK/payload"

# --- ipk (opkg) --------------------------------------------------------------
mkdir -p "$WORK/ipk/control" "$WORK/ipk/data"
cp -rp "$WORK/payload/." "$WORK/ipk/data/"
normalize_tree "$WORK/ipk/data"
cat > "$WORK/ipk/control/control" <<EOF
Package: iptv-gateway
Version: $VERSION-$RELEASE
Architecture: all
Maintainer: iptv-gateway
Section: net
Depends: python3, openssl-util
Description: Beijing Unicom IPTV gateway for OpenWrt: automatic
 multicast acquisition and relay, signed catchup playback, operator
 EPG, APTV playlist and a LAN-only web admin UI.
EOF
cat > "$WORK/ipk/control/conffiles" <<'EOF'
/etc/iptv-gateway/iptv-gateway.conf
EOF
write_postinst "$WORK/ipk/control/postinst"
write_prerm "$WORK/ipk/control/prerm"
write_postrm "$WORK/ipk/control/postrm"
chmod 644 "$WORK/ipk/control/control" "$WORK/ipk/control/conffiles"
echo "2.0" > "$WORK/ipk/debian-binary"
tar -czf "$WORK/ipk/control.tar.gz" -C "$WORK/ipk/control" .
tar -czf "$WORK/ipk/data.tar.gz" -C "$WORK/ipk/data" .
tar -czf "$OUT/iptv-gateway_${VERSION}_all.ipk" -C "$WORK/ipk" \
	./debian-binary ./control.tar.gz ./data.tar.gz

# --- apk (apk-tools / new OpenWrt) --------------------------------------------
APK_BIN="${APK_BIN:-}"
if [ -z "$APK_BIN" ] && command -v apk >/dev/null 2>&1; then
	APK_BIN="$(command -v apk)"
fi
if [ -z "$APK_BIN" ] && [ -x /tmp/apktools/sbin/apk.static ]; then
	APK_BIN=/tmp/apktools/sbin/apk.static
fi
if [ -n "$APK_BIN" ] && [ -x "$APK_BIN" ]; then
	mkdir -p "$WORK/apk-scripts"
	write_postinst "$WORK/apk-scripts/post-install"
	write_postinst "$WORK/apk-scripts/post-upgrade"
	write_prerm "$WORK/apk-scripts/pre-deinstall"
	write_postrm "$WORK/apk-scripts/post-deinstall"
	"$APK_BIN" mkpkg \
		--info "name:iptv-gateway" \
		--info "version:$VERSION-r$RELEASE" \
		--info "arch:noarch" \
		--info "description:Beijing Unicom IPTV gateway for OpenWrt: multicast acquisition and relay, signed catchup playback, operator EPG, APTV playlist and LAN-only web admin UI" \
		--info "license:MIT" \
		--info "maintainer:iptv-gateway" \
		--info "depends:python3 openssl-util" \
		--script "post-install:$WORK/apk-scripts/post-install" \
		--script "post-upgrade:$WORK/apk-scripts/post-upgrade" \
		--script "pre-deinstall:$WORK/apk-scripts/pre-deinstall" \
		--script "post-deinstall:$WORK/apk-scripts/post-deinstall" \
		--files "$WORK/payload" \
		--output "$OUT/iptv-gateway-$VERSION-r$RELEASE.apk"
else
	echo "WARNING: apk mkpkg tool not found; apk package not built" >&2
	echo "Set APK_BIN=/path/to/apk.static and re-run to build it." >&2
fi

cd "$OUT"
sha256sum "iptv-gateway-$VERSION.tar.gz" "iptv-gateway_${VERSION}_all.ipk" \
	"iptv-gateway-$VERSION-r$RELEASE.apk" > SHA256SUMS
ls -l "$OUT"
cat SHA256SUMS
