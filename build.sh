#!/bin/sh
# Build release artifacts into ../dist (or $1):
#   bj-iptv-1.1.4.tar.gz        source + installer (recommended)
#   bj-iptv-1.1.4-r1.apk        apk package (new OpenWrt / Alpine apk)
#   bj-iptv_1.1.4_all.ipk       opkg package (older OpenWrt)
#   SHA256SUMS
#
# The apk is built with `apk mkpkg`. Set APK_BIN to an apk-tools
# binary that provides mkpkg if it is not on PATH, for example:
#   APK_BIN=/path/to/apk.static ./build.sh
set -eu
cd "$(dirname "$0")"
VERSION=1.1.4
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
		"$1/files/usr/bin/bj-iptv" \
		"$1/files/etc/init.d/bj-iptv" \
		"$1/files/usr/lib/bj-iptv/bj_iptv.py" \
		"$1/usr/bin/bj-iptv" \
		"$1/etc/init.d/bj-iptv" \
		"$1/usr/lib/bj-iptv/bj_iptv.py"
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
mkdir -p /etc/bj-iptv /var/lib/bj-iptv
if [ ! -f /etc/bj-iptv/bj-iptv.conf ]; then
	umask 077
	cp /etc/bj-iptv/bj-iptv.conf.example /etc/bj-iptv/bj-iptv.conf
fi
chmod 600 /etc/bj-iptv/bj-iptv.conf 2>/dev/null || true
rm -f /tmp/luci-indexcache* 2>/dev/null || true
/etc/init.d/bj-iptv enable 2>/dev/null || true
/etc/init.d/bj-iptv restart 2>/dev/null || true
echo "bj-iptv installed. Run: bj-iptv setup (or open http://<router>:7090/)"
exit 0
EOF
	chmod 755 "$1"
}

write_prerm() {
	cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/bj-iptv stop 2>/dev/null || true
/etc/init.d/bj-iptv disable 2>/dev/null || true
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
mkdir -p "$WORK/bj-iptv-$VERSION"
cp -r files openwrt tests install.sh uninstall.sh build.sh \
	README.md 使用教程.md LICENSE "$WORK/bj-iptv-$VERSION/"
find "$WORK/bj-iptv-$VERSION" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
normalize_tree "$WORK/bj-iptv-$VERSION"
tar -czf "$OUT/bj-iptv-$VERSION.tar.gz" -C "$WORK" "bj-iptv-$VERSION"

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
Package: bj-iptv
Version: $VERSION-$RELEASE
Architecture: all
Maintainer: bj-iptv
Section: net
Depends: python3, openssl-util
Description: Beijing Unicom IPTV gateway for OpenWrt: automatic
 multicast acquisition and relay, signed catchup playback, operator
 EPG, APTV playlist and a LAN-only web admin UI.
EOF
cat > "$WORK/ipk/control/conffiles" <<'EOF'
/etc/bj-iptv/bj-iptv.conf
EOF
write_postinst "$WORK/ipk/control/postinst"
write_prerm "$WORK/ipk/control/prerm"
write_postrm "$WORK/ipk/control/postrm"
chmod 644 "$WORK/ipk/control/control" "$WORK/ipk/control/conffiles"
echo "2.0" > "$WORK/ipk/debian-binary"
tar -czf "$WORK/ipk/control.tar.gz" -C "$WORK/ipk/control" .
tar -czf "$WORK/ipk/data.tar.gz" -C "$WORK/ipk/data" .
tar -czf "$OUT/bj-iptv_${VERSION}_all.ipk" -C "$WORK/ipk" \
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
		--info "name:bj-iptv" \
		--info "version:$VERSION-r$RELEASE" \
		--info "arch:noarch" \
		--info "description:Beijing Unicom IPTV gateway for OpenWrt: multicast acquisition and relay, signed catchup playback, operator EPG, APTV playlist and LAN-only web admin UI" \
		--info "license:MIT" \
		--info "maintainer:bj-iptv" \
		--info "depends:python3 openssl-util" \
		--script "post-install:$WORK/apk-scripts/post-install" \
		--script "post-upgrade:$WORK/apk-scripts/post-upgrade" \
		--script "pre-deinstall:$WORK/apk-scripts/pre-deinstall" \
		--script "post-deinstall:$WORK/apk-scripts/post-deinstall" \
		--files "$WORK/payload" \
		--output "$OUT/bj-iptv-$VERSION-r$RELEASE.apk"
else
	echo "WARNING: apk mkpkg tool not found; apk package not built" >&2
	echo "Set APK_BIN=/path/to/apk.static and re-run to build it." >&2
fi

cd "$OUT"
sha256sum "bj-iptv-$VERSION.tar.gz" "bj-iptv_${VERSION}_all.ipk" \
	"bj-iptv-$VERSION-r$RELEASE.apk" > SHA256SUMS
ls -l "$OUT"
cat SHA256SUMS
