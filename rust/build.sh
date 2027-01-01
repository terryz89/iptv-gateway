#!/bin/sh
# Build Rust iptv-gateway 1.4.3 packages (x86_64 musl static binary).
set -eu
cd "$(dirname "$0")"
VERSION=1.4.3
OUT="${1:-../dist-rust}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
BIN=target/x86_64-unknown-linux-musl/release/iptv-gateway
[ -x "$BIN" ] || { echo "build first: cargo build --release --target x86_64-unknown-linux-musl"; exit 1; }
SRC=..
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/payload"
cp -r "$SRC/files/." "$WORK/payload/"
# LuCI must carry the ENABLED checkbox (account config first row);
# older LuCI hardcoded body.ENABLED='1' with no way to disable.
grep -q '启用 ENABLED' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI page missing ENABLED checkbox"; exit 1; }
grep -q "body.ENABLED = enabledInput.checked" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI page does not submit ENABLED checkbox state"; exit 1; }
# 组播/FCC/RTSP 网口选择在 LuCI 页，Web 设置页不再显示
for k in MCAST_IFACE FCC_IFACE RTSP_IFACE; do
  grep -q "$k" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
    { echo "LuCI page missing $k select"; exit 1; }
  grep -q "$k" assets/admin_html.html && \
    { echo "Web settings page still shows $k (moved to LuCI)"; exit 1; }
done
# Web 状态卡须有红/绿点频道计数并随探测实时更新
for k in probeok probebad recountProbeDots; do
  grep -q "$k" assets/admin_html.html || \
    { echo "Web status card missing $k (red/green probe counts)"; exit 1; }
done
# 频道状态红/绿数字与其它统计数字同大小（.stat b 内 span 不被 12px 标签样式缩小）
grep -q '.stat b span{font-size:inherit' assets/admin_html.html || \
  { echo "Probe count numbers not same size as other stats"; exit 1; }
# 全部设置项在 LuCI 账号配置，Web 页不再有设置表单
for k in MERGE_CHANNELS TOKEN_MODE SYMBOLIC_PLAY LIVE_MODE CATCHUP_MODE ZEROCOPY \
         MAX_CLIENTS WORKERS UDP_RCVBUF_SIZE BUFFER_POOL_MAX_SIZE \
         MCAST_REJOIN_INTERVAL LOG_LEVEL; do
  grep -q "$k" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
    { echo "LuCI page missing setting $k"; exit 1; }
  grep -q "name=\"$k\"" assets/admin_html.html && \
    { echo "Web page still shows setting $k (moved to LuCI)"; exit 1; }
done
# 符号播放是独立选项：LuCI 有勾选，Token 选项文案不整合符号/直连
grep -q '符号播放路径' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI page missing SYMBOLIC_PLAY checkbox label"; exit 1; }
grep -q '频道直连 rtp2httpd\|/t/令牌/play/' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && \
  { echo "Token mode label still coupled to symbolic/direct"; exit 1; }
grep -q 'cfgform' assets/admin_html.html && \
  { echo "Web page still has settings form (moved to LuCI)"; exit 1; }
# LuCI 账号配置左、设置右两栏并排，窄屏自动上下
for k in iptv-cols iptv-col iptv-check-label iptv-switchbox iptv-switch-grid align-items:stretch; do
  grep -q "$k" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
    { echo "LuCI page missing two-column layout $k"; exit 1; }
done
# 打勾区不显示「开关」标题
grep -q 'iptv-switchbox-title' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && \
  { echo "LuCI switch box still has title"; exit 1; }
# 打勾三项一行全宽均布、无方框背景边框
grep -q 'iptv-switchbox{border:0;padding:0;margin:0;background:none' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI switch row still has box border/background"; exit 1; }
grep -q 'iptv-switch-grid{display:flex;justify-content:space-between;align-items:center' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI switch row not space-between full width"; exit 1; }
# 右栏标题「软件设置」；左右方框水平对齐（启用行与打勾区同高 3.4em）
grep -q '软件设置' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || \
  { echo "LuCI right column title is not 软件设置"; exit 1; }
[ "$(grep -o 'height:3.4em' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" | wc -l)" -ge 2 ] || \
  { echo "LuCI columns not horizontally aligned (3.4em rows)"; exit 1; }
# Web 状态卡是 IPTV Gateway 自身内置中继数据，不是 rtp2httpd；无标题
grep -q '<h2>IPTV Gateway 状态' assets/admin_html.html && \
  { echo "Web status card still has IPTV Gateway 状态 title"; exit 1; }
# 状态卡下不再显示版本/上游接口/直播/回看/令牌一行
grep -q 'statusline\|上游接口.*直播.*回看.*令牌' assets/admin_html.html && \
  { echo "Web status card still has version/upstream/mode/token line"; exit 1; }
grep -q '/api/relay_status' assets/admin_html.html || \
  { echo "Web status card does not read /api/relay_status"; exit 1; }
grep -q 'rtp2httpd 状态\|rtp2httpd_status' assets/admin_html.html src/main.rs && \
  { echo "Status card still uses rtp2httpd data"; exit 1; }
# Web 状态区按 rtp2httpd status 排版：渐变横幅/四统计卡/连接区/工作进程卡，数据仍是网关自身
for k in status-hero bigstats conncard workcard 显示已断开连接 工作进程统计 最大允许客户端数; do
  grep -q "$k" assets/admin_html.html || \
    { echo "Web status area missing $k (gradient status layout)"; exit 1; }
done
for k in 'max-width:1440px' subrow tablewrap; do
  grep -q "$k" assets/admin_html.html || \
    { echo "Web page not unified wide layout: missing $k"; exit 1; }
done
grep -q '已连接到 rtp2httpd' assets/admin_html.html && \
  { echo "Status hero still says connected to rtp2httpd"; exit 1; }
# 订阅地址在状态卡上面；内网使用/公网使用用语
grep -q '内网使用' assets/admin_html.html && grep -q '公网使用' assets/admin_html.html || \
  { echo "Subscription wording is not 内网使用/公网使用"; exit 1; }
grep -q '家里用\|公网用（' assets/admin_html.html && \
  { echo "Subscription wording still 家里用/公网用"; exit 1; }
[ "$(grep -n '订阅地址' assets/admin_html.html | head -1 | cut -d: -f1)" -lt "$(grep -n '<h2>频道</h2>' assets/admin_html.html | head -1 | cut -d: -f1)" ] || \
  { echo "Subscription card is not above channel card"; exit 1; }
grep -q '<h2>状态</h2>' assets/admin_html.html && \
  { echo "Channel card title still 状态"; exit 1; }
# 连接区：状态徽标/队列占用条/操作断开按钮，断开走 /api/disconnect
for k in statebadge qbar qbox qgrid discbtn discClient /api/disconnect 队列与丢包 当前占用 队列上限 峰值占用 丢弃字节 queuePeakBytes; do
  grep -q "$k" assets/admin_html.html || \
    { echo "Connection row missing $k"; exit 1; }
done
grep -q '/api/disconnect' src/main.rs || { echo "Backend missing /api/disconnect"; exit 1; }
grep -q 'queue_peak.fetch_max' src/main.rs || { echo "Backend missing real queue peak tracking"; exit 1; }
# 用语统一「公网」，页面不出现「出门/外网」
grep -q '出门\|外网' assets/admin_html.html assets/setup_html.html assets/login_html.html \
  "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && \
  { echo "Page wording not unified to 公网"; exit 1; }
rm -rf "$WORK/payload/usr/lib/iptv-gateway"
cp "$BIN" "$WORK/payload/usr/bin/iptv-gateway"
sed -i 's|procd_set_param command .*|procd_set_param command /usr/bin/iptv-gateway serve|' "$WORK/payload/etc/init.d/iptv-gateway"
# OPERATOR field in example config
grep -q '^OPERATOR=' "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example" || \
  sed -i 's/^ENABLED=1/ENABLED=1\n# 运营商适配器：unicom=北京联通（已实现）；其他值未实现会明确报错\nOPERATOR=unicom/' \
  "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example"
grep -q '^SYMBOLIC_PLAY=' "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example" || \
  sed -i 's/^MERGE_CHANNELS=1/MERGE_CHANNELS=1\n# Token 方式（只管令牌位置）：content=内容式（订阅 ?token=）；link=链接式（订阅 \/t\/令牌\/playlist.m3u）\nTOKEN_MODE=content\n# 符号播放路径（独立开关，与 Token 方式无关，无令牌也能单独用）\nSYMBOLIC_PLAY=1/' \
  "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example"
# zerocopy now means sendfile from the shared ring, default on
sed -i 's/^# 零拷贝发送 MSG_ZEROCOPY.*/\# 零拷贝发送 sendfile 环形缓冲：1=开（默认） 0=关/; s/^ZEROCOPY=0/ZEROCOPY=1/' \
  "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example"
grep -q '^MCAST_IFACE=' "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example" || \
  sed -i 's/^MULTICAST_IFACE=.*/MULTICAST_IFACE=\n# 组播口\/FCC口\/单播RTSP口，空=跟 UPSTREAM_IFACE\nMCAST_IFACE=\nFCC_IFACE=\nRTSP_IFACE=/' \
  "$WORK/payload/etc/iptv-gateway/iptv-gateway.conf.example"
find "$WORK/payload" -type d -exec chmod 755 {} +
find "$WORK/payload" -type f -exec chmod 644 {} +
chmod 755 "$WORK/payload/usr/bin/iptv-gateway" "$WORK/payload/etc/init.d/iptv-gateway"

write_postinst() { cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
mkdir -p /etc/iptv-gateway /var/lib/iptv-gateway
if [ ! -f /etc/iptv-gateway/iptv-gateway.conf ]; then
	umask 077
	cp /etc/iptv-gateway/iptv-gateway.conf.example /etc/iptv-gateway/iptv-gateway.conf
fi
chmod 600 /etc/iptv-gateway/iptv-gateway.conf 2>/dev/null || true
rm -f /tmp/luci-indexcache* 2>/dev/null || true
/etc/init.d/iptv-gateway enable 2>/dev/null || true
/etc/init.d/iptv-gateway restart 2>/dev/null || true
echo "iptv-gateway (Rust) installed. Run: iptv-gateway setup (or open http://<router>:7090/)"
exit 0
EOF
chmod 755 "$1"; }
write_prerm() { cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
/etc/init.d/iptv-gateway stop 2>/dev/null || true
/etc/init.d/iptv-gateway disable 2>/dev/null || true
exit 0
EOF
chmod 755 "$1"; }
write_postrm() { cat > "$1" <<'EOF'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache* 2>/dev/null || true
exit 0
EOF
chmod 755 "$1"; }

# tar.gz: payload + rust source (no target/)
mkdir -p "$WORK/iptv-gateway-$VERSION-rust"
cp -r "$WORK/payload/." "$WORK/iptv-gateway-$VERSION-rust/"
mkdir -p "$WORK/iptv-gateway-$VERSION-rust/src-rust"
cp -r Cargo.toml Cargo.lock src assets build.sh .cargo tools "$WORK/iptv-gateway-$VERSION-rust/src-rust/"
tar -czf "$OUT/iptv-gateway-$VERSION.tar.gz" -C "$WORK" "iptv-gateway-$VERSION-rust"

# ipk
mkdir -p "$WORK/ipk/control" "$WORK/ipk/data"
cp -rp "$WORK/payload/." "$WORK/ipk/data/"
cat > "$WORK/ipk/control/control" <<EOF
Package: iptv-gateway
Version: $VERSION-1
Architecture: x86_64
Maintainer: iptv-gateway
Section: net
Description: Beijing Unicom IPTV gateway for OpenWrt (Rust single binary):
 multicast acquisition and relay, signed catchup, operator EPG,
 APTV playlist, web admin and LuCI account config. Multi-operator
 adapter architecture, Beijing Unicom implemented.
EOF
echo "/etc/iptv-gateway/iptv-gateway.conf" > "$WORK/ipk/control/conffiles"
write_postinst "$WORK/ipk/control/postinst"
write_prerm "$WORK/ipk/control/prerm"
write_postrm "$WORK/ipk/control/postrm"
echo "2.0" > "$WORK/ipk/debian-binary"
tar -czf "$WORK/ipk/control.tar.gz" -C "$WORK/ipk/control" .
tar -czf "$WORK/ipk/data.tar.gz" -C "$WORK/ipk/data" .
tar -czf "$OUT/iptv-gateway_${VERSION}_x86_64.ipk" -C "$WORK/ipk" ./debian-binary ./control.tar.gz ./data.tar.gz

# apk
APK_BIN="${APK_BIN:-$HOME/workspace/openwrt-build/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64/staging_dir/host/bin/apk}"
if [ -x "$APK_BIN" ]; then
	mkdir -p "$WORK/apk-scripts"
	write_postinst "$WORK/apk-scripts/post-install"
	write_postinst "$WORK/apk-scripts/post-upgrade"
	write_prerm "$WORK/apk-scripts/pre-deinstall"
	write_postrm "$WORK/apk-scripts/post-deinstall"
	"$APK_BIN" mkpkg \
		--info "name:iptv-gateway" --info "version:$VERSION-r1" --info "arch:x86_64" \
		--info "description:Beijing Unicom IPTV gateway for OpenWrt (Rust single binary)" \
		--info "license:MIT" --info "maintainer:iptv-gateway" \
		--script "post-install:$WORK/apk-scripts/post-install" \
		--script "post-upgrade:$WORK/apk-scripts/post-upgrade" \
		--script "pre-deinstall:$WORK/apk-scripts/pre-deinstall" \
		--script "post-deinstall:$WORK/apk-scripts/post-deinstall" \
		--files "$WORK/payload" \
		--output "$OUT/iptv-gateway-$VERSION-r1.apk"
fi
cd "$OUT"
sha256sum iptv-gateway-$VERSION.tar.gz iptv-gateway_${VERSION}_x86_64.ipk iptv-gateway-$VERSION-r1.apk > SHA256SUMS.txt
ls -l "$OUT"; cat SHA256SUMS.txt
