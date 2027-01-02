#!/bin/sh
# Build Rust iptv-gateway 1.4.5 packages (x86_64 musl static binary).
set -eu
cd "$(dirname "$0")"
VERSION=1.4.5
OUT="${1:-../dist-rust}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
BIN=target/x86_64-unknown-linux-musl/release/iptv-gateway
[ -x "$BIN" ] || { echo "build first: cargo build --release --target x86_64-unknown-linux-musl"; exit 1; }
SRC=../iptv-gateway-1.4.2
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
# 频道统计小框数字文字居中
grep -q 'box-shadow:0 1px 3px rgba(20,40,80,.06);text-align:center' assets/admin_html.html || \
  { echo "Channel stat boxes not centered"; exit 1; }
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
# 项目地址：GitHub 图标+v版本号链接（LuCI 与 Web 页脚）
for k in ghLink; do grep -q "$k" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI missing GitHub version link $k"; exit 1; }; done
grep -q 'class="ghlink" href="https://github.com/terryz89/iptv-gateway"' assets/admin_html.html || { echo "Web page missing GitHub link"; exit 1; }
grep -q 'id="ghver"' assets/admin_html.html || { echo "Web page missing version next to GitHub icon"; exit 1; }
grep -q '}, \[ ghVer \]);' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI missing version next to GitHub icon"; exit 1; }
grep -q "'版本 ' + s.version" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && { echo "LuCI status line still shows version"; exit 1; }
# GitHub 链接悬停变色（LuCI mouseover + Web .ghlink:hover）
grep -q "ghLink.addEventListener('mouseover'" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI GitHub link missing hover color"; exit 1; }
grep -q '.ghlink:hover{color:#000' assets/admin_html.html || { echo "Web GitHub link missing hover color"; exit 1; }
# 保存保护：配置未载入禁止保存（防空表单覆盖账号）
grep -q 'cfgLoaded' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI missing cfgLoaded save guard"; exit 1; }
grep -q '配置尚未载入，禁止保存' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI missing save-guard message"; exit 1; }
grep -q '/api/poll' assets/admin_html.html || \
  { echo "Web status card does not read merged /api/poll"; exit 1; }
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
# 订阅地址在状态卡上面；内网订阅/公网订阅用语，全界面不再「内网使用/公网使用」
for k in 内网订阅 公网订阅 网关订阅 组播订阅 直播订阅; do
  grep -q ">$k<" assets/admin_html.html || \
    { echo "Subscription group/row missing $k (two groups: 内网/公网, each 组播/直播)"; exit 1; }
done
grep -q '内网使用\|公网使用' assets/admin_html.html assets/setup_html.html assets/login_html.html \
  "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && \
  { echo "Subscription wording still 内网使用/公网使用"; exit 1; }
grep -q '家里用\|公网用（' assets/admin_html.html && \
  { echo "Subscription wording still 家里用/公网用"; exit 1; }
grep -q 'unicast.m3u?download=1\|>导出</button>' assets/admin_html.html && \
  { echo "Subscription export button still present"; exit 1; }
# 订阅大框：内网/公网大项在左，组播/直播上下排列，无小框、两行中间有横线
for k in subgroup subgroup-head subgroup-rows subline; do
  grep -q "$k" assets/admin_html.html || \
    { echo "Subscription big-box layout missing $k"; exit 1; }
done
[ "$(grep -c 'class="subgroup"' assets/admin_html.html)" -eq 2 ] || \
  { echo "Subscription big-box count is not 2"; exit 1; }
[ "$(grep -c 'class="subline"' assets/admin_html.html)" -eq 6 ] || \
  { echo "Subscription subline count is not 6"; exit 1; }
grep -q '网关订阅：组播优先，无流自动切单播（闭眼选它）。\|组播优先，无流自动切单播（闭眼选它）' assets/admin_html.html || \
  { echo "Gateway subscription note missing"; exit 1; }
grep -q 'class="subhead"' assets/admin_html.html && \
  { echo "Subscription heading still outside big box"; exit 1; }
grep -q '^\.subline{[^}]*border:' assets/admin_html.html && \
  { echo "Subscription sublines still have small-box border"; exit 1; }
grep -q '\.subgroup-rows \.subline+\.subline{border-top:1px solid #e3ebf4}' assets/admin_html.html || \
  { echo "Subscription divider line between 组播/直播 missing"; exit 1; }
# 大框长度不变（不收窄）、三行高度为 EPG 框（56px）的 2.25 倍（126px）
grep -q 'max-width:1040px' assets/admin_html.html && \
  { echo "Subscription big box length narrowed (must stay full length)"; exit 1; }
grep -q 'min-height:56px' assets/admin_html.html || \
  { echo "EPG box height is not 56px"; exit 1; }
grep -q 'height:126px' assets/admin_html.html || \
  { echo "Subscription big box height is not 2.25x EPG box"; exit 1; }
# 复制按钮右边缘对齐：大框右内边距与 EPG 框同为 18px
grep -q 'padding:0 18px 0 14px' assets/admin_html.html || \
  { echo "Subscription copy buttons not right-aligned with EPG (18px)"; exit 1; }
# LuCI 状态区不显示订阅行（订阅只在 Web 页）
grep -q 'iptv-lan-gw-sub\|iptv-lan-mcast-sub\|iptv-ext-uni-sub\|iptv-epg-sub' \
  "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && \
  { echo "LuCI status still shows subscription rows"; exit 1; }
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
# 台标本地优先：订阅指向网关 /logo/，本地没有才抓外部并缓存
for k in '/logo/' 'logos' 'logo cached from external'; do
  grep -q "$k" src/main.rs || { echo "Logo local-first missing $k"; exit 1; }
done
# 四项优化：环LRU/回看攒包/探测缓存共用/轮询合并增量隐藏暂停
for k in prune_idle 'ring LRU evict' next_batch 'probe_status' '/api/poll' 'cached_age_s'; do
  grep -q "$k" src/main.rs || { echo "Optimization missing $k in backend"; exit 1; }
done
for k in '/api/poll' visibilitychange probeAll\(true\) probeAll\(false\) applyProbeStatus; do
  grep -q "$k" assets/admin_html.html || { echo "Optimization missing $k in Web page"; exit 1; }
done
# 刷新页面缓存探测结果立即显示：计数取 probeMap 且行渲染后重贴
for k in 'Re-apply cached probe results' 'Object.values(probeMap)'; do
  grep -q "$k" assets/admin_html.html || { echo "Cached probe display fix missing $k"; exit 1; }
done
# 组播 rtp2httpd 策略：没人看立即退组不留空闲，环 LRU 3 复用
grep -q 'rtp2httpd policy: no viewers' src/main.rs || { echo "Multicast immediate-leave policy missing"; exit 1; }
grep -q 'elapsed()>Duration::from_secs(20)' src/main.rs && { echo "Multicast still retains idle groups 20s"; exit 1; }
# 有探测缓存不重测：打开/刷新只显示缓存；无缓存才自动测（不管播放）
grep -q 'fn probe_auto_allowed(has_cache:bool)->bool{ !has_cache }' src/main.rs || { echo "Cached-probe no-retest gate missing"; exit 1; }
# playlist/EPG gzip+ETag：Accept-Encoding 协商、If-None-Match 304、无 gzip 回退原文
for k in 'fn send_cached' 'fn accepts_gzip' 'fn body_etag' '304 Not Modified' 'Content-Encoding","gzip' 'private, max-age=300' 'public, max-age=3600'; do
  grep -q "$k" src/main.rs || { echo "playlist/EPG gzip+ETag missing $k"; exit 1; }
done
grep -q 'probe_auto_only_when_no_cache' src/main.rs || { echo "No-cache auto-probe test missing"; exit 1; }
# 探测缓存 4 小时（全量探测与合并选线共用同一常量）
grep -q 'PROBE_CACHE_SECS: u64 = 4\*60\*60' src/main.rs || { echo "Probe cache is not 4h"; exit 1; }
grep -q 'Duration::from_secs(1800)' src/main.rs && { echo "Probe cache still 30min somewhere"; exit 1; }
grep -q "setInterval(pollUrls\|setInterval(loadGw" assets/admin_html.html && \
  { echo "Web page still has separate poll timers"; exit 1; }
# Web 页不显示「组播获取」标题与导出链接段
grep -q '<h2>组播获取</h2>\|channelAcquire 自动获取\|>multicast.csv<\|>multicast.json<' assets/admin_html.html && \
  { echo "Web page still shows multicast export section"; exit 1; }
# 连接服务列：频道名称在网络地址 udp:// 上面两行
for k in svcname svcaddr; do
  grep -q "$k" assets/admin_html.html || { echo "Connection service two-line label missing $k"; exit 1; }
done
grep -q 'fn service_label' src/main.rs || { echo "Backend missing service_label (name above udp address)"; exit 1; }
# 客户端设备名称图标：IP->MAC->IconHub meta/icons，查不到只显示 IP
for k in devcell devicon devname devip deviceName deviceIcon; do
  grep -q "$k" assets/admin_html.html || { echo "Client device name/icon missing $k"; exit 1; }
done
grep -q '/etc/iconhub/meta.json' src/main.rs || { echo "Backend missing IconHub meta lookup"; exit 1; }
# 客户端列不显示 PID（单进程多线程，同 PID 无意义）
grep -q 'c\.pid\|工作进程 PID:' assets/admin_html.html && { echo "Client column still shows PID"; exit 1; }
# Worker 组播行与连接行对齐：同顺序、带频道名+udp地址
grep -q 'Worker rows aligned with connection rows' src/main.rs || { echo "Worker rows not aligned with connections"; exit 1; }
# 缓冲池显示实际滞后占用（最慢游标），不是环绕后恒100%
grep -q 'Pool usage is the real lag' src/main.rs || { echo "Pool usage not real lag"; exit 1; }
grep -q 'let used=head.min(cap)' src/main.rs && { echo "Pool usage still head.min(cap) (pinned 100%)"; exit 1; }
# 日志本地保存7天轮转，重启保留，Web可看
grep -q 'LOG_RETAIN_DAYS: i64 = 7' src/main.rs || { echo "Log retention is not 7 days"; exit 1; }
grep -q 'init_log_file' src/main.rs || { echo "Log file init/reload missing"; exit 1; }
grep -q '本地保存 7 天\|本地保存7天' assets/admin_html.html "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" && { echo "Log UI still shows local-retention note"; exit 1; }
grep -q '/api/logs/export' src/main.rs || { echo "Log export endpoint missing"; exit 1; }
grep -q "'导出日志'" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI log export button missing"; exit 1; }
# 备用源占日志级别原位置，日志级别和日志导出依次往下移
grep -q 'concat(\[ backupRow, logLevelRow, logExportRow \])' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI backup/log-level/log-export order wrong"; exit 1; }
[ "$(grep -c '/api/logs/export' "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js")" -eq 1 ] || { echo "LuCI log export duplicated (bottom button not removed)"; exit 1; }
# Token 说明是注释：弱化小字灰色 + 轻背景左边框，与正式内容区分
for k in tokennote tnrow tnlab 'border-left:3px solid #d3dde8' 'background:#f7f9fc' 'font-size:11.5px' 'grid-template-columns:1fr 1fr'; do
  grep -q "$k" assets/admin_html.html || { echo "Token note comment style missing $k"; exit 1; }
done
# 备用源：LuCI 日志级别原位置添加 m3u 文件/网络地址，手动刷新；后端主源优先、备用高分辨率优先
for k in 备用源 添加网络地址 '添加 m3u 文件' 刷新备用源 '/api/backup' backupRow; do
  grep -q "$k" "$WORK/payload/www/luci-static/resources/view/iptv-gateway.js" || { echo "LuCI backup source missing $k"; exit 1; }
done
for k in 'fn parse_backup_m3u' 'fn backup_for' 'BACKUP_M3U_URL' 'backup source updated' \
         'fn relay_http_line' 'fn http_backup_pump' 'fn parse_hls' 'http live backup'; do
  grep -q "$k" src/main.rs || { echo "Backend backup source missing $k"; exit 1; }
done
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
