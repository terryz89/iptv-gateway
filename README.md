# IPTV Gateway

把北京联通 IPTV 的**直播组播获取 + 回看 + 节目单**做成一个跑在
OpenWrt 软路由上的服务：模拟机顶盒登录、自动获取全部频道与组播地址、
内置组播转单播与 RTSP 回看中继、生成带 catchup 的播放列表给 APTV，
带局域网 Web 管理页。**Rust 单二进制实现，不依赖 Python。**
不需要 ADB、不需要拆机。
（注：文章中出现的内网IP要与实际跑本服务的服务器IP一致）

![LuCI 状态页](docs/images/luci-status.png)

## 快速开始

### SSH 一条命令安装 / 更新 / 卸载

在软路由 SSH 里执行（自动识别 apk / ipk，下载最新 Release 安装；
更新就是再运行一次安装命令，配置会保留）：

```sh
# 安装或更新
wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh

# 卸载（保留配置）
wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh -s -- uninstall

# 卸载并删除配置和数据
wget -qO- https://raw.githubusercontent.com/terryz89/iptv-gateway/main/install-online.sh | sh -s -- purge
```


先把包传到软路由（LuCI 没有文件管理入口，传不了包；
地址是软路由局域网 IP、SSH 端口 22、用户 root）。
Windows PowerShell 示例（软路由以 192.168.8.1 为例）：

```powershell
scp "$env:USERPROFILE\Downloads\iptv-gateway-1.4.0.tar.gz" root@192.168.8.1:/tmp/
ssh root@192.168.8.1
```

WinSCP 同理：主机 192.168.8.1、端口 22、用户 root、协议选 SCP，
把包拖到 `/tmp/`。然后在软路由 SSH 里：

```sh
cd /tmp
tar -xzf iptv-gateway-1.4.0.tar.gz
cd iptv-gateway-1.4.0
./install.sh          # 自动装依赖、生成配置和外网令牌、启用服务
iptv-gateway setup         # 填业务账号/密码、STBID、MAC（或用 Web 管理页）
```

也可以直接装安装包（先把包传到软路由 `/tmp/`）：

```sh
# 新版 OpenWrt（apk 系统）
apk add --allow-untrusted ./iptv-gateway-1.4.0-r1.apk

# 老版 OpenWrt（opkg 系统）
opkg install ./iptv-gateway_1.4.0_all.ipk
```

安装包会保留已有 `/etc/iptv-gateway/iptv-gateway.conf`，不会覆盖账号和令牌。

管理页：`http://192.168.8.1:7090/`（仅局域网）
家里订阅：`http://192.168.8.1:7090/playlist.m3u`
出门订阅：`http://<你的DDNS域名>:7090/t/<令牌>/playlist.m3u`
（令牌放路径里，避免 APTV 丢掉 `?token=`；管理页可复制）

完整说明见 [使用教程.md](使用教程.md)。

## 功能

- **组播获取**：登录后从运营商 `channelAcquire` 自动拿到全部频道与
  组播地址（`igmp://239.x.x.x:8008`），导出
  `/multicast.m3u`、`/multicast.csv`、`/multicast.json`；
  管理页可单频道/全部探测组播是否通、码率多少；
  内置组播转单播 `/udp/<组播地址>:<端口>`，同一频道多设备共享一次加入。
- **回看**：`getPlayURL4UIOS` 现拿服务器签名时移地址，内置 RTSP→HTTP
  中继播放；失败自动回退已有 rtp2httpd。
- **节目单**：运营商 `schedules/<频道ID>_<日期>.json` 生成 XMLTV，
  含往期节目名，6 小时自动刷新。
- **两种直播模式**：`builtin` 内置转发（零依赖）或 `rtp2httpd`
  借道（保留 FCC 快换台）。检测到已有 rtp2httpd 时安装默认借道直播。
- **安全**：管理页仅局域网；外网访问必须带令牌；密码只存本机
  配置文件（600），日志自动抹掉令牌。

## 依赖

OpenWrt + `python3` + `openssl-util`（安装脚本会自动装）。
光猫 IPTV 口接软路由上游接口（默认 eth0）且该接口有光猫侧地址。

## 致谢

架构思路受恩山论坛天津联通帖子《从零搭建天津联通 IPTV 直播/回看网关》
（https://www.right.com.cn/forum/thread-8500468-1-3.html ）及配套项目
haoshuhu/iptv-gateway 启发；组播/RTSP 转发参考了
stackia/rtp2httpd（https://github.com/stackia/rtp2httpd ）


本软件仅供自家宽带账号自用，请勿分发账号或商用。MIT 许可。

## 更新日志

- v1.4.0（2026-12-28）：“保存并重启服务”按钮改名为“保存并应用”。
- v1.2.4（2026-12-28）：删除管理页页眉的旧说明文字。
- v1.2.3（2026-12-28）：Web 管理页可外网登录：设置管理账号 `ADMIN_USER`（默认 admin）和管理密码
  `ADMIN_PASS` 后，外网打开 `http://<DDNS>:7090/` 输账号密码登录（7 天会话）。
  首次打开管理页必须先设置账号密码（只能在局域网内设置，防止外人抢先
  占用管理账号）；未设置前外网不能进管理页。注意 7090 是 HTTP 明文，密码会明文传输，
  建议用强密码，或经 LuCI HTTPS / 反向代理访问。
- v1.2.2（2026-12-28）：修复重启后 EPG 在登录完成前刷新失败、把缓存
  覆盖成空的问题；抓取为 0 时保留旧缓存并在下次请求重试。
- v1.2.1（2026-12-28）：界面标题只保留 IPTV Gateway，去掉写死的
  运营商后缀。
- v1.2.0（2026-12-28）：软件改名为 IPTV Gateway，包名/服务名/配置路径
  统一改为 iptv-gateway；安装时自动迁移旧版 bj-iptv 配置并停用旧服务。
- v1.1.4（2026-12-28）：去掉启用勾选框后面的解释文字。
- v1.1.3（2026-12-28）：Web 管理页和 LuCI 配置增加
  “启用 IPTV Gateway”勾选框：勾选启用，取消停用；停用后不登录运营商、
  不提供直播/回看/EPG，管理页保留可随时重新启用。
- v1.1.2（2026-12-28）：修复管理页订阅地址复制按钮在
  HTTP 局域网页面无法使用 Clipboard API 的问题，增加兼容复制回退
  和“已复制”反馈。
- v1.1.1（2026-12-28）：外网令牌改走路径
  `/t/<令牌>/playlist.m3u`，生成的 EPG/回看地址自动带路径令牌，
  解决 APTV 外网请求丢掉 `?token=` 后回看 403；旧查询令牌仍兼容，
  日志同时抹掉路径令牌。
- v1.1.0（2026-12-28）：修复真机登录超时——出站绑定 eth0 必须在
  connect 之前，v1.0.0 绑晚了导致登录流量走宽带口；登录改为
  单飞+失败退避，频道列表在登录失败时回退缓存。已在真机验证：
  登录 187 频道/141 回看、组播探测、内置组播转发、内置 RTSP
  回看中继、EPG 52779 条节目。
- v1.0.0（2026-12-28）：首版。

## 更新日志

- v1.4.0（2026-12-29）：合并高清/标清同名频道（默认开，LuCI/Web 管理页
  可关）：播放列表里同名频道只列一条，播放时逐条探测各线路，优先用高清，
  不通降级标清（4K/超高清不参与合并，单独列出），不通自动降级到下一条；
  探测结果缓存 30 分钟。组播导出仍是全部原始频道。

- v1.4.2 更新（2027-01-01）：台标 tvg-logo 全频道（含 4K 同名台标）；
  画质标签 quality 属性；符号播放地址 /play/<频道id> 隐藏组播地址
  （Web 设置可开），符号播放无数据/停滞自动切线多源容错；
  EPG 三层补缺（运营商为主、4K 继承同名 HD、pp.xml 镜像补缺，
  PP_EPG_URL 可配）；FCC 字段预留（北京联通当前无 FCC 数据，
  运营商下发后自动接入）。运营商自动识别与 logo、LuCI 账号配置/
  Web 设置分工同前。

- v1.4.2 优化（2027-01-01，真机验证）：符号播放转发攒批 64KB/70ms
  解决逐包转发卡顿；多源容错无数据 2 秒/停滞 5 秒切线；有人观看时
  后台合并探测避让，不抢组播组；台标本地缓存（`/logo/`，7 天新鲜），
  列表不再被外链台标拖慢；EPG pp.xml 流式解析不占播放；局域网订阅
  直连 rtp2httpd、带令牌外网订阅才走符号播放；Token 方式可选
  内容式（频道地址带 `/t/<令牌>/play/`）/链接式（订阅链接带令牌），
  出门订阅地址与注释随选择生成；token 改变后订阅地址立即同步、
  免重启、旧 token 立即失效。

- v1.4.2 后续热改（2027-01-01，真机验证）：符号播放开关与公网订阅
  频道地址联动（开走符号播放容错、关直连 rtp2httpd）；Token 方式
  内容式/链接式可选，公网订阅地址随选择联动；节目单 EPG 地址不带
  token；LuCI 账号配置恢复启用开关；界面用语统一为公网订阅/公网使用。

- v1.4.3（2027-01-01）：本版使用新语言 **Rust** 重新编译重写
  （源码在 `rust/`），不再依赖 Python，安装包为 Rust 单二进制。参考 msd_lite 的共享环形
  缓冲 + 预缓存 + sendfile 零拷贝转发；LuCI 账号配置/软件设置两栏，
  Web 页含频道状态红绿点、连接队列与丢包、工作进程统计；符号播放
  路径独立选项，Token 方式可选内容式/链接式，EPG 免 token。
  目前北京联通适用，其他地区和运营商未测试。

- v1.4.3 后续热改（2027-01-01，真机验证）：台标本地优先、环 LRU/
  回看攒包/探测缓存 4 小时/轮询合并、没人看立即退组播组、客户端
  设备名称图标、缓冲池真实滞后占用、日志本地保存 7 天与 LuCI 导出、
  界面用语统一为内网订阅/公网订阅；软件设置默认值与当前参数一致
  （符号播放关、零拷贝开、共享环 8MB，不含账号/token）；
  Web 页有频道状态缓存时打开/刷新不重测、直接显示缓存，无缓存
  （如服务重启后）才自动测，手动「探测全部」仍可重测。

- v1.4.3 后续热改（2027-01-02，真机验证）：订阅列表与节目单
  （`/playlist.m3u`、`/epg.xml`）支持 gzip 压缩与 ETag 缓存协商，
  播放器支持时节目单约 8MB 压到约 0.57MB、订阅约 56KB 压到约
  6KB，未变化时返回 304 不重复下载；不支持 gzip 的播放器自动
  回退原文，订阅地址与 token 逻辑不变。

- v1.4.3 后续热改（2027-01-02，真机验证）：新增备用源。LuCI
  「软件设置」里可添加 m3u 文件或网络地址作为备用组播源
  （只认 `udp://`、`rtp://` 或含 `/udp/` 的组播行，手动刷新，
  不定时拉取）。按频道名匹配（去高清/4K 等后缀、大小写不敏感，
  如 `CCTV1高清` 与 `CCTV-1` 同频道，也可用 tvg-id 匹配）；
  播放时主源（运营商源）优先，主源无流才切备用源，备用源内
  高分辨率优先（4K > 高清 > 标清）；主源恢复后下次播放自动
  切回主源。与主源地址相同的备用行自动剔除。有备用源的频道
  订阅自动走网关选源路径，添加后播放器刷新一次订阅即可。

- v1.4.4（2027-01-02）：备用源支持 http 直播源。备用 m3u 里
  普通 `http://`/`https://` 直播行（HLS `.m3u8` 或直连 TS 流）
  不再被忽略：主源无流时由网关拉取并转发给播放器，HLS 自动
  选最高码率档、按分片顺序连续转发；`#EXTVLCOPT` 的
  http-user-agent/http-referrer 与 `#KODIPROP` stream_headers
  会带上。加密 HLS（EXT-X-KEY）不支持。匹配与优先级不变：
  主源优先，备用内高分辨率优先，主源恢复后下次播放切回。

- v1.4.5（2027-01-02）：运营商单播自动备用。内置直播走网关
  选源路径：主源组播优先，组播无流（约 4 秒判定）自动切
  登录取得的运营商单播直播（签名 RTSP 直播边缘），再不行才
  走用户备用源；主源恢复后下次播放切回组播。单播只对有
  回看（timeshift）的频道可用。一份订阅不变，升级后播放器
  刷新一次订阅即可；显式 `?symbolic=0` 仍直连组播，
  rtp2httpd 直播模式不变。

- v1.4.5 后续热改（2027-01-02，真机验证）：频道探测分
  组播状态、直播状态两列分别测试，任一源通频道即绿色；
  订阅区分网关订阅（`playlist.m3u`，组播优先、无流自动
  切单播，闭眼选它）、组播订阅（`multicast.m3u`，纯组播）
  与直播订阅（`unicast.m3u`，运营商签名 RTSP 直播地址，
  签名过期后刷新订阅重新获取），内网/公网各一份；项目
  地址改为 GitHub 图标加版本号链接。

## 打赏支持

为了更好地推进项目发展，维护良好的开源环境，欢迎打赏支持。
您的支持将用于项目持续维护与功能完善，感谢每一份心意。

<img src="assets/alipay.png" alt="支付宝收款码" width="260">

## 免责声明

1. 用途限制：本项目的代码、文档及相关资源仅限用于个人学习、技术交流与研究，严禁用于任何形式的商业用途（包括但不限于售卖、商用部署、商业推广等）。
2. 合规要求：使用者在使用本项目时，须严格遵守所在国家或地区的法律法规。
3. 责任豁免：因违反上述规定或滥用本项目而产生的一切法律后果及经济纠纷，均由使用者自行承担，项目作者不承担任何连带责任。

## Disclaimer

1. Restrictions on Use: The code, documentation, and related resources of this project are intended solely for personal learning, technical exchange, and research. Any form of commercial use is strictly prohibited, including but not limited to selling, commercial deployment, and commercial promotion.
2. Compliance: Users must strictly comply with the laws and regulations of their country or region when using this project.
3. Limitation of Liability: Any legal consequences or economic disputes arising from violation of the above provisions or misuse of this project shall be borne solely by the user. The project author assumes no joint or related liability.
