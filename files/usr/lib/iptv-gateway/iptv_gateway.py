#!/usr/bin/env python3
"""iptv-gateway: Beijing Unicom IPTV gateway for OpenWrt soft routers.

One self-contained service (Python 3 standard library + openssl for 3DES):

* simulated STB login (bj_stb -> EPGAuth -> index4UIOS) and signed
  timeshift URLs from getPlayURL4UIOS -- the catchup path proven
  2026-12-27/28 on a real Beijing Unicom line;
* multicast acquisition: the full multicast address list is fetched
  from the operator (channelAcquire), exported as m3u/json/csv,
  probed for liveness/bitrate, and relayed to HTTP unicast by the
  built-in multicast hub (one upstream join shared by all clients);
* built-in RTSP -> HTTP relay for catchup, with optional fallback to
  an existing rtp2httpd (which also remains available as live mode
  for its FCC fast channel change);
* operator EPG (schedules/<channelID>_<date>.json) as XMLTV;
* playlist generation for APTV and friends, token-gated externally;
* a LAN-only web admin UI and a small CLI (setup/status/probe).

Secrets live only in the config file (chmod 600). Nothing account
specific is baked into this program.
"""
import base64
import concurrent.futures
import csv
import datetime
import fcntl
import getpass
import hashlib
import hmac
import http.client
import http.cookiejar
import io
import ipaddress
import json
import os
import queue
import re
import secrets
import socket
import struct
import subprocess
import syslog
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.sax.saxutils as saxutils
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.4.2"
SO_BINDTODEVICE = 25

DEFAULTS = {
    "ENABLED": "1",                 # 1=enabled, 0=disabled (admin stays up)
    # account / STB identity (filled by setup or the web UI)
    "USERID": "",
    "PASS": "",
    "STBID": "",
    "MAC": "",
    "STB_IP": "",                    # empty = auto-detect from UPSTREAM_IFACE
    # network
    "UPSTREAM_IFACE": "eth0",       # optical/IPTV side interface
    "MULTICAST_IFACE": "",          # empty = same as UPSTREAM_IFACE
    "LISTEN": "0.0.0.0",
    "PORT": "7090",
    # access control
    "TOKEN": "",                    # external access token (generate one!)
    "TOKEN_MODE": "content",        # content=?token= subscription | link=/t/<token>/ subscription
    "ADMIN_USER": "admin",          # web admin username for external login
    "ADMIN_PASS": "",               # web admin password for external
                                    # login; empty = external admin off
    "LAN_EXEMPT": "1",              # private-IP clients need no token
    # playback modes: builtin | rtp2httpd
    "LIVE_MODE": "builtin",
    "CATCHUP_MODE": "builtin",
    "RTP2HTTPD_PORT": "5140",
    "FALLBACK_RTP2HTTPD": "1",
    "MERGE_CHANNELS": "1",
    "SYMBOLIC_PLAY": "0",           # playlist uses /play/<key> URLs
    "LOGO_BASE": "https://epg.112114.xyz/logo",  # public logo source; empty = no logos
    "LOGO_CACHE": "1",              # 1=serve logos via local disk cache (/logo/), 0=external URL direct
                                    # prefer highest resolution, fall back
    # operator endpoints (Beijing Unicom defaults)
    "AUTH_SRV": "http://210.13.0.147:8080",
    "EPG_SRV": "http://210.13.21.3",
    "UIOS_SRV": "http://61.135.97.36:33200",
    # EPG
    "EPG_DAYS_BEFORE": "7",
    "EPG_DAYS_AFTER": "1",
    "PP_EPG_URL": "https://epg.163189.xyz/pp.xml",
    # storage
    "DATA_DIR": "/var/lib/iptv-gateway",
    "IMPORT_M3U": "/etc/iptv-gateway/multicast.m3u",
}

CONFIG_PATH = os.environ.get("BJ_IPTV_CONFIG", "/etc/iptv-gateway/iptv-gateway.conf")

_log_ring = []
_log_lock = threading.RLock()


def log(msg):
    line = "%s %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg)
    with _log_lock:
        _log_ring.append(line)
        del _log_ring[:-200]
    # Syslog datagram, never stdout: writing request logs to the
    # procd stdout pipe wedged the whole service on real hardware
    # (2026-12-28) once the pipe stopped draining - every handler
    # thread blocked in log() before sending its response.
    try:
        syslog.syslog(syslog.LOG_INFO, line)
    except Exception:
        pass


def load_config(path=None):
    cfg = dict(DEFAULTS)
    path = path or CONFIG_PATH
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                raw = raw.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                k, v = raw.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    if cfg.get("TOKEN_MODE") not in ("content", "link"):
        cfg["TOKEN_MODE"] = "content"
    return cfg


def save_config(cfg, path=None):
    path = path or CONFIG_PATH
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    order = list(DEFAULTS.keys())
    lines = ["# iptv-gateway configuration -- contains secrets, keep chmod 600"]
    for k in order:
        lines.append("%s=%s" % (k, cfg.get(k, "")))
    for k in sorted(cfg):
        if k not in order:
            lines.append("%s=%s" % (k, cfg[k]))
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def cfg_int(cfg, key, default):
    try:
        return int(cfg.get(key) or default)
    except (TypeError, ValueError):
        return default


def cfg_enabled(cfg):
    return str(cfg.get("ENABLED", "1")).strip().lower() not in (
        "0", "false", "no", "off", "")


def is_private_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def token_path_prefix(token):
    """Path prefix carrying the external access token.

    Some players (APTV observed on real hardware) drop query-string
    tokens from subscription and catchup URLs, so external URLs use
    /t/<token>/... instead of ?token=... . Query tokens remain
    accepted for backward compatibility.
    """
    if not token:
        return ""
    return "/t/" + urllib.parse.quote(token, safe="")


def split_token_path(path, token):
    """Return (normalized_path, token_ok, token_present)."""
    match = re.match(r"^/t/([^/]+)(/.*)?$", path)
    if not match:
        return path, False, False
    given = urllib.parse.unquote(match.group(1))
    ok = bool(token) and hmac.compare_digest(given, token)
    return match.group(2) or "/", ok, True


def redact_access_token(message):
    """Remove query and path access tokens from a log message."""
    message = re.sub(r"token=[^&\s\"]+", "token=***", message)
    return re.sub(r"(/t/)[^/\s\"]+(/)", r"\1***\2", message)


def iface_ipv4(iface):
    """IPv4 address of an interface, or '' when unknown."""
    if not iface:
        return ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            packed = fcntl.ioctl(
                s.fileno(), 0x8915,  # SIOCGIFADDR
                struct.pack("256s", iface.encode()[:15]))
            return socket.inet_ntoa(packed[20:24])
        finally:
            s.close()
    except OSError:
        return ""


def bind_to_device(sock, iface):
    if iface:
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE,
                        iface.encode() + b"\x00")


def connect_bound(host, port, timeout, iface="", source_address=None):
    """TCP connect with SO_BINDTODEVICE applied BEFORE connect, so
    the SYN itself leaves via the optical-side interface. Binding
    after connect does not reroute an established connection."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    last_error = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            if iface and not is_private_ip(sockaddr[0]):
                bind_to_device(sock, iface)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as ex:
            last_error = ex
            sock.close()
    raise last_error


# --------------------------------------------------------------------------
# Operator client: login chain + signed URLs + channels + EPG schedules
# --------------------------------------------------------------------------

class _BoundHTTPConnection(http.client.HTTPConnection):
    iface = ""

    def connect(self):
        # Operator servers are only reachable from the optical side;
        # binding the device forces that egress (a source-IP bind does
        # not, the PPPoE default route still wins). The bind MUST
        # happen before connect(): binding an already-connected
        # socket does not reroute it, the SYN has already left via
        # PPPoE and the login times out (found on real hardware
        # 2026-12-28). LAN/localhost destinations must not be bound.
        self.sock = connect_bound(self.host, self.port, self.timeout,
                                  self.iface, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _BoundHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, iface):
        super().__init__()
        self.iface = iface

    def http_open(self, req):
        cls = type("Conn", (_BoundHTTPConnection,), {"iface": self.iface})
        return self.do_open(cls, req)


ADMIN_COOKIE = "iptv_admin"
ADMIN_SESSION_DAYS = 7


def admin_cookie_value(username, password, expiry=None):
    """Signed session cookie: <expiry>.<hmac(username:password, expiry)>."""
    if expiry is None:
        expiry = int(time.time()) + ADMIN_SESSION_DAYS * 86400
    sig = hmac.new(("%s:%s" % (username, password)).encode(),
                   str(expiry).encode(), hashlib.sha256).hexdigest()
    return "%d.%s" % (expiry, sig)


def admin_cookie_ok(username, password, value):
    if not password or not value or "." not in value:
        return False
    expiry_s, _, _sig = value.partition(".")
    try:
        expiry = int(expiry_s)
    except ValueError:
        return False
    if expiry < time.time():
        return False
    return hmac.compare_digest(
        value, admin_cookie_value(username, password, expiry))


LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IPTV Gateway 登录</title>
<style>body{font-family:system-ui,sans-serif;background:#f2f4f7;display:flex;
align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#fff;border:1px solid #dfe3e8;border-radius:12px;
padding:28px;width:min(340px,90vw)}h1{font-size:20px;margin:0 0 16px}
input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #ccd2d9;
border-radius:8px;margin-bottom:12px}button{width:100%;padding:10px;border:0;
border-radius:8px;background:#7ac142;color:#fff;font-size:15px;cursor:pointer}
#msg{color:#c0392b;min-height:20px;font-size:14px}</style></head>
<body><div class="card"><h1>IPTV Gateway</h1>
<form id="f"><input type="text" id="user" placeholder="账号"
autocomplete="username" autofocus>
<input type="password" id="pw" placeholder="密码"
autocomplete="current-password" autofocus>
<button type="submit">登录</button><p id="msg"></p></form></div>
<script>
document.getElementById('f').onsubmit=async e=>{e.preventDefault();
const r=await fetch('/api/admin_login',{method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify({username:document.getElementById('user').value,
password:document.getElementById('pw').value})});
if(r.ok){location.reload()}else{
document.getElementById('msg').textContent='账号或密码错误，或未设置管理密码。'}};
</script></body></html>"""


SETUP_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IPTV Gateway 首次设置</title>
<style>body{font-family:system-ui,sans-serif;background:#f2f4f7;display:flex;
align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#fff;border:1px solid #dfe3e8;border-radius:12px;
padding:28px;width:min(340px,90vw)}h1{font-size:20px;margin:0 0 8px}
p{color:#5a6b7c;font-size:14px}input{width:100%;box-sizing:border-box;
padding:10px;border:1px solid #ccd2d9;border-radius:8px;margin-bottom:12px}
button{width:100%;padding:10px;border:0;border-radius:8px;background:#7ac142;
color:#fff;font-size:15px;cursor:pointer}#msg{color:#c0392b;min-height:20px;
font-size:14px}</style></head>
<body><div class="card"><h1>IPTV Gateway</h1>
<p>首次使用，请设置管理账号和密码。设置后可公网使用登录管理页。</p>
<form id="f"><input type="text" id="user" placeholder="账号" value="admin"
autocomplete="username" autofocus>
<input type="password" id="pw" placeholder="密码（至少 6 位）"
autocomplete="new-password">
<input type="password" id="pw2" placeholder="再次输入密码"
autocomplete="new-password">
<button type="submit">设置并进入</button><p id="msg"></p></form></div>
<script>
document.getElementById('f').onsubmit=async e=>{e.preventDefault();
const pw=document.getElementById('pw').value;
const msg=document.getElementById('msg');
if(pw.length<6){msg.textContent='密码至少 6 位。';return}
if(pw!==document.getElementById('pw2').value){
msg.textContent='两次输入的密码不一致。';return}
const r=await fetch('/api/admin_setup',{method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify({username:document.getElementById('user').value,
password:pw})});
if(r.ok){location.reload()}else{
msg.textContent='设置失败：'+await r.text()}};
</script></body></html>"""

class OperatorClient:
    """Simulated STB session. Thread-safe; relogins on demand."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self._login_lock = threading.Lock()
        self._post_lock = threading.Lock()
        self._login_failed_at = 0
        self.token = None
        self.opener = None
        self.channels = []
        self.signed = {}
        self.login_at = 0
        self.last_error = ""

    # -- low level ------------------------------------------------------
    def _opener_new(self):
        cj = http.cookiejar.CookieJar()
        return urllib.request.build_opener(
            _BoundHTTPHandler(self.cfg.get("UPSTREAM_IFACE", "")),
            urllib.request.HTTPCookieProcessor(cj))

    def _post(self, opener, url, body, headers=None, timeout=10):
        req = urllib.request.Request(
            url, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **(headers or {})})
        with opener.open(req, timeout=timeout) as r:
            return r.read().decode(errors="replace")

    def _authenticator(self, encry_token):
        cfg = self.cfg
        key = (cfg["PASS"] + "0" * 24)[:24]
        plain = "12345678$%s$%s$%s$%s$%s$$CTC" % (
            encry_token, cfg["USERID"], cfg["STBID"],
            cfg.get("STB_IP") or iface_ipv4(cfg.get("UPSTREAM_IFACE", "")),
            cfg["MAC"])
        p = subprocess.run(
            ["openssl", "enc", "-des-ede3-ecb", "-K", key.encode().hex()],
            input=plain.encode(), capture_output=True)
        if p.returncode != 0 or not p.stdout:
            raise RuntimeError(
                "openssl 3DES failed (is openssl-util installed?): "
                + p.stderr.decode(errors="replace").strip())
        return p.stdout.hex().upper()

    def configured(self):
        return all(self.cfg.get(k) for k in ("USERID", "PASS", "STBID", "MAC"))

    # -- login chain ------------------------------------------------------
    def login(self):
        cfg = self.cfg
        if not self.configured():
            raise RuntimeError(
                "account not configured: set USERID/PASS/STBID/MAC "
                "(iptv-gateway setup or the web UI)")
        opener = self._opener_new()
        enc = json.loads(self._post(
            opener, cfg["AUTH_SRV"] + "/bj_stb/V1/STB/open",
            {"action": "Login", "userID": cfg["USERID"]}))["encryToken"]
        token = json.loads(self._post(
            opener, cfg["AUTH_SRV"] + "/bj_stb/V1/STB/userAuthenticator",
            {"action": "Login", "userID": cfg["USERID"],
             "authenticator": self._authenticator(enc)}))["userToken"]
        tl = json.loads(self._post(
            opener, cfg["EPG_SRV"] + "/EPGServices/TerminalLogin?userID="
            + urllib.parse.quote(cfg["USERID"]),
            {"action": "Login", "userID": cfg["USERID"]}))
        self._post(
            opener, cfg["EPG_SRV"] + "/EPGServices/EPGAuth",
            {"action": "Login", "userID": cfg["USERID"],
             "authenticator": self._authenticator(tl["data"]["encryToken"]),
             "userToken": token})
        # index4UIOS builds the UIOS session (JSESSIONID cookie);
        # getPlayURL before this step returns "userToken is invalid".
        self._post(opener, cfg["UIOS_SRV"] + "/EPG/jsp/index4UIOS.jsp",
                   {"STBID": cfg["STBID"], "UserID": cfg["USERID"]},
                   {"Authorization": token})
        ch = json.loads(self._post(
            opener, cfg["AUTH_SRV"] + "/bj_stb/V1/STB/channelAcquire",
            {"action": "Login", "userID": cfg["USERID"],
             "userToken": token}))
        channels = normalize_channels(ch.get("channleInfoStruct", []))
        with self.lock:
            self.token = token
            self.opener = opener
            self.channels = channels
            self.signed = {}
            self.login_at = time.time()
            self.last_error = ""
        log("login ok, channels=%d catchup=%d multicast=%d" % (
            len(channels),
            sum(1 for c in channels if c["timeshift"]),
            sum(1 for c in channels if c["multicast"])))
        return channels

    def ensure_login(self, force=False):
        # Single-flight: playlist/admin/rtp2httpd requests arriving
        # together must share one login attempt, not pile up dozens
        # of concurrent logins (each timing out for 10s) and wedge
        # the whole service, as seen on real hardware 2026-12-28.
        with self._login_lock:
            fresh = self.token and time.time() - self.login_at < 6 * 3600
            if force or not fresh:
                if not force and self._login_failed_at and \
                        time.time() - self._login_failed_at < 30:
                    raise RuntimeError(self.last_error or "login failed")
                try:
                    self.login()
                    self._login_failed_at = 0
                except Exception as ex:
                    self._login_failed_at = time.time()
                    with self.lock:
                        self.last_error = str(ex)
                    raise
            return self.opener, self.token

    def heartbeat(self):
        opener, token = self.ensure_login()
        self._post(opener, self.cfg["UIOS_SRV"] + "/EPG/jsp/heartBeat4UIOS.jsp",
                   {"STBID": self.cfg["STBID"], "UserID": self.cfg["USERID"]},
                   {"Authorization": token})

    def signed_url(self, channel_id):
        with self.lock:
            cached = self.signed.get(channel_id)
            if cached and time.time() - cached[1] < 240:
                return cached[0]
        for attempt in range(2):
            opener, token = self.ensure_login(force=(attempt == 1))
            try:
                r = json.loads(self._post(
                    opener,
                    self.cfg["UIOS_SRV"] + "/EPG/jsp/getPlayURL4UIOS.jsp",
                    {"ContentType": "live", "ContentID": channel_id},
                    {"Authorization": token}))
                url = r["URLs"][0]["timeshifturl"]
                with self.lock:
                    self.signed[channel_id] = (url, time.time())
                return url
            except Exception:
                if attempt == 1:
                    raise

    def fetch_schedule(self, channel_id, day):
        """Operator EPG rows for one channel/day; no auth needed."""
        url = "%s/schedules/%s_%s.json" % (self.cfg["EPG_SRV"], channel_id, day)
        opener = self._opener_new()
        req = urllib.request.Request(url)
        with opener.open(req, timeout=8) as r:
            data = json.loads(r.read().decode(errors="replace"))
        return data.get("schedules", [])


# --------------------------------------------------------------------------
# Channel model
# --------------------------------------------------------------------------

_MCAST_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")


def parse_multicast(url):
    """'igmp://239.3.1.129:8008' -> ('239.3.1.129', 8008) or None."""
    if not url:
        return None
    m = _MCAST_RE.search(url)
    if not m:
        return None
    ip, port = m.group(1), int(m.group(2))
    try:
        if not ipaddress.ip_address(ip).is_multicast:
            return None
    except ValueError:
        return None
    return ip, port


def normalize_channels(raw):
    channels = []
    for c in raw or []:
        name = (c.get("channelName") or "").strip()
        cid = str(c.get("channelID") or "")
        url = c.get("channelURL") or ""
        mcast = parse_multicast(url)
        try:
            num = int(c.get("userChannelID") or 9999)
        except (TypeError, ValueError):
            num = 9999
        fcc = ""
        logo = ""
        for k, v in c.items():
            lk = str(k).lower(); sv = str(v or "")
            if not fcc and "fcc" in lk and _MCAST_RE.search(sv):
                m = _MCAST_RE.search(sv); fcc = "%s:%s" % (m.group(1), m.group(2))
            if not logo and any(x in lk for x in ("logo", "icon", "pic")) and sv.startswith("http"):
                logo = sv
        if not fcc:
            m = re.search(r"[?&]fcc=([0-9.]+:\d+)", url)
            if m: fcc = m.group(1)
        channels.append({
            "fcc": fcc, "logo": logo,
            "id": cid,
            "name": name,
            "number": num,
            "url": url,
            "multicast": "%s:%d" % mcast if mcast else "",
            "timeshift": str(c.get("timeShift") or "0") not in ("0", "", "false", "False"),
            "group": group_of(name),
            "epg_name": epg_name(name),
        })
    channels.sort(key=lambda c: (c["number"], c["name"]))
    return channels


def group_of(name):
    n = name
    if "CGTN" in n:
        return "CGTN"
    if "4K" in n or "超高清" in n or "超清" in n:
        return "4k卫视" if "卫视" in n else "4k超清"
    if n.startswith("CCTV"):
        return "央视"
    if n.startswith("BRTV") or n.startswith("BTV") or "房山" in n or "密云" in n:
        return "北京"
    if "卫视" in n:
        return "卫视"
    if "睛彩" in n:
        return "睛彩"
    if any(k in n for k in ("电影", "影院", "CHC", "星影")):
        return "电影"
    if "剧场" in n:
        return "剧场"
    if any(k in n for k in ("卡通", "少儿", "动画", "早教", "好学生", "淘Baby")):
        return "卡通"
    if "CETV" in n or "教育" in n or "国学" in n:
        return "教育"
    if "纪实" in n:
        return "纪实"
    if "旅游" in n:
        return "旅游"
    if "地理" in n:
        return "地理"
    if any(k in n for k in ("体育", "足球", "台球", "高网", "武术")):
        return "体育"
    return "其他"


def epg_name(name):
    """Name form that matches public/operator EPG channel ids."""
    n = (name or "").strip()
    # 4K/超高清 channels carry different content from the HD/SD channel
    # of the same name, so their EPG id keeps the 4K marker and never
    # merges with the HD/SD programme guide.
    if "4K" not in n and "超高清" not in n:
        for suf in ("高清", "标清"):
            if n.endswith(suf):
                n = n[:-len(suf)]
    if n.startswith("BRTV"):
        rest = n[4:]
        n = rest if rest.startswith("北京") else "北京" + rest
        if n == "北京北京卫视":
            n = "北京卫视"
    if n.startswith("CCTV-"):
        n = "CCTV" + n[5:]
    if n == "北京卡酷少儿":
        n = "卡酷少儿"
    return n


_RES_SUFFIXES = (
    ("4K超高清HDR", 60), ("4K超高清SDR", 55), ("4K HDR", 55),
    ("4K超高清", 50), ("4K SDR", 50), ("超高清HDR", 45),
    ("超高清SDR", 42), ("超高清", 40), ("4K", 50),
    ("高清", 30), ("标清", 10),
)


def channel_base_name(name):
    n = (name or "").strip()
    for suf, _rank in _RES_SUFFIXES:
        if n.endswith(suf):
            n = n[:-len(suf)]
            break
    return n.strip(" -")


def resolution_rank(name):
    n = (name or "").strip()
    for suf, rank in _RES_SUFFIXES:
        if n.endswith(suf):
            return rank
    return 20


def is_4k(name):
    n = name or ""
    return "4K" in n or "超高清" in n


def quality_label(name):
    n = name or ""
    if "HDR" in n: return "4K HDR" if is_4k(n) else "HDR"
    if is_4k(n): return "4K"
    if "高清" in n: return "HD"
    if "标清" in n: return "SD"
    return "HD"


def logo_url(cfg, channel):
    if channel.get("logo"):
        return channel["logo"]
    base = (cfg.get("LOGO_BASE") or "").rstrip("/")
    if not base:
        return ""
    name = channel_base_name(channel.get("name", ""))
    name = epg_name(name)
    return "%s/%s.png" % (base, urllib.parse.quote(name))


# 1x1 transparent PNG served while a logo is missing/unfetchable, so
# players never stall the channel list on a slow external logo host.
LOGO_PLACEHOLDER = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
    "/x8AAwMCAO+ip1sAAAAASUVORK5CYII=")
_logo_locks = {}
_logo_locks_guard = threading.Lock()


def logo_cache_path(cfg, name):
    safe = re.sub(r"[^0-9A-Za-z._\u4e00-\u9fff-]", "_", name)[:80]
    return os.path.join(cfg.get("DATA_DIR") or "/var/lib/iptv-gateway",
                        "logos", safe + ".png")


def fetch_logo(cfg, name):
    """Return cached logo bytes for channel base name, fetching from
    LOGO_BASE once and caching on disk (7d fresh, 1d negative).
    Returns placeholder bytes when unavailable; never raises."""
    base = (cfg.get("LOGO_BASE") or "").rstrip("/")
    if not base or not name:
        return LOGO_PLACEHOLDER
    path = logo_cache_path(cfg, name)
    try:
        st = os.stat(path)
        age = time.time() - st.st_mtime
        if st.st_size > 0 and age < 7 * 86400:
            with open(path, "rb") as f:
                return f.read()
        if st.st_size == 0 and age < 86400:
            return LOGO_PLACEHOLDER
    except OSError:
        pass
    with _logo_locks_guard:
        lock = _logo_locks.setdefault(name, threading.Lock())
    with lock:  # single-flight per logo
        try:
            st = os.stat(path)
            if st.st_size > 0 and time.time() - st.st_mtime < 7 * 86400:
                with open(path, "rb") as f:
                    return f.read()
        except OSError:
            pass
        data = b""
        try:
            req = urllib.request.Request(
                "%s/%s.png" % (base, urllib.parse.quote(name)),
                headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=4) as r:
                data = r.read(512 * 1024)
            if not data.startswith(b"\x89PNG"):
                data = b""
        except Exception:
            data = b""
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)  # empty file = negative cache
        except OSError:
            pass
        return data or LOGO_PLACEHOLDER


def channel_key(channel):
    return str(channel.get("id") or channel_base_name(channel.get("name", "")))


def merge_channels(channels):
    """Group HD/SD duplicates of the same channel.

    4K/超高清 channels are never merged: their content differs from
    the HD/SD channel of the same name, so each stays its own entry
    with its own EPG id.

    Returns [(primary, [candidates...]), ...] ordered by channel
    number; candidates are sorted by resolution, highest first.
    The primary (display/catchup identity) is the highest-resolution
    candidate that supports timeshift, else the highest overall.
    """
    groups = {}
    order = []
    for c in channels:
        if not c.get("multicast"):
            continue
        key = ("4k", c["id"] or c["name"]) if is_4k(c["name"]) \
            else channel_base_name(c["name"])
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(c)
    merged = []
    for key in order:
        cands = sorted(groups[key],
                       key=lambda c: (-resolution_rank(c["name"]),
                                      c["number"]))
        primary = next((c for c in cands if c["timeshift"] and c["id"]),
                       cands[0])
        merged.append((primary, cands))
    merged.sort(key=lambda item: min(c["number"] for c in item[1]))
    return merged


def import_m3u_channels(path):
    """Fallback channel list from a local m3u (multicast-only mode).

    Understands udp://@239.x.x.x:port, rtp://239..., igmp://239...
    and http://host:port/udp/239... forms.
    """
    channels = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln.strip() for ln in f]
    except OSError:
        return channels
    name, group = "", "导入"
    for ln in lines:
        if ln.startswith("#EXTINF"):
            m = re.search(r'group-title="([^"]*)"', ln)
            if m:
                group = m.group(1)
            name = ln.rsplit(",", 1)[-1].strip()
        elif ln and not ln.startswith("#"):
            mcast = parse_multicast(ln)
            if mcast:
                channels.append({
                    "id": "", "name": name or "%s:%d" % mcast,
                    "number": len(channels) + 1, "url": ln,
                    "multicast": "%s:%d" % mcast, "timeshift": False,
                    "group": group, "epg_name": epg_name(name),
                })
            name, group = "", "导入"
    return channels


# --------------------------------------------------------------------------
# Multicast acquisition: join groups, fan out to HTTP clients, probe
# --------------------------------------------------------------------------

def strip_rtp(packet):
    """Return the TS payload of an RTP packet, or the packet itself
    when it is already raw TS. Returns b'' for non-TS payloads."""
    if not packet:
        return b""
    if packet[0] == 0x47:  # raw MPEG-TS
        return packet
    if len(packet) < 12 or (packet[0] >> 6) != 2:
        return b""
    cc = packet[0] & 0x0F
    has_ext = packet[0] & 0x10
    has_pad = packet[0] & 0x20
    header = 12 + 4 * cc
    if has_ext:
        if len(packet) < header + 4:
            return b""
        ext_len = struct.unpack(">H", packet[header + 2:header + 4])[0]
        header += 4 + 4 * ext_len
    end = len(packet)
    if has_pad and end > header:
        end -= packet[-1]
    payload = packet[header:end]
    if payload[:1] == b"\x47":
        return payload
    return b""


def _join_multicast(addr, port, iface):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    if iface:
        try:
            bind_to_device(sock, iface)
        except OSError:
            pass
    sock.bind(("", port))
    iface_ip = iface_ipv4(iface) or "0.0.0.0"
    mreq = socket.inet_aton(addr) + socket.inet_aton(iface_ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    return sock


class _Group:
    def __init__(self, addr, port, iface):
        self.addr, self.port, self.iface = addr, port, iface
        self.sock = _join_multicast(addr, port, iface)
        self.clients = set()
        self.lock = threading.Lock()
        self.packets = 0
        self.bytes = 0
        self.started = time.time()
        self.last_client_at = time.time()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self._started = False

    def start(self):
        # Started only after the first client subscribed, so no
        # packets are consumed into an empty fan-out.
        if not self._started:
            self._started = True
            self.thread.start()

    def _run(self):
        self.sock.settimeout(1.0)
        last_idle_check = time.time()
        while not self.stop.is_set():
            try:
                packet, _ = self.sock.recvfrom(65536)
            except socket.timeout:
                with self.lock:
                    idle = not self.clients and \
                        time.time() - self.last_client_at > 5
                if idle:
                    break
                continue
            except OSError:
                break
            # Idle check must also run on the data path: a group
            # with traffic but no clients never times out, so it
            # would hold its operator multicast slot forever and
            # starve later joins/probes.
            now = time.time()
            if now - last_idle_check >= 1.0:
                last_idle_check = now
                with self.lock:
                    idle = not self.clients and \
                        now - self.last_client_at > 5
                if idle:
                    break
            payload = strip_rtp(packet)
            if not payload:
                continue
            self.packets += 1
            self.bytes += len(payload)
            with self.lock:
                clients = list(self.clients)
            for q in clients:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    # live stream: drop the oldest packet, keep going
                    try:
                        q.get_nowait()
                        q.put_nowait(payload)
                    except (queue.Empty, queue.Full):
                        pass
        try:
            self.sock.close()
        except OSError:
            pass
        log("multicast leave %s:%d packets=%d bytes=%d" % (
            self.addr, self.port, self.packets, self.bytes))

    def subscribe(self):
        q = queue.Queue(maxsize=4096)
        with self.lock:
            self.clients.add(q)
            self.last_client_at = time.time()
        return q

    def unsubscribe(self, q):
        with self.lock:
            self.clients.discard(q)
            self.last_client_at = time.time()

    def stats(self):
        with self.lock:
            clients = len(self.clients)
        return {"addr": "%s:%d" % (self.addr, self.port),
                "clients": clients, "packets": self.packets,
                "bytes": self.bytes,
                "uptime_s": int(time.time() - self.started)}


class MulticastHub:
    """One upstream IGMP join per group, shared by every HTTP client."""

    def __init__(self, iface):
        self.iface = iface
        self.groups = {}
        self.lock = threading.Lock()

    def subscribe(self, addr, port):
        key = (addr, port)
        with self.lock:
            group = self.groups.get(key)
            if group is None or group.stop.is_set() or \
                    (group._started and not group.thread.is_alive()):
                group = _Group(addr, port, self.iface)
                self.groups[key] = group
                log("multicast join %s:%d via %s" % (addr, port, self.iface or "default"))
        client_q = group.subscribe()
        group.start()
        return group, client_q

    def stats(self):
        with self.lock:
            groups = list(self.groups.values())
        return [g.stats() for g in groups if g.thread.is_alive()]


def probe_multicast(addr, port, iface, seconds=3.0, early_ok=0):
    """Join a group briefly and measure what actually arrives."""
    seconds = max(0.3, min(float(seconds), 10.0))
    sock = _join_multicast(addr, port, iface)
    packets = ts_packets = raw_bytes = ts_bytes = 0
    first_at = None
    deadline = time.time() + seconds
    try:
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            # Wake exactly at the deadline; a fixed 0.5s timeout
            # overshot every dead channel by up to half a second.
            sock.settimeout(min(0.25, remaining))
            try:
                packet, _ = sock.recvfrom(65536)
            except socket.timeout:
                continue
            if first_at is None:
                first_at = time.time()
            packets += 1
            raw_bytes += len(packet)
            payload = strip_rtp(packet)
            if payload:
                ts_packets += 1
                ts_bytes += len(payload)
                if early_ok and ts_packets >= early_ok:
                    break
    finally:
        sock.close()
    span = max(0.1, (time.time() - first_at)) if first_at else seconds
    return {
        "addr": "%s:%d" % (addr, port),
        "ok": ts_packets > 0,
        "packets": packets,
        "ts_packets": ts_packets,
        "bytes": ts_bytes,
        "bitrate_mbps": round(ts_bytes * 8 / span / 1e6, 2) if ts_bytes else 0,
        "seconds": round(seconds, 1),
    }


# --------------------------------------------------------------------------
# RTSP -> HTTP relay for catchup (RTP over TCP interleaved)
# --------------------------------------------------------------------------

class RTSPError(RuntimeError):
    pass


def parse_sdp_controls(sdp, base_url):
    """Pick the media control URL from an SDP body."""
    session_control = ""
    media = []          # (kind, control)
    current = None
    for line in sdp.replace("\r\n", "\n").split("\n"):
        if line.startswith("m="):
            current = [line[2:].split(" ")[0], ""]
            media.append(current)
        elif line.startswith("a=control:"):
            value = line[len("a=control:"):].strip()
            if current is None:
                session_control = value
            else:
                current[1] = value
    chosen = ""
    for kind, control in media:
        if kind == "video" and control:
            chosen = control
            break
    if not chosen:
        for _kind, control in media:
            if control:
                chosen = control
                break
    aggregate = urllib.parse.urljoin(base_url, session_control) \
        if session_control and session_control != "*" else base_url
    track = urllib.parse.urljoin(
        aggregate if aggregate.endswith("/") else aggregate + "/", chosen) \
        if chosen and chosen != "*" else aggregate
    # urljoin with a relative track id against a query-bearing base
    # drops the query; operator servers expect the signed query kept
    # on the aggregate URL for PLAY, the track URL usually stands alone.
    return aggregate, track


class RTSPStream:
    """Iterator of TS chunks from an RTSP URL. Raises RTSPError
    before the first chunk when the stream cannot be opened, so the
    caller can still fall back to another path."""

    def __init__(self, url, iface="", timeout=15):
        self.url = url
        self.iface = iface
        self.timeout = timeout
        self.sock = None
        self.buf = b""
        self.cseq = 0
        self.session = ""
        self._opened = False
        self._keepalive_stop = threading.Event()

    # -- transport helpers ---------------------------------------------
    def _connect(self, url):
        p = urllib.parse.urlparse(url)
        host, port = p.hostname, p.port or 554
        sock = connect_bound(host, port, self.timeout, self.iface)
        sock.settimeout(self.timeout)
        return sock

    def _send(self, method, url, extra=None):
        self.cseq += 1
        lines = ["%s %s RTSP/1.0" % (method, url),
                 "CSeq: %d" % self.cseq,
                 "User-Agent: iptv-gateway/%s" % VERSION]
        if self.session:
            lines.append("Session: %s" % self.session)
        for k, v in (extra or {}).items():
            lines.append("%s: %s" % (k, v))
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        return self.cseq

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RTSPError("RTSP connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _read_response(self):
        # skip any interleaved frames that arrive before the response
        while True:
            while b"\r\n\r\n" not in self.buf:
                if self.buf[:1] == b"$" and len(self.buf) >= 4:
                    length = struct.unpack(">H", self.buf[2:4])[0]
                    self._read_exact(4 + length)
                    continue
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise RTSPError("RTSP connection closed")
                self.buf += chunk
            head, self.buf = self.buf.split(b"\r\n\r\n", 1)
            text = head.decode(errors="replace")
            lines = text.split("\r\n")
            if not lines[0].startswith("RTSP/"):
                continue
            status = int(lines[0].split(" ")[1])
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            body = b""
            length = int(headers.get("content-length") or 0)
            if length:
                body = self._read_exact(length)
            return status, headers, body

    # -- session setup ----------------------------------------------------
    def open(self):
        url = self.url
        for _ in range(4):  # follow redirects
            self.sock = self._connect(url)
            self.buf = b""
            self._send("DESCRIBE", url, {"Accept": "application/sdp"})
            status, headers, body = self._read_response()
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                url = urllib.parse.urljoin(url, headers["location"])
                self.sock.close()
                continue
            break
        if status != 200:
            raise RTSPError("DESCRIBE -> %d" % status)
        base = headers.get("content-base") or url
        aggregate, track = parse_sdp_controls(
            body.decode(errors="replace"), base)
        self._send("SETUP", track,
                   {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"})
        status, headers, _ = self._read_response()
        if status != 200:
            raise RTSPError("SETUP -> %d" % status)
        self.session = (headers.get("session") or "").split(";")[0].strip()
        self._send("PLAY", aggregate, {"Range": "npt=0.000-"})
        status, _headers, _ = self._read_response()
        if status != 200:
            raise RTSPError("PLAY -> %d" % status)
        self.sock.settimeout(30)
        self._opened = True
        threading.Thread(target=self._keepalive, daemon=True).start()
        log("rtsp relay open %s" % urllib.parse.urlparse(url).hostname)
        return self

    def _keepalive(self):
        while not self._keepalive_stop.wait(30):
            try:
                self._send("OPTIONS", self.url)
            except OSError:
                return

    def __iter__(self):
        if not self._opened:
            self.open()
        return self

    def __next__(self):
        while True:
            first = self._read_exact(1)
            if first == b"$":
                header = self._read_exact(3)
                channel = header[0]
                length = struct.unpack(">H", header[1:3])[0]
                payload = self._read_exact(length)
                if channel != 0:
                    continue  # RTCP
                ts = strip_rtp(payload)
                if ts:
                    return ts
                continue
            # an RTSP response (keepalive reply / server notice):
            # rewind one byte and consume the whole message
            self.buf = first + self.buf
            status, _headers, _body = self._read_response()
            if status >= 400:
                raise StopIteration

    def close(self):
        self._keepalive_stop.set()
        if self.sock:
            try:
                if self._opened:
                    self._send("TEARDOWN", self.url)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# --------------------------------------------------------------------------
# Gateway: channels, playlist, EPG, status
# --------------------------------------------------------------------------

class Gateway:
    def __init__(self, cfg):
        self.cfg = cfg
        self.operator = OperatorClient(cfg)
        iface = cfg.get("MULTICAST_IFACE") or cfg.get("UPSTREAM_IFACE", "")
        self.hub = MulticastHub(iface)
        self.started = time.time()
        self._epg = {"at": 0, "xml": "", "programmes": 0}
        self._epg_lock = threading.Lock()
        self._probe_job = {"running": False, "done": 0, "total": 0,
                           "results": {}, "elapsed_s": None}
        self._live_probe_cache = {}   # multicast -> (at, ok)
        self._load_channel_cache()
        self._load_epg_cache()

    # -- persistence ------------------------------------------------------
    def _data_path(self, name):
        return os.path.join(self.cfg.get("DATA_DIR") or "/tmp", name)

    def _load_channel_cache(self):
        try:
            with open(self._data_path("channels.json"),
                      encoding="utf-8") as f:
                cached = json.load(f)
            if cached and not self.operator.channels:
                self.operator.channels = cached
                log("channels loaded from cache: %d" % len(cached))
        except (OSError, ValueError):
            pass
        if not self.operator.channels:
            imported = import_m3u_channels(self.cfg.get("IMPORT_M3U", ""))
            if imported:
                self.operator.channels = imported
                log("channels imported from %s: %d" % (
                    self.cfg.get("IMPORT_M3U"), len(imported)))

    def _save_channel_cache(self):
        try:
            os.makedirs(self.cfg["DATA_DIR"], exist_ok=True)
            with open(self._data_path("channels.json"), "w",
                      encoding="utf-8") as f:
                json.dump(self.operator.channels, f, ensure_ascii=False)
        except OSError as ex:
            log("channel cache save failed: %s" % ex)

    def _load_epg_cache(self):
        try:
            path = self._data_path("epg.xml")
            with open(path, encoding="utf-8") as f:
                xml = f.read()
            self._epg = {"at": os.path.getmtime(path), "xml": xml,
                         "programmes": xml.count("<programme")}
        except OSError:
            pass

    @property
    def enabled(self):
        return cfg_enabled(self.cfg)

    # -- channels -----------------------------------------------------------
    def channels(self, refresh=False):
        if not self.enabled:
            return self.operator.channels
        if refresh or not self.operator.channels:
            try:
                self.operator.ensure_login(force=refresh)
                self._save_channel_cache()
            except Exception as ex:
                # serve the cached/imported list rather than failing
                # every playlist request while login is broken
                log("channel refresh failed, serving cache: %s" % ex)
        return self.operator.channels

    def login_and_warm(self):
        threading.Thread(target=self._probe_merged_lines,
                         daemon=True).start()
        if not self.enabled:
            log("iptv-gateway is disabled; admin page only, no operator login")
            return
        try:
            self.operator.ensure_login()
            self._save_channel_cache()
            if time.time() - self._epg["at"] > 6 * 3600:
                threading.Thread(target=self._refresh_epg,
                                 daemon=True).start()
        except Exception as ex:
            log("login failed: %s" % ex)

    # -- playlist -------------------------------------------------------------
    def playlist(self, host, token="", symbolic=None):
        cfg = self.cfg
        port = cfg_int(cfg, "PORT", 7090)
        prefix = token_path_prefix(token)
        # EPG is intentionally public: never embed the stream token
        # in x-tvg-url, in either content or link token mode.
        epg_url = "http://%s:%d/epg.xml" % (host, port)
        lines = ['#EXTM3U x-tvg-url="%s"' % epg_url]
        if symbolic is None:
            # The SYMBOLIC_PLAY switch drives the channel URLs in
            # both the LAN (home) and token (external) subscriptions:
            # on -> /play/<key> symbolic URLs with failover, off ->
            # direct URLs (rtp2httpd when LIVE_MODE=rtp2httpd).
            # Explicit ?symbolic=1/0 still overrides per request.
            symbolic = cfg.get("SYMBOLIC_PLAY") == "1"
        if cfg.get("MERGE_CHANNELS") == "1":
            entries = merge_channels(self.channels())
        else:
            entries = [(c, [c]) for c in self.channels() if c["multicast"]]
        for primary, cands in entries:
            catch = ""
            if primary["timeshift"] and primary["id"]:
                catch = (' catchup="default" catchup-source="http://%s:%d%s/tv'
                         '?ch=%s&b={utc:YmdHMS}&e={utcend:YmdHMS}"'
                         % (host, port, prefix, primary["id"]))
            display = cands[0]["name"]
            if cfg.get("LOGO_CACHE") != "0" and cfg.get("LOGO_BASE"):
                lname = epg_name(channel_base_name(display))
                logo = "http://%s:%d%s/logo/%s.png" % (
                    host, port, prefix, urllib.parse.quote(lname))
            else:
                logo = logo_url(cfg, cands[0])
            logo_attr = ' tvg-logo="%s"' % logo if logo else ""
            lines.append(
                '#EXTINF:-1 tvg-id="%s" tvg-name="%s"%s quality="%s" group-title="%s"%s,%s'
                % (primary["epg_name"], primary["epg_name"], logo_attr,
                   quality_label(display), primary["group"], catch, display))
            if symbolic:
                lines.append("http://%s:%d%s/play/%s" % (
                    host, port, prefix,
                    urllib.parse.quote(channel_key(primary), safe="")))
                continue
            if len(cands) > 1:
                # merged HD/SD: direct URL of the line chosen from
                # background probe results (highest resolution that
                # carries traffic). No probe/redirect at open time.
                chosen = self.chosen_line(cands)
                if cfg.get("LIVE_MODE") == "rtp2httpd":
                    lines.append("http://%s:%d/udp/%s%s" % (
                        host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                        chosen["multicast"],
                        "?fcc=" + chosen["fcc"] if chosen.get("fcc") else ""))
                else:
                    lines.append("http://%s:%d%s/udp/%s" % (
                        host, port, prefix, chosen["multicast"]))
            elif cfg.get("LIVE_MODE") == "rtp2httpd":
                lines.append("http://%s:%d/udp/%s%s" % (
                    host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                    primary["multicast"],
                    "?fcc=" + primary["fcc"] if primary.get("fcc") else ""))
            else:
                lines.append("http://%s:%d%s/udp/%s" % (
                    host, port, prefix, primary["multicast"]))
        return "\n".join(lines) + "\n"

    def chosen_line(self, cands):
        """Highest-resolution candidate whose last background probe
        was OK; unknown (never probed) counts as OK for the highest,
        so a fresh start still prefers HD."""
        for c in cands:
            cached = self._live_probe_cache.get(c["multicast"])
            if cached is None or cached[1]:
                return c
        return cands[0]

    def _probe_merged_lines(self):
        """Background: probe every merged HD/SD line so playlist
        generation can pick the highest working resolution without
        probing (or redirecting) at open time."""
        while True:
            try:
                if self.enabled and self._probe_job["running"]:
                    # Manual probe-all owns the group budget now.
                    time.sleep(5)
                    continue
                if self.enabled and any(
                        g["clients"] for g in self.hub.stats()):
                    # Probing joins extra multicast groups; while a
                    # client is watching that can exhaust the
                    # operator group limit and starve live channels.
                    time.sleep(60)
                    continue
                if self.enabled:
                    for _primary, cands in merge_channels(
                            self.operator.channels):
                        if self._probe_job["running"]:
                            break
                        if len(cands) < 2:
                            continue
                        for c in cands:
                            mcast = parse_multicast(c["multicast"])
                            ok = False
                            if mcast:
                                try:
                                    ok = probe_multicast(
                                        mcast[0], mcast[1],
                                        self.hub.iface, seconds=1.2,
                                        early_ok=3)["ok"]
                                except Exception:
                                    ok = False
                            self._live_probe_cache[c["multicast"]] = \
                                (time.time(), ok)
            except Exception as ex:
                log("merged line probe failed: %s" % ex)
            time.sleep(600)

    def pick_live(self, channel_id):
        """Pick a merged channel's line: highest resolution first,
        probe it, and only fall to the next-lower resolution when
        that line carries no traffic. Probe results cached 30 min."""
        for primary, cands in merge_channels(self.channels()):
            if primary["id"] != channel_id and \
                    all(c["id"] != channel_id for c in cands):
                continue
            if len(cands) == 1:
                return cands[0]
            for c in cands:
                cached = self._live_probe_cache.get(c["multicast"])
                if cached and time.time() - cached[0] < 1800:
                    ok = cached[1]
                else:
                    mcast = parse_multicast(c["multicast"])
                    ok = False
                    if mcast:
                        try:
                            ok = probe_multicast(
                                mcast[0], mcast[1], self.hub.iface,
                                seconds=1.2, early_ok=3)["ok"]
                        except Exception:
                            ok = False
                    self._live_probe_cache[c["multicast"]] = \
                        (time.time(), ok)
                if ok:
                    log("live pick %s -> %s (of %d lines)"
                        % (primary["name"], c["name"], len(cands)))
                    return c
                log("live pick %s: %s no traffic, trying lower"
                    % (primary["name"], c["name"]))
            log("live pick %s: all %d lines probe-failed, using highest"
                % (primary["name"], len(cands)))
            return cands[0]
        return None

    def multicast_m3u(self, host, token=""):
        port = cfg_int(self.cfg, "PORT", 7090)
        prefix = token_path_prefix(token)
        lines = ["#EXTM3U"]
        for c in self.channels():
            if not c["multicast"]:
                continue
            lines.append('#EXTINF:-1 tvg-id="%s" tvg-name="%s" '
                         'group-title="%s",%s'
                         % (c["epg_name"], c["epg_name"], c["group"], c["name"]))
            lines.append("http://%s:%d%s/udp/%s"
                         % (host, port, prefix, c["multicast"]))
        return "\n".join(lines) + "\n"

    def multicast_csv(self):
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["number", "name", "group", "channel_id",
                         "multicast", "udp_url", "timeshift"])
        for c in self.channels():
            if not c["multicast"]:
                continue
            writer.writerow([c["number"], c["name"], c["group"], c["id"],
                             c["multicast"],
                             "udp://@%s" % c["multicast"],
                             "1" if c["timeshift"] else "0"])
        return buf.getvalue()

    # -- EPG ------------------------------------------------------------------
    def epg_xml(self):
        if not self.enabled:
            return self._epg["xml"]
        if time.time() - self._epg["at"] > 6 * 3600:
            if self._epg["xml"]:
                threading.Thread(target=self._refresh_epg,
                                 daemon=True).start()
            else:
                self._refresh_epg()
        return self._epg["xml"]

    def _refresh_epg(self):
        if not self.enabled:
            return
        if not self._epg_lock.acquire(blocking=False):
            return
        try:
            channels = self.channels()
            before = cfg_int(self.cfg, "EPG_DAYS_BEFORE", 7)
            after = cfg_int(self.cfg, "EPG_DAYS_AFTER", 1)
            today = datetime.date.today()
            days = [(today + datetime.timedelta(days=i)).strftime("%Y%m%d")
                    for i in range(-before, after + 1)]
            chans = [(c["epg_name"], c["id"]) for c in channels if c["id"]]

            def fetch(task):
                name, cid, day = task
                try:
                    rows = []
                    for s in self.operator.fetch_schedule(cid, day):
                        title = s.get("title") or s.get("programname") or ""
                        if not title:
                            continue
                        st = re.sub(r"[-: ]", "", s.get("starttime", ""))
                        et = re.sub(r"[-: ]", "", s.get("endtime", ""))
                        if len(st) != 14 or len(et) != 14:
                            continue
                        rows.append(
                            '<programme start="%s +0800" stop="%s +0800" '
                            'channel="%s"><title>%s</title></programme>'
                            % (st, et, saxutils.escape(name),
                               saxutils.escape(title)))
                    return rows
                except Exception:
                    return []

            out = ['<?xml version="1.0" encoding="UTF-8"?>', "<tv>"]
            seen = set()
            for name, _cid in chans:
                if name not in seen:
                    seen.add(name)
                    out.append('<channel id="%s"><display-name>%s'
                               '</display-name></channel>'
                               % (saxutils.escape(name),
                                  saxutils.escape(name)))
            tasks = [(n, cid, d) for n, cid in chans for d in days]
            programmes = 0
            by_name = {}
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                for (n, _cid, _d), rows in zip(tasks, ex.map(fetch, tasks)):
                    by_name.setdefault(n, []).extend(rows)
            # EPG fill: channel with no operator programmes (common
            # for 4K) inherits same-base HD/SD guide; source noted.
            filled = 0
            for name in list(by_name):
                if by_name[name]:
                    continue
                base = channel_base_name(name)
                for other, rows in by_name.items():
                    if rows and channel_base_name(other) == base and other != name:
                        by_name[name] = [r.replace(
                            'channel="%s"' % saxutils.escape(other),
                            'channel="%s"' % saxutils.escape(name))
                            for r in rows]
                        filled += len(by_name[name])
                        log("epg fill %s <- %s (%d programmes, same-base HD guide)"
                            % (name, other, len(by_name[name])))
                        break
            # Third layer: external pp.xml (PP_EPG_URL) for channels
            # still empty. Operator EPG stays primary; pp only fills.
            empty = [n for n, r in by_name.items() if not r]
            pp_url = self.cfg.get("PP_EPG_URL") or ""
            if empty and pp_url:
                try:
                    import xml.etree.ElementTree as _ET
                    req = urllib.request.Request(
                        pp_url, headers={"User-Agent": "Mozilla/5.0",
                                         "Accept-Encoding": "gzip"})
                    def _norm(x):
                        return re.sub(r"[-+\uff0b ]", "", x).upper()
                    want = {_norm(n): n for n in empty}
                    got = 0
                    # Stream-parse: pp.xml is tens of MB; reading it
                    # whole + regex over it hogged CPU/GIL on J4125.
                    # iterparse keeps only wanted programmes, capped.
                    with urllib.request.urlopen(req, timeout=30) as r:
                        stream = r
                        if pp_url.endswith(".gz") or \
                                r.headers.get("Content-Encoding") == "gzip":
                            import gzip as _gz
                            stream = _gz.GzipFile(fileobj=r)
                        seen_bytes = [0]
                        class _Limited:
                            def __init__(self, f): self.f = f
                            def read(self, n=-1):
                                d = self.f.read(n)
                                seen_bytes[0] += len(d)
                                if seen_bytes[0] > 64 * 1024 * 1024:
                                    raise ValueError("pp.xml too large")
                                return d
                        for _ev, el in _ET.iterparse(
                                _Limited(stream), events=("end",)):
                            if el.tag != "programme":
                                continue
                            name = want.get(_norm(el.get("channel") or ""))
                            if name and len(by_name[name]) < 600:
                                st = (el.get("start") or "")[:14]
                                et = (el.get("stop") or "")[:14]
                                t = el.find("title")
                                title = (t.text or "") if t is not None else ""
                                if len(st) == 14 and len(et) == 14 and title:
                                    by_name[name].append(
                                        '<programme start="%s +0800" '
                                        'stop="%s +0800" channel="%s">'
                                        '<title>%s</title></programme>'
                                        % (st, et, saxutils.escape(name),
                                           saxutils.escape(title)))
                                    got += 1
                            el.clear()
                    if got:
                        log("epg pp.xml fill: %d programmes from %s"
                            % (got, pp_url))
                except Exception as ex:
                    log("epg pp.xml fill failed: %s" % ex)
            for rows in by_name.values():
                out.extend(rows)
                programmes += len(rows)
            out.append("</tv>")
            if not programmes:
                # All schedule fetches failed (e.g. EPG requested right
                # after reboot, before login/upstream is ready). Keep
                # the previous cache and leave _epg["at"] untouched so
                # the next request retries instead of serving an empty
                # EPG for the next 6 hours.
                log("epg refresh got 0 programmes; keeping previous "
                    "cache (%d programmes)" % self._epg["programmes"])
                return
            xml = "\n".join(out)
            self._epg = {"at": time.time(), "xml": xml,
                         "programmes": programmes}
            try:
                os.makedirs(self.cfg["DATA_DIR"], exist_ok=True)
                with open(self._data_path("epg.xml"), "w",
                          encoding="utf-8") as f:
                    f.write(xml)
            except OSError:
                pass
            del out, xml
            import gc
            gc.collect()
            log("epg built: %d programmes" % programmes)
        except Exception as ex:
            log("epg refresh failed: %s" % ex)
        finally:
            self._epg_lock.release()

    # -- probe all --------------------------------------------------------------
    # Concurrent with paced joins. Measured on the real line
    # (2027-01-01): alive channels answer in ~0.06s, but rapid
    # join/leave churn exhausts the operator's multicast slots
    # (recently-left groups count for a few seconds), so unpaced
    # probing reads many live channels as dead (104/187 at 6
    # workers). Spacing joins 0.4s apart probed 47/48 correctly
    # (only the genuinely dead CCTV-1 failed). Alive channels
    # early-stop after a few TS packets.
    PROBE_ALL_WORKERS = 4
    PROBE_ALL_JOIN_PACE = 0.4
    PROBE_ALL_TIMEOUT = 1.2
    PROBE_ALL_EARLY_OK = 3

    def start_probe_all(self, seconds=PROBE_ALL_TIMEOUT):
        if not self.enabled:
            return False
        if self._probe_job["running"]:
            return False
        targets = []
        seen = set()
        for c in self.channels():
            if c["multicast"] and c["multicast"] not in seen:
                seen.add(c["multicast"])
                targets.append((c["name"], c["multicast"]))
        try:
            timeout = float(seconds)
        except (TypeError, ValueError):
            timeout = self.PROBE_ALL_TIMEOUT
        timeout = max(0.8, min(timeout, 1.5))
        self._probe_job = {"running": True, "done": 0,
                           "total": len(targets), "results": {},
                           "elapsed_s": None}
        iface = self.hub.iface
        pace_lock = threading.Lock()
        next_join = [0.0]

        def probe_one(name, mcast):
            addr, port = mcast.rsplit(":", 1)
            with pace_lock:
                wait = max(0.0, next_join[0] - time.time())
                next_join[0] = max(next_join[0], time.time()) + \
                    self.PROBE_ALL_JOIN_PACE
            if wait:
                time.sleep(wait)
            try:
                result = probe_multicast(
                    addr, int(port), iface, timeout,
                    early_ok=self.PROBE_ALL_EARLY_OK)
            except Exception as ex:
                result = {"addr": mcast, "ok": False, "error": str(ex)}
            result["name"] = name
            return mcast, result

        def work():
            started = time.time()
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=self.PROBE_ALL_WORKERS) as pool:
                futures = [pool.submit(probe_one, name, mcast)
                           for name, mcast in targets]
                for future in concurrent.futures.as_completed(futures):
                    mcast, result = future.result()
                    self._probe_job["results"][mcast] = result
                    self._probe_job["done"] += 1
            now = time.time()
            for mcast, result in self._probe_job["results"].items():
                self._live_probe_cache[mcast] = (
                    now, bool(result.get("ok")))
            self._probe_job["elapsed_s"] = round(now - started, 1)
            self._probe_job["running"] = False
            ok = sum(1 for r in self._probe_job["results"].values()
                     if r.get("ok"))
            log("probe all done: %d/%d alive in %.1fs"
                % (ok, len(targets), self._probe_job["elapsed_s"]))

        threading.Thread(target=work, daemon=True).start()
        return True

    # -- status -------------------------------------------------------------------
    def status(self):
        channels = self.operator.channels
        return {
            "version": VERSION,
            "enabled": self.enabled,
            "uptime_s": int(time.time() - self.started),
            "configured": self.operator.configured(),
            "logged_in": bool(self.enabled and self.operator.token),
            "login_age_s": int(time.time() - self.operator.login_at)
                           if self.operator.login_at else None,
            "last_error": self.operator.last_error,
            "channels": len(channels),
            "catchup_channels": sum(1 for c in channels if c["timeshift"]),
            "multicast_channels": sum(1 for c in channels if c["multicast"]),
            "live_mode": self.cfg.get("LIVE_MODE"),
            "catchup_mode": self.cfg.get("CATCHUP_MODE"),
            "upstream_iface": self.cfg.get("UPSTREAM_IFACE"),
            "upstream_ip": iface_ipv4(self.cfg.get("UPSTREAM_IFACE", "")),
            "port": cfg_int(self.cfg, "PORT", 7090),
            "token_set": bool(self.cfg.get("TOKEN")),
            "operator": detect_operator(self.cfg),
            "epg_programmes": self._epg["programmes"],
            "epg_age_s": int(time.time() - self._epg["at"])
                         if self._epg["at"] else None,
            "active_multicast": self.hub.stats(),
            "probe_job": {k: self._probe_job.get(k)
                          for k in ("running", "done", "total",
                                    "elapsed_s")},
        }


OPERATOR_PREFIXES = (
    ("unicom", ("210.13.", "61.135.", "221.176.", "123.112.", "123.113.",
                "123.114.", "123.115.", "123.116.", "123.117.", "123.118.",
                "123.119.", "123.120.", "123.121.", "123.122.", "123.123.",
                "123.124.", "123.125.", "123.126.", "123.127.")),
    ("telecom", ("61.139.", "222.64.", "222.65.", "222.66.", "222.67.",
                 "218.16.", "218.17.", "218.18.", "218.19.", "218.20.")),
    ("mobile", ("211.136.", "221.130.", "183.192.", "183.193.", "183.194.")),
)

OPERATOR_LOGOS = {
    "unicom": ("image/png", (
    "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"
    "53rqCNHJfrrNeCCgGAzzIg9t/wh91HzClnx1vmTS3XeX/JWw6EqQMAcACEQiYSHPRx7a8Qn4mFPe/sOi5IxJU6dKB44uvhIkXJF8"
    "I30g33JEnorfmda2310oupbokDS9nCT8N/niN1nBMU/02LDe6ct10R984MycOfNZZcmqFjpRvs6fNqsAgIzFysdOtgWNgBsFyt2d"
    "qSkpHxFCPrrS7cnMyKiX+4oej5Gpaqi/ZACEJOv1+h0cQKTT7R5XjeCnZZmwLurjYqfzRkQMq+YZGRMnTnRWJGAAgAfvvXfTu++/"
    "v1dWlIFVXNqsqKRkEiHko4ZyjpoQ4o6IjJzbpxYFfSqTp0Gv3/TsU0/FP/PMM6XWLKUsKDR0JyFkrC/3MOj1uzt37PhWRY8CBQBg"
    "2bkd/fWxlAnWs3yweXZt/euWFYscXN+e90p6YdPldOuWWr4gY1jIixGHdvpMvheIYcXiJH3PzlNFvW7X5Wx3Ofmy4OAnIg/vXOAr"
    "+ZYjNnHvdjTq75IBzwuXqd0EAHhSSr4kOOaJHgm+ke8FxWHWrBJis70mARb560MWADjCcR00amtcYIyBqqpX/FORRCpGEAeAFBBq"
    "EWhGKc3lKd1iNpleb9qs2fUtO3Ua6C4uvs9oMm2s7bPHjx9vKi4uvrU6JUjg+Z9vuummSxJTzJo1y6XT6RZWd/+i4uK7Ro4cWd/R"
    "46Rt27ZYyXLnK+d7JgA5PM//+3xS0mof3AUEEXWV78Hz/IFgq/W5Z555xl3RSxARErILAFhV2xdlz0edIKzq2a3blLi4uPSLxhRh"
    "EgfIWvi7/0sJAAjCj2F7t/rlbgj//pt0vmvvuyW9sPlykFk5+UJY2MuRf239CFT/vFv2FYuTDD17TZEvEwlXJN/oI3Hf1JZ8LygP"
    "J+O3oM18l0Igvb5JuNzylQl8S4JjnoiuJfleIOH4LXtBr9vkT3sRSgMDKS+01ChNQ12wZ88ewVlSEnO59jcJISLPcScsFsvCiIiI"
    "e9q3aTPok48/HlNUUDDz7KlTG0/Fx+cwxgARhdre+6+EhGsQsWc1z861ms0/V2XBdurQYSXHcVVmQlMUpVv8wYPX16eXxON2hw8f"
    "PtxUgTzBZDQmmkymA0ajcZ9Op9sQHBT0bkxU1GiP0/mFL4GRZr2+yGg07jKaTPFGo3E3Lwi/Bdls/+k3ePD48+fPXxJYZrVaD1nM"
    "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"
    "HTuqvG9QUFBBiN3+uyjLfMV1otfpDmSUVO1QioqKUkLs9s2SJGWQsvmCANQeEnK6uvVltVqLQkJCVjPGgklpSn1CKZVtNlt22Zxr"
    "vMjoPmg45BWsIwCCP5xQFnGqYnDw65GHtr/tS0aszPGTu+PxUwt1stxDvELvXVqIgUgQan854sC2D31RHjLHT+7Ojp/6TpCVrrKf"
    "Z6eRgMKHR44Jj9+0GTTUfRw5DkaMGBFz7Nix5m5JaqbX64MJITrGmNPldmfGRESc69OnT8qyZcuKakq4RAgBb+cwERFUVfXrWlVV"
    "4aKsR4TApZ4XhItKd9bmfrVoi6LUnKyOEAKbNm3i33777aZnz56NzsrLs3OI1Giz5XVu1y518+bN5yr2BaUUvEXW1tRfPo0tpTB+"
    "wgRrfn5+GM/zOkqpLIpiflxcXH7FsfT2vt7GjKMUiBevly/94u1ar/OC4y5mBASAWvQFIQTuvfde6469e1tmp6U15fX6kLI25rZv"
    "0ya1U6dOyQsXLiz2J3kYpRSGDBkSptPpok4lJVkkp5Pv2K2bCyUp97333kvv27ev7EtWs6rmF2MMamoXx3GXzJearqtpLTRqAk6f"
    "dG847IvfKahqW38LrVIAQEIQBWEpmA3vRB/ZfQS8pNfKfPRRC8QdvhULCl4TVGwhXWEzkAMARohKdMI3pH2H9yL++CHRmzWc8d57"
    "Zvrdr7diUdEsXsUW/tZN5oGATOG0pV/fgbYVC7I1+gw8yoqDQF3TI2rQoKERrflGC0ogo23vL/UuzwN1cQUTKD1vKwFmgyCsBaNh"
    "CwkLTaGoiMyjhLC8gm5EkcchY/0FRKI0oMETgIDE0TQw6Fdz9qAtSPlURlSZo/oQzMvvzjyuG1CSrhEQ6tRuPSEgCcLXUWcPPgAa"
    "QWjQoEHDP5yAASCrx9DrMTd3Jfrphq5sVfJAQCUACoIEBFUEYjAAEIalZ3IbIvWUt1smAAzQjQgMCBj0QDhEBAXqFmZZNkkUZrHc"
    "FHN8zxpt2WjQoEFDAGzIxv4Capdm2xih+4UAVIhRAUAEBAURKKCOIhgpIhERQQ4g+RKoIXTOz3YjIlAEIwdgpgichAgy1P2MQ2k2"
    "LmE/N2LsNm3JaNCgQYNmAV9ARvu+91CX6xsEaPD5+CgAMAQRCBTxAOFKI5gghBCE0ND7Iw9sXaAtGQ0aNGjQLOAL4NtH/6RSEqdr"
    "4HVSy0sKgtX8qtCixQSV40/pGrgOJAABlaNxETcOX6EtFw0aNGjQLOBLkN5t8FiuIP9nQDCyBti+CyUFrebXo4/ueYMQwnJG39hf"
    "PZ2ylFeUVlJDbTMlbgi1T4z8a/tabblo0KBBg2YBX4LoQ9vXMr3+C6EBWsFlnYxgtb4dfXTPhZKCYetX7eHbtpmmCHyKriFav4QA"
    "0+k+j4jftk5bKho0aNCgEbB3U54QlEPD3hSBbNU3IMOeAgABAmizvhtxdNesypmMQtf9FEdatbxb5vnzDakwqJ4Q8ADZYuzb/81/"
    "Uqk7DRo0aLhsvHW1vVDO0HEdldS0XwRFbX+lk2VQAKBAgNmsH0YciXuBEFJlDmVHx74jsdj1nUBItHyF260HAhIhJ9TwkImx8VtP"
    "aMtEgwYNGjQLuEaEbVtzHNq1vFcW+GTdFe5YSgioNtunhe8teqk68gUAiDq+byPjuXsVAMeVDMzSAQGJI0l8TPTdGvlq0KBBg0bA"
    "tULU2l93QauWd8g8d1xPyGWns7IKF0y1mN+NfO+V/7Qb186ntNGxyQlroXmTqQrPJV0JN7oeCCiUHOOjov8VtnvdXm15aNCgQUP9"
    "gVzNL5d2zZgOND1jjo7hKAUQLkd0tI4QkBkWEKPh1YhT+/9XmypL5cgcOK4HpqV+pkMcJGP9t5sAgIFQ8PDcds5sejD8cNxJbWlo"
    "0KBBg2YB+43YXetOeHq0miQb9O8gIcX1aQ3zQEAAAjIhe7jQ4ImRifFz/CFfAIDIuDUHWccOE2W9/hMg4NZD/babAwIeCpsNndve"
    "p5GvBg0aNGgWcADfkkBGt2tGQEHxC8DYKD0hNBCWZWlKSQIcARAB0onN+oWhY6f/Ba/4Oi8w6hGFzC6DrsPCgheBsWECEAiEJV+e"
    "CpMCAQUgGYOsn3GtOs4PX/VNsbYkNGjQoEEj4IAj6e67DfrdxycQj/tBgjhEV5a0Qy3L84w+dhhXRrwKADAKSUD55YrFvqDJkS0n"
    "66NSUMbUZ8xk37abQPQ8ACoO1AHo/W43ISAjAuO4RNALy0BvWhidsD1JWwoaNGjQoBFwvePIzOW68HWf98EC5w3gEUegqrQDIHYe"
    "amAzAqAieoBQB+j5fcRkWUPD7evCN6xKvxztxk8+0Wd//3t/Vlh0A7g9w1FR2hBCgrka2o0EQAV0A6EZIAh7iNmwGpo12xD1+/eZ"
    "oJ3w1aBBgwaNgK/E22c+MtNCE3a1Rwm6M0d6U0AWwoBYCYAeAQgiqgSICxALqMWcRcPDTkpEPdQ0bmMqquoVajeB7GeftZLthzoy"
    "YN0wLaOJChACCFZCQIcAhCAqDIiLACugFmsmjQg9QXTCofDNq9PhSrVbgwYNGjRcwP8DukSwqchz9G4AAAAASUVORK5CYII="
    )),
    "telecom": ("image/svg+xml", (
        "PHN2ZyBoZWlnaHQ9IjcxNSIgdmlld0JveD0iLTI5Ljc3MSAwIDU3MDMgMTU1NCIgd2lkdGg9IjI1MDAiIHhtbG5zPSJodHRw"
        "Oi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGcgZmlsbD0iIzAyNDg5ZCI+PHBhdGggZD0ibTEwMTQuMjI5IDI2MXMtMjgtMzEt"
        "NjUtMzFjMCAwLTgxIDAtMTM2IDE3NSAwIDAtNDcgMTUzLTQ3IDM4MCAwIDAgMCAyMTQgNDQgMzY1IDAgMCA0NCAxNTMgMTA4"
        "IDE1MyAwIDAgNDUgMCA4My04NCAwIDAgMzgtODQgNTQtMjIxbDEyMC0zMHMtMzEgMjU1LTEyNyA0MjBjMCAwLTk5IDE2Ni0y"
        "MjQgMTY2IDAgMC0xNTAgMC0yNTYtMjI1IDAgMC0xMDYtMjI1LTEwNi01NDQgMCAwIDAtMzE5IDEwNi01NDYgMCAwIDEwNi0y"
        "MjYgMjU2LTIyNiAwIDAgMTUwIDAgMjU3IDIzMHoiLz48cGF0aCBkPSJtMTQzNi4yMjkgNTY4cy0yMDcgMTcxLTUzNyAyNTRj"
        "MCAwLTMzMSA4Mi01OTQgMjggMCAwLTI2My01Ni0zMDItMjE3IDAgMC0zMy0xMzQgMTEyLTI4MiAwIDAgMTQzLTE0NyA0MDAt"
        "MjQ1bDE3IDY2cy0xNTAgNjQtMjMzIDE0NWMwIDAtODUgODUtNjYgMTU4IDAgMCAyNSA5MyAyMDEgMTIxIDAgMCAxNzUgMjcg"
        "NDAyLTI5IDAgMCAyMjUtNTYgMzY5LTE2MyAwIDAgMTQyLTEwOCAxMTgtMjAyIDAgMC0yMC04MS0xNjQtMTE2bC0yMi04NnMx"
        "ODcgNyAzMTEgNjljMCAwIDEyNyA2MiAxNTMgMTY3IDAgMCA0MSAxNjAtMTY1IDMzMm0xMTg0LTM2MXYybDggMyAxMC0zIDUt"
        "MyAxMCAxczEyIDMgMjIgMGgzbC01MC02eiIvPjxwYXRoIGQ9Im0yMzA3LjIyOSAzNWMtMyAzLTcgNC03IDRsMTMgMzBoLTls"
        "OSAyOWM2IDMzIDYgOTggNiA5OGwtNCAxNy01IDE4IDMgMzNjLTEgMTMtMTYgMjgtMTYgMjh2MTZjLTU4IDIxLTY2IDMyLTY2"
        "IDMybC0zMSA5Yy0xNCA5LTQzIDIwLTQzIDIwLTE5IDE5LTM5IDIyLTM5IDIybC0zIDJoLTN2MWgtOGMxMS0yMiAwLTQ1IDAt"
        "NDVsLTctMTItOC0zMGMtNy0yNC0xMi0yNi0xMi0yNmwtOSAxNC03IDE4aC02bC0xMyAzMy0xMiAzMC0xNiA0NGMxIDUtMTgg"
        "NDQtMTggNDRsLTggOGMwIDI4LTEyIDM2LTEyIDM2bC04IDIwYy02IDE1LTcgMTMtNyAxMyAxIDgtNSA1MC01IDUwLTMgNDIg"
        "MTEgNTAgMTEgNTAgNiA5IDMgMTIgMyAxMmwxNSAzMCA1LTEgNiAxMGMxMCAyMyAzMSAxNyAzMSAxN2wzOC0xMSA4IDM0YzQg"
        "MjIgMTIgMjggMTIgMjhsMjkgNiAzMCAzIDI5LTEzIDY1LTE1YzQyLTkgNjMtMjAgNjMtMjAgMTcgMzIgMTQgNTggMTQgNThs"
        "LTMgNTIgNiAyMiA0IDIxIDIgOTcgMTAgMzAtNCAxMnYzNmwxMCAzMCAzIDM0aDZsLTMtMzEgMTEgMiAyIDE1IDMtMS0yLTE5"
        "Yy0xMS00LTExLTI0LTExLTI0IDAtMTggOC0zMCA4LTMwIDYgMiAxNSAzNSAxNSAzNSA4IDI1IDkgNDEgOSA0MWgyMXY5bC02"
        "LTVjLTEwIDYtMTIgMzgtMTIgMzgtMSAzMiA1IDMzIDUgMzMgMyAwIDE5LTEyIDE5LTEybC00IDZ2M2g2bDMgMTdjNyAwIDct"
        "NDEgNy00MWg0bDcgNiAzLTN2LTM5bDggNyAxMC05IDYtMTNjMi05LTMtMzUtMy0zNSA4LTQwIDktNjEgOS02MXYtMjJsMjkt"
        "NjVjOC0yNSA5LTY1IDktNjVsMy02NyAxMi0xN2MxMS0xMCAxMi0xNiAxMi0xNmwyMy02NWMxOC00NyAzMC01MiAzMC01Mmw1"
        "OC0xM2MzOC0xMiAzNS0zMiAzNS0zMiAxOSAwIDI3LTgzIDI3LTgzbDE2LTgyIDE0LTI3IDYtNjMgMTEtNjJjMy0yOS0xNC00"
        "My0xNC00My0xMS0xMC00Mi0xOC00Mi0xOGwtMyAyYzcgNCAyMiA5IDIyIDkgMTQgNyAxNyAxOCAxNyAxOCA0IDE2LTYgNDIt"
        "NiA0Mi05IDIzLTI0IDM2LTI0IDM2bDEgMTFjLTQgMTQtMjcgNDEtMjcgNDFsLTMyIDQ0LTI4IDE4Yy0zOCAxLTUwIDEzLTUw"
        "IDEzbC01LTRjLTYtOS02LTU1LTYtNTVsLTQtMzZjNi05IDYtMTUgNi0xNXYtMjBjMTAtMTIgNjktMzQgNjktMzQgNTMtMjIg"
        "NTktNDMgNTktNDNsMyAzYy0xIDkgOCAxMSA4IDExIDAtMTUgMTAtMTUgMTAtMTVsMjEgNHYtM2wtMzQtMTVjMCA4LTYgOC02"
        "IDhsLTEzLTItMSA2IDUgMy03IDExaC0zYzAtNS0xOS01LTE5LTVsNi0yMmMtMTctOC0xOCA3LTE4IDdoLTJsLTMtNmgtM2wt"
        "MSA1aC0xMmwtOCA5LTktMyA2LTYtNi0xMmMxMiAwIDE4LTE0IDE4LTE0bC03NCA1YzAgMTAgMjEgNyAyMSA3IDIzLTMgMjYg"
        "NSAyNiA1bC0yMy0yLTIxIDMtMyA5LTYtNC02LTUtMTUtNmMtOSA2LTE0IDUtMTQgNWwtMTAtNi0xMC0xMGMtMTItOS02NS05"
        "OS02NS05OS0zOS02NS0xMDctNjgtMTA3LTY4em0tMTAgMzY3IDEyIDQ4IDcgMzJjNiAyMCAzIDMzIDMgMzNsLTE5IDI4LTIz"
        "IDMwYy0yNyAxNy00NyAyMy00NyAyM2wtNTEgN2MtMjUgMy01MyAyOS01MyAyOS0yOCAyNC0zOCAyMy0zOCAyMy01IDMtMTEg"
        "NC0xMSA0LTYtMTUgNi0yNCA2LTI0LTQtNiAzLTIzIDMtMjNsMTUtMTggMTEtMjEgNi0yNmMxMS03IDktMTUgOS0xNWw1Mi02"
        "MCA2My0yOGM0NS0xOSA1NS00MiA1NS00MnptMTAyMy0yMDEgMzktMTUgNDAtMTEgMzYtNCAxNS02IDQxLTIgNDEgMiAxNiAx"
        "IDE3IDYgMTIgMTggMTQgMjZzLTggMzkgMCA0N2MwIDAtNiAxMi05IDg5bC04IDgzLTYgNTkgNSA4M3MwIDE2LTggNDNjMCAw"
        "IDkgNDIgMCA1MSAwIDAgMjAgMTI2IDE3IDEzM2wtMTEgMjctOSAyNi0xIDE1IDQgNS0zIDE4IDIgMTdzLTIgMTMtOCAxM2wt"
        "MTUtMTAtMTItMTR2LTFzLTI2LTIyLTM4LTE2YzAgMCAwIDM3IDI0IDc0bDUgM3MzIDE3IDMxIDYxbDMgNiAyMyA2OHMxNyAy"
        "NCA4MyA1NGw2LTF2LTVzNiAwIDIwLTE2YzAgMCAxOC0yMyAyMC00OXYtNTFsNi0zNnYtMzdsLTktMzNzLTUtMjYgNi0zMGMw"
        "IDAgMC01My01LTU2IDAgMCA5LTQxIDMtODhsMi0zN3YtMzhsLTYtODMtMi04NS0zLTc2LTktNzJzMy0yMSA4LTI5YzAgMC0z"
        "LTEyIDEtNTAgMCAwLTEzLTEtNi00OGw5LTU4cy0zLTE1LTI5LTQ4bC0zNy00MXMtMjMtMTItMzUtOWwtODAgMTJzLTU2IDYt"
        "NzEgMjNsLTIwLTItMjEgNS0zIDMtMzggNC0zMCA2aC0xMWwtMzkgMTQtMzUgMTctMzUgMTNzLTMxIDI2LTQ3IDIzYzAgMC02"
        "OCAxNy05NSAzMyAwIDAgMCAyIDE4IDYgMCAwIDE4IDUgMjAgMTVsMjAgNnM0OCA4IDc1LTEwYzAgMCA2IDMgNDAtMTIgMCAw"
        "IDctOSAyNC05bDIxLTEyeiIvPjxwYXRoIGQ9Im0yNDQzLjIyOSAxMTI1LTEgNDFzNyAwIDctMTljMCAwIDItMTgtNi0yMm0t"
        "ODggMjIgNSAxN2gybDQtOXYtMThoLTNsLTEgMSAzLTEwLTE0LThzLTMgOSA0IDI3bTIwIDI5IDItM3MzLTMwLTMtMzZjMCAw"
        "LTggNy0yIDM5em0tMjEgNzB2MTEyaDk0di0xMTJoODF2MjY5aC04MXYtMTE1aC05NHYxMTVoLTgydi0yNjl6bS0yNzUgNjNz"
        "LTI0IDI0LTI0IDcxdjNzMCA0OSAyMiA3M2MwIDAgMjYgMjMgNjQgMjNsNDctNSAzMC03djQwbC0zMCA5LTUyIDNzLTc0IDAt"
        "MTIxLTMzYzAgMC00NS0zMy00NS05OHYtMTJzMC02MSA0Ny05N2MwIDAgNDctMzggMTE4LTM4bDUxIDMgMzIgOHY0MmwtMjkt"
        "Ny00MS0zcy00NCAwLTY5IDI1bTE0MTAtNzY4czIgMTctMTggMzlsLTYgOC0xIDMtNiAxMi0zIDE0LTkgNi0zIDYgMyAxczEw"
        "IDMgMjctNmwxNi00IDE5LTIgMTMtMSA4LTJzMTggNiAzMi0xNWwzLTI3LTMtMTUtNS0xMS02LTMtOS00LTIxLTItMy0zLTIw"
        "LTktMTUtNnoiLz48cGF0aCBkPSJtMzQyMC4yMjkgMjQyLTI2IDctMjkgNi01NSAxMi0yOCAxNi0yNCA2cy00IDMtMTAgNGwt"
        "MTEgMi0xMSAzLTQwIDE4LTIwIDEyLTE0IDMtNCAzLTIgMi03IDktMTQgNy0xNyAxMnMtMzEgMC0yNSAyM2g2czAgNCAzOCAy"
        "MGwxIDE4czMgMTMgMTIgMTloNDBsMTMgMmgyMXM2IDAgNiA0bDMgMjAgMiAxNS0yIDIzLTcgMTUtMTcgMy0xMyA4LTM4IDE1"
        "LTE1IDEyLTIzIDE1LTEyIDEyIDEgNXY0bC0xMiAxMSAyIDEyIDQgMyAxNCAxMyAyMCAzIDkgMTYgMTIgMTIgMTUgMyAxMi0y"
        "LTIgOXMtNCA5IDAgOWwtNiAyMC03IDE0LTMgNy0xOCAxNC05IDEyLTkgMTZ2N2wtNyAxNS02IDl2MTJsOCAyMiA5IDE0czYg"
        "OCA4IDZjMCAwIDAgMiAxMCA2IDAgMCAyMSAzIDMzIDBsNDEtOSAyMy0xMiA0MS0xNCA5LTdzNiAwIDMwLTE4YzAgMCA1IDMg"
        "MTctOSAwIDAgMCAxIDE2LThsMTQtNHM4LTMgMTUtOGwyMC02IDI3LTE4IDIwLTE3czEwLTYgMTMtMThsNS05IDMtNWgtMTJz"
        "LTggMC0zLTEybDctMTMtMjQtMnMtMTUgMC0xNS02bC00MiAzIDQtMTYgMi0xMyA2LTE2cy01IDAtNS05bDYtNSAxMS0xIDI0"
        "LTM0IDI2LTI3IDEtNyA2LTEydi0xM2wtMy0xNS0xNi0xNi0yOS0yMC0xMi02LTUtNS0xMC03IDMtNXMwLTEzIDctMjhsMzAt"
        "MzJzOCAwIDIyLTI5bDEwLTEzIDMtMTMtMS0xMyAzLTktMi0xNC0xNS0yNi03LTEwczAtMTItMjAtMTJtLTI0OCA2ODMtMjMg"
        "NmgtMzVsLTE2IDMtMTgtMSAxOSA0MnMxOSAzNSAyNSAzNmwxOCA1IDI4LThzMjAtNCAyMy0xMGg2czI2LTYgMzItMTVsMzIt"
        "OCAzMC0xNCAxNC00IDIyLTExIDI0LTE1IDYyLTQ0czI1LTE2IDgyLTQzbDE0LTEzdi0zaC05cy04IDYtNDAgMTRsLTMwIDEy"
        "LTkgMi0yNyAxMC0zMSA1LTQyIDE4LTIxIDQtMjEgMTAtMTIgMS0yOSA2cy0yNCAxMi0zMCAxNGwtMTQtM3ptLTE0OC02NDIt"
        "OSAyN3MtNSAxNS0zIDMybDMgMTJ2NDJsMyAyNi01IDE5LTEgMzItNiAxNC05IDM4IDMgN3YzMmwtNSAxOHYxNGwtMyAyOC01"
        "IDIwLTQgNjNoLTJsLTMgMTktNyAxNnMtMyAyMyAzIDM3bDEgMTkgMiAyNnMxIDE0LTUgMjFsLTMgMjRzLTMgNTUgMjkgODJj"
        "MCAwIDExIDEwIDIwIDdsNy05czEyLTE2IDEyLTQ1bC00LTQ4LTMtMTQgNi00NXMwLTIwIDMtMjhjMCAwLTE1LTEwLTUtNThs"
        "Mi0yOCAxLTE4czMtMTUgNS0xNWwzLTE1IDMtMTEgMTUtNzEgMTQtNDF2LTdsLTYtMTF2LTE2bDQtMTEgNS0yNGgtMmwyLTE4"
        "LTItMThzLTcgMC03LTQ5bC05LTI5LTgtOS05LTE4LTktMjgtOC03em0tMzYzLTUwIDEtNi00LTh2MTJ6bTE3LTktMTQtNXY1"
        "em0zNzMgMTAyMnYyNjloLTM1bC0xODEtMTY5djE2OWgtNTl2LTI2OWg0NGwxNzQgMTYwdi0xNjB6bS0zNTUgMHYyNjloLTgy"
        "di0yNjl6bTUwOSAwLTEyMiAyNjloNjZsMjctNjRoMTIxbDI2IDY0aDg1bC0xMjctMjY5em0zMCA2NiA0NiAxMDBoLTg4em0z"
        "MDAtNjZoMjQydjM5aC03OXYyMzBoLTgydi0yMzBoLTgxem0xNzY3LTEwNjMgMTEtMTQgMTEgMiA3LTIgMzMtM3MyIDYtMzAg"
        "NmwtMTggOCAxMSA2IDM0IDRzMTEgMiAyNiAxNGwyMCAyMS0xNSAxNy0xMyA2LTEzIDEtNTIgMTEtNDAgMy0zMiA5LTY3IDgt"
        "MjggOS0xNyAxMGgtM2wtMy02LTggOHMtMyA2LTMgMTVjMCAwIDAgMTMgOCAxOGwxOCA1czEyIDYgMTggNmwzOC0xMSA0MS04"
        "IDM4LTEwIDYyLTkgMTk2LTUgNTAtNyAxNSAzIDE0IDFzMTgtOSAyNC02bDItMTB2LTIwbDEyLThzMjQtMTYgMTUtMjhsLTMy"
        "LTktMzYgMWgtNTJzLTE5IDAtMTgtMTBsMi0xNHMtNi0xOC0zLTI0bC0yLTMxLTIwLTE1LTEyLTEtMTMtMTEtNTYtMjQtMjEt"
        "Ni0xMiAzLTE5IDMyLTEgMy0xMS0zLTEzIDkgMSAxLTcgNS0yMyAxN3MtMTQgMTMtMyAxMGgzbC02IDUtMjkgMTAtMyA5IDgg"
        "M3ptLTEwNTgtMTItMyAzM3MtMTcgMjctMjEgNDFjMCAwLTE0IDEwNy0yMyAxMThsLTE3IDE1LTE5IDktMjEgMTQtNTIgMzct"
        "MSAyIDIxIDMgMTIgMTMgMjQtNyAyNi0zIDEgMjAgNSA3LTE3IDI3czAgMjMtODEgNzdjMCAwLTMtOSAwLTQwbDYtNDEtMi0x"
        "Ny0xMi0yMXMtMTQtMTgtMTUtMjZjMCAwLTE3LTMtMTgtMThsLTktMThzLTMgMC04IDE4bC05IDIxLTMgMTEtMyAxczAgOS0x"
        "MiAyNWwtMTIgMjFzLTMgMTMgMCA3MmwtNSA1OS05IDU4LTEyIDM5cy05IDIwIDAgNDJjMCAwIDUgOSAyNCAyMCAwIDAgMTkg"
        "OSAyOSAxMWwxMiAxM3M2IDE1IDExIDE3bDMwIDIxIDI5IDUgMjQgOSAxNyA2OXMxNSA1OSAzNCA2NWgyczEgNiAxMiAxNGwx"
        "NSA5czI3IDE4IDQ4IDI0bDUzIDggNDYgMSA1MyA1czQ1LTUgNTAtMTRsNDYtNnM1MC0xMiA0Ny0xN2w2LTEgOTAtMjMgMjIt"
        "OWgtNGw0LTloM2wtMS02aDNsMyAzIDEtMy0xLTMgNC02LTQgMSA3LTEzIDExLTExaDF2Nmw4LTEwaDJ2MWwtNCAzIDIgM3Mt"
        "MiAzIDIgMmwxLTYgNS0zIDEgMSA1LTYgMy0xdi05bC02LTMtMyA0di03bC0zLTJ2M2wtMy0xdi01bC00LTQgNy01LTItMy04"
        "IDggMy0xMGg1bDItMy0xMy0xLTQgMy0yLTIgMi03LTktMiA2LTMtMy0zdi0zbDQgMnYtMmwtNi02LTEgMi01LTYtMS0yLTYg"
        "Mi0yLTN2NGg1djloLTJsLTYtMTItMy0xLTMgMSA2LTRoMmwtMTEtMnMtNiAwLTcgNWwtMTEgNi0xNyAxMi0xOCA0LTE4IDgt"
        "NTkgMTEtNTAgMTUtMTggMy05NyAxMC0yNS05cy01IDAtOC00bC0zLTExcy0yMC00MS0xNy01MWwyOC0zNyAxNS0xM3MxMC04"
        "IDI3LTZsMTctMyAyMS0zIDEzLTggMTctMyAxNy00IDE2LTQgNjgtOSA5LTcgOC0xMiAxNC0yMHMxNS0xMiAxNi0yNHYtMTVs"
        "NS0xOC0xNS0zNS0xNi0zMyAyOS03NCA1LTE5czQtMTUgOS0xNWw0LTIxIDUtMjNzNi0xMyA0LTIxbC0zLTE5IDMtMTMtNC0x"
        "NXMtNi05LTYtMTVsLTE1LTIyLTEyLTM0cy02LTE1LTMxLTI1bC00IDMtMjMtOXMtMTUtMTAtMjktNmwtMzEtNS01NSAyNi02"
        "MCAzM2gtMThsMTItNzdzMy00MS00MC02MWwtMjQtMTJ6bTE4NiAxODMgNDUgMTAtMSA2IDkgMTJ2OXMwIDgtMTIgMjBoLTE3"
        "cy00NyAzMy03NSAzOWwtMjMgM2gtMTFzLTEyIDMtMjUgMGMwIDAtMTktMy0yMi0xM2wzLTIxczUtMTUgOS0xN2MwIDAgMC04"
        "IDE0LTE0bDE0LTZzMTItNiAzNC0xMmwxNy05IDIzLTZ6bTkgMTcyIDMgM3M1IDUgMiAxMWwtMTAgNDgtNyAxMnMtOCAxMS00"
        "OCAyOWMwIDAtNDEgMjctNjQgMTBsLTgtMjEgNS0xNnMtMi0xNCAyLTIybDEzLTE1IDMzLTE4IDQzLTE1em0tMzI1IDEwNCAy"
        "MCA4czkgOSAzIDM2bC0xMiAzNy0yIDctOSAxNC0yMSA0cy02IDAtMjYgMTFjMCAwLTkgNi0yMCAxMGwtNyA4LTItMiA4LTI1"
        "LTMtMTUgNC0xNCAyLTE0IDEyLTMzIDUtMTVoMXMxMSAwIDI2LTlsMjEtNnptODY4LTM0N3Y5cy0xMiAzNi0xMiA1M2wtMjAg"
        "MzEtMyAxMS02IDEyLTE3IDM2LTI3IDU5LTE1IDE4LTIzIDM1LTcgMjMtOCAyNCAyIDIzIDEgMzVzNSAzIDggNGwxMCAxNSAy"
        "IDMyLTIgMzMgNS03IDQtMTJ2LTJoMmwxIDItMyA2IDIgM2gzbDUtOSA5LTI4IDE2LTE4IDktNiA2Mi02MHMxOC02IDI5IDE5"
        "bDMgMjMgNiA0NXY1OGwtNyAzMy03IDU5LTkgMjctMTIgNzAtMSA3NXMwIDMyIDMwIDM1bDE0LTE2czIyIDEgMTMtMTF2LTEy"
        "bDEyLTloMTFsMTUtMjQgNi00NiA5LTEwMCAzLTM0IDYtMzQgMTEtMTMzcy01LTMwLTMtNDJsOS0yMXM0LTkgNC0zM2wtMy0x"
        "MS05LTgtOS0xMHMtNy0zLTE2LThsLTI5LTEzLTE4IDQgNC0xOCA2LTE1IDItMzAgNC0xNXMyLTIwLTEwLTQ2bC0yMS00Mi0y"
        "LTEyLTEwLTI2LTIzLTIwem0tODA1IDk2M3YyMzBoMTM1djM5aC0yMTZ2LTI2OXptLTI4MSAzOXY3NGgxMDh2NDFoLTEwOHY3"
        "NmgxNDh2MzloLTIyOXYtMjY5aDIyMHYzOXptNDcwLTM5aDIyMXYzOWgtMTM5djc0aDEwN3Y0MWgtMTA3djc2aDE1MHYzOWgt"
        "MjMyem0zNzUgNjNzLTI1IDI2LTI1IDcxdjNzMCA0OSAyMiA3M2MwIDAgMjggMjMgNjQgMjNsNDctNSAzMC03djQwbC0zMCA5"
        "LTUyIDNzLTc1IDAtMTE5LTMzYzAgMC00Ny0zMy00Ny05OHYtMTJzMC02MSA0Ny05N2MwIDAgNDctMzggMTE5LTM4bDUwIDMg"
        "MzIgOHY0MmwtMjctNy00MS0zcy00NCAwLTcwIDI1bTMyNS02OHMtNzQgMC0xMTEgMzhjMCAwLTQwIDM4LTQwIDk1djE1czAg"
        "NjIgNDMgOTdjMCAwIDM5IDMzIDEwNyAzMyAwIDAgNjggMCAxMDctMzMgMCAwIDQzLTM1IDQzLTk3di0xNXMwLTU3LTQwLTk1"
        "YzAgMC0zNi0zOC0xMDktMzh6bS0xIDQwczQ0IDAgNTQgMjJjMCAwIDEyIDI3IDEyIDc0djhzMCA0OC0xNSA3NGMwIDAtMTUg"
        "MjMtNTEgMjMgMCAwLTQyIDAtNTQtMjIgMCAwLTEzLTE4LTEzLTc1di04czAtNTQgMTQtNzVjMCAwIDExLTIxIDUzLTIxem00"
        "MzUtOTI0aC0zMHMtMjEgMC0zMC02aC0zOGwtMzIgOS0zMCAxMnMtNiAxLTkgOWMwIDAtNCAxMCAyIDIxIDAgMCA3IDkgMTkg"
        "MTJsMzggMjAgOSA5IDUzIDI0IDI2IDZoMzZsMTIgNXM2IDMgMTEgMGMwIDAgNy01IDE5LTI5bDgtOXYtMTJsMS0xNC0xMy0x"
        "Mi04LTIwcy0xMy00LTE5LTdsLTEyLTEyem0tMTQ2IDE1MS02MSAxMC0xIDdzLTMgNiAwIDEzbDEwIDIwIDE1IDE5IDI4IDIz"
        "czcgOCAyMSAxMWwzMCAxIDI2IDVzMTIgMSAzMyAxM2wyMS0zaDE1bDE1LTdzMTYtMyAxNy01YzAgMCA4LTMgMTUtMTZsOS0y"
        "M3YtOWwyLThzMS02IDktOWwxMC02di0yMXMwLTMtMTUtNmwtMTktMi0yMSAzLTU4LTEzLTMyLTJ6bS0xNDEgMjUxIDkgNDFz"
        "LTQgMjQtMSA0NWwxIDQ4LTEgMzUgMTYgNjcgMyA3djI1czMgMTMgMTQgMThsMTggNCAyNCAxMSA4IDEwczQgNiAxMCA1YzAg"
        "MCA1LTIgNS0xNWwxMi0yMSAyLTIzIDYtMjQgNC0xNyA5LTgyLTQtMTItOC0xMiAyLTE2di0xNWwzLTIgNDUgMiAxNy0xOXMy"
        "NS0yNCA0MS0zMGw3IDExczYgMTYgMiA0MWwtMzQgMzktMjEgMjFzLTEzIDExLTE2IDI0bC03IDUtMSAxMC0yIDI4czAgMjQg"
        "MyAzMGwxMyA5IDE1IDYgMTIgMTAgNDggNCA1MC0xMCAyOSA2IDM4LTEgMTYtOSAxMi01IDExLTEydi0xNmwzLTM3LTE0LTct"
        "My0yLTE2LTEzLTItMTIgMjMtNjEgMS0zM3MtNC04IDItMjR2LTMxbC0xNy0xOS0xOC0yNy0yMS0xNy05LTgtMjQtNi0yNSAy"
        "LTEzLTYtNDcgMzItOTQgNDYtMTIgNS0xMiAzcy0xMiAwLTE3LTVsLTEwLTEyLTktMTAtNi0xNS0xOC04LTE5LThzLTktNC0x"
        "My0xM2wtNS02LTcgMy02IDM4em0xMDEgNzU2aC01NXYtMjY5aDYwbDEzNiAxOTYgMTM5LTE5Nmg1M3YyNjloLTc0di0xNTRs"
        "LTExMCAxNTRoLTQ0bC0xMDUtMTU0eiIvPjwvZz48L3N2Zz4="
    )),
    "mobile": ("image/svg+xml", (
        "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHhtbDpzcGFjZT0icHJlc2VydmUiIHk9IjAiIHg9IjAi"
        "IGlkPSJMYXllcl8xIiB2ZXJzaW9uPSIxLjEiIHZpZXdCb3g9IjE0OCAtOCAyMzIgOTIiPjxzdHlsZSBpZD0ic3R5bGUxODU2"
        "IiB0eXBlPSJ0ZXh0L2NzcyI+LnN0MXtmaWxsOiNlNTAwNzZ9LnN0MntmaWxsOiM5NWMxMWZ9LnN0M3tmaWxsOiMwMDg1Y2N9"
        "PC9zdHlsZT48ZyB0cmFuc2Zvcm09InRyYW5zbGF0ZSgtMS4xIC0xLjIpIiBpZD0iZzE4NjIiPjxnIGlkPSJnMTg2MCI+PHBh"
        "dGggaWQ9InJlY3QxODU4IiBmaWxsPSIjNzA2ZjZmIiBkPSJNMTM5LjcgMS4yaDIuOXY3NS43aC0yLjl6Ii8+PC9nPjwvZz48"
        "ZyB0cmFuc2Zvcm09InRyYW5zbGF0ZSgtMS4xIC0xLjIpIiBpZD0iZzE4OTQiPjxnIGlkPSJnMTg3NCI+PHBhdGggaWQ9InBh"
        "dGgxODY0IiBkPSJNNjYuNCAyNS40YzIuMi0yLjYgMy42LTUuOSAzLjYtOS42IDAtOC4xLTYuNi0xNC42LTE0LjYtMTQuNi04"
        "LjEgMC0xNC42IDYuNS0xNC42IDE0LjYgMCAzLjcgMS40IDcgMy42IDkuNmwxMS4xIDE0Ljd6IiBjbGFzcz0ic3QxIi8+PGNp"
        "cmNsZSBpZD0iY2lyY2xlMTg2NiIgcj0iNi43IiBjeT0iNjAiIGN4PSI1NS40IiBjbGFzcz0ic3QxIi8+PHBhdGggaWQ9InBh"
        "dGgxODY4IiBkPSJNMjIuMiA0My40Yy0zLjUgMC02LjggMS4zLTkuMyAzLjR2LTJINC42djMwLjRoOC4zdi0xN2MwLTQuMyAz"
        "LjUtNy43IDcuNy03LjdzNy43IDMuNSA3LjcgNy43djE2LjloOC4zVjU3LjljLjEtOC02LjQtMTQuNS0xNC40LTE0LjV6IiBj"
        "bGFzcz0ic3QyIi8+PHBhdGggaWQ9InBhdGgxODcwIiBkPSJNNjUuNyAzOHY4LjdjLTIuOS0yLjItNi40LTMuNS0xMC4zLTMu"
        "NS00LjkgMC05LjMgMi4xLTEyLjMgNS40LTMgMi45LTQuOCA3LTQuOCAxMS41czEuOCA4LjYgNC44IDExLjVjMy4xIDMuMyA3"
        "LjUgNS40IDEyLjMgNS40IDMuOSAwIDcuNS0xLjMgMTAuMy0zLjV2MS42aDguMlYzOHpNNTUuNCA2OS4zYy01LjEgMC05LjMt"
        "NC4yLTkuMy05LjMgMC01LjEgNC4yLTkuMyA5LjMtOS4zIDUuMSAwIDkuMyA0LjIgOS4zIDkuMyAwIDUuMi00LjIgOS4zLTku"
        "MyA5LjN6IiBjbGFzcz0ic3QyIi8+PHBhdGggaWQ9InBhdGgxODcyIiBkPSJNMjguNSA1Ljd2MS44QzI1LjYgNS4yIDIyIDMu"
        "OCAxOCAzLjhjLTkuMyAwLTE2LjkgNy42LTE2LjkgMTYuOUMxLjEgMzAgOC42IDM3LjUgMTggMzcuNWM0IDAgNy43LTEuNCAx"
        "MC42LTMuN3YzLjdoOC4yVjUuN3pNMTggMzBjLTUuMSAwLTkuMy00LjItOS4zLTkuMyAwLTUuMSA0LjItOS4zIDkuMy05LjMg"
        "NS4xIDAgOS4zIDQuMiA5LjMgOS4zIDAgNS4xLTQuMiA5LjMtOS4zIDkuM3oiIGNsYXNzPSJzdDIiLz48L2c+PGcgaWQ9Imcx"
        "ODkyIj48cGF0aCBpZD0icGF0aDE4NzYiIGQ9Ik05Ni42IDcxLjZDOTYuNiA3NSA5OSA3NSA5OSA3NWgyLjRWNTcuM2gtNC45"
        "Yy4xIDAgLjEgMTIuMS4xIDE0LjN6IiBjbGFzcz0ic3QyIi8+PHBhdGggaWQ9InBhdGgxODc4IiBkPSJNODIuNyA1Ny4zVjY5"
        "YzAgMS41LTIuOCAzLjEtMi44IDMuMWwyLjMgMy4xYzMuMS0xIDUuMy0yLjkgNS4zLTcuM1Y1Ny4zeiIgY2xhc3M9InN0MiIv"
        "PjxnIGlkPSJnMTg4MiI+PHBhdGggaWQ9InJlY3QxODgwIiBjbGFzcz0ic3QyIiBkPSJNODIuMyA0Ny41aDE5Ljh2NC45SDgy"
        "LjN6Ii8+PC9nPjxnIGlkPSJnMTg4NiI+PHBhdGggaWQ9InBvbHlnb24xODg0IiBjbGFzcz0ic3QyIiBkPSJNODkuNyAzOGw0"
        "LjkgMXYzNmgtNC45eiIvPjwvZz48cGF0aCBpZD0icGF0aDE4ODgiIGQ9Ik0xMTYuOCA0My4yaC03LjRjLTIuNiAwLTQuNyAy"
        "LjEtNC43IDQuN3YxOS42YzAgMi42IDIuMSA0LjcgNC43IDQuN2g3LjRjMi42IDAgNC43LTIuMSA0LjctNC43VjQ3LjljMC0y"
        "LjYtMi4xLTQuNy00LjctNC43em0wIDIxLjNjMCAxLjUtMS4yIDIuOC0yLjggMi44aC0xLjhjLTEuNSAwLTIuOC0xLjItMi44"
        "LTIuOFY1MC45YzAtMS41IDEuMi0yLjggMi44LTIuOGgxLjhjMS41IDAgMi44IDEuMiAyLjggMi44eiIgY2xhc3M9InN0MiIv"
        "PjxwYXRoIGlkPSJwYXRoMTg5MCIgZD0iTTk2LjMgNDIuOWM0LjcgMCA1LjktMi4yIDYuOS02LjRsLTMuNy0xLjNTOTguNCAz"
        "OCA5NC44IDM4SDgyLjJ2MnMtLjEgMi45IDMgMi45eiIgY2xhc3M9InN0MiIvPjwvZz48L2c+PGcgdHJhbnNmb3JtPSJ0cmFu"
        "c2xhdGUoLTEuMSAtMS4yKSIgaWQ9ImcxOTU4Ij48ZyBpZD0iZzE5NTYiPjxnIGlkPSJnMTkwNiI+PHBhdGggaWQ9InBhdGgx"
        "ODk2IiBkPSJNMjE3LjkgNDkuMmMtNC42LTYuMS0xMS41LTEyLjMtMTMuNC0xMy45LTEuMy0xLjEtMi43LTEuNi00LTEuNi0x"
        "LjMgMC0yLjYuNi0zLjcgMS41LS4yLjItLjUuNS0uOS44LTIuNyAyLjMtMTEuMiAxMC4xLTExLjQgMTAuMy0uNi42LTEuNSAx"
        "LTIuNCAxLS44IDAtMS43LS40LTIuNi0xLjItLjYtLjYtMy41LTIuOS02LjktNi43LTIuMS0yLjMtMy44LTQuNC0zLjgtNC40"
        "cy0uNC44LS42IDEuM2MtLjIuNSAwIC43LjEuOSAxLjEgMS42IDYuMyA3LjggMTMuNCAxMy45IDEuMyAxLjEgMi43IDEuNiA0"
        "IDEuNiAxLjMgMCAyLjYtLjYgMy43LTEuNS4yLS4yLjYtLjUuOS0uOCAyLjctMi4zIDcuOS03IDEwLjMtOS4zLjUtLjUuOS0u"
        "OCAxLjEtMSAuNi0uNiAxLjUtMSAyLjQtMSAuOCAwIDEuNy40IDIuNiAxLjIgMS41IDEuMyA0IDMuNiA2LjkgNi42IDIuMSAy"
        "LjMgMy44IDQuNCAzLjggNC40cy40LS44LjYtMS40Yy4xLS4zIDAtLjYtLjEtLjciIGNsYXNzPSJzdDIiLz48cGF0aCBpZD0i"
        "cGF0aDE4OTgiIGQ9Ik0xOTAuNSAyNi44Yy0yLjQgMS43LTEyLjIgMTAuOC0xNC4xIDEzIDAgMCAxLjQgMS41IDMuNCAzLjIu"
        "NS41IDEuMi40IDEuNy0uMkMxODUuMyAzOSAxOTMgMzIuMiAxOTQgMzEuNGMyLjktMi41IDYuMy0yLjcgOS40LS40IDcuNSA1"
        "LjYgMTQuMiAxNC41IDE1LjMgMTYuMiAwIDAgLjItLjguMy0xLjUgMCAwIC4xLS43LS4yLTEuMy03LjEtMTAuMi0xNC42LTE2"
        "LjUtMTcuNS0xOC4xLTMuMi0xLjctNy0yLjMtMTAuOC41IiBjbGFzcz0ic3QzIi8+PHBhdGggaWQ9InBhdGgxOTAwIiBkPSJN"
        "MTgyLjUgMjEuNGMtNC44IDMuOS0xMS4xIDkuNy0xMi43IDExLjQgMCAwIDEuMiAxLjUgMyAzLjMuNC4zLjcuMiAxLjEtLjEg"
        "NC44LTQuNiAxMC05LjQgMTMtMTEuNyA1LjEtMy45IDExLTQuMyAxNi45LjMgMi4yIDEuNyA0LjEgMy40IDYuOSA2LjMgMy42"
        "IDMuOSA1LjkgNy4yIDguNSAxMC45IDAgMCAwLTEtLjMtMi4zIDAtLjItLjEtLjYtLjMtLjktLjUtMS0yLjgtNC45LTYuMS04"
        "LjctNi41LTcuNi0xMC42LTkuOS0xMy4zLTExLjMtMy40LTEuOC0xMC4yLTIuMy0xNi43IDIuOCIgY2xhc3M9InN0MyIvPjxw"
        "YXRoIGlkPSJwYXRoMTkwMiIgZD0iTTE5NS42IDU5LjdjMi40LTEuNyAxMi4yLTEwLjggMTQuMS0xMyAwIDAtMS40LTEuNS0z"
        "LjQtMy4yLS41LS41LTEuMi0uNC0xLjcuMkMyMDAuNyA0Ny40IDE5MyA1NC4yIDE5MiA1NWMtMi45IDIuNS02LjMgMi43LTku"
        "NC40LTcuNS01LjYtMTQuMi0xNC41LTE1LjMtMTYuMiAwIDAtLjIuOC0uMyAxLjUgMCAwLS4xLjcuMiAxLjMgNy4xIDEwLjIg"
        "MTQuNiAxNi41IDE3LjUgMTguMSAzLjMgMS44IDcuMSAyLjMgMTAuOS0uNCIgY2xhc3M9InN0MyIvPjxwYXRoIGlkPSJwYXRo"
        "MTkwNCIgZD0iTTIwMy41IDY1YzQuOC0zLjkgMTEuMS05LjcgMTIuNy0xMS40IDAgMC0xLjItMS41LTMtMy4zLS40LS4zLS43"
        "LS4yLTEgLjEtNC44IDQuNi0xMCA5LjQtMTMgMTEuNy01LjEgMy45LTExIDQuMy0xNi45LS4zLTIuMi0xLjctNC4xLTMuNC02"
        "LjktNi4zLTMuNi0zLjktNS45LTcuMi04LjUtMTAuOSAwIDAgMCAuOS4zIDIuMy4xLjIuMS42LjMuOS41IDEgMi44IDQuOSA2"
        "LjEgOC44IDYuNSA3LjYgMTAuNiA5LjkgMTMuMyAxMS4zIDMuNCAxLjcgMTAuMiAyLjMgMTYuNi0yLjkiIGNsYXNzPSJzdDMi"
        "Lz48L2c+PGcgaWQ9ImcxOTI2Ij48cGF0aCBpZD0icGF0aDE5MDgiIGQ9Ik0yNDIuNiAyMC4yaC0yLjV2NC42aC05LjN2MTIu"
        "OGg5LjN2Ni45aDIuNXYtNi45aDkuNFYyNC44aC05LjR6bS0yLjUgMTUuMWgtNi45VjI3aDYuOXptOS41IDBoLTYuOVYyN2g2"
        "Ljl6IiBjbGFzcz0ic3QzIi8+PHBhdGggaWQ9InBhdGgxOTEwIiBkPSJNMjcyIDMyLjdsLTEuNyAxLjMuMi4yYy43LjcgMS42"
        "IDEuOCAyLjMgMi44bC4xLjIgMS44LTEuNC0uMS0uMmMtLjYtLjgtMS42LTEuOS0yLjQtMi44eiIgY2xhc3M9InN0MyIvPjxw"
        "YXRoIGlkPSJwb2x5Z29uMTkxMiIgY2xhc3M9InN0MyIgZD0iTTI2OS42IDMyLjVoNS4ydi0yLjFoLTUuMnYtMy4yaDUuN3Yt"
        "MmgtMTMuNXYyaDUuNnYzLjJoLTUuMnYyLjFoNS4ydjVoLTZ2Mi4xaDE0LjN2LTIuMWgtNi4xeiIvPjxwYXRoIGlkPSJwYXRo"
        "MTkxNCIgZD0iTTI1Ny44IDQzLjhoMjEuNVYyMS4xaC0yMS41em0xOS4yLTIuMWgtMTYuOVYyMy4ySDI3N3oiIGNsYXNzPSJz"
        "dDMiLz48cGF0aCBpZD0icGF0aDE5MTYiIGQ9Ik0yOTQgMzQuMmMtMS0uOS0zLjktMy4yLTMuOS0zLjJ2LTEuMmgzLjN2LTIu"
        "MmgtMy4zdi0zLjVjMi40LS40IDMuNC0uNyAzLjQtLjdsLS41LTIuMnMtMi4xLjUtNC4zLjhjLTIuOC40LTQuNC41LTQuNC41"
        "bC4yIDIuMnMxLjgtLjIgMy4zLS41djMuM0gyODR2Mi4yaDMuNWMtLjkgMi45LTIuNCA1LjctMy45IDcuOSAwIDAgMS42IDEu"
        "OCAxLjYgMS43IDEtMS40IDEuOS0zIDIuNi00Ljd2OS43aDIuMlYzMy44Yy44LjggMS42IDEuNSAyLjMgMi4xbC4yLjIgMS42"
        "LTEuOHoiIGNsYXNzPSJzdDMiLz48cGF0aCBpZD0icGF0aDE5MTgiIGQ9Ik0zMDEuOCAzMi41Yy40LS41LjYtMS4xLjYtMS4x"
        "bC0yLjItLjRjLjQtLjIuOC0uNSAxLjItLjcgMi43LTEuNyA0LjUtMy43IDUuNy02di0yLjFoLTcuOGMuMi0uNC41LS44Ljct"
        "MS4ybC4xLS4yLTIuMS0uOC0uMS4yYy0xLjIgMi40LTMgNC42LTUuMiA2LjQgMCAwIDEuMi45IDEuOCAxLjQgMS4zLTEuMiAy"
        "LjUtMi40IDMuMy0zLjVoNi42Yy0xLjIgMS41LTIuMyAyLjctMy42IDMuNi0uOS0uOC0xLjYtMS40LTIuNy0yLjNsLS4yLS4x"
        "LTEuNCAxLjUuMi4xYzEgLjggMS42IDEuMyAyLjIgMS45LTEuNy45LTMuNiAxLjctNS44IDIuMyAwIDAgMS40IDEuOSAxLjUg"
        "MS45IDEuMy0uNCAzLjktMS42IDUtMi4xLTEuNSAyLjktNC43IDUuMy03IDYuNWwxLjcgMS43YzMuNi0xLjcgNi4xLTQuOSA2"
        "LjEtNC45aDVjLS4zIDEuNy0xLjggMy44LTMuOSA1LjEtLjgtLjgtMS43LTEuNi0yLjYtMi41bC0xLjYgMS40Yy45LjggMS42"
        "IDEuNiAyLjMgMi4zLTMuMiAxLjQtNy40IDEuNi03LjQgMS42bC45IDEuOXMxMi40LS4zIDE0LjktOS45di0yLjFoLTYuMnoi"
        "IGNsYXNzPSJzdDMiLz48cGF0aCBpZD0icmVjdDE5MjAiIGNsYXNzPSJzdDMiIGQ9Ik0zMTIuMyAyMi41aDEwLjF2Mi4yaC0x"
        "MC4xeiIvPjxwYXRoIGlkPSJwYXRoMTkyMiIgZD0iTTMyMi44IDM5LjljLS43LTEuOC0xLjgtNC4zLTIuNy02LjFsLS4xLS4y"
        "LTIuMS45LjEuMmMuNSAxLjIgMSAyLjMgMS41IDMuNmwtNS4zIDEuM2MxLjItMS45IDIuNi02LjMgMy40LTguNmg1LjZ2LTIu"
        "MmgtMTIuMVYzMWg0Yy0uMiAxLjMtMS42IDUuNS0zLjUgOC45LS4yLjQtLjYuNy0uNi43bC43IDEuNnM2LjUtMS44IDguNC0y"
        "bC4yLjZ6IiBjbGFzcz0ic3QzIi8+PHBhdGggaWQ9InBhdGgxOTI0IiBkPSJNMzI4LjIgMjUuMmMwLTEuNi4xLTMuMS4xLTQu"
        "N3YtLjJoLTIuNHY0LjloLTMuMnYyLjNoMy4xdjNjMCA0LjYtLjggNy0yLjYgOS43LTEuMSAxLjctMyAyLjgtMyAyLjhsMS44"
        "IDEuOHM2LjItMy4yIDYuMi0xMy4zdi00aDQuMWMwIDQuMS0uMiA4LjItLjQgMTIuMSAwIDEuMi0uNiAxLjgtMS42IDEuOGgt"
        "Mi43Yy4xLjcuNCAyLjQuNCAyLjRoMi45YzIuMSAwIDMuMi0xLjMgMy40LTMuNy4yLTMuNy40LTguNi41LTE0Ljd2LS4yeiIg"
        "Y2xhc3M9InN0MyIvPjwvZz48ZyBpZD0iZzE5NTQiPjxwYXRoIGlkPSJwYXRoMTkyOCIgZD0iTTI1Mi43IDU0LjFjLS4zLS4z"
        "LS43LS40LTEtLjUtLjctLjItMS41LS4yLTIuMSAwbC0uOS4zYy0uMy4xLS41LjMtLjcuNWwtLjMuM3YtNS45aC0xLjl2MTQu"
        "NWgxLjl2LTYuN2MuMy0uNS43LS44IDEuMi0xLjEuNS0uMy45LS40IDEuNC0uNC42IDAgMSAuMiAxLjIuNS4zLjMuNC45LjQg"
        "MS42djYuMWgxLjl2LTYuNGMwLS43LS4xLTEuMy0uMy0xLjctLjItLjUtLjUtLjktLjgtMS4xIiBjbGFzcz0ic3QzIi8+PHBh"
        "dGggaWQ9InJlY3QxOTMwIiBjbGFzcz0ic3QzIiBkPSJNMjU1LjggNDkuOGgxLjl2Mi4xaC0xLjl6Ii8+PHBhdGggaWQ9InJl"
        "Y3QxOTMyIiBjbGFzcz0ic3QzIiBkPSJNMjU1LjggNTMuNmgxLjl2OS42aC0xLjl6Ii8+PHBhdGggaWQ9InBhdGgxOTM0IiBk"
        "PSJNMjY2LjggNTQuMmMtLjMtLjMtLjYtLjUtMS0uNi0uNy0uMi0xLjYtLjItMi4zLS4xbC0uOS4zYy0uMy4xLS41LjMtLjcu"
        "NS0uMS4xLS4zLjItLjQuNGwtLjItMS4xaC0xLjV2OS42aDEuOXYtNi43Yy4zLS41LjctLjggMS4yLTEuMS41LS4zLjktLjQg"
        "MS40LS40LjUgMCAuOS4yIDEuMi41LjMuMy40LjkuNCAxLjZ2Ni4xaDEuOXYtNi40YzAtLjYtLjEtMS4yLS4yLTEuNi0uMy0u"
        "NC0uNi0uNy0uOC0xIiBjbGFzcz0ic3QzIi8+PHBhdGggaWQ9InBhdGgxOTM2IiBkPSJNMjc2LjYgNTUuM2MtLjMtLjYtLjct"
        "MS0xLjQtMS40LS42LS4zLTEuNC0uNS0yLjQtLjVoLS44Yy0uMyAwLS41LjEtLjguMS0uMi4xLS41LjEtLjcuMi0uMi4xLS40"
        "LjEtLjYuMmgtLjF2MS42bC4yLS4xYy40LS4xLjgtLjMgMS4yLS40LjQtLjEuOC0uMSAxLjMtLjEuNiAwIDEuMS4xIDEuNC4z"
        "LjMuMi42LjQuNy43LjEuMS4xLjMuMS41cy4xLjQuMS42di40Yy0uMy0uMS0uNi0uMi0uOS0uMi0uNC0uMS0uOS0uMS0xLjQt"
        "LjEtLjUgMC0xIC4xLTEuNS4yLS40LjEtLjguNC0xLjEuNi0uMy4zLS42LjYtLjcgMS0uMi40LS4zLjgtLjMgMS4zcy4xLjku"
        "MiAxLjNjLjIuNC40LjcuNyAxIC4zLjMuNi41IDEgLjYuNC4xLjguMiAxLjMuMi4zIDAgLjcgMCAxLS4xLjMtLjEuNi0uMi44"
        "LS4zLjMtLjEuNS0uMy43LS40LjEtLjEuMi0uMi4zLS4ybC4xLjhoMS42di02LjRjMC0uMyAwLS42LS4xLS44LjItLjEuMi0u"
        "NC4xLS42bS0xLjYgMy44djEuNmMtLjEuMS0uMi4xLS4zLjItLjEuMS0uMy4yLS41LjQtLjIuMS0uNS4yLS43LjMtLjUuMi0x"
        "IC4yLTEuNSAwLS4yLS4xLS40LS4yLS41LS4zLS4xLS4xLS4yLS4zLS4zLS41LS4xLS4yLS4xLS40LS4xLS43IDAtLjUuMi0u"
        "OS41LTEuMS4zLS4yLjgtLjQgMS40LS40LjQgMCAuOSAwIDEuMi4xLjIuMy41LjQuOC40IiBjbGFzcz0ic3QzIi8+PHBhdGgg"
        "aWQ9InBhdGgxOTM4IiBkPSJNMjQyLjIgNTljLS45IDEuNi0yLjYgMi41LTQuNCAyLjUtMi44IDAtNS4xLTIuMy01LjEtNS4x"
        "czIuMy01LjEgNS4xLTUuMWMxLjggMCAzLjUgMSA0LjQgMi41bC4xLjFoMmwtLjEtLjNjLTEuMS0yLjUtMy42LTQuMi02LjQt"
        "NC4yLTMuOCAwLTYuOSAzLjEtNi45IDYuOSAwIDMuOCAzLjEgNi45IDYuOSA2LjkgMi44IDAgNS4zLTEuNiA2LjQtNC4ybC4x"
        "LS4zeiIgY2xhc3M9InN0MyIvPjxwYXRoIGlkPSJwYXRoMTk0MCIgZD0iTTI5MC4zIDU3LjNjLS4zLjYtLjYgMS41LTEgMi43"
        "LS40LTEtLjctMS45LTEtMi43bC0zLjEtNy41aC0yLjZ2MTMuNGgydi02LjVjMC0xLjIgMC0yLjYtLjEtNC4xLjQuOS43IDEu"
        "OCAxIDIuNmwzLjMgNy45aDFsMy4zLTcuOWMuMy0uOC43LTEuNyAxLjEtMi43LS4xIDEuNS0uMSAyLjgtLjEgNC4xdjYuNWgy"
        "VjQ5LjhoLTIuNnoiIGNsYXNzPSJzdDMiLz48cGF0aCBpZD0icGF0aDE5NDIiIGQ9Ik0zMTYuNiA1NS4zYy0uMi0uNC0uNS0u"
        "Ny0uOC0uOWwtLjktLjZjLS4zLS4xLS42LS4zLS45LS4zLS4zLS4xLS42LS4xLS45LS4xLS42IDAtMS4xLjEtMS42LjMtLjMu"
        "Mi0uNy40LS45LjZ2LTUuNWgtMS45djE0LjVoMS41bC4zLS45LjEuMWMuMS4yLjMuMy41LjUuMi4xLjUuMy44LjQuMy4xLjcu"
        "MiAxLjEuMi41IDAgMS4xLS4xIDEuNi0uMy41LS4yIDEtLjUgMS40LTEgLjQtLjQuNy0xIDEtMS42LjItLjYuNC0xLjQuNC0y"
        "LjMgMC0uNi0uMS0xLjItLjItMS43LS4yLS42LS4zLTEtLjYtMS40bS0xLjIgMy4xYzAgLjUtLjEgMS0uMiAxLjQtLjEuNC0u"
        "My44LS41IDEuMS0uMi4zLS41LjUtLjguNy0uMy4yLS43LjItMS4xLjItLjMgMC0uNSAwLS44LS4xLS4yLS4xLS41LS4yLS42"
        "LS4zLS4yLS4xLS40LS4yLS41LS40bC0uMy0uM1Y1NmMuMy0uMy42LS41IDEtLjcuNi0uMyAxLjQtLjQgMi4xLS4xLjMuMS41"
        "LjIuOC41LjIuMi41LjYuNiAxIC4yLjQuMyAxIC4zIDEuNyIgY2xhc3M9InN0MyIvPjxwYXRoIGlkPSJyZWN0MTk0NCIgY2xh"
        "c3M9InN0MyIgZD0iTTMxOC44IDUzLjZoMS45djkuNmgtMS45eiIvPjxwYXRoIGlkPSJyZWN0MTk0NiIgY2xhc3M9InN0MyIg"
        "ZD0iTTMxOC44IDQ5LjhoMS45djIuMWgtMS45eiIvPjxwYXRoIGlkPSJyZWN0MTk0OCIgY2xhc3M9InN0MyIgZD0iTTMyMi44"
        "IDQ4LjhoMS45djE0LjVoLTEuOXoiLz48cGF0aCBpZD0icGF0aDE5NTAiIGQ9Ik0zMzQuMiA1NmMtLjItLjYtLjUtMS4xLS44"
        "LTEuNS0uNC0uNC0uOC0uNy0xLjItLjktMS0uNC0yLjItLjQtMy4yLjEtLjUuMi0xIC41LTEuNCAxLS40LjQtLjcgMS0xIDEu"
        "Ni0uMi42LS40IDEuNC0uNCAyLjMgMCAuOS4xIDEuNi40IDIuMy4yLjYuNiAxLjEgMSAxLjUuNC40IDEgLjcgMS42LjkuNi4y"
        "IDEuMi4zIDEuOS4zLjYgMCAxLjEgMCAxLjYtLjFzLjktLjIgMS4zLS40bC4xLS4xdi0xLjZsLS4yLjFjLS40LjEtLjguMy0x"
        "LjIuMy0uNC4xLS44LjEtMS4zLjFzLS45LS4xLTEuMy0uMi0uNy0uMy0xLS41Yy0uMy0uMi0uNS0uNS0uNy0uOS0uMS0uNC0u"
        "Mi0uOC0uMi0xLjNoNi40di0uOGMtLjEtLjktLjItMS42LS40LTIuMm0tNiAxLjNjMC0uMy4xLS41LjItLjguMS0uMy4zLS41"
        "LjUtLjguMi0uMi41LS40LjctLjUuNS0uMiAxLjMtLjIgMS44IDAgLjMuMS41LjMuNi41LjIuMi4zLjUuNC44LjEuMi4xLjUu"
        "MS44eiIgY2xhc3M9InN0MyIvPjxwYXRoIGlkPSJwYXRoMTk1MiIgZD0iTTMwMi40IDUzLjRjLTIuOCAwLTUgMi4zLTUgNSAw"
        "IDIuOCAyLjMgNSA1IDUgMi44IDAgNS0yLjMgNS01IC4xLTIuOC0yLjItNS01LTVtMCA4LjRjLTEuOSAwLTMuNC0xLjUtMy40"
        "LTMuNHMxLjUtMy40IDMuNC0zLjQgMy40IDEuNSAzLjQgMy40LTEuNSAzLjQtMy40IDMuNCIgY2xhc3M9InN0MyIvPjwvZz48"
        "L2c+PC9nPjwvc3ZnPg=="
    )),
}

OPERATOR_NAME_IMGS = {
    "unicom": (
        "iVBORw0KGgoAAAANSUhEUgAAAKgAAAAwCAYAAACFfjGaAAAM0ElEQVR4nO2deZBVxRWHvzMzyKaibGYRNwxxK3dR4m7higuV"
        "uAYTkQSs0miikVIrokZL0SoDmkhZRgkaI8GYKiMuuKDRhJQYXEDFiFKKLAkimCg7w8wvf/R9cOe+7vvue+++GULeVzVVM72c"
        "7nfveae7T5/ugRQkDZLUKOlYSbumla1TpxY0lMjvBgwG+gEra9+dOnXKQFIPSb0lDZRkHd2fOnXq1KlTp06dOnXq1KlTp06d"
        "OnXq1KmAqnybkW90HLCHJ/sGM5tTjXxPe01AD0/WajNbJ6krbnOhPVhlZuvTCkjqAnSvQPZKM9sQkNkLGAE8YWYflBIk6RLg"
        "WTP7pIJ++ORV+pnKZZWZrc9DQd8F9vFkn2xmz1cj39PegYBP5hgzu0/SpcBNebaZwhLgVjP7Y6iApAOAZ4HGMmUvBG42s6kx"
        "WdsAQ4CxwDeBucDRZvbvlPbPBJ4AFgE/istLqbMb8KmZrQ3kXwzckf2jVMylac82E5JM0pvyMzinjsbbOyzQ1pVR/tWB/FrR"
        "LOn7Kf3dR1JrhbLXSTohJqu7pLcSZR6X5LVmkraTNC9WdqOkeyTtlNLfoZIWRnK3DZS5rMLPUy4XQum9+C0NlUjv1F4diWgC"
        "xskNuz6MyqdRnYFhmwSZrQZGAy2xMkNxFtXHGGBA7O9G4HvAzsmCkjpJuhN4DBd3MRSYIulrHrlNmT9BDlTVmJlJUkhp1lUj"
        "u0JmA7fWUP5g4PBE2g7AnsAKT/lVwAtkG+K/QvFUad/4H2Y2XdJknKIVuFzSXDO7r5Ag6SjgioSsjcAFZvaGp+2WKD+uD0OA"
        "ZyQdY2ZfxtLnEn7GrcAGYBvCxk/AetwX5SKgS6BcM0CTpKuAr3oK/DbqzDVAz4CQzriX4+MKSWcF8kK8AzxaavERwsymAdMq"
        "qZsFuUVaUkEbAZ+lIVqYnJRR9vnA7zMUvR44FegdS7tb0hwzmympM3A77t3Euc7Mngn0s1XSGOBA4ORY1gHAZEkXmNnKqOx0"
        "YHrK5zjOzF5O+wCShuCsdLKP4JT3YQrvUdIHgTnAuVH+7NpMMYK8KKm3p+NIOjRQ5ydpDyQvJP0i0H7qF1HSiZIuSvz0TpQZ"
        "5pE7MyDvhkS5tyUNjPJGe+Q8KKmkFZfUT24OmuQBOcUvVX9sVP51SedJ6pTI30/S1MAzlNy7PzwpdE6g8Hei/FkpAmvFZElF"
        "Q4T+dxX0z546RyTKZFbQqPwbktZLmiCpR5TWX9KyhIxXFFjwBOSeEslNcnSJeiM9dZ6TdIikvpLukrQy8Pw+ljRCnneeZQ76"
        "KfCvQF4j0Af/QuBznLlOoymqn+Q0YKeUdr1IOhsYVU6djNxqZq9UUd/3HFqzVpa0I3AZm9+XgOW4eePuuAVNI7Arxc+zF/CY"
        "NlvQxcAoM9voa8vMnpU0FrgxSloatf23Et2cBbwJHBxLOwkYhJuL+6aRK4D7gdvN7Auf0DQFLSjd+YQn+dsAfwH28uSNAF5O"
        "kU9Ub4anHz2AXShTQYH+wIll1snCgzWQmVxEeh3zET2BWwJ5p5ZoZ1/aLrY+obT35lacYnUHhpvZ/EJG9GXxuRCbgT/gFnrx"
        "hc920U+SNcBDwEzgBLn5fUHOLDNbAhksqJmtSsuXtCaQtTL0rYjVTcsPeQdSRVZQp6O4TdLy2N++3bgCwr24PNxoXssZx8ya"
        "5RZta80s+UXaE6eI1dINuCr6SbJc0rVmNrEqN5PcTlLIz5fFx5q3H3Yh8NeU/P2AHRNp64A3SB9yl1bZLx9DyijbCnxGsUvG"
        "cG6u5DtoAUJf/iJ3mNz2ZXKLuBXoIqkbsDHmaso8NamC3sAESbPb1elaa8xsCjAllC/padz8Ns4S4Hgza65l36pkEc4FlKQX"
        "bm6YdAN+CBxPW6d+gRbPPv+FwG0p7c8EzszU0/zoDPTfqhQ0A9VY+zzZCHxMW2vUl2LrDoCZteAsaBskbcRv0ZrNrByr3w3/"
        "YrVAaKeswN+BSz3pFwGXJ9Kux8UnxGkEJuPWEHFa/t8UNER7n1j9DLcIie/QXAzc5y8eJLR4NUmNkWJnoZQelJLzuW+HStLe"
        "nrIzAmVXV9KxrQ2ftZFnIVBrBGyITyskdeS9A6/ihngDzqXYkpWij6TjPekHedIGefydDfhX+luXgko6Bjg9kN0IHOpJ7y1p"
        "HOmr20fyjm2l2GpXMs1Yi99z0VqG9cTMXsUpKXI7XOUq6CHASxnLhoJbvGxVCgp8CxfxUw47AFeWKDMn+skLUYYfVNJ2wFkU"
        "D+nb4g+26ClpOH7l/RIX7BxajZcbu1pTtjYFzWw1OlhuT+BRSXHPwS4p5fviAiiysjMwKZC3EHia9I2BLYatTUFXku6z3JHi"
        "CJoW3Lahot+bozLxIdgbXV4FXXHRPFkphKiVDNjIQEWRYiV4C7jWk34a8ONE2hjcqj9OA3AvsFtSwNamoJNI8YPidkCSW6EL"
        "cSvqtTjLdjQwFbegKgx33hVmO5OM1xTuxYbmrhvxeydK7iRVwFLf8R5JPtfVK2ZWtJkS2lXsaAVNGzrLXjREcaRBC5EYUgu0"
        "4ixoV+BunEP6fmC0mf2n3D5kpDAHjc8Rm3CxDT4WAwNp+0wacP0cGKgzC/ghxc9xPVEwcI7sJukHnvRjPWlnSxqQSGugbXzr"
        "JtIUtOS8q0REfZZ5Wz/8irgGpzR547Mowj2HiWzeLRkJHCpphJnNrkE/luECLuJxDkOB8b7C0c7Pe/E0SbsDPj9jgX1xDvsP"
        "q+ppNvYGHshYNhnpn0qagvaR9PUS9Y3wt36nlPrbAkfh5iM+BV0c/bQHhhv2xgNHAoU+HwS8KGm4mT2Zc5stwEdmtinQRlK5"
        "+/3DCfgOI7YHrgYuKbt3WxBpCnoXcGcGGaFz6BMJW9FOhM+iANxfI+d5yNo3RsclTscdZyhs7S3H7WvXguSz97l3GiTthRsq"
        "nzazxQBy5/+/naGNoZJuLHPbsxKEf27biN8A+aYYTXhGuDQF7Zqpa2EqvUBhOm5FVzZR5E3a3NX3eRuA7SWtA/4BXAdMwM0R"
        "rwAWSGpI8RvmhW/uvD9uhdwFdz6oMKocRfEBuzW4KUPfWFpfXAD3zbn2tJiZuPjfJHdQHGTyUyB5NqoB+BPwjaSAJtrvJo5S"
        "NOOOvV4eHbGthEtId7r7VpX9cEpQsK7NbJ663It7RhPI97ICEbmuIif8/vgtYsGt1ELbbdoRFH8Rp+Fe/MRE+jBJ40rF9VbJ"
        "KjN7P5koyXepxDuBsl5XXhNuKK/0KhPDWRnfqcYHyD48fgHMzGE7sRGncOXQhOeseJS+e/R7mhO9EjoDIyUdBhyHO6qRFrCy"
        "aaiUtAdtT16CU/gpwFO4yPv4+xgAnEex4uZJaPfJN5p1AojOSfXCPefB+AO2rcnMJlTTM0nn4FfQh8xsRjWyK6BWYXN5y+2N"
        "s8qlEO5M2AzcGS9wzu9kWN4C4IXofqpfU3z9z8WSJtVwmlKOx6XwLE/GHW03/NPJVmBZHhH1oZeXtgiqFUso3qXIg7cqqSTp"
        "DFzk/BGlygZ4GxhsZssjeZ1wMZZJpsSO1/wGt3qPn+QchFOIWt0Z8ELGcquBedHvb5Pu+30ceLWjHfW5YmaPAI/UsImQF6Bo"
        "eI6+vHeQ7qsEt/r9CBcjemQib21BOSMG4RZLcdYBv9vUEbNFkh4F4o7zhujvShU0bnmTBulhws88vjUr4Ocxv+wCYD7+i+ee"
        "BEaYWfNWpaDtgO/bXtgn9xFK/xx4DXdT38s4q3I6xQqaVPxzKD449xKbrVKBe3B+0vjccIikg83szUCf0thZUvdo8foJmw+6"
        "vY+72jH0xZ2EW+EDvB7f4owO5t1C8XHkj4GnQseiy0Ltf7td6OKGy/Juy9P2QEmLPG2vkbuyMFneJL0XlWmW9I7c7XKnyXMp"
        "l0pc3CCpl6R/esqc45HVKGmap+wvM3zOBwPPeKyk7St4dFVRSwvanscoRil2VWEN6AMchn9eXRiekzTgzt5MAp4D5lV651TE"
        "GRRbm/l45n9m1iJpPHBKImuYpDvNbGFKO0sC6dcC50qaQ/sd767OF6+wBW1RdFdQnihsQTuS7+b02XwW9LUor5Oklzz5t6fI"
        "66ri+0Ql6ZoS/dhT0vKcnk3V1MotM4dEcENObEn/jlHAz8xscg3bKBwuG4A7LRBnKfCrUMXohuS7PVkjFd3lFKg3H7cR8GWo"
        "THuSxxCfNPcLgJE12rnYgLsDtBYxjeWwBLgnuoqwVqxgs4KNou2KeAFulRsajgs8idsejW9E9Met6MeFKpnZVElH4qK6BtGB"
        "hqFaBS0EfbTiVnQzgPG+rayceA83F6zV0Y5MpKxa82IucJOZzZO7m34ZbmUObnR6vsQ8EgAzWyFpNMXegdB1RfG67xJFw6sD"
        "/5HwfwGRoHShPHiwJwAAAABJRU5ErkJggg=="
    ),
    "telecom": (
        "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"
    ),
    "mobile": (
        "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"
        "7tS1/gaK7N0V6hnzeAAAAABJRU5ErkJggg=="
    ),
}

def detect_operator(cfg):
    """Operator from the login/EPG server address ranges; '' if unknown."""
    for key in ("AUTH_SRV", "EPG_SRV", "UIOS_SRV"):
        host = urllib.parse.urlparse(cfg.get(key) or "").hostname or ""
        for name, prefixes in OPERATOR_PREFIXES:
            if host.startswith(prefixes):
                return name
    return ""

# --------------------------------------------------------------------------
# HTTP service
# --------------------------------------------------------------------------

def make_handler(gateway):
    cfg = gateway.cfg

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60

        def log_message(self, fmt, *args):
            # never write access tokens into the log
            message = redact_access_token(fmt % args)
            log("%s %s" % (self.client_address[0], message))

        # -- helpers ------------------------------------------------------
        def _cors_origin(self):
            # LuCI page (same host, port 80/443) calls this API on
            # 7090. Allow only origins whose host is this router, so
            # random websites cannot read the config/token.
            origin = self.headers.get("Origin") or ""
            host = urllib.parse.urlparse(origin).hostname or ""
            if host and host == self._host():
                return origin
            return ""

        def _send(self, code, body, content_type="text/plain; charset=utf-8"):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            origin = self._cors_origin()
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            origin = self._cors_origin()
            self.send_response(204)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods",
                                 "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers",
                                 "Content-Type")
                self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _json(self, code, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False),
                       "application/json; charset=utf-8")

        def _host(self):
            return (self.headers.get("Host") or "127.0.0.1").split(":")[0]

        def _is_lan(self):
            return is_private_ip(self.client_address[0])

        def _admin_authorized(self):
            if self._is_lan():
                return True
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == ADMIN_COOKIE:
                    return admin_cookie_ok(cfg.get("ADMIN_USER") or "admin",
                                           cfg.get("ADMIN_PASS") or "",
                                           value)
            return False

        def _stream_authorized(self, query, path_token_ok=False):
            if path_token_ok:
                return True
            # An explicitly presented token must be current, even
            # from LAN: after rotation the old content-style
            # ?token= URL dies immediately instead of falling
            # through the LAN exemption.
            if query.get("token"):
                token = cfg.get("TOKEN") or ""
                return bool(token) and hmac.compare_digest(
                    query["token"][0], token)
            if self._is_lan() and cfg.get("LAN_EXEMPT") == "1":
                return True
            token = cfg.get("TOKEN") or ""
            given = query.get("token", [""])[0]
            return bool(token) and hmac.compare_digest(given, token)

        def _token_for_urls(self, query, path_token_ok=False):
            # URLs handed to an external/token client must carry the
            # token in the path; LAN clients get clean URLs unless
            # they explicitly used a token URL.
            if self._is_lan() and cfg.get("LAN_EXEMPT") == "1" \
                    and not query.get("token") and not path_token_ok:
                return ""
            return cfg.get("TOKEN") or ""

        # -- GET ------------------------------------------------------------
        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            path, path_token_ok, path_token_present = split_token_path(
                u.path, cfg.get("TOKEN") or "")
            try:
                if path_token_present and not path_token_ok \
                        and path != "/epg.xml":
                    return self._send(403, "forbidden: token required")
                if path in ("/", "/admin"):
                    if path_token_present:
                        return self._send(
                            403, "token path is for streams only")
                    if not cfg.get("ADMIN_PASS"):
                        # First use: must set admin account/password.
                        # Only from LAN, so a stranger outside cannot
                        # claim the admin account first.
                        if self._is_lan():
                            return self._send(
                                200, SETUP_HTML,
                                "text/html; charset=utf-8")
                        return self._send(
                            403, "admin account not set up yet; "
                                 "open this page from LAN first")
                    if not self._admin_authorized():
                        return self._send(200, LOGIN_HTML,
                                          "text/html; charset=utf-8")
                    return self._send(200, ADMIN_HTML,
                                      "text/html; charset=utf-8")
                if path == "/operator-name.png":
                    body = OPERATOR_NAME_IMGS.get(detect_operator(cfg))
                    if not body:
                        return self._send(404, "operator unknown")
                    return self._send(200, base64.b64decode(body),
                                      "image/png")
                if path == "/operator-logo.png":
                    logo = OPERATOR_LOGOS.get(detect_operator(cfg))
                    if not logo:
                        return self._send(404, "operator unknown")
                    return self._send(200, base64.b64decode(logo[1]),
                                      logo[0])
                if path == "/health":
                    if not self._stream_authorized(q, path_token_ok):
                        return self._send(403, "forbidden")
                    st = gateway.status()
                    return self._json(200, {
                        "ok": True, "version": VERSION,
                        "enabled": st["enabled"],
                        "channels": st["channels"],
                        "logged_in": st["logged_in"]})
                if path.startswith("/api/"):
                    if path_token_present:
                        return self._send(
                            403, "token path is for streams only")
                    if not self._admin_authorized():
                        return self._send(401, "login required")
                    return self._api_get(path, q)
                if path in ("/playlist.m3u", "/multicast.m3u",
                            "/multicast.json", "/multicast.csv",
                            "/epg.xml", "/tv", "/live") or \
                        path.startswith(("/udp/", "/rtp/", "/play/", "/logo/")):
                    if not gateway.enabled:
                        return self._send(503, "iptv-gateway is disabled")
                    # EPG is public by design (user decision
                    # 2027-01-01): external clients may pull
                    # /epg.xml without a token.  All other stream
                    # endpoints keep token authorization.
                    if path != "/epg.xml" and \
                            not self._stream_authorized(q, path_token_ok):
                        return self._send(403, "forbidden: token required")
                    return self._stream_get(path, q, path_token_ok)
                return self._send(404, "not found")
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as ex:
                log("error %s: %s" % (path, ex))
                try:
                    self._send(502, "error: %s" % ex)
                except Exception:
                    pass

        def _api_get(self, path, q):
            if path == "/api/status":
                return self._json(200, gateway.status())
            if path == "/api/channels":
                return self._json(200, gateway.channels())
            if path == "/api/logs":
                # copy under the lock, respond after releasing it:
                # _json -> log_message -> log() re-acquires the lock,
                # holding it across the response deadlocked the whole
                # service on real hardware (2026-12-28)
                with _log_lock:
                    rows = list(_log_ring[-100:])
                return self._json(200, rows)
            if path == "/api/probe_all":
                job = gateway._probe_job
                return self._json(200, {
                    "running": job["running"], "done": job["done"],
                    "total": job["total"],
                    "elapsed_s": job.get("elapsed_s"),
                    "results": list(job["results"].values())})
            if path == "/api/config":
                out = {k: cfg.get(k, "") for k in DEFAULTS}
                out["TOKEN_MODE"] = cfg.get("TOKEN_MODE") or "content"
                out["PASS"] = ""            # never echo the password
                out["pass_set"] = bool(cfg.get("PASS"))
                out["ADMIN_PASS"] = ""
                out["admin_pass_set"] = bool(cfg.get("ADMIN_PASS"))
                return self._json(200, out)
            return self._send(404, "not found")

        def _stream_get(self, path, q, path_token_ok=False):
            host = self._host()
            token = self._token_for_urls(q, path_token_ok)
            if path == "/playlist.m3u":
                sym = q.get("symbolic", [None])[0]
                return self._send(200, gateway.playlist(
                    host, token,
                    symbolic=None if sym is None else sym == "1"),
                                  "audio/x-mpegurl; charset=utf-8")
            if path == "/multicast.m3u":
                return self._send(200, gateway.multicast_m3u(host, token),
                                  "audio/x-mpegurl; charset=utf-8")
            if path == "/multicast.json":
                rows = [{"number": c["number"], "name": c["name"],
                         "group": c["group"], "channel_id": c["id"],
                         "multicast": c["multicast"],
                         "udp_url": "udp://@%s" % c["multicast"],
                         "timeshift": c["timeshift"]}
                        for c in gateway.channels() if c["multicast"]]
                return self._json(200, rows)
            if path == "/multicast.csv":
                return self._send(200, gateway.multicast_csv(),
                                  "text/csv; charset=utf-8")
            if path == "/epg.xml":
                return self._send(200, gateway.epg_xml(),
                                  "application/xml; charset=utf-8")
            if path.startswith(("/udp/", "/rtp/")):
                mcast = parse_multicast(path)
                if not mcast:
                    return self._send(400, "bad multicast address")
                return self._relay_multicast(*mcast)
            if path == "/live":
                return self._relay_live(host, q, token)
            if path.startswith("/logo/"):
                lname = urllib.parse.unquote(path[6:])
                if lname.endswith(".png"):
                    lname = lname[:-4]
                body = fetch_logo(cfg, lname)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control",
                                 "public, max-age=604800")
                self.end_headers()
                self.wfile.write(body)
                return
            if path.startswith("/play/"):
                key = urllib.parse.unquote(path[6:])
                return self._relay_play(host, key)
            if path == "/tv":
                return self._relay_catchup(host, q)
            return self._send(404, "not found")

        def _relay_live(self, host, q, token=""):
            channel_id = q.get("ch", [""])[0]
            picked = gateway.pick_live(channel_id)
            if not picked:
                return self._send(404, "unknown channel")
            if cfg.get("LIVE_MODE") == "rtp2httpd":
                url = "http://%s:%d/udp/%s" % (
                    host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                    picked["multicast"])
                self.send_response(302)
                self.send_header("Location", url)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            mcast = parse_multicast(picked["multicast"])
            return self._relay_multicast(*mcast)

        def _pump_coalesced(self, client_q, first, stall_timeout):
            # Batch ~64KB / 70ms like rtp2httpd instead of writing
            # every 1316B TS packet: per-packet wfile.write from
            # Python starves the player and stutters (1.4.2 symbolic
            # play forced this path even in rtp2httpd live mode).
            # Returns True on stall (no data for stall_timeout).
            try:
                self.connection.setsockopt(
                    socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            buf = bytearray(first)
            deadline = time.time() + stall_timeout
            while True:
                wait = 0.07
                try:
                    chunk = client_q.get(timeout=wait)
                    buf += chunk
                    deadline = time.time() + stall_timeout
                    # drain whatever is already queued without waiting
                    while len(buf) < 65536:
                        try:
                            buf += client_q.get_nowait()
                        except queue.Empty:
                            break
                except queue.Empty:
                    if time.time() >= deadline and not buf:
                        return True
                if len(buf) >= 65536 or (buf and
                        time.time() >= deadline - stall_timeout + 0.07):
                    self.wfile.write(bytes(buf))
                    del buf[:]
                    if time.time() >= deadline:
                        return True

        def _relay_play(self, host, key):
            # Symbolic play + in-play failover: candidates in
            # resolution order; if a line yields no data within 4s
            # (or stalls 8s mid-stream) switch to next candidate.
            # Boundary: switching happens at relay layer, player
            # sees one continuous HTTP stream (TS discontinuity
            # possible); rtp2httpd direct mode cannot fail over.
            cands = None
            for primary, cs in merge_channels(gateway.channels()):
                if key in (channel_key(primary),) or any(
                        key == channel_key(c) for c in cs):
                    cands = cs; break
            if not cands:
                return self._send(404, "unknown channel")
            sent = False
            for c in cands:
                mcast = parse_multicast(c["multicast"])
                if not mcast:
                    continue
                group, client_q = gateway.hub.subscribe(*mcast)
                try:
                    try:
                        first = client_q.get(timeout=2)
                    except queue.Empty:
                        log("play failover: %s no data, next line" % c["name"])
                        continue
                    if not sent:
                        self.send_response(200)
                        self.send_header("Content-Type", "video/MP2T")
                        self.send_header("Cache-Control", "no-cache")
                        self.end_headers()
                        sent = True
                    if self._pump_coalesced(client_q, first, 5):
                        log("play failover: %s stalled, next line" % c["name"])
                    if c is cands[-1]:
                        return
                finally:
                    group.unsubscribe(client_q)
            if not sent:
                return self._send(502, "no line carries data")

        def _relay_multicast(self, addr, port):
            group, client_q = gateway.hub.subscribe(addr, port)
            try:
                # wait for the first packet before committing to 200,
                # so a dead group is a clean 502 for the player
                try:
                    first = client_q.get(timeout=8)
                except queue.Empty:
                    return self._send(
                        502, "no multicast packets from %s:%d "
                             "(check upstream interface / IGMP)" % (addr, port))
                self.send_response(200)
                self.send_header("Content-Type", "video/MP2T")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self._pump_coalesced(client_q, first, 20)
            finally:
                group.unsubscribe(client_q)

        def _relay_catchup(self, host, q):
            channel_id = q.get("ch", [""])[0]
            begin = q.get("b", [""])[0]
            end = q.get("e", [""])[0]
            if not channel_id:
                return self._send(400, "missing ch")

            def conv(s):  # player gives UTC, playseek wants local UTC+8
                dt = datetime.datetime.strptime(s, "%Y%m%d%H%M%S") \
                    + datetime.timedelta(hours=8)
                return dt.strftime("%Y%m%d%H%M%S")

            url = gateway.operator.signed_url(channel_id)
            if begin and end:
                url += "&playseek=%s-%s" % (conv(begin), conv(end))

            def via_rtp2httpd():
                p = urllib.parse.urlparse(url)
                proxy = "http://%s:%d/rtsp/%s%s?%s" % (
                    host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                    p.hostname, p.path, p.query)
                self.send_response(302)
                self.send_header("Location", proxy)
                self.send_header("Content-Length", "0")
                self.end_headers()

            if cfg.get("CATCHUP_MODE") == "rtp2httpd":
                return via_rtp2httpd()
            stream = RTSPStream(url, cfg.get("UPSTREAM_IFACE", ""))
            try:
                iterator = iter(stream)
                first = next(iterator)   # raises before any byte is sent
            except Exception as ex:
                stream.close()
                log("builtin rtsp relay failed: %s" % ex)
                if cfg.get("FALLBACK_RTP2HTTPD") == "1":
                    log("falling back to rtp2httpd for catchup")
                    return via_rtp2httpd()
                return self._send(502, "rtsp relay failed: %s" % ex)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "video/MP2T")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(first)
                for chunk in iterator:
                    self.wfile.write(chunk)
            finally:
                stream.close()

        # -- POST -------------------------------------------------------------
        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, TypeError):
                return self._send(400, "bad json")
            try:
                if u.path == "/api/admin_login":
                    return self._api_admin_login(body)
                if u.path == "/api/admin_setup":
                    return self._api_admin_setup(body)
                if not self._admin_authorized():
                    return self._send(401, "login required")
                if u.path == "/api/config":
                    return self._api_save_config(body)
                if u.path == "/api/login":
                    if not gateway.enabled:
                        return self._json(503, {
                            "error": "iptv-gateway 已停用，请先勾选启用并保存"})
                    gateway.operator.ensure_login(force=True)
                    gateway._save_channel_cache()
                    return self._json(200, gateway.status())
                if u.path == "/api/probe":
                    if not gateway.enabled:
                        return self._json(503, {
                            "error": "iptv-gateway 已停用，请先勾选启用并保存"})
                    mcast = parse_multicast(str(body.get("addr", "")))
                    if not mcast:
                        return self._send(400, "bad multicast address")
                    result = probe_multicast(
                        mcast[0], mcast[1], gateway.hub.iface,
                        body.get("seconds", 3))
                    return self._json(200, result)
                if u.path == "/api/probe_all":
                    started = gateway.start_probe_all(
                        float(body.get("seconds", 1.2)))
                    return self._json(200, {"started": started})
                return self._send(404, "not found")
            except Exception as ex:
                log("api error %s: %s" % (u.path, ex))
                return self._json(502, {"error": str(ex)})

        def _api_admin_setup(self, body):
            if not self._is_lan():
                return self._send(403, "setup from LAN only")
            if cfg.get("ADMIN_PASS"):
                return self._send(409, "admin account already set up")
            username = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
            if not username:
                return self._send(400, "username required")
            if len(password) < 6:
                return self._send(400, "password too short (min 6)")
            cfg["ADMIN_USER"] = username
            cfg["ADMIN_PASS"] = password
            save_config(cfg)
            log("admin account set up from %s" % self.client_address[0])
            return self._json(200, {"ok": True})

        def _api_admin_login(self, body):
            username = cfg.get("ADMIN_USER") or "admin"
            password = cfg.get("ADMIN_PASS") or ""
            given_user = str(body.get("username") or "")
            given = str(body.get("password") or "")
            if not password \
                    or not hmac.compare_digest(given_user, username) \
                    or not hmac.compare_digest(given, password):
                log("admin login failed from %s" % self.client_address[0])
                time.sleep(1)          # slow down password guessing
                return self._json(401, {"error": "bad password"})
            value = admin_cookie_value(username, password)
            body_out = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header(
                "Set-Cookie",
                "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                % (ADMIN_COOKIE, value, ADMIN_SESSION_DAYS * 86400))
            self.send_header("Content-Length", str(len(body_out)))
            self.end_headers()
            self.wfile.write(body_out)
            log("admin login ok from %s" % self.client_address[0])

        def _api_save_config(self, body):
            old = dict(cfg)
            for key in list(DEFAULTS) + ["TOKEN_MODE"]:
                if key in body and body[key] is not None:
                    value = str(body[key]).strip()
                    if key in ("PASS", "ADMIN_PASS") and value == "":
                        continue          # empty = keep existing
                    if key in ("ENABLED", "MERGE_CHANNELS", "SYMBOLIC_PLAY"):
                        value = "1" if value.lower() in (
                            "1", "true", "yes", "on") else "0"
                    if key == "TOKEN_MODE" and value not in ("content", "link"):
                        value = "content"
                    cfg[key] = value
            if body.get("generate_token"):
                cfg["TOKEN"] = secrets.token_hex(16)
            save_config(cfg)
            changed = {k for k in set(old) | set(cfg)
                       if str(old.get(k, "")) != str(cfg.get(k, ""))}
            # Token-only changes apply hot: cfg is read per request,
            # so the old token dies and new subscription/channel
            # URLs carry the new token immediately, no restart.
            # (EPG URLs never carry a token.)
            hot = changed <= {"TOKEN", "TOKEN_MODE", "SYMBOLIC_PLAY"}
            log("config saved via web UI")
            self._json(200, {"ok": True, "restarting": not hot,
                             "TOKEN": cfg.get("TOKEN") or "",
                             "TOKEN_MODE": cfg.get("TOKEN_MODE") or "content",
                             "ENABLED": cfg.get("ENABLED") or "1",
                             "SYMBOLIC_PLAY": cfg.get("SYMBOLIC_PLAY") or "0",
                             "LIVE_MODE": cfg.get("LIVE_MODE") or "builtin",
                             "PORT": cfg.get("PORT") or "7090"})
            if hot:
                return
            # restart to apply (procd respawns us); fall back to re-exec
            def restart():
                time.sleep(0.5)
                init = "/etc/init.d/iptv-gateway"
                if os.path.exists(init):
                    subprocess.Popen([init, "restart"])
                else:
                    os.execv(sys.executable,
                             [sys.executable, os.path.abspath(__file__)]
                             + sys.argv[1:])
            threading.Thread(target=restart, daemon=True).start()

    return Handler


ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IPTV Gateway</title>
<style>
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
margin:0;background:#f4f6f8;color:#1c2733}
header{background:#1450a0;color:#fff;padding:14px 18px}
header h1{font-size:19px;margin:0} header p{margin:4px 0 0;opacity:.85;font-size:13px}
main{max-width:980px;margin:14px auto;padding:0 12px 40px}
.card{background:#fff;border-radius:10px;padding:16px;margin:12px 0;
box-shadow:0 1px 4px rgba(0,0,0,.08)}
.card h2{font-size:16px;margin:0 0 12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat{background:#eef3f9;border-radius:8px;padding:10px}
.stat b{font-size:20px;display:block}.stat span{font-size:12px;color:#5a6b7c}
label{display:block;font-size:13px;color:#40536a;margin:10px 0 4px}
input,select{width:100%;box-sizing:border-box;padding:8px;border:1px solid #c6d2df;
border-radius:6px;font-size:14px}
input[type=checkbox]{width:auto;margin-right:8px;transform:scale(1.25)}
.checklabel{font-size:15px;color:#1c2733;font-weight:600}
.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:640px){.row{grid-template-columns:1fr}}
button{background:#1450a0;color:#fff;border:0;border-radius:6px;
padding:9px 16px;font-size:14px;cursor:pointer;margin:8px 8px 0 0}
button.ghost{background:#e7edf4;color:#1450a0}
button.small{padding:4px 10px;font-size:12px;margin:0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:6px 8px;border-bottom:1px solid #e6ecf2;text-align:left}
th.center,td.center{text-align:center}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.ok{color:#137333}.bad{color:#b3261e}.muted{color:#5a6b7c;font-size:12px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;
background:#b6c2cf;vertical-align:middle}
.dot.ok{background:#1e9e4a}.dot.bad{background:#d93025}
tr.probe-bad{background:#fdecea;color:#b3261e}
pre{background:#0f1b29;color:#cfe3f5;padding:12px;border-radius:8px;
overflow:auto;font-size:12px;max-height:260px}
a{color:#1450a0}
</style></head><body>
<header><h1>IPTV Gateway<span id="opname"></span></h1>
<p>直播组播获取 + 回看签名 + 节目单，一个服务搞定</p></header>
<main>
<div class="card"><h2>状态</h2><div class="grid" id="stats"></div>
<p class="muted" id="statusline"></p>
<button onclick="loadStatus()">刷新状态</button>
<button class="ghost" onclick="doLogin()">重新登录并获取频道/组播</button></div>

<div class="card"><h2>订阅地址（填到 APTV 等播放器）</h2>
<p>家里用：<span class="mono" id="lanurl"></span>
<button class="small ghost" onclick="copyText('lanurl',this)">复制</button></p>
<p>公网订阅（把局域网 IP 换成 DDNS 域名）：<span class="mono" id="exturl"></span>
<button class="small ghost" onclick="copyText('exturl',this)">复制</button></p>
<p>纯组播列表：<span class="mono" id="mcasturl"></span>
<button class="small ghost" onclick="copyText('mcasturl',this)">复制</button></p>
<p>节目单 EPG：<span class="mono" id="epgurl"></span>
<button class="small ghost" onclick="copyText('epgurl',this)">复制</button></p>
<p class="muted" id="tokennote"></p></div>

<div class="card"><h2>设置</h2><form id="cfgform" onsubmit="return saveCfg(event)">
<p><label class="checklabel"><input type="checkbox" name="MERGE_CHANNELS" value="1">合并高清/标清同名频道（4K 单独列；优先高清，不通自动降级）</label></p>
<p><label class="checklabel"><input type="checkbox" name="SYMBOLIC_PLAY" value="1">符号播放（公网订阅频道地址联动；隐藏组播地址，播放中无数据自动切源）</label></p>
<div><label>Token 方式</label>
<select name="TOKEN_MODE" onchange="renderUrls({TOKEN_MODE:this.value})"><option value="content">内容式（订阅 ?token=，频道地址带 /t/令牌/）</option>
<option value="link">链接式（订阅 /t/令牌/playlist.m3u）</option></select></div>
<div class="row">
<div><label>直播模式（builtin=内置组播转单播 / rtp2httpd=借道，带 FCC 快换台）</label>
<select name="LIVE_MODE"><option value="builtin">builtin 内置</option>
<option value="rtp2httpd">rtp2httpd</option></select></div>
<div><label>回看模式（builtin=内置 RTSP 中继 / rtp2httpd=借道）</label>
<select name="CATCHUP_MODE"><option value="builtin">builtin 内置</option>
<option value="rtp2httpd">rtp2httpd</option></select></div>
</div>
<button type="submit">保存并应用</button>
<p class="muted" id="cfgmsg"></p></form></div>

<div class="card"><h2>组播获取</h2>
<p class="muted">频道与组播地址来自运营商 channelAcquire 自动获取。
导出：<a href="/multicast.m3u">multicast.m3u</a> ·
<a href="/multicast.csv">multicast.csv</a> ·
<a href="/multicast.json">multicast.json</a> ·
<a href="/playlist.m3u">playlist.m3u（直播+回看）</a></p>
<button onclick="probeAll()">探测全部组播是否通</button>
<span class="muted" id="probeinfo"></span>
<div style="overflow:auto;max-height:520px"><table>
<thead><tr><th>号</th><th class="center">状态</th><th>频道</th><th class="center">分组</th><th class="center">组播地址</th>
<th class="center">回看</th><th class="center">探测</th></tr></thead><tbody id="channels"></tbody>
</table></div></div>

<div class="card"><h2>日志</h2><pre id="logs">加载中…</pre>
<button class="ghost" onclick="loadLogs()">刷新日志</button></div>
</main>
<script>
const $=id=>document.getElementById(id);
async function jget(u){const r=await fetch(u);if(!r.ok)throw new Error(await r.text());return r.json()}
async function jpost(u,b){const r=await fetch(u,{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
if(!r.ok)throw new Error(await r.text());return r.json()}
async function copyText(id,btn){
 const text=$(id).textContent.trim();let ok=false;
 try{
  if(navigator.clipboard&&window.isSecureContext){
   await navigator.clipboard.writeText(text);ok=true;
  }
 }catch(e){}
 if(!ok){
  // Clipboard API is unavailable on plain-HTTP LAN pages; use the
  // legacy selection copy path, which works from a user click.
  const ta=document.createElement('textarea');
  ta.value=text;ta.setAttribute('readonly','');
  ta.style.position='fixed';ta.style.left='-9999px';ta.style.opacity='0';
  document.body.appendChild(ta);ta.focus();ta.select();
  ta.setSelectionRange(0,ta.value.length);
  try{ok=document.execCommand('copy')}catch(e){ok=false}
  ta.remove();
 }
 if(btn){
  const old=btn.textContent;
  btn.textContent=ok?'已复制':'复制失败';
  setTimeout(()=>{btn.textContent=old},1500);
 }
 if(!ok)alert('浏览器阻止自动复制，请选中地址后手动复制。');
}
async function loadStatus(){
 try{const s=await jget('/api/status');
  const items=[[s.channels,'频道'],[s.multicast_channels,'组播频道'],
   [s.catchup_channels,'回看频道'],[s.epg_programmes,'EPG 节目'],
   [s.active_multicast.length,'正在转发的组播'],
   [s.enabled?(s.logged_in?'已登录':'未登录'):'已停用','运营商会话']];
  $('stats').innerHTML=items.map(x=>'<div class="stat"><b>'+x[0]+
   '</b><span>'+x[1]+'</span></div>').join('');
  $('opname').innerHTML=s.operator?' -- <img src="/operator-name.png" alt="" style="height:1.02em;vertical-align:-0.12em">':'';
  $('statusline').textContent='版本 '+s.version+' · 上游接口 '+s.upstream_iface+
   '（'+(s.upstream_ip||'无地址')+'）· 直播 '+s.live_mode+' · 回看 '+
   s.catchup_mode+' · 令牌 '+(s.token_set?'已设置':'未设置，公网使用将被拒绝')+
   (s.last_error?' · 最近错误：'+s.last_error:'');
  renderUrls({PORT:s.port});
 }catch(e){$('statusline').textContent='状态读取失败：'+e.message}
}
let lastCfg={};
function renderUrls(c){lastCfg=Object.assign({},lastCfg,c||{});
 const base=location.protocol+'//'+location.hostname+':'+(lastCfg.PORT||7090);
 const t=lastCfg.TOKEN?encodeURIComponent(lastCfg.TOKEN):'';
 $('lanurl').textContent=base+'/playlist.m3u';
 $('mcasturl').textContent=base+'/multicast.m3u';
 const tm=lastCfg.TOKEN_MODE==='link'?'link':'content';
 const sel=document.querySelector('select[name=TOKEN_MODE]');
 if(sel&&document.activeElement!==sel)sel.value=tm;
 $('epgurl').textContent=base+'/epg.xml';
 $('exturl').textContent=t?(tm==='content'?base+'/playlist.m3u?token='+t:base+'/t/'+t+'/playlist.m3u'):'未设置令牌';
 $('tokennote').textContent=tm==='content'
  ?'内容式：订阅 ?token=，频道地址带 /t/令牌/；带令牌的地址等于钥匙，不要公开分享。在家不要用 DDNS 域名版（绕公网回程会被挡）。'
  :'链接式：订阅链接带令牌（/t/令牌/playlist.m3u），避免播放器丢掉 ?token= 查询参数；带令牌的地址等于钥匙，不要公开分享。在家不要用 DDNS 域名版（绕公网回程会被挡）。';}
async function loadCfg(){const c=await jget('/api/config');
 const f=$('cfgform');for(const k in c){if(f.elements[k])f.elements[k].value=c[k]||''}
 f.elements.MERGE_CHANNELS.checked=c.MERGE_CHANNELS!=='0';f.elements.SYMBOLIC_PLAY.checked=c.SYMBOLIC_PLAY==='1';
 renderUrls(c);}
function cfgBody(){const f=$('cfgform'),b={};
 for(const el of f.elements){if(el.name)b[el.name]=el.type==='checkbox'?(el.checked?'1':'0'):el.value}return b}
async function saveCfg(ev){ev.preventDefault();
 try{const r=await jpost('/api/config',cfgBody());renderUrls(r);
  $('cfgmsg').textContent=r.restarting?'已保存，服务重启中，订阅地址已更新。':'已保存并立即生效，订阅地址已更新。';
 }catch(e){$('cfgmsg').textContent='保存失败：'+e.message}return false}
async function genToken(){const b=cfgBody();b.generate_token=true;
 try{const r=await jpost('/api/config',b);renderUrls(r);
  $('cfgmsg').textContent='新令牌已生成并立即生效，订阅地址已更新；旧地址失效。';
 }catch(e){$('cfgmsg').textContent='失败：'+e.message}}
async function doLogin(){try{await jpost('/api/login');
 await loadStatus();await loadChannels();alert('登录成功，频道/组播已更新');
 }catch(e){alert('登录失败：'+e.message)}}
function setProbeDot(addr,ok){
 document.querySelectorAll('.dot[data-mcast="'+addr+'"]').forEach(d=>{
  d.className='dot '+(ok===null?'':ok?'ok':'bad');
  d.title=ok===null?'未探测':ok?'通':'不通';
  d.setAttribute('aria-label',d.title);
  const tr=d.closest('tr');
  if(tr)tr.classList.toggle('probe-bad',ok===false);});}
async function loadChannels(){const rows=await jget('/api/channels');
 $('channels').innerHTML=rows.filter(c=>c.multicast).map(c=>
  '<tr><td>'+c.number+'</td><td class="center"><span class="dot" data-mcast="'+
  c.multicast+'" title="未探测" aria-label="未探测"></span></td><td>'+
  c.name+'</td><td class="center">'+c.group+
  '</td><td class="mono center">'+c.multicast+'</td><td class="center">'+(c.timeshift?'✓':'')+
  '</td><td class="center"><button class="small ghost" onclick="probeOne(this,\''+
  c.multicast+'\')">探测</button> <span class="muted"></span></td></tr>').join('');
 try{const j=await jget('/api/probe_all');
  j.results.forEach(r=>setProbeDot(r.addr,r.ok));}catch(e){}
 probeAll()}
async function probeOne(btn,addr){const span=btn.nextElementSibling;
 span.textContent='探测中…';
 try{const r=await jpost('/api/probe',{addr:addr,seconds:3});
  setProbeDot(addr,r.ok);
  span.innerHTML=r.ok?'<span class="ok">通 '+r.bitrate_mbps+' Mbps</span>'
   :'<span class="bad">无数据</span>';
 }catch(e){setProbeDot(addr,false);
  span.innerHTML='<span class="bad">'+e.message+'</span>'}}
let probeTimer=null;
async function pollProbe(){const j=await jget('/api/probe_all');
 j.results.forEach(r=>setProbeDot(r.addr,r.ok));
 if(!j.running&&j.total===0){$('probeinfo').textContent='';return j}
 const ok=j.results.filter(r=>r.ok).length;
 $('probeinfo').textContent='已探测 '+j.done+'/'+j.total+'，通 '+ok+' 个'+
  (j.running?'':'（完成'+(j.elapsed_s!=null?'，用时 '+j.elapsed_s+' 秒':'')+'）');
 if(!j.running)clearInterval(probeTimer);
 return j}
async function probeAll(){
 try{await jpost('/api/probe_all',{seconds:1.2})}catch(e){}
 $('probeinfo').textContent='探测中…';
 clearInterval(probeTimer);
 const j=await pollProbe().catch(()=>null);
 if(j&&j.running)probeTimer=setInterval(
  ()=>pollProbe().catch(()=>{}),500)}
async function loadLogs(){const rows=await jget('/api/logs');
 $('logs').textContent=rows.join('\n')||'暂无日志'}
loadStatus();loadCfg();loadChannels();loadLogs();
setInterval(()=>{const sel=document.querySelector('select[name=TOKEN_MODE]');if(sel&&document.activeElement===sel)return;jget('/api/config').then(renderUrls).catch(()=>{})},5000);
</script></body></html>
"""


# --------------------------------------------------------------------------
# Service entry + CLI
# --------------------------------------------------------------------------

def serve(cfg):
    try:
        syslog.openlog("iptv-gateway", syslog.LOG_PID, syslog.LOG_DAEMON)
    except Exception:
        pass
    gateway = Gateway(cfg)
    port = cfg_int(cfg, "PORT", 7090)
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer((cfg.get("LISTEN", "0.0.0.0"), port),
                                 make_handler(gateway))
    log("iptv-gateway %s listening on %s:%d (enabled=%s live=%s catchup=%s upstream=%s)"
        % (VERSION, cfg.get("LISTEN"), port, cfg_enabled(cfg),
           cfg.get("LIVE_MODE"), cfg.get("CATCHUP_MODE"),
           cfg.get("UPSTREAM_IFACE")))
    if not cfg.get("TOKEN"):
        log("WARNING: TOKEN not set; external access is denied until "
            "you generate one in the web UI")
    threading.Thread(target=gateway.login_and_warm, daemon=True).start()
    def _prewarm_logos():
        # Fill the disk logo cache in the background (throttled) so
        # the first channel-list render never waits on the external
        # logo host.
        for _ in range(60):
            if gateway.channels():
                break
            time.sleep(5)
        if cfg.get("LOGO_CACHE") == "0" or not cfg.get("LOGO_BASE"):
            return
        names = {epg_name(channel_base_name(c["name"]))
                 for c in gateway.channels() if c.get("multicast")}
        for n in sorted(names):
            fetch_logo(cfg, n)
            time.sleep(0.05)
        log("logo cache prewarm done: %d logos" % len(names))
    threading.Thread(target=_prewarm_logos, daemon=True).start()

    def heartbeat_loop():
        while True:
            time.sleep(120)
            if not gateway.enabled:
                continue
            if not gateway.operator.configured():
                continue
            try:
                gateway.operator.heartbeat()
            except Exception as ex:
                log("heartbeat error: %s" % ex)
                try:
                    gateway.operator.ensure_login(force=True)
                    gateway._save_channel_cache()
                except Exception as ex2:
                    log("relogin error: %s" % ex2)

    threading.Thread(target=heartbeat_loop, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def cli_setup(cfg):
    print("iptv-gateway 首次配置（密码只写入本机配置文件，不回显）")
    prompts = [
        ("USERID", "业务账号 USERID（如 01-xxxxxxxxxxx-01）"),
        ("STBID", "机顶盒 STBID"),
        ("MAC", "机顶盒 MAC（如 AA:BB:CC:DD:EE:FF）"),
        ("STB_IP", "光猫侧 IP STB_IP"),
        ("UPSTREAM_IFACE", "光猫侧接口 UPSTREAM_IFACE"),
        ("PORT", "服务端口 PORT"),
    ]
    for key, label in prompts:
        current = cfg.get(key, "")
        value = input("%s [%s]: " % (label, current)).strip()
        if value:
            cfg[key] = value
    password = getpass.getpass("业务密码 PASS（留空不修改）: ")
    if password:
        cfg["PASS"] = password
    if not cfg.get("TOKEN"):
        cfg["TOKEN"] = secrets.token_hex(16)
        print("已生成公网使用令牌（在 Web 管理页可查看/更换）")
    save_config(cfg)
    print("已保存到 %s（chmod 600）" % CONFIG_PATH)
    print("启动服务：/etc/init.d/iptv-gateway enable && /etc/init.d/iptv-gateway restart")
    print("管理页：http://<软路由IP>:%s/" % cfg.get("PORT", "7090"))


def cli_status(cfg):
    port = cfg_int(cfg, "PORT", 7090)
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/api/status" % port, timeout=5) as r:
            print(json.dumps(json.loads(r.read()), ensure_ascii=False,
                             indent=2))
    except Exception as ex:
        print("服务未响应（%s）。检查：/etc/init.d/iptv-gateway status；"
              "logread | grep iptv-gateway" % ex)
        return 1
    return 0


def cli_channels(cfg, fmt="table"):
    gateway = Gateway(cfg)
    channels = gateway.channels()
    if fmt == "csv":
        print(gateway.multicast_csv(), end="")
        return 0
    for c in channels:
        if c["multicast"]:
            print("%4d %-24s %-8s %s %s" % (
                c["number"], c["name"], c["group"], c["multicast"],
                "回看" if c["timeshift"] else ""))
    print("共 %d 个频道，%d 个组播，%d 个回看" % (
        len(channels),
        sum(1 for c in channels if c["multicast"]),
        sum(1 for c in channels if c["timeshift"])))
    return 0


def cli_probe(cfg, target, seconds=3.0):
    mcast = parse_multicast(target)
    if not mcast:
        print("地址格式不对，应如 239.3.1.129:8008")
        return 2
    iface = cfg.get("MULTICAST_IFACE") or cfg.get("UPSTREAM_IFACE", "")
    result = probe_multicast(mcast[0], mcast[1], iface, seconds)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cfg = load_config()
    cmd = argv[0] if argv else "serve"
    if cmd == "serve":
        serve(cfg)
        return 0
    if cmd == "setup":
        cli_setup(cfg)
        return 0
    if cmd == "status":
        return cli_status(cfg)
    if cmd == "channels":
        return cli_channels(cfg, "csv" if "--csv" in argv else "table")
    if cmd == "probe":
        if len(argv) < 2:
            print("用法：iptv-gateway probe 239.3.1.129:8008 [秒数]")
            return 2
        return cli_probe(cfg, argv[1],
                         float(argv[2]) if len(argv) > 2 else 3.0)
    if cmd in ("version", "--version", "-V"):
        print("iptv-gateway", VERSION)
        return 0
    print("用法：iptv-gateway [serve|setup|status|channels [--csv]|"
          "probe <组播地址:端口>|version]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
