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

VERSION = "1.4.1"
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
    "ADMIN_USER": "admin",          # web admin username for external login
    "ADMIN_PASS": "",               # web admin password for external
                                    # login; empty = external admin off
    "LAN_EXEMPT": "1",              # private-IP clients need no token
    # playback modes: builtin | rtp2httpd
    "LIVE_MODE": "builtin",
    "CATCHUP_MODE": "builtin",
    "RTP2HTTPD_PORT": "5140",
    "FALLBACK_RTP2HTTPD": "1",
    "MERGE_CHANNELS": "1",          # merge HD/SD duplicates in playlist,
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
<p>首次使用，请设置管理账号和密码。设置后可从外网登录管理页。</p>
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
        channels.append({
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
        q = queue.Queue(maxsize=1024)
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
    seconds = max(0.5, min(float(seconds), 10.0))
    sock = _join_multicast(addr, port, iface)
    sock.settimeout(0.5)
    packets = ts_packets = raw_bytes = ts_bytes = 0
    first_at = None
    deadline = time.time() + seconds
    try:
        while time.time() < deadline:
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
                           "results": {}}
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
    def playlist(self, host, token=""):
        cfg = self.cfg
        port = cfg_int(cfg, "PORT", 7090)
        prefix = token_path_prefix(token)
        epg_url = "http://%s:%d%s/epg.xml" % (host, port, prefix)
        lines = ['#EXTM3U x-tvg-url="%s"' % epg_url]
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
            lines.append(
                '#EXTINF:-1 tvg-id="%s" tvg-name="%s" group-title="%s"%s,%s'
                % (primary["epg_name"], primary["epg_name"],
                   primary["group"], catch, display))
            if len(cands) > 1:
                # merged HD/SD: direct URL of the line chosen from
                # background probe results (highest resolution that
                # carries traffic). No probe/redirect at open time.
                chosen = self.chosen_line(cands)
                if cfg.get("LIVE_MODE") == "rtp2httpd":
                    lines.append("http://%s:%d/udp/%s" % (
                        host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                        chosen["multicast"]))
                else:
                    lines.append("http://%s:%d%s/udp/%s" % (
                        host, port, prefix, chosen["multicast"]))
            elif cfg.get("LIVE_MODE") == "rtp2httpd":
                lines.append("http://%s:%d/udp/%s" % (
                    host, cfg_int(cfg, "RTP2HTTPD_PORT", 5140),
                    primary["multicast"]))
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
                if self.enabled:
                    for _primary, cands in merge_channels(
                            self.operator.channels):
                        if len(cands) < 2:
                            continue
                        for c in cands:
                            mcast = parse_multicast(c["multicast"])
                            ok = False
                            if mcast:
                                try:
                                    ok = probe_multicast(
                                        mcast[0], mcast[1],
                                        self.hub.iface, seconds=1.5,
                                        early_ok=20)["ok"]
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
                                seconds=1.5, early_ok=20)["ok"]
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
            with concurrent.futures.ThreadPoolExecutor(8) as ex:
                for rows in ex.map(fetch, tasks):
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
    def start_probe_all(self, seconds=2.0):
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
        self._probe_job = {"running": True, "done": 0,
                           "total": len(targets), "results": {}}
        iface = self.hub.iface

        def work():
            for name, mcast in targets:
                addr, port = mcast.rsplit(":", 1)
                try:
                    result = probe_multicast(addr, int(port), iface, seconds)
                except Exception as ex:
                    result = {"addr": mcast, "ok": False, "error": str(ex)}
                result["name"] = name
                self._probe_job["results"][mcast] = result
                self._probe_job["done"] += 1
            self._probe_job["running"] = False
            ok = sum(1 for r in self._probe_job["results"].values()
                     if r.get("ok"))
            log("probe all done: %d/%d alive" % (ok, len(targets)))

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
            "epg_programmes": self._epg["programmes"],
            "epg_age_s": int(time.time() - self._epg["at"])
                         if self._epg["at"] else None,
            "active_multicast": self.hub.stats(),
            "probe_job": {k: self._probe_job[k]
                          for k in ("running", "done", "total")},
        }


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
            if self._is_lan() and cfg.get("LAN_EXEMPT") == "1":
                return True
            if path_token_ok:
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
                if path_token_present and not path_token_ok:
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
                        path.startswith(("/udp/", "/rtp/")):
                    if not gateway.enabled:
                        return self._send(503, "iptv-gateway is disabled")
                    if not self._stream_authorized(q, path_token_ok):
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
                    "results": list(job["results"].values())})
            if path == "/api/config":
                out = {k: cfg.get(k, "") for k in DEFAULTS}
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
                return self._send(200, gateway.playlist(host, token),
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
                self.wfile.write(first)
                while True:
                    try:
                        chunk = client_q.get(timeout=20)
                    except queue.Empty:
                        break
                    self.wfile.write(chunk)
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
                        float(body.get("seconds", 2)))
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
            for key in DEFAULTS:
                if key in body and body[key] is not None:
                    value = str(body[key]).strip()
                    if key in ("PASS", "ADMIN_PASS") and value == "":
                        continue          # empty = keep existing
                    if key in ("ENABLED", "MERGE_CHANNELS"):
                        value = "1" if value.lower() in (
                            "1", "true", "yes", "on") else "0"
                    cfg[key] = value
            if body.get("generate_token"):
                cfg["TOKEN"] = secrets.token_hex(16)
            save_config(cfg)
            log("config saved via web UI")
            self._json(200, {"ok": True, "restarting": True})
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
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.ok{color:#137333}.bad{color:#b3261e}.muted{color:#5a6b7c;font-size:12px}
pre{background:#0f1b29;color:#cfe3f5;padding:12px;border-radius:8px;
overflow:auto;font-size:12px;max-height:260px}
a{color:#1450a0}
</style></head><body>
<header><h1>IPTV Gateway</h1>
<p>直播组播获取 + 回看签名 + 节目单，一个服务搞定</p></header>
<main>
<div class="card"><h2>状态</h2><div class="grid" id="stats"></div>
<p class="muted" id="statusline"></p>
<button onclick="loadStatus()">刷新状态</button>
<button class="ghost" onclick="doLogin()">重新登录并获取频道/组播</button></div>

<div class="card"><h2>订阅地址（填到 APTV 等播放器）</h2>
<p>家里用：<span class="mono" id="lanurl"></span>
<button class="small ghost" onclick="copyText('lanurl',this)">复制</button></p>
<p>出门用（把局域网 IP 换成 DDNS 域名）：<span class="mono" id="exturl"></span>
<button class="small ghost" onclick="copyText('exturl',this)">复制</button></p>
<p>纯组播列表：<span class="mono" id="mcasturl"></span>
<button class="small ghost" onclick="copyText('mcasturl',this)">复制</button></p>
<p>节目单 EPG：<span class="mono" id="epgurl"></span>
<button class="small ghost" onclick="copyText('epgurl',this)">复制</button></p>
<p class="muted">外网地址把令牌放在路径里（<span class="mono">/t/令牌/playlist.m3u</span>），
避免 APTV 丢掉 <span class="mono">?token=</span> 查询参数；带令牌的地址等于钥匙，
不要公开分享。在家不要用 DDNS 域名版（绕公网回程会被挡）。</p></div>

<div class="card"><h2>配置</h2><form id="cfgform" onsubmit="return saveCfg(event)">
<p><label class="checklabel"><input type="checkbox" name="ENABLED" value="1">启用 IPTV Gateway</label></p>
<p><label class="checklabel"><input type="checkbox" name="MERGE_CHANNELS" value="1">合并高清/标清同名频道（4K 单独列；优先高清，不通自动降级）</label></p>
<div class="row">
<div><label>业务账号 USERID（形如 01-xxxxxxxxxxx-01）</label>
<input name="USERID" autocomplete="off"></div>
<div><label>业务密码 PASS（留空表示不修改）</label>
<input name="PASS" type="password" autocomplete="new-password"></div>
</div><div class="row">
<div><label>机顶盒 STBID</label><input name="STBID" autocomplete="off"></div>
<div><label>机顶盒 MAC</label><input name="MAC" autocomplete="off"
placeholder="AA:BB:CC:DD:EE:FF"></div>
</div><div class="row">
<div><label>光猫侧接口 UPSTREAM_IFACE</label><input name="UPSTREAM_IFACE"></div>
<div><label>机顶盒侧 IP STB_IP（留空自动取上游接口地址）</label><input name="STB_IP"></div>
</div><div class="row">
<div><label>服务端口 PORT</label><input name="PORT" inputmode="numeric"></div>
<div><label>外网访问令牌 TOKEN</label><input name="TOKEN" autocomplete="off"></div>
<div><label>管理账号 ADMIN_USER（外网登录管理页）</label>
<input name="ADMIN_USER" autocomplete="username"></div>
<div><label>管理密码 ADMIN_PASS（外网登录管理页，留空不修改）</label>
<input name="ADMIN_PASS" type="password" autocomplete="new-password"></div>
</div><div class="row">
<div><label>直播模式（builtin=内置组播转单播 / rtp2httpd=借道，带 FCC 快换台）</label>
<select name="LIVE_MODE"><option value="builtin">builtin 内置</option>
<option value="rtp2httpd">rtp2httpd</option></select></div>
<div><label>回看模式（builtin=内置 RTSP 中继 / rtp2httpd=借道）</label>
<select name="CATCHUP_MODE"><option value="builtin">builtin 内置</option>
<option value="rtp2httpd">rtp2httpd</option></select></div>
</div>
<button type="submit">保存并应用</button>
<button type="button" class="ghost" onclick="genToken()">生成新令牌并保存</button>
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
<thead><tr><th>号</th><th>频道</th><th>分组</th><th>组播地址</th>
<th>回看</th><th>探测</th></tr></thead><tbody id="channels"></tbody>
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
  $('statusline').textContent=(s.enabled?'已启用':'已停用')+' · 版本 '+s.version+' · 上游接口 '+s.upstream_iface+
   '（'+(s.upstream_ip||'无地址')+'）· 直播 '+s.live_mode+' · 回看 '+
   s.catchup_mode+' · 令牌 '+(s.token_set?'已设置':'未设置，外网将被拒绝')+
   (s.last_error?' · 最近错误：'+s.last_error:'');
  const base=location.protocol+'//'+location.hostname+':'+s.port;
  $('lanurl').textContent=base+'/playlist.m3u';
  $('mcasturl').textContent=base+'/multicast.m3u';
  $('epgurl').textContent=base+'/epg.xml';
 }catch(e){$('statusline').textContent='状态读取失败：'+e.message}
}
async function loadCfg(){const c=await jget('/api/config');
 const f=$('cfgform');for(const k in c){if(f.elements[k])f.elements[k].value=c[k]||''}
 if(c.pass_set)f.elements.PASS.placeholder='已设置，留空不修改';
 if(c.admin_pass_set)f.elements.ADMIN_PASS.placeholder='已设置，留空不修改';
 f.elements.ENABLED.checked=c.ENABLED!=='0';
 f.elements.MERGE_CHANNELS.checked=c.MERGE_CHANNELS!=='0';
 const base=location.protocol+'//'+location.hostname+':'+(c.PORT||7090);
 $('exturl').textContent=c.TOKEN?base+'/t/'+encodeURIComponent(c.TOKEN)+'/playlist.m3u':'未设置令牌';}
function cfgBody(){const f=$('cfgform'),b={};
 for(const el of f.elements){if(el.name)b[el.name]=el.type==='checkbox'?(el.checked?'1':'0'):el.value}return b}
async function saveCfg(ev){ev.preventDefault();
 try{await jpost('/api/config',cfgBody());
  $('cfgmsg').textContent='已保存，服务重启中，几秒后刷新页面。';
 }catch(e){$('cfgmsg').textContent='保存失败：'+e.message}return false}
async function genToken(){const b=cfgBody();b.generate_token=true;
 try{await jpost('/api/config',b);
  $('cfgmsg').textContent='新令牌已生成并保存，服务重启中；旧的外网订阅地址随即失效，需重新生成。';
 }catch(e){$('cfgmsg').textContent='失败：'+e.message}}
async function doLogin(){try{await jpost('/api/login');
 await loadStatus();await loadChannels();alert('登录成功，频道/组播已更新');
 }catch(e){alert('登录失败：'+e.message)}}
async function loadChannels(){const rows=await jget('/api/channels');
 $('channels').innerHTML=rows.filter(c=>c.multicast).map(c=>
  '<tr><td>'+c.number+'</td><td>'+c.name+'</td><td>'+c.group+
  '</td><td class="mono">'+c.multicast+'</td><td>'+(c.timeshift?'✓':'')+
  '</td><td><button class="small ghost" onclick="probeOne(this,\''+
  c.multicast+'\')">探测</button> <span class="muted"></span></td></tr>').join('')}
async function probeOne(btn,addr){const span=btn.nextElementSibling;
 span.textContent='探测中…';
 try{const r=await jpost('/api/probe',{addr:addr,seconds:3});
  span.innerHTML=r.ok?'<span class="ok">通 '+r.bitrate_mbps+' Mbps</span>'
   :'<span class="bad">无数据</span>';
 }catch(e){span.innerHTML='<span class="bad">'+e.message+'</span>'}}
let probeTimer=null;
async function probeAll(){await jpost('/api/probe_all',{seconds:2});
 $('probeinfo').textContent='探测中…';
 clearInterval(probeTimer);
 probeTimer=setInterval(async()=>{const j=await jget('/api/probe_all');
  const ok=j.results.filter(r=>r.ok).length;
  $('probeinfo').textContent='已探测 '+j.done+'/'+j.total+'，通 '+ok+' 个'+
   (j.running?'':'（完成）');
  if(!j.running)clearInterval(probeTimer)},1500)}
async function loadLogs(){const rows=await jget('/api/logs');
 $('logs').textContent=rows.join('\n')||'暂无日志'}
loadStatus();loadCfg();loadChannels();loadLogs();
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
        print("已生成外网访问令牌（在 Web 管理页可查看/更换）")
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
