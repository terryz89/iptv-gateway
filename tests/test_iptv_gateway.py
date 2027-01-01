#!/usr/bin/env python3
"""iptv-gateway tests: unit + mock operator + mock RTSP + fake multicast socket.

Run: python3 -m unittest discover -s tests -v
Real multicast group delivery and the real operator line can only be
verified on the router itself; here the join/recv/fan-out logic is
exercised with an injected fake socket.
"""
import importlib.util
import json
import os
import queue
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "iptv_gateway", os.path.join(ROOT, "files/usr/lib/iptv-gateway/iptv_gateway.py"))
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)

TS = b"\x47" + b"\x40" * 187


def rtp_packet(payload, seq=1, ext=False, pad=0):
    b0 = 0x80 | (0x10 if ext else 0) | (0x20 if pad else 0)
    header = bytes([b0, 33]) + struct.pack(">HII", seq, 0, 12345)
    if ext:
        header += struct.pack(">HH", 0xBEDE, 1) + b"\x00" * 4
    body = payload + (b"\x00" * (pad - 1) + bytes([pad]) if pad else b"")
    return header + body


class TestBasics(unittest.TestCase):
    def test_parse_multicast(self):
        self.assertEqual(m.parse_multicast("igmp://239.3.1.129:8008"),
                         ("239.3.1.129", 8008))
        self.assertEqual(m.parse_multicast("udp://@239.3.1.1:1234"),
                         ("239.3.1.1", 1234))
        self.assertIsNone(m.parse_multicast("http://192.168.1.1:8080/x"))
        self.assertIsNone(m.parse_multicast(""))

    def test_strip_rtp(self):
        self.assertEqual(m.strip_rtp(TS * 7), TS * 7)
        self.assertEqual(m.strip_rtp(rtp_packet(TS * 7)), TS * 7)
        self.assertEqual(m.strip_rtp(rtp_packet(TS, ext=True)), TS)
        self.assertEqual(m.strip_rtp(rtp_packet(TS, pad=4)), TS)
        self.assertEqual(m.strip_rtp(b"hello world!"), b"")

    def test_names_and_groups(self):
        self.assertEqual(m.epg_name("CCTV-1高清"), "CCTV1")
        self.assertEqual(m.epg_name("湖南卫视高清"), "湖南卫视")
        self.assertEqual(m.epg_name("BRTV北京卫视高清"), "北京卫视")
        self.assertEqual(m.epg_name("BRTV新闻高清"), "北京新闻")
        self.assertEqual(m.group_of("CCTV-1高清"), "央视")
        self.assertEqual(m.group_of("湖南卫视"), "卫视")
        self.assertEqual(m.group_of("BRTV新闻"), "北京")

    def test_normalize_channels(self):
        chans = m.normalize_channels([
            {"channelName": "CCTV-1高清", "channelID": "id1",
             "channelURL": "igmp://239.3.1.129:8008",
             "userChannelID": "2", "timeShift": "1"},
            {"channelName": "湖南卫视高清", "channelID": "id2",
             "channelURL": "igmp://239.3.1.130:8008",
             "userChannelID": "1", "timeShift": "0"},
        ])
        self.assertEqual([c["name"] for c in chans],
                         ["湖南卫视高清", "CCTV-1高清"])
        self.assertTrue(chans[1]["timeshift"])
        self.assertEqual(chans[1]["multicast"], "239.3.1.129:8008")

    def test_config_roundtrip_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "iptv-gateway.conf")
            cfg = dict(m.DEFAULTS, USERID="01-x-01", PASS="secret",
                       TOKEN="tok")
            m.save_config(cfg, path)
            self.assertEqual(oct(os.stat(path).st_mode)[-3:], "600")
            loaded = m.load_config(path)
            self.assertEqual(loaded["USERID"], "01-x-01")
            self.assertEqual(loaded["PORT"], "7090")

    def test_authenticator(self):
        cfg = dict(m.DEFAULTS, USERID="01-x-01", PASS="123456",
                   STBID="STB", MAC="AA:BB:CC:DD:EE:FF")
        client = m.OperatorClient(cfg)
        auth = client._authenticator("encrytoken")
        self.assertEqual(len(auth) % 16, 0)   # 8-byte 3DES blocks, hex
        self.assertEqual(auth, auth.upper())
        self.assertEqual(auth, client._authenticator("encrytoken"))

    def test_import_m3u(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".m3u", delete=False) as f:
            f.write('#EXTM3U\n#EXTINF:-1 group-title="央视",CCTV-1高清\n'
                    'udp://@239.3.1.129:8008\n'
                    '#EXTINF:-1,湖南卫视\nrtp://239.3.1.130:8008\n')
            path = f.name
        try:
            chans = m.import_m3u_channels(path)
            self.assertEqual(len(chans), 2)
            self.assertEqual(chans[0]["group"], "央视")
        finally:
            os.unlink(path)


class FakeMulticastSocket:
    def __init__(self, packets):
        self.packets = list(packets)
        self.closed = False

    def settimeout(self, _):
        pass

    def recvfrom(self, _n):
        if self.packets:
            time.sleep(0.02)
            return self.packets.pop(0), ("10.0.0.1", 8008)
        raise socket.timeout()

    def close(self):
        self.closed = True


class TestMulticastHub(unittest.TestCase):
    def test_fanout_and_probe(self):
        original = m._join_multicast
        m._join_multicast = lambda a, p, i: FakeMulticastSocket(
            [rtp_packet(TS * 7, seq=n) for n in range(20)])
        try:
            hub = m.MulticastHub("eth0")
            group, q1 = hub.subscribe("239.3.1.129", 8008)
            _g, q2 = hub.subscribe("239.3.1.129", 8008)
            self.assertEqual(q1.get(timeout=3), TS * 7)
            self.assertEqual(q2.get(timeout=3), TS * 7)
            self.assertEqual(group.stats()["clients"], 2)
            group.unsubscribe(q1)
            group.unsubscribe(q2)

            m._join_multicast = lambda a, p, i: FakeMulticastSocket(
                [rtp_packet(TS * 7, seq=n) for n in range(50)])
            result = m.probe_multicast("239.3.1.129", 8008, "eth0", 2)
            self.assertTrue(result["ok"])
            self.assertEqual(result["ts_packets"], 50)
            self.assertGreater(result["bitrate_mbps"], 0)
        finally:
            m._join_multicast = original


# ---------------------------------------------------------------- mock RTSP

class MockRTSP(threading.Thread):
    def __init__(self, redirect_first=False):
        super().__init__(daemon=True)
        self.redirect_first = redirect_first
        self.requests = []
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]

    def run(self):
        conn, _ = self.server.accept()
        conn.settimeout(10)
        buf = b""
        redirected = False
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                head, buf = buf.split(b"\r\n\r\n", 1)
                lines = head.decode().split("\r\n")
                method, url = lines[0].split(" ")[:2]
                cseq = [ln for ln in lines
                        if ln.lower().startswith("cseq:")][0].split(":")[1].strip()
                self.requests.append((method, url))
                if method == "DESCRIBE" and self.redirect_first and not redirected:
                    redirected = True
                    conn.sendall(("RTSP/1.0 302 Moved\r\nCSeq: %s\r\n"
                                  "Location: rtsp://127.0.0.1:%d/real.smil?x=1\r\n"
                                  "Content-Length: 0\r\n\r\n"
                                  % (cseq, self.port)).encode())
                    conn.close()
                    conn, _ = self.server.accept()
                    conn.settimeout(10)
                    buf = b""
                    continue
                if method == "DESCRIBE":
                    sdp = ("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=x\r\n"
                           "a=control:*\r\nm=video 0 RTP/AVP 33\r\n"
                           "a=control:trackID=1\r\n")
                    conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: %s\r\n"
                                  "Content-Type: application/sdp\r\n"
                                  "Content-Length: %d\r\n\r\n%s"
                                  % (cseq, len(sdp), sdp)).encode())
                elif method == "SETUP":
                    conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: %s\r\n"
                                  "Session: abc123;timeout=60\r\n"
                                  "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n"
                                  "Content-Length: 0\r\n\r\n" % cseq).encode())
                elif method == "PLAY":
                    conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: %s\r\n"
                                  "Content-Length: 0\r\n\r\n" % cseq).encode())
                    for seq in range(5):
                        pkt = rtp_packet(TS * 7, seq=seq)
                        conn.sendall(b"$" + bytes([0]) +
                                     struct.pack(">H", len(pkt)) + pkt)
                elif method == "TEARDOWN":
                    conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: %s\r\n"
                                  "Content-Length: 0\r\n\r\n" % cseq).encode())
                    return
                else:
                    conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: %s\r\n"
                                  "Content-Length: 0\r\n\r\n" % cseq).encode())
        except (OSError, IndexError):
            pass
        finally:
            conn.close()
            self.server.close()


class TestRTSP(unittest.TestCase):
    def test_relay(self):
        mock = MockRTSP()
        mock.start()
        stream = m.RTSPStream(
            "rtsp://127.0.0.1:%d/TVOD/x.smil?accountinfo=zz" % mock.port)
        chunks = []
        for chunk in stream:
            chunks.append(chunk)
            if len(chunks) >= 5:
                break
        stream.close()
        self.assertEqual(b"".join(chunks), TS * 35)
        methods = [r[0] for r in mock.requests]
        self.assertEqual(methods[:3], ["DESCRIBE", "SETUP", "PLAY"])

    def test_redirect(self):
        mock = MockRTSP(redirect_first=True)
        mock.start()
        stream = m.RTSPStream("rtsp://127.0.0.1:%d/old.smil" % mock.port)
        first = next(iter(stream))
        self.assertEqual(first, TS * 7)
        stream.close()

    def test_sdp_controls(self):
        agg, track = m.parse_sdp_controls(
            "v=0\r\na=control:*\r\nm=video 0 RTP/AVP 33\r\n"
            "a=control:trackID=2\r\n",
            "rtsp://10.0.0.1/TVOD/x.smil?sig=1")
        self.assertIn("trackID=2", track)


# ------------------------------------------------------------- mock operator

class MockOperator:
    """HTTP mock of the Beijing login chain + schedules."""

    def __init__(self):
        outer = self
        self.seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, obj, cookie=False):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if cookie:
                    self.send_header("Set-Cookie", "JSESSIONID=xyz; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.seen.append((self.path, body,
                                   self.headers.get("Authorization"),
                                   self.headers.get("Cookie")))
                if self.path.endswith("/bj_stb/V1/STB/open"):
                    assert body.get("action") == "Login"
                    self._reply({"encryToken": "enc1", "returnCode": 0})
                elif self.path.endswith("/userAuthenticator"):
                    assert body.get("authenticator")
                    self._reply({"userToken": "token-32-chars", "returnCode": 0})
                elif "TerminalLogin" in self.path:
                    self._reply({"data": {"encryToken": "enc2"}})
                elif self.path.endswith("/EPGAuth"):
                    self._reply({"code": 0})
                elif self.path.endswith("/index4UIOS.jsp"):
                    assert self.headers.get("Authorization") == "token-32-chars"
                    self._reply({"ResultCode": 0}, cookie=True)
                elif self.path.endswith("/channelAcquire"):
                    self._reply({"channleInfoStruct": [
                        {"channelName": "CCTV-1高清", "channelID": "id1",
                         "channelURL": "igmp://239.3.1.129:8008",
                         "userChannelID": "1", "timeShift": "1"},
                        {"channelName": "BRTV新闻高清", "channelID": "id2",
                         "channelURL": "igmp://239.3.1.200:8008",
                         "userChannelID": "2", "timeShift": "1"},
                    ]})
                elif self.path.endswith("/getPlayURL4UIOS.jsp"):
                    assert "JSESSIONID" in (self.headers.get("Cookie") or "")
                    self._reply({"URLs": [{"timeshifturl":
                                           "rtsp://127.0.0.1:9/TVOD/x.smil?sig=1"}],
                                 "ResultCode": 0})
                elif self.path.endswith("/heartBeat4UIOS.jsp"):
                    self._reply({"ResultCode": 0})
                else:
                    self._reply({}, cookie=False)

            def do_GET(self):
                outer.seen.append((self.path, None, None, None))
                if "/schedules/" in self.path:
                    self._reply({"schedules": [
                        {"title": "新闻联播",
                         "starttime": "2026-12-28 19:00:00",
                         "endtime": "2026-12-28 19:30:00"}]})
                else:
                    self._reply({})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def cfg(self, data_dir):
        base = "http://127.0.0.1:%d" % self.port
        return dict(m.DEFAULTS, USERID="01-x-01", PASS="pw", STBID="STB",
                    MAC="AA:BB:CC:DD:EE:FF", AUTH_SRV=base, EPG_SRV=base,
                    UIOS_SRV=base, UPSTREAM_IFACE="", DATA_DIR=data_dir,
                    TOKEN="testtoken", EPG_DAYS_BEFORE="1",
                    EPG_DAYS_AFTER="0", ADMIN_PASS="testpass")


class TestGatewayIntegration(unittest.TestCase):
    def setUp(self):
        self.mock = MockOperator()
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = self.mock.cfg(self.tmp.name)
        self.gateway = m.Gateway(self.cfg)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), m.make_handler(self.gateway))
        self.port = self.server.server_address[1]
        self.cfg["PORT"] = str(self.port)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.mock.server.shutdown()
        self.tmp.cleanup()

    def get(self, path):
        with urllib.request.urlopen(
                "http://127.0.0.1:%d%s" % (self.port, path),
                timeout=10) as r:
            return r.status, r.read().decode()

    def test_login_playlist_epg(self):
        self.gateway.login_and_warm()
        # EPG warms in a thread; wait for it
        for _ in range(50):
            if self.gateway._epg["programmes"]:
                break
            time.sleep(0.1)
        status, playlist = self.get("/playlist.m3u")
        self.assertEqual(status, 200)
        self.assertIn('catchup="default"', playlist)
        self.assertIn("/tv?ch=id1&b={utc:YmdHMS}", playlist)
        self.assertIn("/udp/239.3.1.129:8008", playlist)
        self.assertIn("tvg-name=\"CCTV1\"", playlist)
        self.assertIn("tvg-name=\"北京新闻\"", playlist)

        _s, mcast = self.get("/multicast.m3u")
        self.assertIn("239.3.1.200:8008", mcast)
        _s, rows = self.get("/multicast.json")
        self.assertEqual(len(json.loads(rows)), 2)
        _s, csv_text = self.get("/multicast.csv")
        self.assertIn("udp://@239.3.1.129:8008", csv_text)

        _s, epg = self.get("/epg.xml")
        self.assertIn("新闻联播", epg)
        self.assertIn('channel="CCTV1"', epg)

        _s, status_json = self.get("/api/status")
        st = json.loads(status_json)
        self.assertEqual(st["channels"], 2)
        self.assertTrue(st["logged_in"])

        _s, html = self.get("/")
        self.assertIn("组播获取", html)

    def test_epg_zero_refresh_keeps_cache(self):
        self.gateway._epg = {"at": 12345, "xml": "<tv>old</tv>",
                             "programmes": 7}
        self.gateway.operator.channels = m.normalize_channels([
            {"channelName": "CCTV-1高清", "channelID": "id1",
             "channelURL": "igmp://239.3.1.129:8008",
             "userChannelID": "1", "timeShift": "1"}])
        self.gateway.operator.fetch_schedule = lambda cid, day: []
        self.gateway._refresh_epg()
        self.assertEqual(self.gateway._epg["programmes"], 7)
        self.assertEqual(self.gateway._epg["at"], 12345)
        self.assertIn("old", self.gateway._epg["xml"])

    def test_admin_cookie_and_login(self):
        v = m.admin_cookie_value("admin", "secret")
        self.assertTrue(m.admin_cookie_ok("admin", "secret", v))
        self.assertFalse(m.admin_cookie_ok("admin", "wrong", v))
        self.assertFalse(m.admin_cookie_ok("admin", "", v))
        self.assertFalse(m.admin_cookie_ok("admin", "secret", "garbage"))
        expired = m.admin_cookie_value("admin", "secret", expiry=1000)
        self.assertFalse(m.admin_cookie_ok("admin", "secret", expired))
        self.cfg["ADMIN_PASS"] = "secret"
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/admin_login" % self.port,
            data=json.dumps({"username": "admin", "password": "secret"}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("iptv_admin=", r.headers.get("Set-Cookie", ""))
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/admin_login" % self.port,
            data=json.dumps({"username": "admin", "password": "nope"}).encode(),
            headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(cm.exception.code, 401)

    def test_admin_first_setup(self):
        self.cfg["ADMIN_PASS"] = ""
        _s, html = self.get("/")
        self.assertIn("首次使用", html)
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/admin_setup" % self.port,
            data=json.dumps({"username": "dylan",
                             "password": "secret1"}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            self.assertEqual(r.status, 200)
        self.assertEqual(self.cfg["ADMIN_USER"], "dylan")
        self.assertEqual(self.cfg["ADMIN_PASS"], "secret1")
        # second setup is refused
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(cm.exception.code, 409)

    def test_merge_channels(self):
        chans = m.normalize_channels([
            {"channelName": "BRTV影视", "channelID": "sd",
             "channelURL": "igmp://239.3.1.1:8008",
             "userChannelID": "10", "timeShift": "1"},
            {"channelName": "BRTV影视高清", "channelID": "hd",
             "channelURL": "igmp://239.3.1.2:8008",
             "userChannelID": "11", "timeShift": "1"},
            {"channelName": "湖南卫视4K超高清", "channelID": "4k",
             "channelURL": "igmp://239.3.1.3:8008",
             "userChannelID": "20", "timeShift": "0"},
            {"channelName": "湖南卫视高清", "channelID": "hnhd",
             "channelURL": "igmp://239.3.1.4:8008",
             "userChannelID": "21", "timeShift": "1"},
        ])
        merged = m.merge_channels(chans)
        # 4K stays separate; only HD/SD merge
        self.assertEqual(len(merged), 3)
        primary, cands = merged[0]
        self.assertEqual([c["id"] for c in cands], ["hd", "sd"])
        by_id = {p["id"]: c for p, c in merged}
        self.assertEqual([c["id"] for c in by_id["4k"]], ["4k"])
        self.assertEqual([c["id"] for c in by_id["hnhd"]], ["hnhd"])
        # 4K EPG id keeps its marker, HD/SD share the base name
        self.assertIn("4K", m.epg_name("湖南卫视4K超高清"))
        self.assertEqual(m.epg_name("湖南卫视高清"), "湖南卫视")
        self.assertEqual(m.epg_name("BRTV北京卫视超高清HDR"),
                         "北京卫视超高清HDR")
        self.gateway.operator.channels = chans
        playlist = self.gateway.playlist("192.168.8.1")
        self.assertEqual(playlist.count("#EXTINF"), 3)
        self.assertIn("/udp/239.3.1.2:8008", playlist)
        self.assertNotIn("/live?ch=", playlist)
        self.assertIn("BRTV影视高清", playlist)
        # pick_live falls back when the HD line probes dead
        self.gateway._live_probe_cache = {
            "239.3.1.2:8008": (9999999999, False),
            "239.3.1.1:8008": (9999999999, True)}
        import time as _t
        self.gateway._live_probe_cache = {
            k: (_t.time(), v[1])
            for k, v in self.gateway._live_probe_cache.items()}
        self.assertEqual(self.gateway.pick_live("hd")["id"], "sd")

    def test_token_urls(self):
        self.gateway.operator.channels = m.normalize_channels([
            {"channelName": "CCTV-1高清", "channelID": "id1",
             "channelURL": "igmp://239.3.1.129:8008",
             "userChannelID": "1", "timeShift": "1"}])
        # Query-token subscription remains compatible and catchup
        # URLs carry the token in the path, but EPG is public:
        # x-tvg-url never carries the token.
        _s, playlist = self.get("/playlist.m3u?token=testtoken")
        self.assertIn('x-tvg-url="http://127.0.0.1:%d/epg.xml"'
                      % self.port, playlist)
        self.assertNotIn("/t/testtoken/epg.xml", playlist)
        self.assertNotIn("epg.xml?token=", playlist)
        self.assertIn("/t/testtoken/tv?ch=id1", playlist)
        self.assertNotIn("token=testtoken", playlist)

        _s, playlist = self.get("/t/testtoken/playlist.m3u")
        self.assertIn("/t/testtoken/tv?ch=id1", playlist)

        # With LAN exemption off, path token is required externally.
        self.cfg["LAN_EXEMPT"] = "0"
        for path in ("/playlist.m3u", "/t/wrong/playlist.m3u",
                     "/t/testtoken/api/status"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self.get(path)
            self.assertEqual(cm.exception.code, 403)
        _s, playlist = self.get("/t/testtoken/playlist.m3u")
        self.assertIn("/t/testtoken/tv?ch=id1", playlist)

        # EPG alone is public: no token (and even a stale token
        # left in a cached URL) still pulls it externally.
        for path in ("/epg.xml", "/epg.xml?token=stale",
                     "/t/wrong/epg.xml"):
            status, _epg = self.get(path)
            self.assertEqual(status, 200, path)

    def test_symbolic_switch_drives_home_and_external_playlists(self):
        self.gateway.operator.channels = m.normalize_channels([
            {"channelName": "CCTV-1高清", "channelID": "id1",
             "channelURL": "igmp://239.3.1.129:8008",
             "userChannelID": "1", "timeShift": "1"}])
        self.cfg["LIVE_MODE"] = "rtp2httpd"

        # On: LAN/home and token/external channel URLs are /play/.
        self.cfg["SYMBOLIC_PLAY"] = "1"
        _s, home = self.get("/playlist.m3u")
        self.assertIn(":%d/play/id1" % self.port, home)
        self.assertNotIn(":5140/udp/", home)
        _s, external = self.get("/t/testtoken/playlist.m3u")
        self.assertIn("/t/testtoken/play/id1", external)
        self.assertNotIn(":5140/udp/", external)

        # Off: both go direct via rtp2httpd; token URLs still sync.
        self.cfg["SYMBOLIC_PLAY"] = "0"
        _s, home = self.get("/playlist.m3u")
        self.assertIn(":5140/udp/239.3.1.129:8008", home)
        self.assertNotIn("/play/id1", home)
        _s, external = self.get("/playlist.m3u?token=testtoken")
        self.assertIn(":5140/udp/239.3.1.129:8008", external)
        self.assertIn('x-tvg-url="http://127.0.0.1:%d/epg.xml"'
                      % self.port, external)
        self.assertNotIn("/t/testtoken/epg.xml", external)
        self.assertNotIn("/play/id1", external)

        # Subscription rows carry no channel-address mode annotation.
        _s, admin = self.get("/")
        self.assertNotIn("lanmode", admin)
        self.assertNotIn("extmode", admin)
        self.assertNotIn("频道地址：/play/ 符号播放", admin)
        self.assertNotIn("频道地址：rtp2httpd 直连", admin)
        self.assertNotIn("频道地址：内置直连", admin)
        self.assertIn("公网订阅", admin)
        self.assertNotIn("外网订阅", admin)

    def test_token_mode_dropdown_and_dynamic_urls(self):
        self.assertEqual(m.DEFAULTS["TOKEN_MODE"], "content")
        _s, admin = self.get("/")
        self.assertIn('name="TOKEN_MODE"', admin)
        self.assertIn('value="content"', admin)
        self.assertIn('value="link"', admin)
        self.assertIn("内容式（订阅 ?token=", admin)
        self.assertIn("链接式（订阅 /t/令牌/playlist.m3u）", admin)
        self.assertIn('id="tokennote"', admin)
        self.assertIn("renderUrls({TOKEN_MODE:this.value})", admin)
        self.assertIn("/playlist.m3u?token=", admin)
        self.assertIn("/t/'+t+'/playlist.m3u", admin)
        # EPG address on the admin page never carries a token,
        # whichever token mode is selected.
        self.assertIn("$('epgurl').textContent=base+'/epg.xml';", admin)
        self.assertNotIn("/epg.xml?token=", admin)
        self.assertNotIn("/t/'+t+'/epg.xml", admin)

    def test_admin_copy_fallback_for_http_lan(self):
        _s, admin = self.get("/")
        self.assertIn("copyText('exturl',this)", admin)
        self.assertIn("window.isSecureContext", admin)
        self.assertIn("document.execCommand('copy')", admin)
        self.assertIn("已复制", admin)

    def test_luci_enabled_switch(self):
        with open(os.path.join(
                ROOT, "files/www/luci-static/resources/view"
                "/iptv-gateway.js")) as f:
            js = f.read()
        self.assertIn("启用 ENABLED", js)
        self.assertIn("body.ENABLED = enabledInput.checked ? '1' : '0'", js)
        self.assertNotIn("body.ENABLED = '1'", js)
        self.assertIn("已停用", js)

    def test_enabled_checkbox_disables_streams_but_keeps_admin(self):
        _s, admin = self.get("/")
        self.assertNotIn('name="ENABLED"', admin)
        self.assertNotIn("勾选 = 启用；取消勾选 = 停用", admin)
        self.assertTrue(m.cfg_enabled({"ENABLED": "1"}))
        self.assertFalse(m.cfg_enabled({"ENABLED": "0"}))

        self.cfg["ENABLED"] = "0"
        _s, status = self.get("/api/status")
        self.assertFalse(json.loads(status)["enabled"])
        _s, health = self.get("/health")
        self.assertFalse(json.loads(health)["enabled"])
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/playlist.m3u")
        self.assertEqual(cm.exception.code, 503)

        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/login" % self.port,
            data=b"{}", headers={"Content-Type": "application/json"},
            method="POST")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(cm.exception.code, 503)

    def test_path_token_redacted_from_logs(self):
        message = m.redact_access_token(
            'GET /t/testtoken/playlist.m3u?token=testtoken HTTP/1.1')
        self.assertNotIn("testtoken", message)
        self.assertIn("/t/***/playlist.m3u", message)

    def test_catchup_fallback_redirect(self):
        # signed URL points at a dead RTSP port -> builtin fails ->
        # 302 fallback to rtp2httpd path
        self.gateway.login_and_warm()
        self.cfg["FALLBACK_RTP2HTTPD"] = "1"
        self.cfg["LAN_EXEMPT"] = "0"
        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open("http://127.0.0.1:%d/t/testtoken/tv?ch=id1"
                        "&b=20261228110000&e=20261228113000" % self.port,
                        timeout=10)
            self.fail("expected redirect")
        except urllib.error.HTTPError as ex:
            self.assertEqual(ex.code, 302)
            location = ex.headers["Location"]
            self.assertIn(":5140/rtsp/127.0.0.1/TVOD/x.smil", location)
            # UTC 11:00 -> local playseek 19:00
            self.assertIn("playseek=20261228190000-20261228193000", location)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestLoginRobustness(unittest.TestCase):
    def test_connect_bound_binds_before_connect(self):
        events = []

        class FakeSock:
            def settimeout(self, _):
                events.append("timeout")

            def setsockopt(self, *_a):
                events.append("bind-device")

            def bind(self, _a):
                events.append("bind-source")

            def connect(self, _a):
                events.append("connect")

            def close(self):
                events.append("close")

        real_socket, real_gai = m.socket.socket, m.socket.getaddrinfo
        m.socket.socket = lambda *a: FakeSock()
        m.socket.getaddrinfo = lambda *a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("210.13.0.147", 8080))]
        try:
            m.connect_bound("210.13.0.147", 8080, 5, "eth0")
        finally:
            m.socket.socket, m.socket.getaddrinfo = real_socket, real_gai
        self.assertLess(events.index("bind-device"),
                        events.index("connect"))

    def test_ensure_login_single_flight(self):
        cfg = dict(m.DEFAULTS, USERID="01-x-01", PASS="pw",
                   STBID="STB", MAC="AA:BB:CC:DD:EE:FF")
        client = m.OperatorClient(cfg)
        calls = []

        def fake_login():
            calls.append(1)
            time.sleep(0.2)
            with client.lock:
                client.token = "tok"
                client.opener = object()
                client.login_at = time.time()
            return []

        client.login = fake_login
        threads = [threading.Thread(target=client.ensure_login)
                   for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(calls), 1)

    def test_login_failure_backoff(self):
        cfg = dict(m.DEFAULTS, USERID="01-x-01", PASS="pw",
                   STBID="STB", MAC="AA:BB:CC:DD:EE:FF")
        client = m.OperatorClient(cfg)
        calls = []

        def failing_login():
            calls.append(1)
            raise RuntimeError("timed out")

        client.login = failing_login
        for _ in range(3):
            with self.assertRaises(RuntimeError):
                client.ensure_login()
        self.assertEqual(len(calls), 1)   # backoff, no hammering


class TestLogsEndpointNoDeadlock(unittest.TestCase):
    def test_api_logs_responds(self):
        # Regression: /api/logs held _log_lock across the response,
        # whose log_message re-acquired it and wedged the service.
        import urllib.request
        from http.server import ThreadingHTTPServer
        cfg = dict(m.DEFAULTS, TOKEN="tok", DATA_DIR=tempfile.mkdtemp())
        gateway = m.Gateway(cfg)
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     m.make_handler(gateway))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            for path in ("/api/logs", "/api/status", "/health"):
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d%s" % (port, path),
                        timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    r.read()
        finally:
            server.shutdown()
