"""判定の部分のテスト。外へは通信しない（このテスト自身が立てる 127.0.0.1 のサーバーにだけつなぐ）。

実行: python3 -m unittest discover -s tests
"""
from __future__ import annotations

import http.server
import json
import plistlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from email.message import Message
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scan  # noqa: E402
from sscan import dns, localnet, report, web  # noqa: E402
from sscan.common import Result  # noqa: E402


def dump(r: Result) -> str:
    return json.dumps([f.to_dict() for f in r.findings] + [c.to_dict() for c in r.coverage], ensure_ascii=False)


def headers(**kw) -> Message:
    m = Message()
    for k, v in kw.items():
        m[k.replace("_", "-")] = v
    return m


# ---------------- web: 画面内だけの合言葉 ----------------

class ClientPassword(unittest.TestCase):
    FIELD = '<input type="password" id="pw">'

    def signs(self, script: str, field: str = FIELD):
        return web.client_password_signs(f"<html><body>{field}<script>{script}</script></body></html>")

    def test_value_compared_to_literal(self):
        s = self.signs("if (document.getElementById('pw').value === 'open-sesame-1') { show(); }")
        self.assertTrue(s["compare"])
        self.assertFalse(s["crypto"])
        self.assertNotIn("open-sesame-1", json.dumps(s))  # 合言葉の値は持ち帰らない

    def test_named_constant_and_passish_variable(self):
        self.assertTrue(self.signs('const PASSWORD = "abc12345"; function go(v) { if (v === PASSWORD) open(); }')["compare"])
        self.assertTrue(self.signs('var pass = el.value; if (pass == "letmein") open();')["compare"])
        self.assertTrue(self.signs('const SECRETS = ["aaa111", "bbb222"]; if (SECRETS.includes(v)) open();')["compare"])

    def test_not_a_fixed_password(self):
        self.assertFalse(self.signs("if (pw.value !== pw2.value) alert('不一致');")["compare"])  # 確認用の再入力
        self.assertFalse(self.signs('if (e.key === "Enter") go(); if (typeof x === "undefined") return;')["compare"])
        self.assertFalse(self.signs('passwordInput.type = passwordInput.type === "password" ? "text" : "password";')["compare"])
        self.assertFalse(self.signs('const passwordLabel = "パスワードを入力";')["compare"])  # 比べていない定数

    def test_compare_far_into_a_long_script_is_still_read(self):
        s = self.signs(" " * 700_000 + "if (pw.value === 'open-sesame-1') show();")
        self.assertEqual((s["compare"], s["inline"]), (True, True))  # 途中で切って「スクリプトなし」と取り違えない

    def test_unrelated_word_is_not_a_crypto_trace(self):
        s = self.signs("const label = 'decrypt'; if (pw.value === 'open-sesame-1') show();")
        self.assertEqual((s["compare"], s["crypto"]), (True, False))  # 「decrypt」という語があるだけでは見逃さない

    def test_crypto_and_no_field_and_external(self):
        s = self.signs("crypto.subtle.digest('SHA-256', buf).then(h => { if (hex(h) === 'e3b0c44298fc1c149afbf4c8996fb924') open(); })")
        self.assertTrue(s["crypto"])
        self.assertIsNone(self.signs("if (a.value === 'xyz123') go();", field="<input type='text'>"))
        s = web.client_password_signs('<input type="password"><script src="/app.js"></script><script type="application/json">{"a": "b"}</script>')
        self.assertEqual((s["compare"], s["external"], s["inline"]), (False, True, False))
        # 合言葉の欄は type=password とは限らない（ラベルや名前で見分ける）
        self.assertTrue(web.client_password_signs('<label for="k">合言葉</label><input id="k" type="text"><script>if (k.value === "himitsu-1") go();</script>')["compare"])
        self.assertIsNotNone(web.client_password_signs('<input type="text" name="passcode">'))
        self.assertIsNone(web.client_password_signs('<p>パスワードは別途お送りします</p><input type="search">'))

    def test_large_hostile_pages_stay_fast(self):
        # 外から取ってきたHTMLに当てるので、後戻りで固まる入力が無いことを確かめる
        field = '<input type="password">'
        docs = [field + "<script>" * 80000, "<title>" * 80000, "<title " * 80000, "<input " * 80000, "<label>" * 80000,
                field + "<script>" + "pass." * 100000 + "</script>", field + "<script>" + "a." * 250000 + "</script>",
                field + "<script>" + 'const pass1 = "aaaa"; ' * 20000 + "</script>", field + "<script>pass" + " " * 400000 + "== 'x'</script>"]
        started = time.monotonic()
        for doc in docs:
            web.client_password_signs(doc)
            web.page_title(doc)
        self.assertLess(time.monotonic() - started, 10)

    def test_title(self):
        self.assertEqual(web.page_title("<head><TITLE>\n 受講状況 &amp; 進み具合\n</TITLE></head>"), "受講状況 & 進み具合")
        self.assertEqual(web.page_title("<p>no title</p>"), "")


# ---------------- web: <プロジェクト名>.vercel.app ----------------

SECRET_PAGE = ('<title>受講状況ボード（社内用）</title><input type="password" id="pw">'
               "<script>if (pw.value === 'hunter2-demo') { reveal(); }</script><p>taro@example.com</p>").encode()
PAGES = {
    "https://example-open.vercel.app/": (200, headers(content_type="text/html; charset=utf-8"), b"<title>Example LP</title>"),
    "https://example-secret.vercel.app/": (200, headers(content_type="text/html; charset=utf-8"), SECRET_PAGE),
    "https://example-auth.vercel.app/": (401, headers(), b""),
    "https://example-sso.vercel.app/": (302, headers(location="https://vercel.com/sso-api?url=x"), b""),
    "https://example-custom.vercel.app/": (308, headers(location="https://www.example.com/"), b""),
    "https://example-lang.vercel.app/": (307, headers(location="/ja"), b""),
    "https://example-lang.vercel.app/ja": (200, headers(content_type="text/html"), b"<title>Example JA</title>"),
    "https://example-bot.vercel.app/": (403, headers(x_vercel_mitigated="challenge"), b""),
    "https://example-login.vercel.app/": (200, headers(content_type="text/html"), b'<title>Login</title><input type="password"><script src="/_next/app.js"></script>'),
    "https://example-loop.vercel.app/": (307, headers(location="/a"), b""),
    "https://example-loop.vercel.app/a": (307, headers(location="/b"), b""),
    "https://example-loop.vercel.app/b": (307, headers(location="/a"), b""),
    "https://example-mixed.vercel.app/": (200, headers(content_type="text/html"),
                                          b'<input type="password" id="pw"><script>if (pw.value === "abc12345") go(); crypto.subtle.digest("SHA-256", x);</script>'),
    "https://example-gate.vercel.app/": (200, headers(content_type="text/html; charset=utf-8"),
                                   '<title>ご案内（限定公開）</title><form method="POST" action="/view"><label for="k">合言葉</label><input id="k" name="k" type="text"></form>'.encode()),
}


def fake_get(url, follow=True, limit=4096, timeout=15):
    status, hdrs, body = PAGES[url]
    return status, hdrs, body[:limit], url


class VercelApp(unittest.TestCase):
    def run_check(self, hosts, total=50):
        r = Result()
        with mock.patch.object(web, "_get", fake_get):
            web._vercel_app_check(r, {"vercel_app_workers": 1}, "example-inc", [(h, "カスタムドメイン以外を保護") for h in hosts], web._Budget(total))
        return r

    def test_states_and_findings(self):
        hosts = [k.split("/")[2] for k in PAGES if k.endswith(".vercel.app/")]
        r = self.run_check(hosts)
        got = {(f.target, f.severity, f.title) for f in r.findings}
        self.assertIn(("example-open.vercel.app", "info", web.APP_TITLE), got)
        self.assertIn(("example-lang.vercel.app", "info", web.APP_TITLE), got)  # 同じホスト内の転送はたどる
        self.assertIn(("example-secret.vercel.app", "medium", web.APP_TITLE + "（タイトルに社内向けらしい語）"), got)
        self.assertIn(("example-secret.vercel.app", "high", web.PASS_TITLE), got)
        # タイトルに「限定」があっても、スクリプトの無い合言葉フォーム（照合はサーバー側）は入口の画面なので上げない
        self.assertIn(("example-gate.vercel.app", "info", web.APP_TITLE), got)
        self.assertEqual({f.target for f in r.findings}, {"example-open.vercel.app", "example-secret.vercel.app", "example-lang.vercel.app",
                                                          "example-login.vercel.app", "example-gate.vercel.app", "example-mixed.vercel.app"})
        text = dump(r)
        self.assertNotIn("hunter2-demo", text)      # 合言葉の値
        self.assertNotIn("taro@example.com", text)  # 本文
        cov = {c.item: c for c in r.coverage}
        self.assertIn("認証なしで開く 6 / 保護あり 2 / 別の場所へ転送 1", cov["Vercel example-inc 本番URL（.vercel.app）"].message)
        loop = next(c for c in r.coverage if "転送が続く" in c.item)  # 行き着けなかったものは「転送」に数えない
        self.assertEqual((loop.status, loop.blocks), ("error", [("", "=example-loop.vercel.app")]))
        bot = next(c for c in r.coverage if "自動アクセス対策" in c.item)
        self.assertEqual((bot.status, bot.blocks), ("skip", [("", "=example-bot.vercel.app")]))
        unread = next(c for c in r.coverage if "合言葉 未確認" in c.item)
        # 外部スクリプトのページと、固定の文字列との比較と暗号化の痕跡が両方あるページは「確認できなかった」に残す
        self.assertEqual(sorted(unread.blocks), [("合言葉", "=example-login.vercel.app"), ("合言葉", "=example-mixed.vercel.app")])
        self.assertNotIn(("example-mixed.vercel.app", "high", web.PASS_TITLE), got)

    def test_truncated_page_is_not_called_server_side(self):
        with mock.patch.object(web, "APP_BODY_LIMIT", 120):  # 合言葉の欄だけが読めて、後ろのスクリプトまで読めていない
            r = self.run_check(["example-gate.vercel.app"])
        self.assertEqual([f.severity for f in r.findings], ["medium"])
        self.assertTrue(any("合言葉 未確認" in c.item and c.blocks == [("合言葉", "=example-gate.vercel.app")] for c in r.coverage))

    def test_disabled_check_is_recorded(self):
        r = Result()
        project = {"name": "example-open", "targets": {"production": {"alias": ["example-open.vercel.app"]}}}
        with mock.patch.object(web, "run_json", lambda *a, **k: ({"teams": [{"id": "t1", "slug": "example-inc"}]}, "")), \
                mock.patch.object(web, "vercel_projects", lambda tid: ([project], "")):
            web._vercel_scan(r, {"vercel_app_check": False, "vercel_env_detail": False})
        skipped = next(c for c in r.coverage if c.status == "skip")
        self.assertEqual(skipped.blocks, [(web.APP_TITLE, ""), (web.PASS_TITLE, "")])

    def test_request_limit_and_challenge_stop(self):
        r = self.run_check(["example-open.vercel.app", "example-auth.vercel.app", "example-custom.vercel.app"], total=2)
        limited = next(c for c in r.coverage if "リクエスト数の上限" in c.item)
        self.assertEqual((limited.status, limited.blocks), ("skip", [("", "=example-custom.vercel.app")]))
        r = self.run_check(["example-bot.vercel.app"] * 3 + ["example-open.vercel.app"])
        self.assertEqual(r.findings, [])  # 3回当たったら、残りは送らない
        self.assertTrue(any("打ち切り" in c.item for c in r.coverage))


# ---------------- mac: 待ち受けポートと中継プログラム ----------------

class Controller(http.server.BaseHTTPRequestHandler):
    auth = False

    def do_GET(self):
        if self.auth:
            body, code = b'{"message":"Unauthorized"}', 401
        elif self.path == "/version":
            body, code = b'{"meta":true,"version":"v0.0.0-test"}', 200
        else:
            body, code = json.dumps({"allow-lan": True, "bind-address": "*", "mixed-port": self.server.relay_port,
                                     "authentication": ["user:proxy-pass-should-not-leak"]}).encode(), 200
        self.send_response(code)
        if self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Localnet(unittest.TestCase):
    def setUp(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Controller)
        self.server.relay_port = self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.listener.close)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        Controller.auth = False

    def relay(self, **kw):
        return {"label": "com.example.relay", "target": "/Library/LaunchDaemons/com.example.relay.plist", "root": True,
                "ctl": ("127.0.0.1", self.server.server_address[1]), "conf": None, "conf_missing": False, **kw}

    def test_parsers(self):
        self.assertEqual(localnet.parse_ports(["7890-7892", 1080, "x", 70000]), [1080, 7890, 7891, 7892])
        self.assertEqual(localnet.expand_ports(["7890-7892"]), ([7890, 7891, 7892], False))
        self.assertTrue(localnet.expand_ports(["1-65535"])[1])
        self.assertLessEqual(len(localnet.parse_ports(["1-65535"])), localnet.MAX_PROBE_PORTS)
        self.assertEqual(localnet.parse_addr("127.0.0.1:9090"), ("127.0.0.1", 9090))
        self.assertEqual(localnet.parse_addr(":9090"), ("*", 9090))
        self.assertEqual(localnet.parse_addr("[::]:9090"), ("*", 9090))
        self.assertIsNone(localnet.parse_addr("/tmp/ctl.sock"))
        self.assertEqual(localnet.flag(["bin", "-ext-ctl", "127.0.0.1:1"], "ext-ctl"), "127.0.0.1:1")
        self.assertEqual(localnet.flag(["bin", "--ext-ctl=:2"], "ext-ctl"), ":2")
        self.assertIsNone(localnet.flag(["bin", "-ext-ctl-unix", "/tmp/s"], "ext-ctl"))
        self.assertTrue(localnet.is_local("127.0.0.1"))
        self.assertFalse(localnet.is_local("192.0.2.1"))  # 文書用のアドレス。このMacのものではない

    def test_lan_ports(self):
        def check(own, relay_ports):
            r = Result()
            localnet.lan_ports(r, {"probe_ports": [self.port]}, ["127.0.0.1"], own, relay_ports)
            return [(f.severity, f.target) for f in r.findings]
        self.assertEqual(check(set(), {}), [("low", f"tcp/{self.port}")])
        self.assertEqual(check({str(self.port)}, {}), [])  # 自分のプロセスの分は lsof 側で指摘済み
        self.assertEqual(check(set(), {self.port: "中継の受け口（mixed-port）"}), [("high", f"tcp/{self.port}")])
        r = Result()
        localnet.lan_ports(r, {}, [], set(), {})
        self.assertEqual(r.coverage[0].status, "skip")
        with mock.patch.object(localnet, "is_open", lambda ip, port, timeout=0.5: False):  # 中継の受け口を足しても上限を超えない
            r = Result()
            localnet.lan_ports(r, {"probe_ports": ["1-600"]}, ["127.0.0.1"], set(), {40000: "中継の受け口（mixed-port）"})
        self.assertIn(f"× {localnet.MAX_PROBE_PORTS}ポート", r.coverage[-1].message)
        self.assertEqual((r.coverage[0].status, r.coverage[0].blocks), ("skip", [(localnet.LAN_TITLE, "")]))  # 省いた分は未確認と残す

    def test_default_port_discovery_and_switches(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(localnet, "LAUNCH_DIRS", [Path(tmp)]):
            r = Result()
            localnet.relays(r, {"relay_controller_ports": [self.server.server_address[1]]}, ["127.0.0.1"], lambda p: None)
            name = f"既定ポートの制御口 tcp/{self.server.server_address[1]}"
            self.assertEqual({f.target for f in r.findings}, {name})
            self.assertNotIn("127.0.0.1:", dump(r))
            Controller.auth = True  # 認証ありになったら指摘は出さず、中を見られないことを残す
            r = Result()
            localnet.relays(r, {"relay_controller_ports": [self.server.server_address[1]]}, ["127.0.0.1"], lambda p: None)
            self.assertEqual((r.findings, [c.status for c in r.coverage]), ([], ["skip"]))
            for status in (0, 503, 401):  # つながるが応答が無い・エラー・認証つき。どれも中を見られないので未確認と残す
                with mock.patch.object(localnet, "ctl_get", lambda *a, status=status: (status, {}, b"")):
                    r = Result()
                    localnet.relays(r, {"relay_controller_ports": [9090]}, ["127.0.0.1"], lambda p: None)
                self.assertEqual([(c.status, c.blocks) for c in r.coverage], [("skip", [("中継プログラム", "=既定ポートの制御口 tcp/9090")])])
            with mock.patch.object(localnet, "ctl_get", lambda *a: (404, {}, b"not found")):  # 別のサービス
                r = Result()
                localnet.relays(r, {"relay_controller_ports": [9090]}, ["127.0.0.1"], lambda p: None)
            self.assertEqual([c.status for c in r.coverage], ["ok"])
        r = Result()
        with mock.patch.object(localnet, "local_ipv4", lambda: ["127.0.0.1"]):
            localnet.scan(r, {"relay_check": False, "lan_probe": False}, set(), lambda p: None)
        self.assertEqual([(c.status, c.blocks) for c in r.coverage], [("skip", [("中継プログラム", "")]), ("skip", [(localnet.LAN_TITLE, "")])])

    def test_find_relays_keeps_no_argument_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "config.yaml").write_text('mixed-port: 7890\nallow-lan: true   # LAN\nbind-address: "*"\nsecret: "conf-secret-should-not-leak"\n'
                                           "external-controller: 127.0.0.1:9999\nproxies:\n  - name: a\n    port: 1\n")
            (d / "com.example.relay.plist").write_bytes(plistlib.dumps({"Label": "com.example.relay", "ProgramArguments": [
                str(d / "helper"), "-d", str(d), "-f", str(d / "config.yaml"), "-ext-ctl", "127.0.0.1:1234", "-secret", "arg-secret-should-not-leak"]}))
            (d / "com.example.other.plist").write_bytes(plistlib.dumps({"Label": "com.example.other", "ProgramArguments": ["/usr/bin/true", "-d", "-f"]}))
            with mock.patch.object(localnet, "LAUNCH_DIRS", [d]):
                found = localnet.find_relays(lambda p: plistlib.loads(p.read_bytes()))
        self.assertEqual([x["label"] for x in found], ["com.example.relay"])
        self.assertEqual(found[0]["ctl"], ("127.0.0.1", 1234))  # 起動引数が設定ファイルより優先
        self.assertEqual((found[0]["conf"]["allow_lan"], found[0]["conf"]["secret"], found[0]["conf"]["ports"]), (True, True, {7890: "中継の受け口（mixed-port）"}))
        self.assertNotIn("should-not-leak", repr(found))

    def test_unauthenticated_controller(self):
        r = Result()
        ports = localnet._relay(r, self.relay(), ["127.0.0.1"])
        self.assertEqual(ports, {self.port: "中継の受け口（mixed-port）"})
        got = {f.key.split("|")[0]: f.severity for f in r.findings}
        self.assertEqual(got, {"relay-noauth": "high", "relay-cors": "high", "relay-lan": "high"})
        text = dump(r)
        self.assertNotIn("should-not-leak", text)
        self.assertNotIn(f":{self.server.server_address[1]}", text)  # 制御口のアドレスは記録しない
        self.assertNotIn("v0.0.0-test", text)

    def test_authenticated_controller(self):
        Controller.auth = True
        r = Result()
        localnet._relay(r, self.relay(), ["127.0.0.1"])
        self.assertEqual([(f.key.split("|")[0], f.severity) for f in r.findings], [("relay-cors", "low")])
        self.assertTrue(any(c.status == "ok" and "認証あり" in c.message for c in r.coverage))
        self.assertTrue(any(c.status == "skip" and "allow-lan" in c.item for c in r.coverage))  # allow-lan は読めていない

    def test_controller_not_reachable_or_not_local(self):
        r = Result()
        localnet._relay(r, self.relay(ctl=("192.0.2.1", 9090)), ["127.0.0.1"])
        localnet._relay(r, self.relay(ctl=None), ["127.0.0.1"])
        self.assertEqual(r.findings, [])
        self.assertEqual([c.status for c in r.coverage if c.item == "中継プログラム com.example.relay"], ["skip", "skip"])


# ---------------- dns ----------------

ZONE = {
    ("old.example.com", "CNAME"): ("NOERROR", (("CNAME", "gone-app.herokuapp.com."),)),
    ("gone-app.herokuapp.com", "CNAME"): ("NXDOMAIN", ()),
    ("kb.example.com", "CNAME"): ("NOERROR", (("CNAME", "123.group1.sites.hubspot.net."),)),
    ("123.group1.sites.hubspot.net", "CNAME"): ("NOERROR", ()),
    ("123.group1.sites.hubspot.net", "A"): ("NOERROR", (("A", "203.0.113.10"),)),
    ("app.example.com", "CNAME"): ("NOERROR", (("CNAME", "cname.vercel-dns.com."),)),
    ("cname.vercel-dns.com", "CNAME"): ("NOERROR", ()),
    ("cname.vercel-dns.com", "A"): ("NOERROR", (("A", "203.0.113.20"),)),
    ("nothing.example.com", "CNAME"): ("NXDOMAIN", ()),
    ("busy.example.com", "CNAME"): ("NOERROR", ()),
    ("busy.example.com", "A"): ("NOERROR", (("A", "203.0.113.30"),)),
    ("example.dev", "MX"): ("NOERROR", ()),
    ("example.dev", "TXT"): ("NOERROR", ()),
    ("_dmarc.example.dev", "TXT"): ("NOERROR", (("TXT", "v=DMARC1; rua=mailto:d@example.dev"),)),
    ("example.dev", "CAA"): ("NOERROR", ()),
    ("google._domainkey.example.dev", "TXT"): ("SERVFAIL", ()),
    ("example.info", "MX"): ("NOERROR", ()),
    ("example.info", "TXT"): ("NOERROR", ()),
    ("_dmarc.example.info", "TXT"): ("NOERROR", (("TXT", "v=DMARC10; p=reject"),)),
    ("example.info", "CAA"): ("NOERROR", ()),
    ("bounce.example.com", "CNAME"): ("NOERROR", (("CNAME", "rp.mail-service.example.net."),)),
    ("rp.mail-service.example.net", "CNAME"): ("NOERROR", ()),
    ("rp.mail-service.example.net", "A"): ("NOERROR", ()),
    ("rp.mail-service.example.net", "AAAA"): ("NOERROR", ()),
    ("example.io", "MX"): ("NOERROR", ()),
    ("example.io", "TXT"): ("NOERROR", ()),
    ("_dmarc.example.io", "TXT"): ("NOERROR", (("TXT", "v=DMARC1; p=reject"),)),
    ("example.io", "CAA"): ("NOERROR", ()),
    ("resend._domainkey.example.io", "TXT"): ("NOERROR", (("TXT", "p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"),)),
    ("broken.example.com", "CNAME"): ("SERVFAIL", ()),
    ("example.com", "MX"): ("NOERROR", (("MX", "1 smtp.example.net."),)),
    ("example.com", "TXT"): ("NOERROR", (("TXT", "google-site-verification=abc"),)),
    ("_dmarc.example.com", "TXT"): ("NOERROR", (("TXT", "v=DMARC1; p=none; rua=mailto:d@example.com"),)),
    ("example.com", "CAA"): ("NOERROR", (("CAA", '0 issue "letsencrypt.org"'),)),
    ("google._domainkey.example.com", "TXT"): ("NOERROR", (("TXT", "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"),)),
    ("example.org", "MX"): ("NOERROR", ()),
    ("example.org", "TXT"): ("NOERROR", (("TXT", "v=spf1 -all"),)),
    ("_dmarc.example.org", "TXT"): ("NXDOMAIN", ()),
    ("example.org", "CAA"): ("NOERROR", ()),
}
SITES = {
    "https://kb.example.com/": (None, None, b"ssl error"),
    "http://kb.example.com/": (409, headers(server="cloudflare"), b"error code: 1001"),
    "https://app.example.com/": (404, headers(x_vercel_error="DEPLOYMENT_NOT_FOUND"), b"The deployment could not be found on Vercel."),
    "https://busy.example.com/": (503, headers(), b"Service Unavailable"),
}


def fake_dig(name, rtype):
    return ZONE.get((name, rtype), ("NXDOMAIN", ()))


def fake_site(url, follow=True, limit=4096, timeout=15):
    status, hdrs, body = SITES[url]
    return status, hdrs, body, url


class Dns(unittest.TestCase):
    def setUp(self):
        for target, fake in (("dig", fake_dig), ("_get", fake_site)):
            p = mock.patch.object(dns, target, fake)
            p.start()
            self.addCleanup(p.stop)

    def test_norm(self):
        self.assertEqual(dns.norm("https://WWW.Example.com:443/path?q=1"), "www.example.com")
        self.assertEqual(dns.norm("-oops.example.com"), "")
        self.assertEqual(dns.norm("+trace"), "")
        self.assertEqual(dns.norm("localhost"), "")

    def test_spf_and_dmarc(self):
        self.assertEqual(dns.spf_all("v=spf1 include:_spf.example.net ~all"), "~all")
        self.assertEqual(dns.spf_all("v=spf1 all"), "+all")
        self.assertEqual(dns.spf_all("v=spf1 redirect=_spf.example.net"), "redirect")
        self.assertEqual(dns.spf_all("v=spf1 mx"), "")
        self.assertEqual(dns.dmarc_tags("v=DMARC1; p=quarantine; rua=mailto:a@example.com;")["rua"], "mailto:a@example.com")
        self.assertEqual(dns.dmarc_policy("v=DMARC1; p=Quarantine; rua=mailto:a@example.com;"), "quarantine")
        self.assertEqual(dns.dmarc_policy("v=DMARC1; p=none; p=reject"), "")  # p が2つある
        self.assertEqual(dns.dmarc_policy("v=DMARC1; rua=mailto:a@example.com"), "")
        self.assertEqual(dns.dmarc_policy("v=DMARC1; p=bogus"), "")

    def test_blocks_do_not_catch_similar_names(self):
        cov = [{"module": "dns", "item": "x", "status": "skip", "blocks": dns._only("example.com") + dns._mail_of("example.com")}]
        finding = {"module": "dns", "title": "行き先が消えたサブドメイン（CNAME先が名前解決できない）", "target": "example.com"}
        self.assertTrue(report.blocked(finding, cov))
        self.assertFalse(report.blocked({**finding, "target": "a.example.com"}, cov))  # 確認できたホストは巻き込まない
        self.assertTrue(report.blocked({**finding, "title": "DMARC が無い（…）"}, cov))
        under = [{"module": "dns", "item": "x", "status": "skip", "blocks": dns._under("example.com")}]
        self.assertTrue(report.blocked({**finding, "target": "a.example.com"}, under))
        self.assertFalse(report.blocked({**finding, "target": "a.notexample.com"}, under))

    def test_unclaimed_signatures(self):
        studio = b'<img src="https://storage.googleapis.com/studio-preview/assets/logo.svg"><script>window.__pinia={projectStore:{project:{id:"",name:""}}}</script>'
        self.assertEqual(dns.unclaimed(404, {}, studio), "STUDIO")
        self.assertEqual(dns.unclaimed(404, {}, studio.replace(b'id:""', b'id:"abc"')), "")  # サイトはあり、ページが無いだけ
        self.assertEqual(dns.unclaimed(404, {}, b"<p>There isn't a GitHub Pages site here.</p>"), "GitHub Pages")
        self.assertEqual(dns.unclaimed(404, {}, b"<Error><Code>NoSuchBucket</Code></Error>"), "Amazon S3")
        self.assertEqual(dns.unclaimed(409, {}, b"error code: 1001"), "Cloudflare 経由のサービス")
        self.assertEqual(dns.unclaimed(404, {"x-vercel-error": "DEPLOYMENT_NOT_FOUND"}, b""), "Vercel")
        self.assertEqual(dns.unclaimed(404, {"x-vercel-error": "NOT_FOUND"}, b"<h1>404</h1>"), "")
        self.assertEqual(dns.unclaimed(200, {}, b"<h1>Welcome</h1>"), "")

    def test_dangling_hosts(self):
        r = dns._host("old.example.com", False, False, dns._Count(10))
        self.assertEqual([(f.severity, f.key) for f in r.findings], [("high", "dangling|old.example.com")])
        self.assertIn("Heroku", r.findings[0].detail)
        r = dns._host("kb.example.com", False, False, dns._Count(10))  # https がだめでも http で確かめる
        self.assertEqual([(f.severity, f.title) for f in r.findings], [("high", "行き先のサービスに未接続のサブドメイン（HubSpot）")])
        self.assertEqual([f.severity for f in dns._host("app.example.com", False, False, dns._Count(10)).findings], ["medium"])
        self.assertEqual(len(dns._host("app.example.com", False, True, dns._Count(10)).findings), 0)  # 自分のプロジェクトかチームのドメイン
        r = dns._host("bounce.example.com", False, False, dns._Count(10))  # メール用のCNAME。行き先はあるがアドレスは無い
        self.assertEqual((r.findings, r.coverage), ([], []))

    def test_unknown_is_not_ok(self):
        self.assertEqual(dns._host("nothing.example.com", False, False, dns._Count(10)).coverage, [])  # 推測した名前が無いのは普通
        self.assertEqual(dns._host("nothing.example.com", True, False, dns._Count(10)).coverage[0].status, "skip")
        self.assertEqual(dns._host("broken.example.com", False, False, dns._Count(10)).coverage[0].status, "error")
        budget = dns._Count(0)
        self.assertEqual(dns._host("kb.example.com", False, False, budget).findings, [])
        self.assertEqual(budget.dropped, ["kb.example.com"])
        r = dns._host("busy.example.com", False, False, dns._Count(10))  # 503 では接続済みかどうか分からない
        self.assertEqual([(c.status, c.blocks) for c in r.coverage], [("skip", [("サブドメイン", "=busy.example.com")])])

    def test_mail(self):
        r = dns._mail("example.com", ["google", "selector1"])
        got = {f.key.split("|")[0]: f.severity for f in r.findings}
        self.assertEqual(got, {"dmarc": "low", "spf": "medium", "mail-auth": "info"})
        info = next(f for f in r.findings if f.severity == "info").detail
        self.assertIn("DKIM: セレクタ google", info)
        self.assertIn("letsencrypt.org", info)
        r = dns._mail("example.org", ["google"])  # メールを送らないドメイン: SPF は -all、DMARC だけ無い
        self.assertEqual({f.key.split("|")[0]: f.severity for f in r.findings}, {"dmarc": "low", "mail-auth": "info"})
        self.assertEqual(dns._mail("example.net", []).coverage[0].status, "skip")  # DNSに無いドメイン
        r = dns._mail("example.dev", ["google"])  # p= の無い DMARC は無効。DKIM を参照できなかった回は差分から外す
        self.assertEqual([(f.title.split("（")[0], f.severity) for f in r.findings if f.severity != "info"], [("DMARC のレコードが無効", "low")])
        self.assertEqual([(c.status, c.blocks) for c in r.coverage], [("error", dns._mail_of("example.dev"))])
        r = dns._mail("example.info", [])  # v=DMARC10 は DMARC のレコードではない
        self.assertEqual([f.title.split("（")[0] for f in r.findings if f.severity != "info"], ["DMARC が無い"])
        r = dns._mail("example.io", ["resend"])  # DKIM だけのドメイン（送信サービスがサブドメインで SPF を持つ構成）は SPF を指摘しない
        self.assertEqual([f.key.split("|")[0] for f in r.findings], ["mail-auth"])


# ---------------- 前回との比較 ----------------

class Previous(unittest.TestCase):
    def test_new_module_does_not_hide_other_modules(self):
        old = {"module": "web", "severity": "low", "title": "t", "target": "a.example.com", "detail": "", "fix": "", "key": "k-old"}
        with tempfile.TemporaryDirectory() as tmp:
            runs = [("2026-01-02_080000", ["mac", "web"], [old]), ("2026-01-01_080000", ["github"], [])]
            runs += [(f"2026-02-{d:02d}_{h:02d}0000", ["mac"], []) for d in (1, 2) for h in range(20)]  # あとから mac だけを何度も回した
            for name, mods, items in runs:
                (Path(tmp) / name).mkdir()
                (Path(tmp) / name / "findings.json").write_text(json.dumps({"meta": {"modules": mods}, "findings": items, "coverage": []}))
            with mock.patch.object(scan, "REPORTS", Path(tmp)):
                prev, cov = scan._previous(Path(tmp) / "now", {"mac", "web", "dns"})
                partial, _ = scan._previous(Path(tmp) / "now", {"mac", "web", "github"})
        self.assertIsNone(partial)  # 過去に回したことのあるモジュールが前回に無いときは、従来どおり比較しない
        cur = [old, {**old, "key": "k-web-new"}, {**old, "module": "dns", "key": "k-dns"}]
        new, resolved = report.diff(cur, prev, [], cov)
        self.assertEqual(new, {"k-web-new"})  # 足したばかりの dns は「新規」に数えない
        self.assertEqual(resolved, [])


if __name__ == "__main__":
    unittest.main()
