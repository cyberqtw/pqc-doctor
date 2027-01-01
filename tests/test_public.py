import html
import http.client
import json
import os
import pathlib
import re
import tempfile
import threading
import unittest
import urllib.parse
from http.server import ThreadingHTTPServer

from pqc_doctor import public, scan, web


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class HostRules(unittest.TestCase):
    def test_rejects(self):
        for h in ("1.1.1.1", "[2606:4700::1111]", "2606:4700::1111", "localhost", "a_b.example.com", "-a.example.com",
                  "example.123", "x" * 64 + ".com", "", "exa mple.com"):
            with self.assertRaises(public.Rejected, msg=h):
                public.normalize_host(h)

    def test_accepts(self):
        self.assertEqual(public.normalize_host("Example.COM."), "example.com")
        self.assertEqual(public.normalize_host("中文.tw"), "xn--fiq228c.tw")

    def test_exclusions(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("# 註解\nexample.org\n\nBlocked.NET.  # 尾註\n")
        try:
            ex = public.load_exclusions(f.name)
        finally:
            os.unlink(f.name)
        self.assertEqual(ex, {"example.org", "blocked.net"})
        self.assertTrue(public.is_excluded("www.example.org", ex))
        self.assertTrue(public.is_excluded("blocked.net", ex))
        self.assertFalse(public.is_excluded("notexample.org", ex))

    def test_client_ip(self):
        trusted = [web.ipaddress.ip_network("127.0.0.1/32")]
        self.assertEqual(public.client_ip("127.0.0.1", {"CF-Connecting-IP": "203.0.113.9"}, trusted), "203.0.113.9")
        self.assertEqual(public.client_ip("198.51.100.1", {"CF-Connecting-IP": "203.0.113.9"}, trusted), "198.51.100.1")
        self.assertEqual(public.client_ip("127.0.0.1", {"CF-Connecting-IP": "not-an-ip"}, trusted), "127.0.0.1")


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.calls = []
        self.g = public.Guard(daily_budget=3, per_target_day=2, ip_10min=5, ip_day=8, cache_ttl=900,
                              kill_file=os.path.join(self.tmp.name, "off"), audit_dir=os.path.join(self.tmp.name, "audit"),
                              turnstile_secret="s", verify_fn=lambda s, t, ip: self.calls.append(t) or t == "good", clock=self.clock)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ip_limits(self):
        for _ in range(5):
            self.g.admit("1.2.3.4", "example.com", "good")
        with self.assertRaises(public.Rejected) as c:
            self.g.admit("1.2.3.4", "example.com", "good")
        self.assertEqual((c.exception.code, c.exception.reason), (429, "ip_10min"))
        self.g.admit("5.6.7.8", "example.com", "good")
        self.clock.t += 601
        for _ in range(3):
            self.g.admit("1.2.3.4", "example.com", "good")
        with self.assertRaises(public.Rejected) as c:
            self.g.admit("1.2.3.4", "example.com", "good")
        self.assertEqual(c.exception.reason, "ip_day")

    def test_pass_token(self):
        v = self.g.issue_pass("1.2.3.4")
        self.assertTrue(self.g.check_pass(v, "1.2.3.4"))
        self.assertFalse(self.g.check_pass(v, "1.2.3.5"))
        for bad in ("", "x", "1.2", v.split(".")[0] + ".deadbeef", str(int(self.clock.t) + 99999) + "." + v.split(".")[1]):
            self.assertFalse(self.g.check_pass(bad, "1.2.3.4"), bad)
        self.clock.t += self.g.pass_ttl + 1
        self.assertFalse(self.g.check_pass(v, "1.2.3.4"))
        self.assertEqual(self.g.admit("1.2.3.4", "example.com", None, has_pass=True), "example.com")

    def test_turnstile(self):
        with self.assertRaises(public.Rejected) as c:
            self.g.admit("1.2.3.4", "example.com", None)
        self.assertEqual(c.exception.reason, "turnstile_missing")
        with self.assertRaises(public.Rejected) as c:
            self.g.admit("1.2.3.4", "example.com", "bad")
        self.assertEqual(c.exception.reason, "turnstile_failed")
        self.assertEqual(self.g.admit("1.2.3.4", "Example.com", "good"), "example.com")

    def test_kill_switch(self):
        pathlib.Path(self.g.kill_file).touch()
        with self.assertRaises(public.Rejected) as c:
            self.g.admit("1.2.3.4", "example.com", "good")
        self.assertEqual(c.exception.code, 503)
        self.assertEqual(self.calls, [])

    def test_target_and_budget(self):
        self.g.reserve("a.example")
        self.g.reserve("a.example")
        with self.assertRaises(public.Rejected) as c:
            self.g.reserve("a.example")
        self.assertEqual(c.exception.reason, "target_day")
        self.g.reserve("b.example")
        with self.assertRaises(public.Rejected) as c:
            self.g.reserve("c.example")
        self.assertEqual(c.exception.reason, "budget")

    def test_cache_ttl(self):
        self.g.store(("example.com", 443, None), {"x": 1})
        self.assertEqual(self.g.cached(("example.com", 443, None)), {"x": 1})
        self.clock.t += 901
        self.assertIsNone(self.g.cached(("example.com", 443, None)))

    def test_audit_retention(self):
        self.g.audit(ip="1.2.3.4", target="example.com", status=200)
        files = list(pathlib.Path(self.g.audit_dir).glob("audit-*.jsonl"))
        self.assertEqual(len(files), 1)
        self.assertEqual(json.loads(files[0].read_text())["ip"], "1.2.3.4")
        self.clock.t += 31 * 86400
        self.g.purge_audit()
        self.assertFalse(files[0].exists())


class FakePolicy:
    def resolve(self, host, port, lang="zh"):
        if host == "internal.example":
            raise web.ResolveError("10.0.0.1 是內部位址，不在允許清單", "blocked")
        if host == "nxdomain.example":
            raise web.ResolveError(web.resolve_message(host, __import__("socket").EAI_NONAME, lang), "fail")
        return "203.0.113.10"


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scans = []
        self._orig = scan.tls_one
        scan.tls_one = self.fake_tls
        guard = public.Guard(audit_dir=self.tmp.name, turnstile_secret="s", verify_fn=lambda s, t, ip: t == "good")
        self.pub = web.PublicConfig(guard, sitekey="site-key", contact="abuse@example.org", base="/pqc")
        handler = web.make_handler(FakePolicy(), web.Limiter(10, 2), self.pub)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        scan.tls_one = self._orig
        self.tmp.cleanup()

    def fake_tls(self, host, port=443, sni=None, label=None, profile=None, **kw):
        self.scans.append((host, port, sni, profile))
        return {"type": "tls", "label": label, "host": host, "port": port, "modes": {}, "fingerprint": {},
                "verdict": {"kex": "pqc_default", "kex_label": "預設協商 ML-KEM", "findings": []}, "recommendations": [], "withheld": []}

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        data = urllib.parse.urlencode(body).encode() if isinstance(body, dict) else body
        h = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = (r.status, r.read().decode("utf-8", "replace"), dict(r.getheaders()))
        c.close()
        return out

    def scan_json(self, **form):
        st, body, _ = self.req("POST", "/pqc/api/scan", form)
        return st, json.loads(body)

    def test_pages(self):
        st, body, h = self.req("GET", "/pqc/")
        self.assertEqual(st, 200)
        self.assertIn('data-sitekey="site-key"', body)
        self.assertIn('action="/pqc/scan" method="post"', body)
        self.assertIn("frame-src https://challenges.cloudflare.com", h["Content-Security-Policy"])
        self.assertEqual(self.req("GET", "/pqc")[0], 301)
        self.assertEqual(self.req("GET", "/")[0], 404)
        st, body, _ = self.req("GET", "/pqc/terms")
        self.assertIn("abuse@example.org", body)
        self.assertEqual(self.req("GET", "/pqc/scan?target=example.com")[0], 405)
        self.assertEqual(self.req("GET", "/pqc/healthz")[0], 200)

    def test_form_script(self):
        st, body, h = self.req("GET", "/pqc/?lang=zh")
        self.assertIn('<script src="/pqc/static/pqc-form.js?v=', body)
        self.assertIn('data-callback="pqcTsOk"', body)
        self.assertIn('data-expired-callback="pqcTsReset"', body)
        self.assertIn('<button disabled data-label="檢測" data-busy="檢測中…"', body)
        self.assertIn("form-action 'self'", h["Content-Security-Policy"])
        self.assertIn("script-src 'self' https://challenges.cloudflare.com", h["Content-Security-Policy"])
        st, js, h = self.req("GET", "/pqc/static/pqc-form.js")
        self.assertEqual(st, 200)
        self.assertTrue(h["Content-Type"].startswith("text/javascript"))
        for name in ("pqcTsOk", "pqcTsReset", "data-busy", "pageshow"):
            self.assertIn(name, js)
        st, body, _ = self.req("GET", "/pqc/?lang=en")
        self.assertIn('<button disabled data-label="Check" data-busy="Checking…"', body)
        st, body, _ = self.req("GET", "/pqc/terms")
        self.assertNotIn("pqc-form.js", body)
        self.pub.sitekey = ""
        st, body, _ = self.req("GET", "/pqc/?lang=zh")
        self.assertIn("<button>檢測</button>", body)
        self.assertNotIn("pqc-form.js", body)

    def test_pasted_urls(self):
        for t in ("HTTPS://Example.com/path?q=1#x", "https\uff1a//example.com", "https//example.com/", "user@example.com"):
            st, env = self.scan_json(target=t, **{"cf-turnstile-response": "good"})
            self.assertEqual(st, 200, t)
        self.assertEqual(len(self.scans), 1)
        self.assertEqual(self.scans[0][2], "example.com")
        st, env = self.scan_json(target="ftp://example.com", lang="en", **{"cf-turnstile-response": "good"})
        self.assertEqual(st, 400)
        self.assertIn("such as example.com", env["error"])
        st, env = self.scan_json(target="ftp://example.com", lang="zh", **{"cf-turnstile-response": "good"})
        self.assertIn("例如 example.com", env["error"])

    def test_pass_cookie(self):
        hdr = {"CF-Connecting-IP": "203.0.113.5"}
        st, body, h = self.req("POST", "/pqc/api/scan", {"target": "example.com", "cf-turnstile-response": "good"}, hdr)
        self.assertEqual(st, 200)
        cookie = h["Set-Cookie"]
        self.assertTrue(cookie.startswith("pqc_pass="))
        for attr in ("Max-Age=1800", "Path=/pqc", "HttpOnly", "SameSite=Lax"):
            self.assertIn(attr, cookie)
        self.assertEqual("Secure" in cookie, self.pub.public_url.startswith("https://"))
        jar = {"Cookie": cookie.split(";", 1)[0]}
        # 有通行證：首頁不載入 Turnstile、按鈕可直接按；檢測不用權杖，也不再發新 cookie
        st, body, _ = self.req("GET", "/pqc/?lang=zh", headers={**hdr, **jar})
        self.assertNotIn("challenges.cloudflare.com/turnstile", body)
        self.assertNotIn("cf-turnstile", body.split("<body>", 1)[1])
        self.assertIn('<button data-label="檢測" data-busy="檢測中…">', body)
        self.assertIn("pqc-form.js", body)
        st, body, h = self.req("POST", "/pqc/api/scan", {"target": "example.org"}, {**hdr, **jar})
        self.assertEqual(st, 200)
        self.assertNotIn("Set-Cookie", h)
        # 換了來源 IP、竄改簽章、沒有 cookie：都要重新驗證
        for headers in ({"CF-Connecting-IP": "198.51.100.9", **jar}, {**hdr, "Cookie": jar["Cookie"][:-2] + "00"}, hdr):
            self.assertEqual(self.req("POST", "/pqc/api/scan", {"target": "example.net"}, headers)[0], 403, headers)
        st, body, _ = self.req("GET", "/pqc/?lang=zh", headers=hdr)
        self.assertIn("challenges.cloudflare.com/turnstile", body)
        # 驗證失敗不發 cookie
        st, body, h = self.req("POST", "/pqc/api/scan", {"target": "example.com", "cf-turnstile-response": "bad"}, hdr)
        self.assertEqual(st, 403)
        self.assertNotIn("Set-Cookie", h)
        logs = [json.loads(x) for p in pathlib.Path(self.tmp.name).glob("*.jsonl") for x in p.read_text().splitlines()]
        self.assertEqual([x.get("pass") for x in logs if x["status"] == 200], [False, True])

    def test_pass_disabled(self):
        self.pub.guard.pass_ttl = 0
        st, body, h = self.req("POST", "/pqc/api/scan", {"target": "example.com", "cf-turnstile-response": "good"})
        self.assertEqual(st, 200)
        self.assertNotIn("Set-Cookie", h)
        st, body, _ = self.req("GET", "/pqc/terms?lang=zh")
        self.assertNotIn("pqc_pass", body)

    def test_cache_and_unresolvable_do_not_count(self):
        hdr = {"CF-Connecting-IP": "203.0.113.6"}
        limit = self.pub.guard.ip_short.limit
        for _ in range(limit + 3):
            self.assertEqual(self.req("POST", "/pqc/api/scan", {"target": "example.com", "cf-turnstile-response": "good"}, hdr)[0], 200)
        for _ in range(3):
            st, body, _ = self.req("POST", "/pqc/api/scan", {"target": "nxdomain.example", "lang": "zh", "cf-turnstile-response": "good"}, hdr)
            self.assertEqual(st, 400)
            self.assertIn("請確認拼字", json.loads(body)["error"])
        self.assertEqual(len(self.scans), 1)
        self.assertEqual(len(self.pub.guard.ip_short.hits[hdr["CF-Connecting-IP"]]), 1)
        st, body, _ = self.req("POST", "/pqc/api/scan", {"target": "nxdomain.example", "lang": "en", "cf-turnstile-response": "good"}, hdr)
        self.assertIn("does not exist", json.loads(body)["error"])

    def test_terms_mentions_pass(self):
        for lang, want in (("zh", "pqc_pass 的 cookie，有效 30 分鐘"), ("en", "pqc_pass that is valid for 30 minutes")):
            st, body, _ = self.req("GET", f"/pqc/terms?lang={lang}")
            self.assertIn(want, body)
            self.assertNotIn("turnstile/v0/api.js", body)

    def test_rejections(self):
        cases = [({"target": "1.1.1.1", "cf-turnstile-response": "good"}, 400),
                 ({"target": "example.com", "type": "ssh", "cf-turnstile-response": "good"}, 400),
                 ({"target": "example.com:8443", "cf-turnstile-response": "good"}, 400),
                 ({"target": "example.com", "profile": "x", "cf-turnstile-response": "good"}, 400),
                 ({"target": "example.com"}, 403),
                 ({"target": "example.com", "cf-turnstile-response": "bad"}, 403),
                 ({"target": "internal.example", "cf-turnstile-response": "good"}, 400)]
        for form, code in cases:
            self.assertEqual(self.scan_json(**form)[0], code, form)
        self.assertEqual(self.scans, [])
        self.assertEqual(self.req("POST", "/pqc/api/scan", b"x" * (web.MAX_BODY + 1))[0], 413)

    def test_scan_cache_and_audit(self):
        hdr = {"CF-Connecting-IP": "203.0.113.77", "Accept-Language": "zh-TW,zh;q=0.9,en;q=0.8"}
        for _ in range(2):
            st, body, _ = self.req("POST", "/pqc/scan", {"target": "https://Example.com/", "cf-turnstile-response": "good"}, hdr)
            self.assertEqual(st, 200)
            self.assertIn("PQC 檢測報告", body)
        self.assertEqual(self.scans, [("203.0.113.10", 443, "example.com", None)])
        st, env = self.scan_json(target="example.com", profile="cnsa2", **{"cf-turnstile-response": "good"})
        self.assertEqual(st, 200)
        self.assertEqual(env["schema"], scan.SCHEMA)
        self.assertEqual(len(self.scans), 2)
        logs = [json.loads(x) for p in pathlib.Path(self.tmp.name).glob("*.jsonl") for x in p.read_text().splitlines()]
        self.assertEqual([(x["ip"], x["status"], x["cache"]) for x in logs][:2], [("203.0.113.77", 200, False), ("203.0.113.77", 200, True)])
        self.assertEqual(logs[0]["kex"], "pqc_default")


class LangTests(HTTPTests):
    def test_pick(self):
        from pqc_doctor import i18n
        cases = [(None, "zh-TW,zh;q=0.9,en;q=0.8", "zh"), (None, "zh-CN", "zh"), (None, "zh-Hans-CN;q=0.9,en;q=0.5", "zh"),
                 (None, "en-US,zh-TW;q=0.9", "en"), (None, "ja-JP,zh-TW;q=0.5", "en"), (None, "", "en"), (None, None, "en"),
                 (None, "en;q=0.2,zh-TW;q=0.8", "zh"), (None, "zh;q=0,en", "en"), ("en", "zh-TW", "en"), ("zh", "fr", "zh"),
                 ("xx", "zh-HK", "zh")]
        for q, al, want in cases:
            self.assertEqual(i18n.pick(q, al), want, (q, al))

    def test_pages_by_language(self):
        st, body, h = self.req("GET", "/pqc/", headers={"Accept-Language": "fr-FR,fr"})
        self.assertIn('<html lang="en">', body)
        self.assertIn('name="lang" value="en"', body)
        self.assertIn('data-language="en"', body)
        self.assertIn('href="/pqc/?lang=zh"', body)
        self.assertEqual(h["Vary"], "Accept-Language")
        st, body, _ = self.req("GET", "/pqc/", headers={"Accept-Language": "zh-CN,zh;q=0.9"})
        self.assertIn('<html lang="zh-Hant">', body)
        self.assertIn("PQC 檢測", body)
        self.assertIn('data-language="zh-tw"', body)
        st, body, _ = self.req("GET", "/pqc/?lang=en", headers={"Accept-Language": "zh-TW"})
        self.assertIn('<html lang="en">', body)
        self.assertIn('href="https://cyberqtw.github.io/pqc-doctor/en/mcp.html"><b>MCP server', body)
        self.assertIn("5 to 11 TLS handshakes", body)
        st, body, _ = self.req("GET", "/pqc/?lang=zh")
        self.assertIn('href="https://cyberqtw.github.io/pqc-doctor/mcp.html"><b>MCP 伺服器', body)
        self.assertEqual(body.split('<div class="more">')[1].split("</div>")[0].count("<a "), 4)
        self.assertIn("5 到 11 次 TLS 握手", body)
        for lang in ("zh", "en"):
            st, body, _ = self.req("GET", f"/pqc/terms?lang={lang}")
            self.assertEqual(st, 200)
            self.assertIn("<!--email_off-->abuse@example.org<!--/email_off-->", body)
            self.assertIn(f'href="/pqc/?lang={lang}"', body)

    def test_english_errors_and_report(self):
        st, env = self.scan_json(target="1.1.1.1", lang="en", **{"cf-turnstile-response": "good"})
        self.assertEqual((st, env["error"]), (400, "This public service only accepts domain names, not IP addresses."))
        st, env = self.scan_json(target="internal.example", lang="en", **{"cf-turnstile-response": "good"})
        self.assertEqual(st, 400)
        self.assertIn("not public", env["error"])
        st, env = self.scan_json(target="1.1.1.1", lang="zh", **{"cf-turnstile-response": "good"})
        self.assertIn("網域", env["error"])
        st, body, _ = self.req("POST", "/pqc/scan", {"target": "example.com", "lang": "en", "cf-turnstile-response": "good"})
        self.assertEqual(st, 200)
        self.assertIn("PQC scan report", body)
        self.assertIn("Check another site", body)
        self.assertIn("ML-KEM negotiated by default", body)
        logs = [json.loads(x) for p in pathlib.Path(self.tmp.name).glob("*.jsonl") for x in p.read_text().splitlines()]
        self.assertEqual(logs[-1]["lang"], "en")


    def test_research_page(self):
        st, _, _ = self.req("GET", "/pqc/research?lang=zh")
        self.assertEqual(st, 404, "沒設 --research-ua 時不開")
        self.assertNotIn("/research", self.req("GET", "/pqc/terms?lang=zh")[1])
        self.pub.research_ua = "pqc-survey (test; opt-out: abuse@example.org)"
        for lang, want in (("zh", "研究量測說明"), ("en", "Research scans")):
            st, body, h = self.req("GET", f"/pqc/research?lang={lang}")
            self.assertEqual(st, 200)
            self.assertIn(f"<h1>{want}</h1>", body)
            self.assertIn("<!--email_off-->abuse@example.org<!--/email_off-->", body)
            # User-Agent 含信箱時 Cloudflare Email Obfuscation 會改寫，要包在 email_off 裡
            self.assertIn(f"<code><!--email_off-->{html.escape(self.pub.research_ua)}<!--/email_off--></code>", body)
            self.assertIn(f'href="/pqc/?lang={lang}"', body)
            self.assertEqual(h["Content-Security-Policy"], self.req("GET", f"/pqc/terms?lang={lang}")[2]["Content-Security-Policy"])
            # 每頁頁尾與條款頁都連到 /research
            self.assertIn(f'href="/pqc/research?lang={lang}"', self.req("GET", f"/pqc/?lang={lang}")[1])
            self.assertIn(f'href="/pqc/research?lang={lang}"', self.req("GET", f"/pqc/terms?lang={lang}")[1].split("<footer")[0])
        self.assertEqual(self.scans, [])

    def test_research_ua_matches_survey(self):
        compose = pathlib.Path(__file__).resolve().parent.parent / "survey" / "compose.yaml"
        if not compose.exists():
            self.skipTest("survey/ 不在這個分支")
        self.assertIn("info and opt-out: https://pqc.cyberq.tw/research", compose.read_text())

class BrandTests(HTTPTests):
    """品牌素材、og 標籤、頁首頁尾、HEAD、「。」後空白。"""

    def setUp(self):
        self.brand = tempfile.TemporaryDirectory()
        pathlib.Path(self.brand.name, "logo.jpg").write_bytes(b"\xff\xd8logo")
        pathlib.Path(self.brand.name, "og.png").write_bytes(b"\x89PNGog")
        super().setUp()
        self.pub.public_url = "https://pqc.example.org"
        self.pub.brand_name = "Example Lab"
        self.pub.brand_url = "https://example.org/"
        self.pub.assets = web.load_brand(self.brand.name)
        self.pub.research_ua = "pqc-survey (test)"

    def tearDown(self):
        super().tearDown()
        self.brand.cleanup()

    def pages(self):
        for lang in ("zh", "en"):
            yield lang, "home", self.req("GET", f"/pqc/?lang={lang}")
            yield lang, "terms", self.req("GET", f"/pqc/terms?lang={lang}")
            yield lang, "research", self.req("GET", f"/pqc/research?lang={lang}")
            yield lang, "report", self.req("POST", "/pqc/scan", {"target": "example.com", "lang": lang, "cf-turnstile-response": "good"})
            yield lang, "error", self.req("POST", "/pqc/scan", {"target": "1.1.1.1", "lang": lang, "cf-turnstile-response": "good"})

    def test_assets(self):
        st, _, h = self.req("GET", "/pqc/static/og.png")
        self.assertEqual((st, h["Content-Type"], h["Cache-Control"]), (200, "image/png", "public, max-age=86400"))
        st, _, h = self.req("GET", "/pqc/static/logo.jpg")
        self.assertEqual((st, h["Content-Type"]), (200, "image/jpeg"))
        self.assertEqual(self.req("GET", "/pqc/favicon.ico")[0], 200)
        for p in ("/pqc/static/x.png", "/pqc/static/../web.py", "/pqc/static/"):
            self.assertEqual(self.req("GET", p)[0], 404, p)
        self.pub.assets = {}
        self.assertEqual(self.req("GET", "/pqc/static/og.png")[0], 404)

    def test_every_page_has_og_and_links(self):
        for lang, kind, (st, body, h) in self.pages():
            with self.subTest(lang=lang, kind=kind):
                self.assertIn("img-src 'self'", h["Content-Security-Policy"])
                self.assertIn('<meta property="og:image" content="https://pqc.example.org/pqc/static/og.png">', body)
                self.assertIn('property="og:url" content="https://pqc.example.org/pqc/', body)
                self.assertIn('<meta name="twitter:card" content="summary_large_image">', body)
                self.assertIn('href="https://github.com/cyberqtw/pqc-doctor"', body)
                self.assertIn('href="https://example.org/"', body)
                self.assertIn('<img src="/pqc/static/logo.jpg"', body)
                self.assertEqual(body.count("<body>"), 1)
                if lang == "zh":
                    text = re.sub(r"<style>.*?</style>", "", body, flags=re.S)
                    self.assertNotRegex(text, r"[。，；：）]\s+[^\s<]", "全形標點後不應有空白")

    def test_no_brand(self):
        self.pub.public_url = self.pub.brand_name = self.pub.brand_url = ""
        self.pub.assets = {}
        st, body, _ = self.req("GET", "/pqc/?lang=zh")
        self.assertEqual(st, 200)
        self.assertNotIn("og:image", body)
        self.assertNotIn("<img", body)
        self.assertIn('href="https://github.com/cyberqtw/pqc-doctor"', body)

    def test_head(self):
        for p in ("/pqc/", "/pqc/terms", "/pqc/research", "/pqc/healthz", "/pqc/static/og.png"):
            st, body, h = self.req("HEAD", p)
            self.assertEqual(st, 200, p)
            self.assertEqual(body, "", p)
            self.assertGreater(int(h["Content-Length"]), 0, p)
        self.assertEqual(self.req("HEAD", "/pqc/scan")[0], 405)
        self.assertEqual(self.scans, [])

    def test_discovery_files(self):
        st, body, h = self.req("GET", "/pqc/robots.txt")
        self.assertEqual(st, 200)
        self.assertIn("Sitemap: https://pqc.example.org/pqc/sitemap.xml", body)
        self.assertIn("Disallow: /pqc/scan", body)
        st, body, h = self.req("GET", "/pqc/sitemap.xml")
        locs = re.findall(r"<loc>([^<]+)</loc>", body)
        self.assertEqual(len(locs), 6)
        self.assertIn("https://pqc.example.org/pqc/research?lang=en", locs)
        st, body, h = self.req("GET", "/pqc/.well-known/security.txt")
        self.assertEqual((st, h["Content-Type"]), (200, "text/plain; charset=utf-8"))
        self.assertIn("Contact: mailto:abuse@example.org\n", body)
        self.assertRegex(body, r"Expires: \d{4}-\d\d-\d\dT00:00:00Z\n")
        self.pub.contact = ""
        self.assertEqual(self.req("GET", "/pqc/.well-known/security.txt")[0], 404)
        self.pub.public_url = ""
        for p in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
            self.assertEqual(self.req("GET", "/pqc/" + p)[0], 404, p)

    def test_canonical_noindex_hsts(self):
        paths = {"home": "", "terms": "terms", "research": "research"}
        for lang, kind, (st, body, h) in self.pages():
            with self.subTest(lang=lang, kind=kind):
                self.assertEqual(h["Strict-Transport-Security"], "max-age=31536000")
                self.assertEqual('<meta name="robots" content="noindex">' in body, kind not in paths)
                self.assertEqual('rel="canonical"' in body, kind in paths)
                if kind in paths:
                    url = f"https://pqc.example.org/pqc/{paths[kind]}"
                    self.assertIn(f'<link rel="canonical" href="{url}?lang={lang}">', body)
                    self.assertIn(f'hreflang="x-default" href="{url}">', body)
        self.pub.public_url = "http://127.0.0.1"
        self.assertNotIn("Strict-Transport-Security", self.req("GET", "/pqc/")[2])

    def test_action_card(self):
        for lang in ("zh", "en"):
            self.assertIn('<a href="https://github.com/marketplace/actions/pqc-doctor"><b>GitHub Action',
                          self.req("GET", f"/pqc/?lang={lang}")[1])

    def test_load_brand_limits(self):
        pathlib.Path(self.brand.name, "og.png").write_bytes(b"x" * (web.ASSET_MAX + 1))
        with self.assertRaises(RuntimeError):
            web.load_brand(self.brand.name)
        self.assertEqual(web.load_brand(None), {})


class EnglishReport(unittest.TestCase):
    def test_findings_and_remedies(self):
        from pqc_doctor import i18n, remedies, report, verdict
        r = {"type": "tls", "label": "a.example:443", "sni": "a.example", "profile": None,
             "modes": {"default": {"ok": True, "protocol": "TLSv1.3", "group": "X25519", "group_class": "classical"},
                       "pqc_only": {"ok": False}, "classical_only": {"ok": True, "protocol": "TLSv1.3", "group": "X25519"},
                       "hrr": {"ok": True, "group": "X25519", "group_class": "classical"}},
             "cert": {"key_alg": "EC", "curve": "prime256v1"}, "chain": [{"subject": "CN=Mid CA", "key_alg": "RSA", "key_bits": 2048}]}
        fp = {"primary": "nginx", "candidates": [{"software": "nginx"}], "behind_cdn": False}
        v = verdict.tls(r, fp)
        r.update(verdict=v, fingerprint=fp, **remedies.recommend_tls(v, fp))
        env = {"generated_at": "t", "tools": {"openssl": "o", "ssh": "s"}, "results": [r]}
        en = report.html_report(env, "en")
        for text in ("ML-KEM hybrid groups not supported", "X25519MLKEM768 is not accepted", "EC P-256 (non-CNSA)",
                     "elliptic curve other than P-384 or P-521", "Mid CA (RSA 2048)", "Key exchange X25519 (Curve25519/Curve448 key exchange)",
                     "nginx itself does not implement key exchange", "# http or server block"):
            self.assertIn(text, en)
        import re
        cjk = re.findall(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]+", re.sub(r"<style>.*?</style>", "", en, flags=re.S))
        self.assertEqual(cjk, [])
        self.assertIn("不支援 ML-KEM 混合群組", report.html_report(env))
        for f in v["findings"]:
            self.assertNotEqual(i18n.finding(f), f["msg"], f["code"])

    def test_remedy_en_complete(self):
        from pqc_doctor import remedies
        cjk = r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]"
        for rid, rec in remedies.load_all().items():  # 0.4.0 起全部條目（含 SSH）都要有 [en]
            en = rec.get("en") or {}
            self.assertTrue(en.get("summary"), rid)
            for k in ("name", "requires", "verified_on", "snippet"):
                if re.search(cjk, rec.get(k) or ""):
                    self.assertTrue(en.get(k), f"{rid}.{k}")
            self.assertFalse(re.search(cjk, json.dumps(en, ensure_ascii=False)), rid)
            self.assertEqual(len(en.get("steps", [])), len(rec.get("steps", [])), rid)
            self.assertEqual(len(en.get("pitfalls", [])), len(rec.get("pitfalls", [])), rid)


if __name__ == "__main__":
    unittest.main()
