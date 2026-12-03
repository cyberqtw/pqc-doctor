import unittest

from pqc_doctor import web


class T(unittest.TestCase):
    def test_policy_blocks(self):
        p = web.Policy(["192.168.1.0/24"])
        for ip in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fe80::1", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1", "100.64.0.1"):
            self.assertIsNotNone(p.check_ip(ip), ip)
        for ip in ("192.168.1.10", "1.1.1.1", "2606:4700::1111"):
            self.assertIsNone(p.check_ip(ip), ip)

    def test_port_whitelist(self):
        p = web.Policy([])
        with self.assertRaises(ValueError):
            p.resolve("1.1.1.1", 25)

    def test_limiter(self):
        lim = web.Limiter(3)
        self.assertEqual([lim.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(lim.allow("b"))

    def test_resolve_prefers_ipv4(self):
        from unittest import mock
        p = web.Policy([])

        def fake(*addrs):
            return [(0, 0, 0, "", (a, 443)) for a in addrs]
        with mock.patch("socket.getaddrinfo", return_value=fake("2a05:d014:5c0:2600::6", "3.125.197.172", "52.58.199.22")):
            self.assertEqual(p.resolve("nginx.org", 443), "3.125.197.172")
        with mock.patch("socket.getaddrinfo", return_value=fake("2606:4700::1111")):
            self.assertEqual(p.resolve("v6only.example", 443), "2606:4700::1111")


if __name__ == "__main__":
    unittest.main()


class InternalBadTarget(unittest.TestCase):
    """內部模式：格式不正確的目標回 400 與可讀的訊息，不是 Python 例外字串。"""

    def test_bad_target_message(self):
        import http.client
        import json
        import threading
        import urllib.parse
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(web.Policy([]), web.Limiter(10, 2), None))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for t, lang, want in (("a.b:abc", "zh", "例如 example.com"), ("ftp://a.b", "en", "e.g. example.com")):
                c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                c.request("GET", "/api/scan?" + urllib.parse.urlencode({"target": t, "lang": lang}))
                r = c.getresponse()
                body = json.loads(r.read())
                c.close()
                self.assertEqual(r.status, 400, t)
                self.assertIn(want, body["error"])
                self.assertNotIn("invalid literal", body["error"])
        finally:
            srv.shutdown()
            srv.server_close()


class ResolveMessages(unittest.TestCase):
    def test_messages(self):
        import socket
        m = web.resolve_message("ardge.ai", socket.EAI_NODATA, "zh")
        self.assertIn("沒有 A 或 AAAA 紀錄", m)
        self.assertNotIn("Errno", m)
        self.assertIn("no A or AAAA record", web.resolve_message("ardge.ai", socket.EAI_NODATA, "en"))
        self.assertIn("請確認拼字", web.resolve_message("x.example", socket.EAI_NONAME))
        self.assertIn("稍後再試", web.resolve_message("x.example", socket.EAI_AGAIN))
        self.assertEqual(web.resolve_message("x.example", -999, "en"), "Cannot resolve x.example.")

    def test_policy_uses_message(self):
        from unittest import mock
        import socket
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(socket.EAI_NODATA, "Name has no usable address")):
            with self.assertRaises(web.ResolveError) as c:
                web.Policy([]).resolve("ardge.ai", 443)
        self.assertNotIn("Errno", str(c.exception))
        self.assertEqual(c.exception.kind, "fail")
