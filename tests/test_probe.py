"""握手排程（TCP 檢查、平行、重試）與大型 ClientHello 判定。不連外部網路。"""

import socket
import threading
import time
import unittest
from unittest import mock

from pqc_doctor import i18n, nsa, probe_tls, remedies, scan, verdict

OK_PQ = {"ok": True, "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "X25519MLKEM768",
         "group_class": "mlkem", "hrr": False, "error": None}
OK_EC = {**OK_PQ, "group": "X25519", "group_class": "classical"}
ALERT = {"ok": False, "error": "ssl/tls alert handshake failure", "hrr": False, "_drop": None}
CLOSED = {"ok": False, "error": "handshake failed", "hrr": False, "_drop": "closed"}
TIMEOUT = {"ok": False, "error": "timeout 12s", "hrr": False, "_drop": "timeout", "_second_hello": False}
CJK = r"[\u3000-\u30ff\u4e00-\u9fff\uff00-\uffef]"


def run(table, starttls=None, profile=None):
    """table：模式對應結果，或依序回傳的結果清單。回傳 (probe 結果, 呼叫過的模式, 最大同時數)。"""
    calls, lock, active, peak = [], threading.Lock(), [0], [0]
    table = {k: list(v) if isinstance(v, list) else [v] for k, v in table.items()}

    def fake(host, port, sni, mode, timeout=12, st=None):
        with lock:
            calls.append(mode)
            active[0] += 1
            peak[0] = max(peak[0], active[0])
            queue = table.get(mode, [ALERT])
            r = queue.pop(0) if len(queue) > 1 else queue[0]
        time.sleep(0.03)
        with lock:
            active[0] -= 1
        return dict(r)

    with mock.patch.object(probe_tls, "handshake", fake), mock.patch.object(probe_tls, "tcp_connect", return_value=("192.0.2.9", None)):
        return probe_tls.probe("t.example", 443, "t.example", starttls=starttls, profile=profile), calls, peak[0]


class Scheduling(unittest.TestCase):
    def test_default_first_then_parallel(self):
        r, calls, peak = run({"default": OK_PQ, "pqc_only": OK_PQ, "classical_only": OK_EC, "hrr": OK_PQ}, profile="cnsa2")
        want = probe_tls.BASE_MODES + probe_tls.PROFILE_MODES["cnsa2"]
        self.assertEqual(calls[0], "default")
        self.assertEqual(sorted(calls), sorted(want))
        self.assertEqual(list(r["modes"]), want)  # 輸出順序不受平行影響
        self.assertTrue(1 < peak <= probe_tls.PARALLEL)

    def test_starttls_stays_sequential(self):
        _, calls, peak = run({"default": OK_PQ}, starttls="smtp")
        self.assertEqual((calls, peak), (probe_tls.BASE_MODES, 1))

    def test_closed_mode_is_retried_once(self):
        r, calls, _ = run({"default": OK_PQ, "pqc_only": [CLOSED, OK_PQ], "classical_only": OK_EC, "hrr": OK_PQ})
        self.assertEqual(calls.count("pqc_only"), 2)
        self.assertTrue(r["modes"]["pqc_only"]["ok"])

    def test_private_keys_are_removed(self):
        r, _, _ = run({"default": TIMEOUT, "pqc_only": CLOSED, "classical_only": OK_EC, "hrr": OK_EC})
        for m in r["modes"].values():
            self.assertFalse([k for k in m if k.startswith("_")])

    def test_drop_kind(self):
        self.assertEqual(probe_tls._drop_kind("write:errno=104\n"), "closed")
        self.assertEqual(probe_tls._drop_kind("error:0A000126:SSL routines::unexpected eof while reading"), "closed")
        self.assertIsNone(probe_tls._drop_kind("ssl/tls alert handshake failure\nwrite:errno=104"))
        self.assertIsNone(probe_tls._drop_kind("no protocols available"))


class TcpCheck(unittest.TestCase):
    def test_open_and_refused(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
            self.assertEqual(probe_tls.tcp_connect("127.0.0.1", port), ("127.0.0.1", None))
        self.assertIn("refused", probe_tls.tcp_connect("127.0.0.1", port)[1])

    def test_deadline(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 443)) for i in range(1, 9)]

        def slow(sock, addr):
            time.sleep(0.1)
            raise TimeoutError

        fake = mock.MagicMock()
        fake.return_value.__enter__.return_value.connect.side_effect = lambda a: slow(None, a)
        with mock.patch("socket.getaddrinfo", return_value=infos), mock.patch("socket.socket", fake):
            t = time.monotonic()
            self.assertEqual(probe_tls.tcp_connect("x.example", 443, timeout=0.1, deadline=0.35), (None, "connect timed out"))
            self.assertLess(time.monotonic() - t, 1.5)

    def test_unresolvable(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known")):
            self.assertIn("cannot resolve", probe_tls.tcp_connect("x.example", 443)[1])

    def test_temporary_dns_failure_is_retried(self):
        fail = socket.gaierror(socket.EAI_AGAIN, "Try again")
        with socket.create_server(("127.0.0.1", 0)) as srv:
            ok = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", srv.getsockname())]
            with mock.patch("socket.getaddrinfo", side_effect=[fail, fail, fail, ok]), mock.patch("time.sleep"):
                self.assertEqual(probe_tls.tcp_connect("x.example", 443), ("127.0.0.1", None))

    def test_every_mode_uses_the_checked_address(self):
        hosts = []
        with mock.patch.object(probe_tls, "tcp_connect", return_value=("192.0.2.9", None)), \
                mock.patch.object(probe_tls, "handshake", lambda host, *a, **k: hosts.append(host) or dict(ALERT)):
            r = probe_tls.probe("t.example", 443, "t.example")
        self.assertEqual(set(hosts), {"192.0.2.9"})
        self.assertEqual(r["host"], "t.example")

    def test_unreachable_skips_handshakes_and_http(self):
        with mock.patch.object(probe_tls, "tcp_connect", return_value=(None, "connect timed out")), \
                mock.patch.object(probe_tls, "handshake", side_effect=AssertionError("不該握手")), \
                mock.patch("pqc_doctor.fingerprint._http_headers", side_effect=AssertionError("不該送 HTTP")):
            r = scan.tls_one("192.0.2.1", 443, sni="x.example", profile="cnsa2")
        self.assertEqual(r["verdict"]["kex"], "unreachable")
        self.assertEqual(len(r["modes"]), 11)
        f = r["verdict"]["findings"][0]
        self.assertEqual(f["code"], "unreachable")
        self.assertIn("TCP 連線失敗", f["msg"])
        self.assertIn("TCP connection failed", f["msg_en"])


class LargeHello(unittest.TestCase):
    def check(self, **modes):
        r, calls, _ = run({"default": TIMEOUT, "pqc_only": TIMEOUT, "classical_only": OK_EC, "hrr": OK_EC, **modes})
        return r, calls, verdict.tls(r, {"candidates": []})

    def test_detected(self):
        for hrr in (OK_EC, {**TIMEOUT, "_second_hello": True}, {**CLOSED, "hrr": True}):
            _, calls, v = self.check(hrr=hrr)
            codes = [f["code"] for f in v["findings"]]
            self.assertEqual(calls.count("default"), 2)
            self.assertEqual((v["kex"], v["large_hello"], v["nsa"]["action"]), ("no_pqc", True, "upgrade"))
            self.assertIn("large_hello", codes)
            self.assertNotIn("no_mlkem", codes)
            self.assertIn(2, v["nsa"]["steps"])

    def test_not_detected(self):
        # 對方以 TLS alert 拒絕，是明確的不支援
        _, _, v = self.check(pqc_only=ALERT)
        self.assertNotIn("large_hello", v)
        self.assertIn("no_mlkem", [f["code"] for f in v["findings"]])
        # 重試成功：暫時性錯誤
        r, _, v = self.check(default=[TIMEOUT, OK_PQ])
        self.assertNotIn("large_hello", r)
        self.assertEqual(v["kex"], "pqc_default")
        # 傳統握手也失敗
        r, _, _ = self.check(classical_only=TIMEOUT)
        self.assertNotIn("large_hello", r)

    def test_remedy_and_english(self):
        _, _, v = self.check()
        rec = remedies.recommend_tls(v, {"candidates": [{"software": "nginx"}]})
        self.assertEqual([x["id"] for x in rec["recommendations"]], ["large-client-hello"])
        f = next(x for x in v["findings"] if x["code"] == "large_hello")
        self.assertNotRegex(i18n.finding(f), CJK)
        en = remedies.LARGE_HELLO["en"]
        self.assertEqual(len(en["steps"]), len(remedies.LARGE_HELLO["steps"]))
        self.assertNotRegex(str(en), CJK)
        self.assertIn("large_hello", nsa.FINDING_STEP)


if __name__ == "__main__":
    unittest.main()
