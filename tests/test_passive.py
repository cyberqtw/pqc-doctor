import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from pqc_doctor import groups, mcp_server, passive

ROOT = pathlib.Path(__file__).resolve().parent.parent
PQ = format(min(groups.TLS_PQ_CODES), "d")  # 一個 PQC 混合群組代碼
X25519 = "29"

# clienthello.tsv：stream, time, ja4, ip.src, ip.dst, dstport, sni, versions, supported_groups, key_share, [ipv6.src, ipv6.dst]
CH = [
    ["1", "1.0", "t13d1516h2_aaaa", "10.1.1.5", "203.0.113.10", "443", "a.example", "0x0304", f"{PQ},{X25519}", f"{PQ},{X25519}"],
    ["2", "2.0", "t13d0909h1_bbbb", "10.1.1.9", "203.0.113.10", "443", "a.example", "0x0304", X25519, X25519],
    ["3", "3.0", "t13d0909h1_bbbb", "10.1.1.9", "203.0.113.11", "443", "b.example", "0x0304", X25519, X25519],
    ["4", "4.0", "t13d0909h1_bbbb", "", "", "443", "b.example", "0x0304", X25519, X25519, "fd00::7", "2001:db8::1"],
]
# serverhello.tsv：stream, ip.src, srcport, random, suite, version, key_share, selected_group
SH = [
    ["1", "203.0.113.10", "443", "00", "0x1301", "0x0304", PQ, ""],
    ["2", "203.0.113.10", "443", "00", "0x1301", "0x0304", X25519, ""],
    ["3", "203.0.113.11", "443", "00", "0x1301", "0x0304", X25519, ""],
    ["4", "2001:db8::1", "443", "00", "0x1301", "0x0304", X25519, ""],
]


def write_fixture(d):
    (pathlib.Path(d) / "clienthello.tsv").write_text("".join("\t".join(r) + "\n" for r in CH))
    (pathlib.Path(d) / "serverhello.tsv").write_text("".join("\t".join(r) + "\n" for r in SH))


class PassiveSrcTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        write_fixture(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_rows_carry_src_with_ipv6_fallback(self):
        rows = {r["stream"]: r for r in passive.sessions(self.td.name)}
        self.assertEqual(rows["1"]["src"], "10.1.1.5")
        self.assertEqual(rows["4"]["src"], "fd00::7")
        self.assertEqual(rows["4"]["dst"], "2001:db8::1")

    def test_per_src_and_no_pq_by_src(self):
        s = passive.summarize(passive.sessions(self.td.name))
        # 沒宣告 PQC 的多的排前面：[來源, 連線數, 有宣告, 沒宣告, 協商到 PQC]
        self.assertEqual(s["per_src"], [["10.1.1.9", 2, 0, 2, 0], ["fd00::7", 1, 0, 1, 0], ["10.1.1.5", 1, 1, 0, 1]])
        self.assertEqual(sorted(map(tuple, s["client_no_pq_by_src"])), [
            ("10.1.1.9", "t13d0909h1", "a.example", 1), ("10.1.1.9", "t13d0909h1", "b.example", 1),
            ("fd00::7", "t13d0909h1", "b.example", 1)])
        self.assertEqual(sum(r[1] for r in s["per_src"]), s["sessions"])

    def test_existing_fields_unchanged(self):
        s = passive.summarize(passive.sessions(self.td.name))
        self.assertEqual(s["client_no_pq"], [(("t13d0909h1", "b.example"), 2), (("t13d0909h1", "a.example"), 1)])
        self.assertEqual(s["client_advertised_pq"], 1)

    def test_no_src(self):
        s = passive.summarize(passive.sessions(self.td.name), include_src=False)
        self.assertNotIn("per_src", s)
        self.assertNotIn("client_no_pq_by_src", s)
        self.assertNotIn("10.1.1.9", json.dumps(s))

    def test_cli_no_src(self):
        def run(*extra):
            r = subprocess.run([sys.executable, "-m", "pqc_doctor", "passive", "--parsed", self.td.name, *extra],
                               capture_output=True, text=True, cwd=ROOT, env={"PYTHONPATH": str(ROOT), "LANG": "C"})
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)
        self.assertIn("per_src", run())
        self.assertNotIn("10.1.1.9", json.dumps(run("--no-src")))

    def test_mcp_include_src(self):
        res = mcp_server.call("analyze_pcap", {"parsed_dir": self.td.name, "include_src": False})
        self.assertNotIn("10.1.1.9", json.dumps(res))
        res = mcp_server.call("analyze_pcap", {"parsed_dir": self.td.name})
        self.assertIn("10.1.1.9", json.dumps(res))


if __name__ == "__main__":
    unittest.main()


class QuicTsvTests(unittest.TestCase):
    """QUIC 的 ClientHello／ServerHello 另存一組 TSV，連線編號加 q 前綴，不會和 TCP 同號連線混在一起。"""

    def test_quic_and_tcp_same_stream_number(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            # 10.1.1.x 為虛構位址
            pathlib.Path(d, "clienthello.tsv").write_text(
                "0\t1.0\tt13d1516h2\t10.1.1.5\t10.1.2.1\t443\ttcp.example\t0x0304\t29,23\t29\n")
            pathlib.Path(d, "serverhello.tsv").write_text("0\t10.1.2.1\t443\tabcd\t0x1301\t0x0304\t29\t\n")
            pathlib.Path(d, "clienthello-quic.tsv").write_text(
                "0\t2.0\tq13d0312h3\t10.1.1.5\t10.1.2.2\t443\tquic.example\t0x0304\t4588,29\t4588,29\n")
            pathlib.Path(d, "serverhello-quic.tsv").write_text("0\t10.1.2.2\t443\tabcd\t0x1301\t0x0304\t4588\t\n")
            rows = {r["sni"]: r for r in passive.sessions(d)}
            self.assertEqual(rows["tcp.example"]["transport"], "tcp")
            self.assertEqual((rows["quic.example"]["transport"], rows["quic.example"]["stream"]), ("quic", "q0"))
            self.assertTrue(rows["quic.example"]["neg_pq"])
            self.assertFalse(rows["tcp.example"]["neg_pq"])
            s = passive.summarize(list(rows.values()), include_src=False)
            self.assertEqual(dict(s["by_transport"]), {"tcp": 1, "quic": 1})


class SshKexinitTests(unittest.TestCase):
    """SSH KEXINIT 被動分析：依 RFC 4253 選用戶端清單中第一個伺服器也支援的演算法。"""

    def test_negotiation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            # 10.1.1.x 為虛構位址；stream 0 雙方都有 PQ，stream 1 用戶端只有古典，stream 2 只看到伺服器端
            pathlib.Path(d, "ssh-kexinit.tsv").write_text(
                "0\t1.0\t10.1.1.5\t10.1.1.9\t50000\t22\tmlkem768x25519-sha256,curve25519-sha256,ext-info-c\tssh-ed25519\t\t\n"
                "0\t1.1\t10.1.1.9\t10.1.1.5\t22\t50000\tsntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com\tssh-ed25519\t\t\n"
                "1\t2.0\t10.1.1.6\t10.1.1.9\t50001\t22\tcurve25519-sha256,ecdh-sha2-nistp256\tssh-rsa\t\t\n"
                "1\t2.1\t10.1.1.9\t10.1.1.6\t22\t50001\tmlkem768x25519-sha256,curve25519-sha256\tssh-ed25519\t\t\n"
                "2\t3.0\t10.1.1.9\t10.1.1.7\t22\t50002\tmlkem768x25519-sha256\tssh-ed25519\t\t\n")
            rows = {r["stream"]: r for r in passive.ssh_sessions(d)}
            self.assertEqual((rows["0"]["negotiated"], rows["0"]["negotiated_class"]), ("mlkem768x25519-sha256", "mlkem"))
            self.assertEqual(rows["1"]["negotiated"], "curve25519-sha256")
            self.assertFalse(rows["1"]["client_offers_pq"])
            self.assertTrue(rows["1"]["server_offers_pq"])
            self.assertIsNone(rows["2"]["negotiated"])
            self.assertEqual((rows["2"]["client"], rows["2"]["server"]), ("10.1.1.7", "10.1.1.9"))
            s = passive.summarize_ssh(list(rows.values()), include_src=False)
            self.assertEqual((s["sessions"], s["client_offers_pq"], s["server_offers_pq"]), (3, 1, 3))
            self.assertNotIn("pairs", s)
