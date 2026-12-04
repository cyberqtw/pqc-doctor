import os
import pathlib
import unittest

from pqc_doctor import groups, passive, probe_ssh, probe_tls, scan, verdict, remedies

# 被動回歸基準（tshark 抽出的 TSV，含側錄環境的用戶端位址，不隨 repo 發布）
BASE = pathlib.Path(os.environ.get("PQC_DOCTOR_PASSIVE_BASE", "/nonexistent"))

S_CLIENT_PQ = """>>> TLS 1.3, Handshake [length 0131], ClientHello
<<< TLS 1.3, Handshake [length 0058], ServerHello
>>> TLS 1.3, Handshake [length 05d1], ClientHello
<<< TLS 1.3, Handshake [length 04ba], ServerHello
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
"""
S_CLIENT_TLS12 = """>>> TLS 1.2, Handshake [length 0131], ClientHello
Server Temp Key: ECDH, prime256v1, 256 bits
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
    Protocol  : TLSv1.2
"""
S_CLIENT_FAIL = """>>> TLS 1.3, Handshake [length 05d1], ClientHello
40F7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:916:
New, (NONE), Cipher is (NONE)
"""
SSH_VV = """debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com
debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
debug1: kex: host key algorithm: ssh-ed25519
"""


def tls_result(**modes):
    return {"label": "t", "modes": modes, "cert": {"key_alg": "EC", "curve": "P-256", "pqc_signature": False}}


class T(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(groups.tls_class("X25519MLKEM768"), "mlkem")
        self.assertEqual(groups.tls_class("X25519Kyber768Draft00"), "draft")
        self.assertEqual(groups.tls_class("prime256v1"), "classical")
        self.assertIn(0x11EC, groups.TLS_PQ_CODES)
        self.assertEqual(groups.ssh_class("mlkem768x25519-sha256"), "mlkem")

    def test_parse_target(self):
        self.assertEqual(scan.parse_target("https://a.b:8443/x", 443), ("a.b", 8443))
        self.assertEqual(scan.parse_target("[::1]:22", 443), ("::1", 22))
        self.assertEqual(scan.parse_target("a.b", 443), ("a.b", 443))

    def test_parse_target_lenient(self):
        ok = {"HTTPS://wordpress.org": "wordpress.org", "Https://WordPress.org/news/": "wordpress.org",
              "https://wordpress.org?x=1": "wordpress.org", "wordpress.org#top": "wordpress.org",
              "https://user:pw@wordpress.org/": "wordpress.org", "https\uff1a//wordpress.org": "wordpress.org",
              "https//wordpress.org": "wordpress.org", "https:/wordpress.org": "wordpress.org",
              "\uff57\uff4f\uff52\uff44\uff50\uff52\uff45\uff53\uff53\uff0e\uff4f\uff52\uff47": "wordpress.org",
              "  wordpress.org  ": "wordpress.org", "wordpress\u3002org": "wordpress.org", "wordpress.org:": "wordpress.org",
              "http://wordpress.org": "wordpress.org", "wordpress.org\\x": "wordpress.org"}
        for t, host in ok.items():
            self.assertEqual(scan.parse_target(t, 443), (host, 443), t)
        self.assertEqual(scan.parse_target("https\uff1a//a.b\uff1a8443/", 443), ("a.b", 8443))
        self.assertEqual(scan.parse_target("ssh://root@10.0.0.5:2222", 22), ("10.0.0.5", 2222))
        self.assertEqual(scan.parse_target("a.b:\uff18\uff14\uff14\uff13", 443), ("a.b", 8443))
        for t in ("ftp://a.b", "a.b:abc", "a.b:0", "a.b:70000", "https://", ""):
            with self.assertRaises(ValueError, msg=t):
                scan.parse_target(t, 443)

    def test_parse_s_client(self):
        r = probe_tls.parse_s_client(S_CLIENT_PQ)
        self.assertTrue(r["ok"] and r["hrr"])
        self.assertEqual(r["group"], "X25519MLKEM768")
        r = probe_tls.parse_s_client(S_CLIENT_TLS12)
        self.assertEqual((r["protocol"], r["group"], r["hrr"]), ("TLSv1.2", "secp256r1", False))
        r = probe_tls.parse_s_client(S_CLIENT_FAIL)
        self.assertFalse(r["ok"])
        self.assertIn("handshake failure", r["error"])

    def test_verdict_tls(self):
        pq = probe_tls.parse_s_client(S_CLIENT_PQ)
        cl = {"ok": True, "protocol": "TLSv1.3", "group": "X25519", "group_class": "classical", "hrr": False}
        fail = {"ok": False, "error": "x", "hrr": False}
        v = verdict.tls(tls_result(default=pq, pqc_only=pq, classical_only=cl, hrr=pq))
        self.assertEqual((v["kex"], v["hrr"]), ("pqc_default", "upgrade_via_hrr"))
        v = verdict.tls(tls_result(default=cl, pqc_only=pq, classical_only=cl, hrr=cl))
        self.assertEqual(v["kex"], "pqc_not_preferred")
        v = verdict.tls(tls_result(default=pq, pqc_only=pq, classical_only=cl, hrr=cl))
        self.assertIn("no_hrr", [f["code"] for f in v["findings"]])
        v = verdict.tls(tls_result(default=fail, pqc_only=pq, classical_only=cl, hrr=pq))
        self.assertEqual(v["kex"], "pqc_supported")
        self.assertIn("default_failed", [f["code"] for f in v["findings"]])
        v = verdict.tls(tls_result(default=cl, pqc_only=fail, classical_only=cl, hrr=fail))
        self.assertEqual((v["kex"], v["hrr"]), ("no_pqc", "inconclusive"))
        t12 = probe_tls.parse_s_client(S_CLIENT_TLS12)
        v = verdict.tls(tls_result(default=t12, pqc_only=fail, classical_only=t12, hrr=t12))
        self.assertEqual((v["protocol_floor"], v["hrr"]), ("tls12", "n/a"))
        self.assertIn("tls12_floor", [f["code"] for f in v["findings"]])

    def test_ssh(self):
        r = probe_ssh.parse(SSH_VV)
        self.assertEqual(r["server_sntrup"], ["sntrup761x25519-sha512@openssh.com"])
        self.assertEqual(verdict.ssh(r)["kex"], "pqc_sntrup_only")

    def test_version_matches_pyproject(self):
        import tomllib
        from pqc_doctor import __version__
        pp = pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml"
        if not pp.is_file():
            self.skipTest("no pyproject.toml")
        self.assertEqual(tomllib.loads(pp.read_text())["project"]["version"], __version__)

    def test_action_image_matches_version(self):
        import re
        from pqc_doctor import __version__
        act = pathlib.Path(__file__).resolve().parent.parent / "action.yml"
        if not act.is_file():
            self.skipTest("no action.yml")
        m = re.search(r"default: ghcr\.io/cyberqtw/pqc-doctor:(\S+)", act.read_text())
        self.assertEqual(m.group(1), __version__, "action.yml 的映像標籤要跟版本一起改")

    def test_remedies_load(self):
        allr = remedies.load_all()
        self.assertIn("nginx", allr)
        for r in allr.values():
            for k in ("id", "name", "detect", "protocol", "verified", "summary", "steps"):
                self.assertIn(k, r, f"{r.get('id')} 缺 {k}")
        rec = remedies.recommend_tls({"kex": "no_pqc", "protocol_floor": "tls13"},
                                     {"candidates": [{"software": "nginx"}], "behind_cdn": False})
        self.assertTrue(rec["recommendations"] or rec["withheld"])

    @unittest.skipUnless(BASE.exists(), "未設定 PQC_DOCTOR_PASSIVE_BASE")
    def test_passive_baseline(self):
        # 與原 analyze.py 在同一排除時段下的輸出一致（41 條、20/10/7）
        s = passive.summarize(passive.sessions(str(BASE), (1795403155.5140955, 1795403344.847357)))
        self.assertEqual((s["sessions"], s["with_serverhello"]), (41, 39))
        self.assertEqual(dict(s["negotiated"])["X25519MLKEM768"], 20)
        self.assertEqual(dict(s["negotiated"])["secp256r1"], 7)


if __name__ == "__main__":
    unittest.main()
