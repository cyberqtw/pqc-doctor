"""英文化（0.4.0）：判定代碼都有英文、英文輸出不含中日文字、中文輸出不受影響、語言選擇規則。"""

import http.client
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

from pqc_doctor import i18n, mcp_server, probe_ssh, remedies, report, verdict, web

ROOT = pathlib.Path(__file__).resolve().parent.parent
CJK = re.compile(r"[　-ヿ一-鿿＀-￯]")

SSH_SNTRUP = """debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com
debug2: host key algorithms: rsa-sha2-512,ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519
debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
debug1: kex: host key algorithm: ssh-ed25519
"""
SSH_NOPQC = SSH_SNTRUP.replace("sntrup761x25519-sha512@openssh.com,", "").replace(
    "kex: algorithm: sntrup761x25519-sha512@openssh.com", "kex: algorithm: curve25519-sha256")
SSH_MLDSA = """debug2: peer server KEXINIT proposal
debug2: KEX algorithms: curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com
debug2: host key algorithms: ssh-ed25519,ssh-mldsa44-ed25519
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6
"""
OK13 = {"ok": True, "protocol": "TLSv1.3", "group": "X25519MLKEM768", "group_class": "mlkem", "hrr": True,
        "peer_sig": "ecdsa_secp256r1_sha256"}


def tls_results():
    """涵蓋 TLS 主要 finding 的合成結果（不連網）。"""
    out = []
    base = {"default": OK13, "pqc_only": OK13, "classical_only": dict(OK13, group="X25519", group_class="classical"),
            "hrr": dict(OK13, hrr=False, group="X25519", group_class="classical"),
            "tls12_dhe": {"ok": True, "protocol": "TLSv1.2", "group": "dh-1024"}}
    cases = [
        ("pqc", base, {"key_alg": "EC", "curve": "prime256v1", "subject": "CN=a"}, None),
        ("tls12", dict(base, default={"ok": True, "protocol": "TLSv1.2", "group": "secp256r1", "group_class": "classical"},
                       pqc_only={"ok": False, "error": "x"}), {"key_alg": "RSA", "key_bits": 2048}, None),
        ("nopqc", dict(base, default=dict(OK13, group="X25519", group_class="classical"), pqc_only={"ok": False, "error": "x"}),
         {"key_alg": "EC", "curve": "P-384"}, "cnsa2"),
        ("down", {k: {"ok": False, "error": "refused"} for k in base}, None, None),
    ]
    for label, modes, cert, profile in cases:
        modes = dict(modes)
        if profile:
            modes.update(cnsa2_kex={"ok": False, "error": "x"}, cnsa2_cipher={"ok": False, "error": "x"})
        r = {"type": "tls", "label": label, "host": label, "port": 443, "modes": modes, "cert": cert,
             "chain": [{"subject": "CN=Mid CA", "key_alg": "RSA", "key_bits": 2048}], "profile": profile}
        fp = {"primary": "nginx", "candidates": [{"software": "nginx"}], "behind_cdn": label == "pqc"}
        v = verdict.tls(r, fp)
        r.update(verdict=v, fingerprint=fp, **remedies.recommend_tls(v, fp, True))
        out.append(i18n.annotate(r))
    return out


def ssh_results():
    out = []
    for label, text in (("sntrup", SSH_SNTRUP), ("nopqc", SSH_NOPQC), ("mldsa", SSH_MLDSA)):
        for profile in (None, "cnsa2"):
            r = probe_ssh.parse(text)
            r.update(type="ssh", label=f"{label}:22", host=label, port=22, ok=True)
            fp = {"candidates": [{"software": "openssh"}]}
            v = verdict.ssh(r, fp, profile)
            r.update(verdict=v, fingerprint=fp, **remedies.recommend_ssh(v, fp, True))
            out.append(i18n.annotate(r))
    down = {"type": "ssh", "label": "down:22", "ok": False, "error": "timed out"}
    down["verdict"] = verdict.ssh(down)
    out.append(i18n.annotate(down))
    return out


def envelope():
    return {"schema": "pqc-doctor/2", "generated_at": "2026-12-03T00:00:00+08:00",
            "tools": {"openssl": "OpenSSL 3.5.9", "ssh": "OpenSSH_10.3p1"}, "results": tls_results() + ssh_results()}


class Codes(unittest.TestCase):
    def test_every_finding_code_has_english(self):
        src = (ROOT / "pqc_doctor" / "verdict.py").read_text()
        codes = set(re.findall(r'_f\("(?:high|medium|info)", "([a-z0-9_]+)"', src))
        self.assertGreater(len(codes), 20)
        self.assertEqual(sorted(codes - set(i18n.FINDING)), [])
        self.assertIn("ssh_unreachable", i18n.FINDING)

    def test_findings_render_in_english(self):
        env = envelope()
        seen = set()
        for r in env["results"]:
            for f in r["verdict"]["findings"]:
                seen.add(f["code"])
                self.assertEqual(f["msg_en"], i18n.finding(f))
                self.assertFalse(CJK.search(f["msg_en"]), (f["code"], f["msg_en"]))
                self.assertNotEqual(f["msg_en"], f["msg"], f["code"])
        for code in ("sntrup_only", "ssh_no_pqc", "ssh_hostkey_pqc", "ssh_hostkey_non_cnsa", "cnsa2_ssh_kex",
                     "cnsa2_ssh_hostkey", "mlkem_not_first", "tls12_floor", "no_mlkem", "unreachable", "cnsa2_kex"):
            self.assertIn(code, seen)


class Outputs(unittest.TestCase):
    def setUp(self):
        self.env = envelope()

    def test_english_formats_have_no_cjk(self):
        outs = {"text": report.text(self.env, "en"), "md": report.markdown(self.env, "en"), "csv": report.to_csv(self.env, "en"),
                "inventory": report.to_inventory_csv(self.env, "en"),
                "html": re.sub(r"<style>.*?</style>", "", report.html_report(self.env, "en"), flags=re.S)}
        for name, s in outs.items():
            self.assertFalse(CJK.findall(s), name)
        self.assertIn("sntrup761 only (not a NIST standard)", outs["text"])
        self.assertIn("Host key ssh-rsa (SHA-1 signature)", outs["inventory"])
        self.assertIn("Could not read KEXINIT: timed out", outs["md"])

    def test_chinese_formats_unchanged(self):
        self.assertIn("金鑰交換：", report.text(self.env))
        self.assertIn("# PQC 檢測報告", report.markdown(self.env))
        self.assertIn("只有 sntrup761（非 NIST 標準）", report.to_csv(self.env))
        self.assertIn("主機金鑰 ssh-rsa（SHA-1 簽章）", report.to_inventory_csv(self.env))
        self.assertEqual(report.to_inventory_csv(self.env).splitlines()[0], report.to_inventory_csv(self.env, "en").splitlines()[0])

    def test_every_remedy_in_english(self):
        for rid, rec in remedies.load_all().items():
            md = report._md_rec(rec, "en")
            self.assertFalse(CJK.findall(md), rid)
            self.assertNotEqual(md, report._md_rec(rec), rid)


class Lang(unittest.TestCase):
    def test_from_env(self):
        self.assertEqual(i18n.from_env({}), "en")
        self.assertEqual(i18n.from_env({"LANG": "C.UTF-8"}), "en")
        self.assertEqual(i18n.from_env({"LANG": "zh_TW.UTF-8"}), "zh")
        self.assertEqual(i18n.from_env({"LANG": "zh_CN.UTF-8"}), "zh")
        self.assertEqual(i18n.from_env({"LANG": "zh_TW.UTF-8", "LC_ALL": "en_US.UTF-8"}), "en")
        self.assertEqual(i18n.from_env({"LANG": "en_US.UTF-8", "LC_MESSAGES": "zh_TW"}), "zh")
        self.assertEqual(i18n.from_env({"LC_ALL": "", "LANG": "ja_JP.UTF-8"}), "en")

    def run_cli(self, *args, lang=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("LC_") and k != "LANG"}
        if lang:
            env["LANG"] = lang
        env["PYTHONPATH"] = str(ROOT)
        return subprocess.run([sys.executable, "-m", "pqc_doctor", *args], capture_output=True, text=True, env=env, timeout=60)

    def test_cli_language(self):
        self.assertIn("verified", self.run_cli("fix", "--list").stdout)
        self.assertIn("已驗證", self.run_cli("fix", "--list", lang="zh_TW.UTF-8").stdout)
        self.assertIn("verified", self.run_cli("fix", "--list", "--lang", "en", lang="zh_TW.UTF-8").stdout)
        self.assertIn("已驗證", self.run_cli("--lang=zh", "fix", "--list").stdout)
        out = self.run_cli("fix", "openssh").stdout
        self.assertIn("#### OpenSSH server", out)
        self.assertFalse(CJK.search(out))
        h = self.run_cli("scan", "--help").stdout
        self.assertIn("SNI to send", h)
        self.assertFalse(CJK.search(h))
        self.assertIn("指定 SNI", self.run_cli("scan", "--help", lang="zh_TW.UTF-8").stdout)
        r = self.run_cli("fix", "nope")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not found", r.stderr)


class MCP(unittest.TestCase):
    def test_tools_and_lang(self):
        tools = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        self.assertFalse(CJK.search(json.dumps(tools, ensure_ascii=False)))
        init = mcp_server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})["result"]
        self.assertFalse(CJK.search(init["instructions"]))
        r = mcp_server.call("recommend_fix", {"software": "nginx", "lang": "en"})
        self.assertFalse(CJK.search(r["content"][0]["text"]))
        r = mcp_server.call("recommend_fix", {"software": "nginx", "lang": "zh"})
        self.assertIn("前提", r["content"][0]["text"])
        r = mcp_server.call("list_remedies", {"lang": "en"})
        self.assertIn("(verified)", r["content"][0]["text"])
        res = mcp_server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                 "params": {"name": "list_remedies", "arguments": {"lang": "fr"}}})["result"]
        self.assertTrue(res["isError"])


class InternalWeb(unittest.TestCase):
    def setUp(self):
        handler = web.make_handler(web.Policy([]), web.Limiter(10))
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path, al=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=10)
        c.request("GET", path, headers={"Accept-Language": al} if al else {})
        r = c.getresponse()
        out = (r.status, r.read().decode(), dict(r.getheaders()))
        c.close()
        return out

    def test_language(self):
        st, body, h = self.get("/", "de-DE,de;q=0.9")
        self.assertEqual(st, 200)
        self.assertIn('<html lang="en">', body)
        self.assertIn('name="lang" value="en"', body)
        self.assertEqual(h.get("Vary"), "Accept-Language")
        self.assertIn("<h1>PQC 檢測</h1>", self.get("/", "zh-TW,zh;q=0.9")[1])
        self.assertIn("<h1>PQC Check</h1>", self.get("/?lang=en", "zh-TW")[1])
        st, body, _ = self.get("/api/scan?target=10.0.0.1&lang=en")
        self.assertEqual(st, 400)
        self.assertIn("internal address", json.loads(body)["error"])
        self.assertIn("內部位址", json.loads(self.get("/api/scan?target=10.0.0.1&lang=zh")[1])["error"])
        st, body, _ = self.get("/scan?target=example.com:25&lang=en")
        self.assertIn("not in the allow list", body)
        self.assertFalse(CJK.search(re.sub(r"<style>.*?</style>", "", body, flags=re.S)))


if __name__ == "__main__":
    unittest.main()
