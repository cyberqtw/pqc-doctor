"""0.5.0：NSA 六步對應、處置分類、cnsa2 弱選項、盤點表追蹤欄位、目標清單標籤、指引對照頁。"""

import csv
import io
import pathlib
import re
import tempfile
import unittest

from pqc_doctor import cli, i18n, nsa, probe_ssh, remedies, report, verdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
CJK = re.compile(r"[　-ヿ一-鿿＀-￯]")
OK13 = {"ok": True, "protocol": "TLSv1.3", "group": "X25519MLKEM768", "group_class": "mlkem", "hrr": True,
        "peer_sig": "ecdsa_secp384r1_sha384"}
FAIL = {"ok": False, "error": "x"}
P384 = {"key_alg": "EC", "curve": "P-384", "subject": "CN=a", "issuer": "C=US, O=Lab, CN=Lab CA",
        "not_after": "Mar  5 12:00:00 2027 GMT"}


def res(cert=P384, profile=None, **modes):
    m = {"default": OK13, "pqc_only": OK13, "classical_only": dict(OK13, group="secp384r1", group_class="classical"),
         "hrr": OK13, "tls12_dhe": FAIL}
    m.update(modes)
    return {"type": "tls", "label": "t", "host": "t", "port": 443, "modes": m, "cert": cert, "chain": [], "profile": profile}


def env_of(*rs):
    out = []
    for r in rs:
        if "verdict" not in r:
            r["verdict"] = verdict.tls(r)
        out.append(i18n.annotate(r))
    return {"schema": "pqc-doctor/2", "generated_at": "2026-12-04T00:00:00+08:00",
            "tools": {"openssl": "OpenSSL 3.5.10", "ssh": "OpenSSH_10.3p1"}, "results": out}


WEAK = dict(cnsa2_kex={"ok": True, "protocol": "TLSv1.3", "group": "SecP384r1MLKEM1024", "group_class": "mlkem"},
            cnsa2_cipher=OK13,
            cnsa_weak_ec={"ok": True, "protocol": "TLSv1.3", "group": "X25519", "group_class": "classical"},
            cnsa_ffdhe={"ok": True, "protocol": "TLSv1.3", "group": "DH-2048", "group_class": "classical"},
            cnsa_tls12={"ok": True, "protocol": "TLSv1.2", "cipher": "ECDHE-ECDSA-CHACHA20-POLY1305", "group": "X25519"},
            legacy_proto={"ok": True, "protocol": "TLSv1.1", "cipher": "ECDHE-ECDSA-AES256-SHA"})


class Classify(unittest.TestCase):
    def test_every_step_mapped_code_exists(self):
        src = (ROOT / "pqc_doctor" / "verdict.py").read_text()
        codes = set(re.findall(r'_f\((?:"(?:high|medium|info)"|[a-z_]+), "([a-z0-9_]+)"', src))
        self.assertEqual(sorted(set(nsa.FINDING_STEP) - codes), [])
        for lang in ("zh", "en"):
            self.assertEqual(sorted(nsa.NAME[lang]), list(nsa.STEPS))
            self.assertEqual(sorted(nsa.ASK[lang]), list(nsa.STEPS))
            self.assertEqual(sorted(nsa.ACTION[lang]), sorted(nsa.ACTIONS))
        self.assertFalse(CJK.findall(str(nsa.NAME["en"]) + str(nsa.ASK["en"]) + str(nsa.ACTION["en"])))

    def test_actions(self):
        self.assertEqual(verdict.tls(res())["nsa"], {"steps": [], "action": "ok"})
        v = verdict.tls(res(cert=dict(P384, curve="P-256")))
        self.assertEqual(v["nsa"], {"steps": [4], "action": "reissue"})
        v = verdict.tls(res(default=dict(OK13, group="X25519", group_class="classical")))
        self.assertEqual(v["nsa"]["action"], "enable")  # pqc_not_preferred
        v = verdict.tls(res(default=dict(OK13, group="X25519", group_class="classical"), pqc_only=FAIL))
        self.assertEqual(v["nsa"], {"steps": [2], "action": "upgrade"})
        v = verdict.tls(res(cert={"key_alg": "RSA", "key_bits": 1024}))
        self.assertEqual(v["nsa"]["action"], "mitigate")
        v = verdict.tls(res(**{k: FAIL for k in ("default", "pqc_only", "classical_only", "hrr")}))
        self.assertEqual(v["nsa"], {"steps": [], "action": None})
        v = verdict.tls(res(), {"behind_cdn": True})
        self.assertEqual(v["nsa"]["steps"], [1])

    def test_ssh_actions(self):
        text = ("debug2: peer server KEXINIT proposal\ndebug2: KEX algorithms: curve25519-sha256,diffie-hellman-group14-sha1\n"
                "debug2: host key algorithms: ssh-rsa\ndebug1: kex: algorithm: curve25519-sha256\n")
        r = probe_ssh.parse(text)
        r["ok"] = True
        self.assertEqual(verdict.ssh(r)["nsa"]["action"], "mitigate")
        r["server_hostkeys"] = ["rsa-sha2-512", "ssh-ed25519"]
        v = verdict.ssh(r)
        self.assertEqual(v["nsa"]["action"], "upgrade")
        self.assertEqual(v["nsa"]["steps"], [4, 5])
        down = verdict.ssh({"ok": False, "error": "timed out"})
        self.assertIsNone(down["nsa"]["action"])


class WeakOptions(unittest.TestCase):
    def test_cnsa2_weak_options(self):
        v = verdict.tls(res(profile="cnsa2", **WEAK))
        codes = [f["code"] for f in v["findings"]]
        for c in ("cnsa_weak_ec", "cnsa_ffdhe", "cnsa_tls12", "legacy_proto"):
            self.assertIn(c, codes)
        self.assertEqual([k for k, _ in v["cnsa2"]["weak_accepted"]], ["ec", "ffdhe", "tls12", "legacy"])
        self.assertEqual(v["cnsa2"]["status"], "kex_ready")  # 弱選項不改變 CNSA 2.0 狀態，另列
        self.assertEqual(v["nsa"], {"steps": [2], "action": "enable"})
        self.assertTrue(any("TLSv1.1" in x for x in v["inventory"]["non_cnsa"]))
        r = res(profile="cnsa2", **WEAK)
        r["verdict"] = v
        en = i18n.non_cnsa(r)
        self.assertIn("TLS 1.3 accepts DH-2048 (deprecated Diffie-Hellman group)", en)
        self.assertIn("Accepts TLSv1.1 (deprecated protocol version)", en)
        for f in v["findings"]:
            self.assertFalse(CJK.findall(i18n.finding(f)), f["code"])
        rec = remedies.recommend_tls(v, {"candidates": [{"software": "nginx"}]})
        self.assertIn("nginx-cnsa-strict", [x["id"] for x in rec["recommendations"]])

    def test_strict_mode_absent_without_profile(self):
        v = verdict.tls(res())
        self.assertNotIn("cnsa2", v)
        self.assertEqual(v["inventory"]["weak_accepted"], [])

    def test_probe_modes(self):
        from pqc_doctor import probe_tls
        self.assertEqual(len(probe_tls.BASE_MODES), 5)
        self.assertEqual(len(probe_tls.BASE_MODES + probe_tls.PROFILE_MODES["cnsa2"]), 11)
        for k in probe_tls.PROFILE_MODES["cnsa2"]:
            self.assertIn(k, probe_tls.MODES)
        self.assertIn("!ECDHE-ECDSA-AES256-GCM-SHA384", probe_tls.MODES["cnsa_tls12"][2])

    def test_strict_remedies_verified_and_english(self):
        kb = remedies.load_all()
        for rid in ("nginx-cnsa-strict", "apache-cnsa-strict", "haproxy-cnsa-strict"):
            self.assertTrue(kb[rid]["verified"])
            self.assertEqual(kb[rid]["protocol"], "tls-cnsa-strict")
            self.assertFalse(CJK.findall(report._md_rec(kb[rid], "en")))


class Inventory(unittest.TestCase):
    def test_tracking_columns(self):
        r = res()
        r.update(owner="web-team", priority="1", fingerprint={"primary": "nginx"})
        env = env_of(r)
        rows = list(csv.DictReader(io.StringIO(report.to_inventory_csv(env))))
        self.assertEqual(list(rows[0])[:17], report.INV_COLS[:17])
        row = rows[0]
        self.assertEqual((row["leaf_issuer"], row["owner"], row["priority"], row["action"]), ("Lab CA", "web-team", "1", "ok"))
        self.assertEqual(row["leaf_not_after"], "Mar  5 12:00:00 2027 GMT")
        self.assertEqual(int(row["days_left"]), 91)  # 12/03 16:00 UTC 到 3/5 12:00 UTC

    def test_mitigation_only(self):
        a, b = res(), res(cert={"key_alg": "RSA", "key_bits": 1024})
        a["label"], b["label"] = "ok-host", "old-host"
        out = report.to_inventory_csv(env_of(a, b), only_action="mitigate")
        self.assertIn("old-host", out)
        self.assertNotIn("ok-host", out)

    def test_days_left_parsing(self):
        self.assertEqual(report.days_left("Dec 14 00:00:00 2026 GMT", "2026-12-04T00:00:00+00:00"), 10)
        self.assertIsNone(report.days_left("garbage", "2026-12-04T00:00:00+00:00"))
        self.assertIsNone(report.days_left(None, "2026-12-04T00:00:00+00:00"))

    def test_target_file_tags(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# comment\nweb www.example.com 443 owner=web-team priority=1\napi.example.com:8443 priority=2\nexample.org\n")
        jobs = cli._load_targets(f.name, 443)
        pathlib.Path(f.name).unlink()
        self.assertEqual(jobs[0], dict(label="web", host="www.example.com", port=443, sni=None, tags={"owner": "web-team", "priority": "1"}))
        self.assertEqual((jobs[1]["host"], jobs[1]["port"], jobs[1]["tags"]), ("api.example.com", 8443, {"priority": "2"}))
        self.assertNotIn("tags", jobs[2])


class Reports(unittest.TestCase):
    def setUp(self):
        a = res(default=dict(OK13, group="X25519", group_class="classical"), pqc_only=FAIL)
        a["label"] = "legacy.example"
        b = res(cert=dict(P384, curve="P-256"))
        b["label"] = "cert.example"
        self.env = env_of(a, b)

    def test_summary(self):
        self.assertEqual(report.nsa_summary(self.env), [(2, ["legacy.example"]), (4, ["cert.example"])])

    def test_sections(self):
        md = report.markdown(self.env)
        self.assertIn("## 依 NSA 六步整理", md)
        self.assertIn("| 2 TLS 升級 |", md)
        self.assertIn("更新軟體（2）", md)
        md_en = report.markdown(self.env, "en")
        self.assertIn("## By the NSA six steps", md_en)
        self.assertIn("Update software (2)", md_en)
        self.assertFalse(CJK.findall(md_en))
        h = report.html_report(self.env, "en")
        self.assertIn("<h2>By the NSA six steps</h2>", h)
        self.assertIn("處置（NSA 步驟）：更新軟體（2）", report.text(self.env))
        self.assertIn("Action (NSA steps): Replace certificate or key (4)", report.text(self.env, "en"))
        self.assertTrue(report.to_csv(self.env).splitlines()[0].endswith(",action"))

    def test_no_section_without_nsa(self):
        env = env_of(res())
        self.assertNotIn("依 NSA 六步整理", report.markdown(env))


if __name__ == "__main__":
    unittest.main()
