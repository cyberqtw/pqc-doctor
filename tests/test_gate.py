"""0.5.1：--fail-on 閘門、STARTTLS 目標解析、明文歡迎訊息辨識。"""

import contextlib
import io
import json
import tempfile
import unittest
from unittest import mock

from pqc_doctor import cli, fingerprint, gate, probe_tls, remedies, report, scan


def _tls(label, kex="pqc_default", findings=(), non_cnsa=(), action="ok", not_after=None, cnsa2=None):
    v = {"kex": kex, "findings": list(findings), "nsa": {"steps": [], "action": action},
         "inventory": {"non_cnsa": list(non_cnsa), "leaf": {"not_after": not_after} if not_after else None}}
    if cnsa2:
        v["cnsa2"] = {"status": cnsa2}
    return {"type": "tls", "label": label, "host": label, "port": 443, "verdict": v}


ENV = {"generated_at": "2026-12-04T10:00:00+08:00", "results": [
    _tls("ok.example", not_after="Mar  1 00:00:00 2027 GMT", cnsa2="compliant"),
    _tls("old.example", kex="no_pqc", findings=[{"level": "high", "code": "no_mlkem"}], non_cnsa=["x"], action="upgrade",
         not_after="Dec 20 00:00:00 2026 GMT", cnsa2="not_ready"),
    _tls("pref.example", kex="pqc_not_preferred", findings=[{"level": "medium", "code": "not_preferred"}], action="enable"),
    {"type": "ssh", "label": "ssh.example", "verdict": {"kex": "pqc_sntrup_only", "findings": [], "nsa": {"action": "upgrade"}}},
    {"type": "error", "label": "down.example", "error": "boom"},
]}


class GateTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(gate.parse("no-mlkem, cert-days=30"), [("no-mlkem", None), ("cert-days", 30)])
        for bad in ("", "nope", "cert-days", "cert-days=x", "high=1"):
            with self.assertRaises(ValueError):
                gate.parse(bad)
        with self.assertRaises(ValueError):
            gate.parse("regressed")  # 只給 diff 用

    def _failed(self, spec):
        return {f["target"]: f["conditions"] for f in gate.check(json.loads(json.dumps(ENV)), gate.parse(spec))["failed"]}

    def test_conditions(self):
        self.assertEqual(set(self._failed("no-mlkem")), {"old.example", "ssh.example"})
        self.assertEqual(set(self._failed("high")), {"old.example"})
        self.assertEqual(set(self._failed("medium")), {"old.example", "pref.example"})
        self.assertEqual(set(self._failed("non-cnsa")), {"old.example"})
        self.assertEqual(set(self._failed("cnsa2")), {"old.example", "pref.example", "ssh.example"})
        self.assertEqual(set(self._failed("unreachable")), {"down.example"})
        self.assertEqual(self._failed("cert-days=30"), {"old.example": ["cert-days=30"]})
        self.assertEqual(self._failed("no-mlkem,high")["old.example"], ["no-mlkem", "high"])

    def test_summary_lang(self):
        g = gate.check(json.loads(json.dumps(ENV)), gate.parse("high"))
        self.assertIn("old.example", gate.summary(g, "en"))
        self.assertTrue(gate.summary(g, "en").startswith("Gate failed"))
        self.assertTrue(gate.summary({"conditions": ["high"], "failed": []}, "zh").startswith("閘門通過"))

    def _run_cli(self, argv, results):
        env = {"schema": scan.SCHEMA, "generated_at": ENV["generated_at"], "tools": {}, "results": results}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(probe_tls, "require_openssl"), mock.patch.object(scan, "run", return_value=[]), \
                mock.patch.object(scan, "envelope", return_value=env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(argv)
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_cli_exit_codes(self):
        code, out, err = self._run_cli(["--lang", "en", "scan", "x.example", "--fail-on", "no-mlkem", "--json", "-"],
                                       json.loads(json.dumps(ENV["results"])))
        self.assertEqual(code, gate.EXIT_FAIL)
        self.assertEqual(json.loads(out)["gate"]["conditions"], ["no-mlkem"])
        self.assertIn("old.example", err)
        code, _, err = self._run_cli(["--lang", "en", "scan", "x.example", "--fail-on", "high", "--json", "-"], [_tls("ok.example")])
        self.assertEqual(code, 0)
        self.assertIn("Gate passed", err)
        code, _, _ = self._run_cli(["--lang", "en", "scan", "x.example", "--fail-on", "cnsa2"], [])
        self.assertIn("--profile cnsa2", str(code))
        code, _, _ = self._run_cli(["--lang", "en", "scan", "x.example", "--fail-on", "bogus"], [])
        self.assertIn("bogus", str(code))


class StartTlsTests(unittest.TestCase):
    def test_parse_endpoint(self):
        cases = {
            "smtp://MX.example.com": ("mx.example.com", 25, "smtp"),
            "submission://mx.example.com": ("mx.example.com", 587, "smtp"),
            "imap://mail.example.com:1143": ("mail.example.com", 1143, "imap"),
            "imaps://mail.example.com": ("mail.example.com", 993, None),
            "mail.example.com:993": ("mail.example.com", 993, None),
            "mx.example.com:25": ("mx.example.com", 25, "smtp"),
            "ldap.example.com:389": ("ldap.example.com", 389, "ldap"),
            "db.example.com:5432": ("db.example.com", 5432, "postgres"),
            "https://example.com/path": ("example.com", 443, None),
            "example.com": ("example.com", 443, None),
            "smtp:25": ("smtp", 25, "smtp"),  # 沒有 :// 不當成前綴
        }
        for raw, want in cases.items():
            self.assertEqual(scan.parse_endpoint(raw), want, raw)
        self.assertEqual(scan.parse_endpoint("mx.example.com:25", starttls="none"), ("mx.example.com", 25, None))
        self.assertEqual(scan.parse_endpoint("mx.example.com:2525", starttls="smtp"), ("mx.example.com", 2525, "smtp"))
        self.assertEqual(scan.parse_endpoint("smtp://mx.example.com", starttls="none"), ("mx.example.com", 25, None))
        with self.assertRaises(ValueError):
            scan.parse_endpoint("gopher://x.example")
        with self.assertRaises(ValueError):
            scan.parse_endpoint("x.example:25", starttls="telnet")

    def test_handshake_command(self):
        seen = []

        def fake(cmd, **kw):
            seen.append(cmd)
            return mock.Mock(stdout="Didn't find STARTTLS in server response, trying anyway...\n", stderr="")
        with mock.patch.object(probe_tls.subprocess, "run", side_effect=fake):
            r = probe_tls.handshake("mx.example.com", 25, "mx.example.com", "default", starttls="smtp")
            probe_tls.handshake("example.com", 443, "example.com", "default")
        self.assertIn("-starttls", seen[0])
        self.assertNotIn("-alpn", seen[0])
        self.assertIn("-alpn", seen[1])
        self.assertEqual(r["error"], "server did not offer STARTTLS")

    def test_greeting(self):
        fp = fingerprint.from_greeting("220 mx.example.com ESMTP Postfix (Ubuntu)")
        self.assertEqual((fp["primary"], fp["os_hint"]), ("postfix", "ubuntu"))
        self.assertEqual(fingerprint.from_greeting("220 mx ESMTP Exim 4.98 Thu, 04 Dec 2026")["version"], "4.98")
        self.assertEqual(fingerprint.from_greeting("* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.")["primary"], "dovecot")
        self.assertEqual(fingerprint.from_greeting("220 (vsFTPd 3.0.5)")["version"], "3.0.5")
        self.assertIsNone(fingerprint.from_greeting("")["primary"])

    def test_service_skips_http_for_mail(self):
        with mock.patch.object(fingerprint, "_http_headers") as h, mock.patch.object(fingerprint, "_greeting", return_value="220 x ESMTP Postfix"):
            self.assertEqual(fingerprint.service("mx", 25, None, None, "smtp")["primary"], "postfix")
            self.assertIsNone(fingerprint.service("mx", 993, None, None, None)["primary"])
            h.assert_not_called()

    def test_remedies_match(self):
        v = {"kex": "no_pqc", "protocol_floor": "tls13"}
        ids = [r["id"] for r in remedies.recommend_tls(v, fingerprint.from_greeting("220 x ESMTP Postfix (Ubuntu)"))["recommendations"]]
        self.assertEqual(sorted(ids), ["os-openssl30", "postfix"])
        ids = [r["id"] for r in remedies.recommend_tls(v, fingerprint.from_greeting("* OK Dovecot ready."))["recommendations"]]
        self.assertEqual(ids, ["dovecot"])

    def test_target_file_tags_and_starttls(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("smtp://mx.example.com owner=mail vendor=ISP-A scenario=公共網際網路 depends=dns\n"
                    "mail mail.example.com 143\nweb example.com\n")
        jobs = cli._load_targets(f.name, 443, "auto")
        self.assertEqual(jobs[0]["starttls"], "smtp")
        self.assertEqual(jobs[0]["tags"], {"owner": "mail", "vendor": "ISP-A", "scenario": "公共網際網路", "depends": "dns"})
        self.assertEqual(jobs[1]["starttls"], "imap")
        self.assertIsNone(jobs[2]["starttls"])

    def test_inventory_column(self):
        env = {"generated_at": ENV["generated_at"], "results": [dict(_tls("smtp://mx:25"), starttls="smtp")]}
        self.assertEqual(report.inventory_rows(env)[0]["starttls"], "smtp")
        self.assertEqual(report.INV_COLS[-1], "starttls")


if __name__ == "__main__":
    unittest.main()
