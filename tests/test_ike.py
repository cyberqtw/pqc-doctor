"""0.6.0：IKEv2 探測（封包組裝與解析、判定）與 diff。"""

import json
import struct
import unittest
from unittest import mock

from pqc_doctor import cbom, diff, gate, i18n, moda, probe_ike, report, scan, verdict


def _response(spi, encr=20, keylen=256, prf=5, integ=None, ke=31, addke=(), notify=(), vids=()):
    """組一個回應端的 IKE_SA_INIT 回應（單一提案）。"""
    payloads = []
    if ke is not None and encr is not None:
        ts = [(probe_ike.ENCR, encr, keylen), (probe_ike.PRF, prf, None)] + ([(probe_ike.INTEG, integ, None)] if integ else [])
        ts += [(probe_ike.KE, ke, None)] + [(probe_ike.ADDKE[i], g, None) for i, g in enumerate(addke)]
        body = b"".join(probe_ike._transform(t, i, kl, last=(n == len(ts) - 1)) for n, (t, i, kl) in enumerate(ts))
        prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(ts)) + body
        payloads += [(33, prop), (34, struct.pack("!HH", ke, 0) + b"\x01" * 32), (40, b"\x02" * 32)]
    payloads += [(41, struct.pack("!BBH", 0, 0, t) + d) for t, d in notify]
    payloads += [(43, bytes.fromhex(v)) for v in vids]
    out = b""
    for i, (pt, data) in enumerate(payloads):
        out += probe_ike._payload(payloads[i + 1][0] if i + 1 < len(payloads) else 0, data)
    return struct.pack("!8s8sBBBBII", spi, b"\x09" * 8, payloads[0][0], 0x20, 34, 0x20, 0, 28 + len(out)) + out


class PacketTests(unittest.TestCase):
    def test_build_init(self):
        spi = b"\x11" * 8
        pkt = probe_ike.build_init(spi, probe_ike.MODES["default"], 31)
        self.assertEqual(pkt[:8], spi)
        self.assertEqual((pkt[16], pkt[17], pkt[18], pkt[19]), (33, 0x20, 34, 0x08))
        self.assertEqual(struct.unpack("!I", pkt[24:28])[0], len(pkt))
        # 第一個提案含 ML-KEM-768 與 NONE 的 ADDKE1，並宣告 INTERMEDIATE_EXCHANGE_SUPPORTED
        self.assertIn(struct.pack("!BBH", 6, 0, 36), pkt)
        self.assertIn(struct.pack("!H", probe_ike.INTERMEDIATE), pkt)
        legacy = probe_ike.build_init(spi, probe_ike.MODES["legacy_group"], 2)
        self.assertNotIn(struct.pack("!H", probe_ike.INTERMEDIATE), legacy[-8:])
        cookie = probe_ike.build_init(spi, probe_ike.MODES["legacy_group"], 2, cookie=b"abc")
        self.assertEqual(cookie[16], 41)

    def test_keyshare_sizes(self):
        self.assertEqual(len(probe_ike.keyshare(31)), 32)
        self.assertEqual(len(probe_ike.keyshare(14)), 256)
        self.assertLess(probe_ike.keyshare(2)[0], 0x80)
        with self.assertRaises(ValueError):
            probe_ike.keyshare(99)

    def test_parse_response(self):
        spi = b"\x22" * 8
        r = probe_ike.parse_response(_response(spi, ke=20, prf=6, addke=(37,), vids=(probe_ike.hashlib.md5(b"strongSwan").hexdigest(),)), spi)
        sa = probe_ike._describe(r["sa"])
        self.assertEqual((sa["encr"], sa["prf"], sa["ke"], sa["addke"]), ("AES-GCM-16-256", "PRF-HMAC-SHA2-384", "ecp384", ["ML-KEM-1024"]))
        self.assertEqual(probe_ike.vendor(r["vendor_ids"]), "strongswan")
        self.assertIsNone(probe_ike.parse_response(_response(b"\x33" * 8), spi))  # 別人的 SPI

    def _exchange(self, replies, proposals=None):
        sent = []

        def fake(host, port, packet, timeout, tries=3):
            sent.append(packet)
            reply = replies[len(sent) - 1]
            if reply is not None:
                yield reply(packet[:8])
        with mock.patch.object(probe_ike, "_sendrecv", side_effect=fake), mock.patch.object(probe_ike, "keyshare", return_value=b"\0" * 32):
            return probe_ike.exchange("vpn.example", 500, proposals or probe_ike.MODES["default"]), sent

    def test_exchange_invalid_ke_then_accept(self):
        r, sent = self._exchange([lambda spi: _response(spi, ke=None, encr=None, notify=[(probe_ike.INVALID_KE, struct.pack("!H", 19))]),
                                  lambda spi: _response(spi, ke=19, addke=(36,))])
        self.assertEqual(len(sent), 2)
        ke_off = 28 + struct.unpack("!H", sent[1][30:32])[0]  # KE 酬載緊接在 SA 之後
        self.assertEqual(struct.unpack("!H", sent[1][ke_off + 4:ke_off + 6])[0], 19)
        self.assertEqual((r["status"], r["chosen"]["ke"], r["chosen"]["addke"]), ("accepted", "ecp256", ["ML-KEM-768"]))

    def test_exchange_cookie_and_errors(self):
        r, sent = self._exchange([lambda spi: _response(spi, ke=None, encr=None, notify=[(probe_ike.COOKIE, b"c00k1e")]),
                                  lambda spi: _response(spi, ke=None, encr=None, notify=[(probe_ike.NO_PROPOSAL, b"")])])
        self.assertEqual(sent[1][16], 41)  # 第二次以 COOKIE 通知開頭
        self.assertEqual(r["status"], "no_proposal")
        r, _ = self._exchange([None])
        self.assertEqual(r["status"], "no_response")


def ike_result(default=None, legacy_group=None, legacy_cipher=None, cnsa2=None, profile=None):
    modes = {"default": default or {"ok": True, "status": "accepted",
                                     "chosen": {"encr": "AES-GCM-16-256", "prf": "PRF-HMAC-SHA2-256", "ke": "curve25519", "ke_id": 31,
                                                "addke": ["ML-KEM-768"], "addke_ids": [36]}},
             "legacy_group": legacy_group or {"ok": False, "status": "no_proposal"},
             "legacy_cipher": legacy_cipher or {"ok": False, "status": "no_proposal"}}
    if cnsa2:
        modes["cnsa2"] = cnsa2
    return {"label": "vpn.example:500", "host": "vpn.example", "port": 500, "profile": profile, "modes": modes,
            "chosen": modes["default"].get("chosen"), "vendor_ids": [], "vendor": None}


CLASSIC = {"ok": True, "status": "accepted", "chosen": {"encr": "AES-CBC-256", "prf": "PRF-HMAC-SHA2-256", "integ": "HMAC-SHA2-256-128",
                                                         "ke": "modp2048", "ke_id": 14, "addke": [], "addke_ids": []}}
LEGACY = {"ok": True, "status": "accepted", "chosen": {"encr": "3DES", "prf": "PRF-HMAC-SHA1", "integ": "HMAC-SHA1-96",
                                                        "ke": "modp1024", "ke_id": 2, "addke": [], "addke_ids": []}}


class VerdictTests(unittest.TestCase):
    def test_mlkem(self):
        v = verdict.ike(ike_result())
        self.assertEqual((v["kex"], v["nsa"]["action"]), ("pqc_mlkem", "ok"))
        self.assertEqual(v["inventory"]["non_cnsa"], ["金鑰交換 curve25519（Curve25519／Curve448 金鑰交換）"])

    def test_classic_and_legacy(self):
        v = verdict.ike(ike_result(default=CLASSIC, legacy_cipher=LEGACY))
        codes = [f["code"] for f in v["findings"]]
        self.assertEqual(codes, ["ike_no_pqc", "ike_legacy_cipher", "ike_legacy"])
        self.assertEqual((v["kex"], v["nsa"]["action"], v["nsa"]["steps"]), ("no_pqc", "upgrade", [5]))
        self.assertEqual(v["inventory"]["legacy_accepted"], ["3DES/HMAC-SHA1-96/PRF-HMAC-SHA1", "modp1024"])

    def test_legacy_only_is_mitigate(self):
        v = verdict.ike(ike_result(default={"ok": False, "status": "no_proposal", "error": "NO_PROPOSAL_CHOSEN"}, legacy_cipher=LEGACY))
        self.assertEqual((v["kex"], v["nsa"]["action"]), ("no_common", "mitigate"))

    def test_unreachable_and_partial(self):
        v = verdict.ike(ike_result(default={"ok": False, "status": "no_response", "error": "no IKEv2 response"}))
        self.assertEqual((v["kex"], v["nsa"]["action"]), ("unreachable", None))
        self.assertIn("No IKEv2 response", i18n.finding(v["findings"][0]))
        v = verdict.ike(ike_result(legacy_cipher={"ok": False, "status": "no_response"}))
        self.assertIn("ike_partial", [f["code"] for f in v["findings"]])

    def test_cnsa2(self):
        ok = {"ok": True, "status": "accepted", "chosen": {"ke": "ecp384", "addke": ["ML-KEM-1024"], "addke_ids": [37]}}
        self.assertEqual(verdict.ike(ike_result(cnsa2=ok), profile="cnsa2")["cnsa2"]["status"], "ike_kex_ok")
        v = verdict.ike(ike_result(cnsa2={"ok": False, "status": "no_proposal"}), profile="cnsa2")
        self.assertEqual((v["cnsa2"]["status"], v["nsa"]["action"]), ("not_ready", "enable"))

    def test_english_and_outputs(self):
        with mock.patch.object(probe_ike, "probe", return_value=ike_result(default=CLASSIC, legacy_cipher=LEGACY)):
            r = scan.ike_one("vpn.example")
        for f in r["verdict"]["findings"]:
            self.assertNotEqual(f["msg_en"], f["msg"])
            self.assertNotRegex(f["msg_en"], r"[一-鿿]")
        self.assertEqual([x["id"] for x in r["recommendations"]], ["generic-ike"])
        env = {"schema": scan.SCHEMA, "generated_at": "2026-12-04T10:00:00+08:00", "tools": {"openssl": "x", "ssh": "y"}, "results": [r]}
        self.assertIn("IKE", report.text(env, "en"))
        self.assertIn("vpn.example", report.html_report(env, "zh"))
        self.assertEqual(report.inventory_rows(env)[0]["protocol"], "IKEv2")
        self.assertEqual(moda.grade(r), "weak")
        bom = cbom.build(env)
        proto = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "protocol"][0]
        self.assertEqual(proto["cryptoProperties"]["protocolProperties"]["type"], "ike")
        self.assertEqual(gate.check(env, gate.parse("no-mlkem"))["failed"][0]["conditions"], ["no-mlkem"])


def _env(at, *results):
    return {"schema": "pqc-doctor/2", "generated_at": at, "results": list(results)}


def _tls(host, kex, action, codes=(), floor="tls13", not_after="Mar  1 00:00:00 2027 GMT"):
    return {"type": "tls", "label": f"{host}:443", "host": host, "port": 443,
            "verdict": {"kex": kex, "protocol_floor": floor, "nsa": {"action": action, "steps": []},
                        "findings": [{"level": "high", "code": c} for c in codes],
                        "inventory": {"kex_negotiated": "X25519MLKEM768" if kex == "pqc_default" else "X25519",
                                      "leaf": {"desc": "EC P-256", "not_after": not_after, "class": "flagged", "reason": "x"}}}}


class DiffTests(unittest.TestCase):
    def test_diff(self):
        old = _env("2026-12-01", _tls("a", "no_pqc", "upgrade", ["no_mlkem"]), _tls("b", "pqc_default", "ok"),
                   _tls("c", "pqc_default", "ok"), _tls("gone", "pqc_default", "ok"))
        new = _env("2026-12-08", _tls("a", "pqc_default", "ok"), _tls("b", "no_pqc", "upgrade", ["no_mlkem"]),
                   _tls("c", "pqc_default", "ok", not_after="Jun  1 00:00:00 2027 GMT"), _tls("new", "pqc_default", "ok"))
        d = diff.diff(old, new)
        st = {t["target"]: t["status"] for t in d["targets"]}
        self.assertEqual(st, {"a:443": "improved", "b:443": "regressed", "c:443": "changed"})
        self.assertEqual((d["added"], d["removed"]), (["new:443"], ["gone:443"]))
        self.assertEqual(d["summary"]["regressed"], 1)
        self.assertIn("ML-KEM negotiated by default", diff.text(d, "en"))
        self.assertIn("退步", diff.markdown(d, "zh"))
        unreach = _tls("a", "unreachable", None)
        self.assertEqual(diff.compare(_tls("a", "pqc_default", "ok"), unreach), [{"field": "reachable", "old": True, "new": False, "dir": -1}])

    def test_cli(self):
        import contextlib
        import io
        import tempfile
        from pqc_doctor import cli
        paths = []
        for env in (_env("2026-12-01", _tls("a", "pqc_default", "ok")), _env("2026-12-08", _tls("a", "no_pqc", "upgrade", ["no_mlkem"]))):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(env, f)
            paths.append(f.name)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--lang", "en", "diff", *paths, "--fail-on", "regressed", "--json", "-"])
        self.assertEqual(cm.exception.code, gate.EXIT_FAIL)
        self.assertEqual(json.loads(out.getvalue())["summary"]["regressed"], 1)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{}")
        with self.assertRaises(SystemExit) as cm:
            cli.main(["--lang", "en", "diff", f.name, paths[1]])
        self.assertIn("not a pqc-doctor JSON report", str(cm.exception.code))


if __name__ == "__main__":
    unittest.main()
