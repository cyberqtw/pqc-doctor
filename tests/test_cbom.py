"""0.5.2：CycloneDX 1.6 CBOM 與數產署格式的加密資產清單。

官方 JSON Schema 驗證需要網路與 jsonschema，不放在單元測試；這裡檢查結構不變量（bom-ref 唯一、參照都存在、列舉值合法）。
"""

import csv
import io
import json
import unittest

from pqc_doctor import cbom, moda

LEAF = {"subject": "CN=www.example.com", "issuer": "C=US, O=Example CA, CN=Example CA E1", "not_before": "Dec  1 00:00:00 2026 GMT",
        "not_after": "Mar  1 00:00:00 2027 GMT", "key_alg": "EC", "key_bits": 256, "curve": "P-256", "sig_alg": "ecdsa-with-SHA384",
        "sha256": "ab" * 32}
INTER = {"subject": "C=US, O=Example CA, CN=Example CA E1", "issuer": "CN=Example Root", "not_after": "Jan  1 00:00:00 2030 GMT",
         "key_alg": "RSA", "key_bits": 2048, "sig_alg": "sha256WithRSAEncryption"}


def tls_result(label="www.example.com:443", kex="pqc_default", group="X25519MLKEM768", proto="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256",
               findings=(), floor="tls13", starttls=None, action="reissue"):
    r = {"type": "tls", "label": label, "host": label.split("://")[-1].rsplit(":", 1)[0], "port": int(label.rsplit(":", 1)[1]),
         "modes": {"default": {"ok": True, "protocol": proto, "cipher": cipher, "group": group},
                   "pqc_only": {"ok": True, "protocol": proto, "cipher": cipher, "group": "X25519MLKEM768"}},
         "cert": LEAF, "chain": [INTER], "fingerprint": {"primary": "nginx"},
         "verdict": {"kex": kex, "protocol_floor": floor, "findings": list(findings), "nsa": {"steps": [4], "action": action},
                     "inventory": {"protocol": proto, "kex_negotiated": group, "pqc_groups_accepted": ["X25519MLKEM768"],
                                   "handshake_sig": "ecdsa_secp256r1_sha256", "leaf": {"desc": "EC P-256", "class": "flagged",
                                   "issuer": "Example CA E1", "not_after": LEAF["not_after"]}, "chain": [], "tls12_dhe": None,
                                   "weak_accepted": [], "non_cnsa": ["憑證 EC P-256"], "cnsa2": None}}}
    if starttls:
        r["starttls"] = starttls
    return r


SSH = {"type": "ssh", "label": "git.example.com:22", "host": "git.example.com", "port": 22, "banner": "OpenSSH_10.0",
       "negotiated_kex": "mlkem768x25519-sha256", "server_kex": ["mlkem768x25519-sha256", "curve25519-sha256"],
       "server_hostkeys": ["ssh-ed25519", "rsa-sha2-512"], "fingerprint": {"primary": "openssh"},
       "verdict": {"kex": "pqc_mlkem", "findings": [], "hostkey": "flagged", "nsa": {"steps": [4], "action": "reissue"},
                   "inventory": {"kex_negotiated": "mlkem768x25519-sha256", "pqc_kex_offered": ["mlkem768x25519-sha256"],
                                 "hostkeys": ["ssh-ed25519", "rsa-sha2-512"], "non_cnsa": [], "cnsa2": None}}}

ENV = {"schema": "pqc-doctor/2", "generated_at": "2026-12-04T16:00:00+08:00", "tools": {"openssl": "OpenSSL 3.5.10", "ssh": "OpenSSH_10.3"},
       "results": [tls_result(), tls_result("smtp://mx.example.com:25", starttls="smtp", kex="no_pqc", group="X25519"),
                   SSH, {"type": "error", "label": "down.example", "error": "boom"},
                   {"type": "tls", "label": "gone.example:443", "verdict": {"kex": "unreachable", "findings": []}}]}

PRIMITIVES = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae",
              "combiner", "other", "unknown"}
FUNCTIONS = {"generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate",
             "decapsulate", "other", "unknown"}


class CbomTests(unittest.TestCase):
    def setUp(self):
        self.bom = json.loads(cbom.to_json(json.loads(json.dumps(ENV))))

    def test_envelope(self):
        b = self.bom
        self.assertEqual((b["bomFormat"], b["specVersion"], b["version"]), ("CycloneDX", "1.6", 1))
        self.assertRegex(b["serialNumber"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(b["metadata"]["timestamp"], "2026-12-04T08:00:00Z")
        self.assertEqual(b["metadata"]["tools"]["components"][0]["name"], "pqc-doctor")

    def test_refs_resolve(self):
        refs = [c["bom-ref"] for c in self.bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        known = set(refs)
        for c in self.bom["components"]:
            self.assertEqual(c["type"], "cryptographic-asset")
            cp = c["cryptoProperties"]
            for r in (cp.get("protocolProperties") or {}).get("cryptoRefArray", []):
                self.assertIn(r, known)
            certp = cp.get("certificateProperties") or {}
            for k in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                if k in certp:
                    self.assertIn(certp[k], known)
            rcm = cp.get("relatedCryptoMaterialProperties") or {}
            if "algorithmRef" in rcm:
                self.assertIn(rcm["algorithmRef"], known)
            ap = cp.get("algorithmProperties")
            if ap:
                self.assertIn(ap["primitive"], PRIMITIVES)
                self.assertTrue(set(ap["cryptoFunctions"]) <= FUNCTIONS)
        for d in self.bom["dependencies"]:
            self.assertIn(d["ref"], known)
            self.assertTrue(set(d["dependsOn"]) <= known)

    def _by_name(self, name):
        return next(c for c in self.bom["components"] if c["name"] == name)

    def test_contents(self):
        protos = [c for c in self.bom["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
        self.assertEqual(len(protos), 3)  # 無法連線與錯誤的目標不輸出
        tls = protos[0]["cryptoProperties"]["protocolProperties"]
        self.assertEqual((tls["type"], tls["version"]), ("tls", "1.3"))
        self.assertEqual(tls["cipherSuites"], [{"name": "TLS_AES_128_GCM_SHA256"}])
        ap = self._by_name("X25519MLKEM768")["cryptoProperties"]["algorithmProperties"]
        self.assertEqual((ap["primitive"], ap["nistQuantumSecurityLevel"]), ("kem", 3))
        self.assertEqual(self._by_name("X25519")["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0)
        cert = self._by_name("www.example.com")["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cert["notValidAfter"], "2027-03-01T00:00:00Z")
        self.assertEqual(cert["notValidBefore"], "2026-12-01T00:00:00Z")
        props = {p["name"]: p["value"] for p in protos[1]["properties"]}
        self.assertEqual((props["pqc-doctor:starttls"], props["pqc-doctor:kex"]), ("smtp", "no_pqc"))
        ssh = protos[2]["cryptoProperties"]["protocolProperties"]
        self.assertEqual(ssh["type"], "ssh")
        self.assertEqual(len(ssh["cryptoRefArray"]), 4)
        # 兩個 TLS 目標共用同一張葉憑證：只輸出一次
        self.assertEqual(sum(c["name"] == "www.example.com" for c in self.bom["components"]), 1)

    def test_unknown_algorithm(self):
        props, oid = cbom._algo_props("brainpoolP256r1")
        self.assertEqual(props["primitive"], "unknown")
        self.assertEqual(cbom._algo_props("DH-2048")[0]["parameterSetIdentifier"], "2048")


class ModaTests(unittest.TestCase):
    def test_grades(self):
        self.assertEqual(moda.grade(tls_result()), "recommended")
        self.assertEqual(moda.grade(tls_result(kex="no_pqc", group="X25519")), "secure")
        self.assertEqual(moda.grade(tls_result(kex="no_pqc", proto="TLSv1.2", floor="tls12", cipher="ECDHE-RSA-AES128-GCM-SHA256")), "weak")
        self.assertEqual(moda.grade(tls_result(kex="no_pqc", proto="TLSv1.2", floor="tls12", cipher="AES256-GCM-SHA384")), "weak")
        self.assertEqual(moda.grade(tls_result(findings=[{"code": "legacy_proto", "level": "high"}])), "insecure")
        self.assertEqual(moda.grade(tls_result(kex="no_pqc", floor="TLSv1", proto="TLSv1")), "insecure")
        self.assertEqual(moda.grade(SSH), "recommended")
        self.assertIsNone(moda.grade({"type": "error"}))
        self.assertIsNone(moda.grade(ENV["results"][4]))

    def test_csv(self):
        env = json.loads(json.dumps(ENV))
        env["results"][0].update(owner="web", vendor="ISP-A", scenario="公共網際網路", depends="dns")
        rows = list(csv.DictReader(io.StringIO(moda.to_csv(env))))
        self.assertEqual(list(rows[0])[:3], ["資產名稱", "主機", "埠"])
        r = rows[0]
        self.assertEqual((r["安全等級"], r["盤點範圍"], r["供應商"], r["應用場景"], r["資料類型"]), ("建議", "外部供應商", "ISP-A", "公共網際網路", "傳輸中"))
        self.assertEqual((r["負責人"], r["依賴關係"], r["憑證剩餘天數"], r["資料位置"]), ("web", "dns", "86", ""))
        self.assertEqual(rows[1]["服務協定"], "TLS（STARTTLS smtp）")
        self.assertEqual(rows[2]["服務協定"], "SSH")
        en = list(csv.DictReader(io.StringIO(moda.to_csv(env, "en"))))
        self.assertEqual((en[0]["Security level"], en[1]["Service"]), ("Recommended", "TLS (STARTTLS smtp)"))


if __name__ == "__main__":
    unittest.main()
