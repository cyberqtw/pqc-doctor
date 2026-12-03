import unittest

from pqc_doctor import cnsa, probe_ssh, remedies, report, verdict

SSH_HOSTKEYS = """debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,kex-strict-s-v00@openssh.com
debug2: host key algorithms: rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519,ssh-mldsa44-ed25519
debug2: ciphers ctos: aes256-gcm@openssh.com
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6
"""

OK13 = {"ok": True, "protocol": "TLSv1.3", "group": "X25519MLKEM768", "group_class": "mlkem", "hrr": True,
        "peer_sig": "ecdsa_secp384r1_sha384"}


def res(cert, chain=(), **extra):
    modes = {"default": OK13, "pqc_only": OK13, "classical_only": dict(OK13, group="X25519", group_class="classical"),
             "hrr": OK13, "tls12_dhe": {"ok": False, "error": "x"}}
    modes.update(extra)
    return {"label": "t", "modes": modes, "cert": cert, "chain": list(chain)}


class C(unittest.TestCase):
    def test_cert_key(self):
        self.assertEqual(cnsa.cert_key("EC", 256, "P-256")[0], cnsa.FLAGGED)
        self.assertEqual(cnsa.cert_key("EC", 256, "prime256v1")[1], "EC P-256")
        self.assertEqual(cnsa.cert_key("EC", 384, "P-384")[0], cnsa.TRANSITIONAL)
        self.assertEqual(cnsa.cert_key("RSA", 2048)[0], cnsa.FLAGGED)
        self.assertEqual(cnsa.cert_key("RSA", 3072)[0], cnsa.TRANSITIONAL)
        self.assertEqual(cnsa.cert_key("ED25519")[2], "EdDSA")
        self.assertEqual(cnsa.cert_key("ML-DSA-87")[0], cnsa.PQC)
        self.assertEqual(cnsa.mldsa_level("ML-DSA-65"), 65)

    def test_groups_and_hostkeys(self):
        self.assertEqual(cnsa.tls_group("X25519MLKEM768")[0], cnsa.PQC)
        self.assertEqual(cnsa.tls_group("X25519")[0], cnsa.FLAGGED)
        self.assertEqual(cnsa.tls_group("secp384r1")[0], cnsa.TRANSITIONAL)
        self.assertEqual(cnsa.tls_group("DH-2048")[0], cnsa.FLAGGED)
        self.assertEqual(cnsa.tls_group("DH-4096")[0], cnsa.TRANSITIONAL)
        self.assertEqual(cnsa.ssh_hostkey("ssh-mldsa44-ed25519")[0], cnsa.PQC)
        self.assertEqual(cnsa.ssh_hostkey("ssh-ed25519-cert-v01@openssh.com")[1], "EdDSA")
        self.assertEqual(cnsa.ssh_hostkey("ecdsa-sha2-nistp384")[0], cnsa.TRANSITIONAL)
        self.assertEqual(cnsa.ssh_hostkey("ssh-rsa")[0], cnsa.FLAGGED)

    def test_wording_never_claims_broken(self):
        v = verdict.tls(res({"key_alg": "EC", "curve": "P-256", "subject": "CN=a"}))
        msgs = " ".join(f["msg"] for f in v["findings"])
        self.assertNotIn("已被攻破。", msgs.replace("不代表演算法已被攻破。", ""))
        self.assertIn("cert_non_cnsa", [f["code"] for f in v["findings"]])

    def test_tls_cert_chain_dhe_inventory(self):
        r = res({"key_alg": "EC", "curve": "P-384", "subject": "CN=leaf"},
                chain=[{"key_alg": "RSA", "key_bits": 2048, "subject": "C=US, O=X, CN=Inter CA"}],
                tls12_dhe={"ok": True, "protocol": "TLSv1.2", "group": "DH-2048", "group_class": "classical"})
        v = verdict.tls(r)
        codes = [f["code"] for f in v["findings"]]
        self.assertIn("cert_transitional", codes)
        self.assertIn("chain_non_cnsa", codes)
        self.assertIn("legacy_dhe", codes)
        inv = v["inventory"]
        self.assertEqual(inv["leaf"]["class"], cnsa.TRANSITIONAL)
        self.assertEqual(inv["chain"][0]["cn"], "Inter CA")
        self.assertEqual(inv["tls12_dhe"], "DH-2048")
        self.assertEqual(inv["pqc_groups_accepted"], ["X25519MLKEM768"])
        self.assertTrue(any("Inter CA" in x for x in inv["non_cnsa"]))

    def test_cnsa2_profile(self):
        ok_k = {"ok": True, "protocol": "TLSv1.3", "group": "SecP384r1MLKEM1024", "group_class": "mlkem"}
        ok_c = {"ok": True, "protocol": "TLSv1.3", "group": "X25519MLKEM768", "group_class": "mlkem"}
        r = res({"key_alg": "EC", "curve": "P-384"}, cnsa2_kex=ok_k, cnsa2_cipher=ok_c)
        r["profile"] = "cnsa2"
        v = verdict.tls(r)
        self.assertEqual(v["cnsa2"]["status"], "kex_ready")
        r = res({"key_alg": "ML-DSA-87"}, cnsa2_kex=ok_k, cnsa2_cipher=ok_c)
        r["profile"] = "cnsa2"
        self.assertEqual(verdict.tls(r)["cnsa2"]["status"], "compliant")
        r = res({"key_alg": "EC", "curve": "P-256"}, cnsa2_kex={"ok": False, "error": "x"}, cnsa2_cipher=ok_c)
        r["profile"] = "cnsa2"
        v = verdict.tls(r)
        self.assertEqual(v["cnsa2"]["status"], "not_ready")
        self.assertIn("cnsa2_kex", [f["code"] for f in v["findings"]])
        rec = remedies.recommend_tls(v, {"candidates": [{"software": "nginx"}]})
        self.assertIn("nginx-cnsa2", [x["id"] for x in rec["recommendations"]])

    def test_ssh_hostkeys(self):
        r = probe_ssh.parse(SSH_HOSTKEYS)
        self.assertIn("ssh-mldsa44-ed25519", r["server_hostkeys"])
        v = verdict.ssh(r)
        self.assertEqual(v["hostkey"], "pqc")
        v2 = verdict.ssh(r, profile="cnsa2")
        self.assertEqual(v2["cnsa2"]["status"], "not_ready")
        self.assertIn("cnsa2_ssh_kex", [f["code"] for f in v2["findings"]])
        r["server_hostkeys"] = ["ssh-ed25519", "ecdsa-sha2-nistp256"]
        v = verdict.ssh(r)
        self.assertEqual(v["hostkey"], "flagged")
        rec = remedies.recommend_ssh(v, {"candidates": [{"software": "openssh"}]})
        self.assertIn("openssh-mldsa-hostkey", [x["id"] for x in rec["recommendations"]])

    def test_inventory_csv(self):
        r = res({"key_alg": "EC", "curve": "P-256", "subject": "CN=a"})
        r.update(type="tls", host="a", port=443, fingerprint={"primary": "nginx"})
        r["verdict"] = verdict.tls(r)
        env = {"generated_at": "2026-12-03T00:00:00+08:00", "results": [r], "tools": {"openssl": "o", "ssh": "s"}}
        out = report.to_inventory_csv(env)
        self.assertTrue(out.startswith("target,host,port,type"))
        self.assertIn("EC P-256", out)
        self.assertIn("非 CNSA", report.text(env))


if __name__ == "__main__":
    unittest.main()
