"""CycloneDX 1.6 CBOM（Cryptography Bill of Materials）輸出。

每個掃描目標輸出一個 protocol 元件（TLS、SSH、IKEv2），透過 cryptoRefArray 指向它協商或接受的演算法元件；
TLS 的憑證鏈輸出 certificate 元件與 public-key 元件。pqc-doctor 自己的判定（金鑰交換分類、非 CNSA 項目、
NSA 處置與步驟、負責人等）放在 properties，名稱以 pqc-doctor: 開頭。

從網路端只看得到協定、群組、加密套件、憑證與主機金鑰；實作的函式庫與版本、執行環境、金鑰存放位置看不到，
這些欄位不輸出（CycloneDX 的 executionEnvironment、implementationPlatform 留空），不是 unknown 以外的推測。
"""

import datetime as dt
import hashlib
import json
import re
import uuid

from . import __version__, report

SPEC = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
REPO = "https://github.com/cyberqtw/pqc-doctor"

KEM_FN = ["keygen", "encapsulate", "decapsulate"]
KA_FN = ["keygen", "keyderive"]
SIG_FN = ["sign", "verify"]

# 名稱 → (primitive, parameterSetIdentifier, curve, NIST 量子安全等級, 傳統安全強度位元, OID)
ALGORITHMS = {
    # TLS 具名群組
    "X25519MLKEM768": ("kem", "768", "Curve25519", 3, 128, None),
    "SecP256r1MLKEM768": ("kem", "768", "secp256r1", 3, 128, None),
    "SecP384r1MLKEM1024": ("kem", "1024", "secp384r1", 5, 192, None),
    "MLKEM512": ("kem", "512", None, 1, None, "2.16.840.1.101.3.4.4.1"),
    "MLKEM768": ("kem", "768", None, 3, None, "2.16.840.1.101.3.4.4.2"),
    "MLKEM1024": ("kem", "1024", None, 5, None, "2.16.840.1.101.3.4.4.3"),
    "X25519Kyber768Draft00": ("kem", "768", "Curve25519", None, 128, None),
    "SecP256r1Kyber768Draft00": ("kem", "768", "secp256r1", None, 128, None),
    "X25519": ("key-agree", None, "Curve25519", 0, 128, "1.3.101.110"),
    "X448": ("key-agree", None, "Curve448", 0, 224, "1.3.101.111"),
    "secp256r1": ("key-agree", None, "secp256r1", 0, 128, "1.2.840.10045.3.1.7"),
    "secp384r1": ("key-agree", None, "secp384r1", 0, 192, "1.3.132.0.34"),
    "secp521r1": ("key-agree", None, "secp521r1", 0, 256, "1.3.132.0.35"),
    "ffdhe2048": ("key-agree", "2048", None, 0, 103, None),
    "ffdhe3072": ("key-agree", "3072", None, 0, 125, None),
    "ffdhe4096": ("key-agree", "4096", None, 0, 150, None),
    # SSH 金鑰交換
    "mlkem768x25519-sha256": ("kem", "768", "Curve25519", 3, 128, None),
    "mlkem768nistp256-sha256": ("kem", "768", "secp256r1", 3, 128, None),
    "mlkem1024nistp384-sha384": ("kem", "1024", "secp384r1", 5, 192, None),
    "sntrup761x25519-sha512": ("kem", "761", "Curve25519", None, 128, None),
    "sntrup761x25519-sha512@openssh.com": ("kem", "761", "Curve25519", None, 128, None),
    "curve25519-sha256": ("key-agree", None, "Curve25519", 0, 128, None),
    "curve25519-sha256@libssh.org": ("key-agree", None, "Curve25519", 0, 128, None),
    "ecdh-sha2-nistp256": ("key-agree", None, "secp256r1", 0, 128, None),
    "ecdh-sha2-nistp384": ("key-agree", None, "secp384r1", 0, 192, None),
    "ecdh-sha2-nistp521": ("key-agree", None, "secp521r1", 0, 256, None),
    # SSH 主機金鑰
    "ssh-ed25519": ("signature", None, "Ed25519", 0, 128, None),
    "ecdsa-sha2-nistp256": ("signature", None, "secp256r1", 0, 128, None),
    "ecdsa-sha2-nistp384": ("signature", None, "secp384r1", 0, 192, None),
    "ecdsa-sha2-nistp521": ("signature", None, "secp521r1", 0, 256, None),
    "ssh-mldsa44-ed25519": ("signature", "44", "Ed25519", 2, 128, None),
    "ssh-mldsa65-ed25519": ("signature", "65", "Ed25519", 3, 128, None),
    "ssh-mldsa87-ed448": ("signature", "87", "Ed448", 5, 224, None),
    "rsa-sha2-256": ("signature", None, None, 0, None, None),
    "rsa-sha2-512": ("signature", None, None, 0, None, None),
    "ssh-rsa": ("signature", None, None, 0, None, None),
    "ssh-dss": ("signature", "1024", None, 0, 80, None),
    # 憑證與握手簽章
    "ML-DSA-44": ("signature", "44", None, 2, None, "2.16.840.1.101.3.4.3.17"),
    "ML-DSA-65": ("signature", "65", None, 3, None, "2.16.840.1.101.3.4.3.18"),
    "ML-DSA-87": ("signature", "87", None, 5, None, "2.16.840.1.101.3.4.3.19"),
    "ecdsa-with-SHA256": ("signature", None, None, 0, None, "1.2.840.10045.4.3.2"),
    "ecdsa-with-SHA384": ("signature", None, None, 0, None, "1.2.840.10045.4.3.3"),
    "ecdsa-with-SHA512": ("signature", None, None, 0, None, "1.2.840.10045.4.3.4"),
    "sha256WithRSAEncryption": ("signature", None, None, 0, None, "1.2.840.113549.1.1.11"),
    "sha384WithRSAEncryption": ("signature", None, None, 0, None, "1.2.840.113549.1.1.12"),
    "sha512WithRSAEncryption": ("signature", None, None, 0, None, "1.2.840.113549.1.1.13"),
    "sha1WithRSAEncryption": ("signature", None, None, 0, None, "1.2.840.113549.1.1.5"),
    "ED25519": ("signature", None, "Ed25519", 0, 128, "1.3.101.112"),
    # IKEv2（名稱見 probe_ike.GROUP_NAMES 與 ENCR／PRF／INTEG_NAMES）
    "ML-KEM-512": ("kem", "512", None, 1, None, "2.16.840.1.101.3.4.4.1"),
    "ML-KEM-768": ("kem", "768", None, 3, None, "2.16.840.1.101.3.4.4.2"),
    "ML-KEM-1024": ("kem", "1024", None, 5, None, "2.16.840.1.101.3.4.4.3"),
    "curve25519": ("key-agree", None, "Curve25519", 0, 128, "1.3.101.110"),
    "curve448": ("key-agree", None, "Curve448", 0, 224, "1.3.101.111"),
    "ecp256": ("key-agree", None, "secp256r1", 0, 128, None),
    "ecp384": ("key-agree", None, "secp384r1", 0, 192, None),
    "ecp521": ("key-agree", None, "secp521r1", 0, 256, None),
}

_CURVE_BITS = {"P-256": ("secp256r1", 128), "prime256v1": ("secp256r1", 128), "P-384": ("secp384r1", 192),
               "secp384r1": ("secp384r1", 192), "P-521": ("secp521r1", 256), "secp521r1": ("secp521r1", 256)}


def _ref(*parts):
    return "/".join(re.sub(r"[^A-Za-z0-9._:@+-]", "_", str(p)) for p in parts)


def _func(primitive):
    return {"kem": KEM_FN, "key-agree": KA_FN, "signature": SIG_FN, "ae": ["encrypt", "decrypt"], "block-cipher": ["encrypt", "decrypt"],
            "mac": ["tag"]}.get(primitive, ["unknown"])


def _algo_props(name):
    """依名稱推測演算法屬性；表內沒有的依字樣推斷，推不出來 primitive 為 unknown。"""
    if name in ALGORITHMS:
        prim, pset, curve, nq, cl, oid = ALGORITHMS[name]
    else:
        prim, pset, curve, nq, cl, oid = "unknown", None, None, None, None, None
        low = name.lower()
        m = re.match(r"(?:dh-|modp)(\d+)$", low)
        if m:
            prim, pset, nq = "key-agree", m.group(1), 0
        elif low.startswith("diffie-hellman"):
            prim, nq = "key-agree", 0
        elif re.search(r"ecdsa|rsa|ed25519|ed448|_sha\d|pss", low):
            prim, nq = "signature", 0
        elif low.startswith("tls_") or "-gcm-" in low or "chacha20" in low or low.startswith(("ecdhe-", "dhe-")):
            prim = "ae"
        elif low.startswith(("aes-cbc", "aes-ctr", "3des")):
            prim = "block-cipher"
        elif low.startswith(("prf-hmac", "hmac-")):
            prim = "mac"
    props = {"primitive": prim}
    if pset:
        props["parameterSetIdentifier"] = pset
    if curve:
        props["curve"] = curve
    props["cryptoFunctions"] = _func(prim)
    if cl is not None:
        props["classicalSecurityLevel"] = cl
    if nq is not None:
        props["nistQuantumSecurityLevel"] = nq
    return props, oid


class _Bom:
    def __init__(self):
        self.components, self.deps, self._seen = [], {}, set()

    def add(self, comp):
        if comp["bom-ref"] not in self._seen:
            self._seen.add(comp["bom-ref"])
            self.components.append(comp)
        return comp["bom-ref"]

    def algorithm(self, name):
        if not name:
            return None
        props, oid = _algo_props(name)
        cp = {"assetType": "algorithm", "algorithmProperties": props}
        if oid:
            cp["oid"] = oid
        return self.add({"type": "cryptographic-asset", "bom-ref": _ref("crypto", "algorithm", name), "name": name, "cryptoProperties": cp})

    def public_key(self, cert_ref, cert):
        alg, bits, curve = cert.get("key_alg"), cert.get("key_bits"), cert.get("curve")
        if not alg:
            return None
        if alg == "EC":
            cname, strength = _CURVE_BITS.get(curve or "", (curve, None))
            name = f"EC {curve}" if curve else "EC"
            aref = self.add({"type": "cryptographic-asset", "bom-ref": _ref("crypto", "algorithm", "ECDSA", cname or "unknown"),
                             "name": f"ECDSA {cname or ''}".strip(), "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                                 "primitive": "signature", **({"curve": cname} if cname else {}), "cryptoFunctions": SIG_FN,
                                 **({"classicalSecurityLevel": strength} if strength else {}), "nistQuantumSecurityLevel": 0}}})
        elif alg == "RSA":
            name = f"RSA {bits}" if bits else "RSA"
            aref = self.add({"type": "cryptographic-asset", "bom-ref": _ref("crypto", "algorithm", "RSA", bits or "unknown"),
                             "name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                                 "primitive": "signature", **({"parameterSetIdentifier": str(bits)} if bits else {}),
                                 "cryptoFunctions": SIG_FN, "nistQuantumSecurityLevel": 0}, "oid": "1.2.840.113549.1.1.1"}})
        else:
            name = alg
            aref = self.algorithm(alg)
        rcm = {"type": "public-key", "algorithmRef": aref}
        if bits:
            rcm["size"] = bits
        return self.add({"type": "cryptographic-asset", "bom-ref": f"{cert_ref}/public-key", "name": f"{name} public key",
                         "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm}})

    def certificate(self, cert):
        key = cert.get("sha256") or hashlib.sha256(
            f"{cert.get('subject')}|{cert.get('issuer')}|{cert.get('not_after')}".encode()).hexdigest()
        ref = _ref("crypto", "certificate", key[:32])
        if ref in self._seen:
            return ref
        cp = {"certificateFormat": "X.509"}
        for k, src in (("subjectName", "subject"), ("issuerName", "issuer")):
            if cert.get(src):
                cp[k] = cert[src]
        for k, src in (("notValidBefore", "not_before"), ("notValidAfter", "not_after")):
            t = report._not_after(cert.get(src))
            if t:
                cp[k] = t.strftime("%Y-%m-%dT%H:%M:%SZ")
        if cert.get("sig_alg"):
            cp["signatureAlgorithmRef"] = self.algorithm(cert["sig_alg"])
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": _cn(cert.get("subject")) or "certificate",
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp}}
        if cert.get("sha256"):
            comp["properties"] = [{"name": "pqc-doctor:sha256-fingerprint", "value": cert["sha256"]}]
        self.add(comp)
        pk = self.public_key(ref, cert)
        if pk:
            cp["subjectPublicKeyRef"] = pk
        return ref

    def depends(self, ref, on):
        on = [x for x in on if x]
        if on:
            lst = self.deps.setdefault(ref, [])
            lst += [x for x in on if x not in lst]


def _cn(subject):
    m = re.search(r"CN\s*=\s*([^,/]+)", subject or "")
    return m.group(1).strip() if m else subject


def _props(r, extra=()):
    v = r.get("verdict") or {}
    inv = v.get("inventory") or {}
    n = v.get("nsa") or {}
    out = [("pqc-doctor:target", r.get("label")), ("pqc-doctor:host", r.get("host")), ("pqc-doctor:port", r.get("port")),
           ("pqc-doctor:starttls", r.get("starttls")), ("pqc-doctor:kex", v.get("kex")),
           ("pqc-doctor:cnsa2", inv.get("cnsa2")), ("pqc-doctor:nsa-action", n.get("action")),
           ("pqc-doctor:nsa-steps", " ".join(map(str, n.get("steps") or [])) or None),
           ("pqc-doctor:software", (r.get("fingerprint") or {}).get("primary")),
           *[(f"pqc-doctor:{k}", r.get(k)) for k in ("owner", "priority", "vendor", "scenario", "depends")], *extra]
    out += [("pqc-doctor:non-cnsa", x) for x in (inv.get("non_cnsa") or [])]
    return [{"name": k, "value": str(val)} for k, val in out if val not in (None, "")]


def _tls(b, r):
    v = r.get("verdict") or {}
    inv = v.get("inventory") or {}
    m = r.get("modes") or {}
    d = m.get("default") or {}
    proto = inv.get("protocol") or d.get("protocol")
    groups = [inv.get("kex_negotiated"), *(inv.get("pqc_groups_accepted") or []), inv.get("tls12_dhe"),
              *[x for _, x in inv.get("weak_accepted") or [] if x]]
    refs = []
    for g in groups:
        if g and not str(g).startswith(("TLSv", "ECDHE-", "DHE-", "AES")):
            refs.append(b.algorithm(g))
    if inv.get("handshake_sig"):
        refs.append(b.algorithm(inv["handshake_sig"]))
    suites = sorted({x.get("cipher") for x in m.values() if x.get("ok") and x.get("cipher")})
    pp = {"type": "tls"}
    if proto:
        pp["version"] = proto.replace("TLSv", "")
    if suites:
        pp["cipherSuites"] = [{"name": s} for s in suites]
    refs = list(dict.fromkeys(x for x in refs if x))
    if refs:
        pp["cryptoRefArray"] = refs
    ref = _ref("crypto", "protocol", "tls", r.get("starttls") or "tls", f"{r.get('host')}:{r.get('port')}")
    b.add({"type": "cryptographic-asset", "bom-ref": ref, "name": f"{proto or 'TLS'} {r.get('label')}",
           "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
           "properties": _props(r, [("pqc-doctor:negotiated-group", inv.get("kex_negotiated")),
                                    ("pqc-doctor:pqc-groups-accepted", " ".join(inv.get("pqc_groups_accepted") or []) or None)])})
    certs = [c for c in [r.get("cert"), *(r.get("chain") or [])] if c]
    b.depends(ref, [b.certificate(c) for c in certs])


def _ssh(b, r):
    v = r.get("verdict") or {}
    refs = [b.algorithm(a) for a in (r.get("server_kex") or [])] + [b.algorithm(a) for a in (r.get("server_hostkeys") or [])]
    pp = {"type": "ssh", "version": "2.0"}
    refs = list(dict.fromkeys(x for x in refs if x))
    if refs:
        pp["cryptoRefArray"] = refs
    ref = _ref("crypto", "protocol", "ssh", f"{r.get('host')}:{r.get('port')}")
    b.add({"type": "cryptographic-asset", "bom-ref": ref, "name": f"SSH {r.get('label')}",
           "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
           "properties": _props(r, [("pqc-doctor:negotiated-kex", r.get("negotiated_kex")), ("pqc-doctor:banner", r.get("banner")),
                                    ("pqc-doctor:hostkey", v.get("hostkey"))])})


def _ike(b, r):
    v = r.get("verdict") or {}
    ch = r.get("chosen") or {}
    names = [ch.get("ke"), *(ch.get("addke") or []), ch.get("encr"), ch.get("prf"), ch.get("integ")]
    refs = list(dict.fromkeys(x for x in (b.algorithm(n) for n in names if n) if x))
    pp = {"type": "ike", "version": "2"}
    if refs:
        pp["cryptoRefArray"] = refs
    ref = _ref("crypto", "protocol", "ike", f"{r.get('host')}:{r.get('port')}")
    b.add({"type": "cryptographic-asset", "bom-ref": ref, "name": f"IKEv2 {r.get('label')}",
           "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
           "properties": _props(r, [("pqc-doctor:legacy-accepted", (v.get("inventory") or {}).get("legacy_accepted"))])})


BUILDERS = {"tls": _tls, "ssh": _ssh, "ike": _ike}


def build(env, serial=None):
    """env（scan.envelope 的結果）轉成 CycloneDX 1.6 BOM（dict）。無法連線的目標不輸出元件。"""
    b = _Bom()
    for r in env.get("results") or []:
        v = r.get("verdict") or {}
        if r.get("type") in BUILDERS and v.get("kex") not in (None, "unreachable"):
            BUILDERS[r["type"]](b, r)
    try:
        ts = dt.datetime.fromisoformat(env["generated_at"]).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (KeyError, ValueError):
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tools = env.get("tools") or {}
    bom = {
        "$schema": SCHEMA_URL, "bomFormat": "CycloneDX", "specVersion": SPEC,
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {"components": [{"type": "application", "name": "pqc-doctor", "version": __version__,
                                      "externalReferences": [{"type": "vcs", "url": REPO}]}]},
            "properties": [{"name": f"pqc-doctor:{k}", "value": str(val)} for k, val in
                           (("openssl", tools.get("openssl")), ("ssh-client", tools.get("ssh")), ("source-schema", env.get("schema")))
                           if val],
        },
        "components": b.components,
    }
    if b.deps:
        bom["dependencies"] = [{"ref": k, "dependsOn": v} for k, v in b.deps.items()]
    return bom


def to_json(env):
    return json.dumps(build(env), ensure_ascii=False, indent=2)
