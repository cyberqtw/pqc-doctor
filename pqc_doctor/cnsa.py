"""依 NSA 盤點清單與 CNSA 2.0 分類金鑰、簽章與金鑰交換演算法。

依據：NSA 2026-12-02〈Immediate Actions to Push Toward Post-Quantum〉要求記錄每個系統在
金鑰建立、簽章與憑證上使用的演算法，並特別檢查 CNSA 2.0 與 CNSA 1.0 未核准的項目：
DSA、P-384 與 P-521 以外的橢圓曲線（ECDH、ECDSA）、EdDSA、已淘汰的 Diffie-Hellman 群組、
配對式密碼。根憑證以 RSA 3072 或 P-384 為基準。

RSA 不在 NSA 的舉例裡，但低於 3072 位元不符 CNSA 1.0，同樣列為非 CNSA。
分類只描述「是否為 CNSA 核准的演算法」，不代表演算法已被攻破。

  pqc           後量子（ML-DSA、SLH-DSA、ML-KEM 或含 ML-KEM 的混合群組）
  transitional  CNSA 1.0 允許的過渡選項（P-384、P-521、RSA 3072 以上、DH 3072 以上）
  flagged       CNSA 1.0 與 2.0 都未核准（NSA 要求盤點）
"""

import re

PQC, TRANSITIONAL, FLAGGED = "pqc", "transitional", "flagged"
LABEL = {PQC: "後量子", TRANSITIONAL: "CNSA 1.0 過渡", FLAGGED: "非 CNSA"}

_CURVE = {
    "prime256v1": "P-256", "secp256r1": "P-256", "P-256": "P-256",
    "secp384r1": "P-384", "P-384": "P-384",
    "secp521r1": "P-521", "P-521": "P-521",
}


def curve_name(c):
    return _CURVE.get(c or "", c)


def cert_key(key_alg, bits=None, curve=None):
    """憑證公鑰分類。回傳 (class, 描述, 理由)。"""
    alg = (key_alg or "").upper()
    if alg.startswith(("ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA")):
        return PQC, key_alg, ""
    if alg == "EC":
        c = curve_name(curve)
        if c in ("P-384", "P-521"):
            return TRANSITIONAL, f"EC {c}", ""
        return FLAGGED, f"EC {c or '?'}", "P-384、P-521 以外的橢圓曲線"
    if alg == "RSA":
        b = bits or 0
        if b >= 3072:
            return TRANSITIONAL, f"RSA {b}", ""
        return FLAGGED, f"RSA {b or '?'}", "RSA 低於 3072 位元，不符 CNSA 1.0"
    if alg in ("ED25519", "ED448"):
        return FLAGGED, key_alg, "EdDSA"
    if alg in ("DSA", "DSAENCRYPTION"):
        return FLAGGED, "DSA", "DSA"
    return FLAGGED, key_alg or "?", "未知演算法"


def mldsa_level(key_alg):
    m = re.search(r"ML-?DSA-?(\d+)", key_alg or "", re.I)
    return int(m.group(1)) if m else None


def tls_group(name):
    """TLS 金鑰交換群組分類。"""
    if not name:
        return None, ""
    n = name.lower()
    if "mlkem" in n:
        return PQC, ""
    if "kyber" in n:
        return FLAGGED, "Kyber 草案群組"
    if n in ("secp384r1", "secp521r1"):
        return TRANSITIONAL, ""
    if n.startswith(("dh-", "ffdhe")):
        bits = dh_bits(name)
        if bits and bits >= 3072:
            return TRANSITIONAL, ""
        return FLAGGED, "已淘汰的 Diffie-Hellman 群組"
    if n in ("x25519", "x448"):
        return FLAGGED, "Curve25519／Curve448 金鑰交換"
    return FLAGGED, "P-384、P-521 以外的橢圓曲線"


_IKE_TO_TLS = {"curve25519": "X25519", "curve448": "X448", "ecp256": "secp256r1", "ecp384": "secp384r1", "ecp521": "secp521r1"}


def ike_group(name):
    """IKEv2 主要金鑰交換群組分類（名稱見 probe_ike.GROUP_NAMES），規則同 TLS。"""
    if not name:
        return None, ""
    n = name.lower()
    if n.startswith("modp"):
        return tls_group(f"DH-{n[4:]}")
    return tls_group(_IKE_TO_TLS.get(n, name))


def dh_bits(name):
    m = re.search(r"(\d{3,5})", name or "")
    return int(m.group(1)) if m else None


def ssh_hostkey(alg):
    """SSH 主機金鑰演算法分類。憑證型別（-cert-v01@openssh.com）依基礎演算法判定。"""
    base = re.sub(r"-cert(-v01@openssh\.com)?$", "", alg or "")
    if "mldsa" in base:
        return PQC, ""
    if base in ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        return TRANSITIONAL, ""
    if base in ("rsa-sha2-256", "rsa-sha2-512"):
        return TRANSITIONAL, "RSA（長度需另外確認 3072 位元以上）"
    if base == "ssh-rsa":
        return FLAGGED, "SHA-1 簽章"
    if base == "ssh-dss":
        return FLAGGED, "DSA"
    if "ed25519" in base or "ed448" in base:
        return FLAGGED, "EdDSA"
    if "nistp256" in base:
        return FLAGGED, "P-384、P-521 以外的橢圓曲線"
    return FLAGGED, "未知演算法"


# CNSA 2.0 對 TLS 的要求：TLS 1.3、ML-KEM-1024、AES-256、ML-DSA-87 憑證
CNSA2_TLS_GROUPS = "SecP384r1MLKEM1024:MLKEM1024"
CNSA2_TLS_GROUP_SET = {"SecP384r1MLKEM1024", "MLKEM1024"}
CNSA2_TLS_CIPHER = "TLS_AES_256_GCM_SHA384"
# CNSA 2.0 對 SSH 的金鑰交換（ML-KEM-1024）；OpenSSH 10.6 仍未提供
CNSA2_SSH_KEX = {"mlkem1024nistp384-sha384"}
# NSA 六步指引第 2 步的弱選項探測（--profile cnsa2）
WEAK_EC_PROBE_GROUPS = "X25519:secp256r1"
FFDHE_PROBE_GROUPS = "ffdhe2048"
TLS12_CNSA1_CIPHERS = ("ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "DHE-RSA-AES256-GCM-SHA384")
TLS12_NON_CNSA_CIPHERS = "ALL:" + ":".join("!" + c for c in TLS12_CNSA1_CIPHERS) + ":@SECLEVEL=0"
