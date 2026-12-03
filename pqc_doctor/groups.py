"""TLS 具名群組與 SSH 金鑰交換演算法的分類表。"""

# IANA TLS Supported Groups codepoint
TLS_GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
}

# 標準化的 ML-KEM（FIPS 203）群組
TLS_MLKEM = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"}
# 草案 Kyber，已淘汰，需與 ML-KEM 分開報告
TLS_DRAFT_KYBER = {"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00"}
TLS_PQ_CODES = {c for c, n in TLS_GROUPS.items() if n in TLS_MLKEM | TLS_DRAFT_KYBER} | {0x11E9, 0x11EA, 0x11EE}

# OpenSSL 對傳統曲線的別名
ALIASES = {"prime256v1": "secp256r1", "P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}

# TLS 1.3 HelloRetryRequest 的固定 ServerHello.random（RFC 8446 4.1.3）
HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"

SSH_MLKEM = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
SSH_SNTRUP = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

PQ_PROBE_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL_PROBE_GROUPS = "X25519:secp256r1:secp384r1"
HRR_PROBE_GROUPS = "X25519MLKEM768:*X25519"


def normalize(name):
    if not name:
        return None
    return ALIASES.get(name, name)


def tls_name(code):
    return TLS_GROUPS.get(code, hex(code))


def tls_class(name):
    """回傳 'mlkem'、'draft'、'classical' 或 None。"""
    name = normalize(name)
    if not name:
        return None
    if name in TLS_MLKEM:
        return "mlkem"
    if name in TLS_DRAFT_KYBER:
        return "draft"
    return "classical"


def ssh_class(alg):
    if not alg:
        return None
    if alg in SSH_MLKEM:
        return "mlkem"
    if alg in SSH_SNTRUP:
        return "sntrup"
    return "classical"
