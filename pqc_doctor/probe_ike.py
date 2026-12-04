"""IKEv2 探測：只送 IKE_SA_INIT（RFC 7296），讀回應選了哪個提案，不做認證、不建立 SA。

後量子金鑰交換在 IKEv2 是 RFC 9370 的「額外金鑰交換」（Additional Key Exchange，轉換類型 6 到 12），
ML-KEM 的轉換 ID 是 35（ML-KEM-512）、36（ML-KEM-768）、37（ML-KEM-1024）。
IKE_SA_INIT 的回應只會帶主要金鑰交換的公鑰；回應的 SA 提案含 ADDKE1 = ML-KEM 就表示回應端選了 ML-KEM，
實際的 ML-KEM 交換在之後的 IKE_INTERMEDIATE，這裡不進行。

送出的金鑰：MODP 與 Curve25519／Curve448 用隨機值（回應端只檢查範圍）；NIST 曲線用 openssl 產生一次性金鑰。
"""

import hashlib
import os
import re
import socket
import struct
import subprocess

OPENSSL = os.environ.get("PQC_OPENSSL", "openssl")

# 轉換類型
ENCR, PRF, INTEG, KE = 1, 2, 3, 4
ADDKE = tuple(range(6, 13))  # ADDKE1..ADDKE7

ENCR_NAMES = {3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16", 28: "ChaCha20-Poly1305"}
PRF_NAMES = {1: "PRF-HMAC-MD5", 2: "PRF-HMAC-SHA1", 5: "PRF-HMAC-SHA2-256", 6: "PRF-HMAC-SHA2-384", 7: "PRF-HMAC-SHA2-512"}
INTEG_NAMES = {1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}
GROUP_NAMES = {0: "NONE", 1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096",
               17: "modp6144", 18: "modp8192", 19: "ecp256", 20: "ecp384", 21: "ecp521", 31: "curve25519", 32: "curve448",
               35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
MLKEM = {35, 36, 37}
NOTIFY_NAMES = {7: "INVALID_SYNTAX", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 24: "AUTHENTICATION_FAILED",
                16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP", 16390: "COOKIE",
                16404: "MULTIPLE_AUTH_SUPPORTED", 16418: "CHILDLESS_IKEV2_SUPPORTED", 16430: "IKEV2_FRAGMENTATION_SUPPORTED", 16431: "SIGNATURE_HASH_ALGORITHMS",
                16438: "INTERMEDIATE_EXCHANGE_SUPPORTED"}
COOKIE, INVALID_KE, NO_PROPOSAL, INTERMEDIATE = 16390, 17, 14, 16438

# 已知的 Vendor ID（只收能自行算出的）
VENDOR_IDS = {hashlib.md5(b"strongSwan").hexdigest(): "strongswan"}

# 金鑰長度屬性（TV 格式）
_KEYLEN = 14

# 群組公鑰長度（位元組）
_MODP_LEN = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024}
_RANDOM_LEN = {31: 32, 32: 56}
_EC_CURVE = {19: ("P-256", 32), 20: ("P-384", 48), 21: ("P-521", 66)}

MODERN_GROUPS = [31, 19, 20, 21, 14, 15, 16]
MODERN_PRF = [5, 6, 7]
MODERN_INTEG = [12, 13, 14]
PQ_ADDKE = [36, 37, 35, 0]  # 0＝NONE：回應端不支援 ML-KEM 時可以不選，避免整個提案被拒

# 探測模式：每個模式是一組提案 [(encr [(id, keylen)], prf, integ, ke, addke1)]
MODES = {
    # 現代演算法；前兩個提案帶可選的 ML-KEM，後兩個不帶（給不認得 ADDKE 轉換類型的舊回應端）
    "default": [
        ([(20, 256), (20, 128)], MODERN_PRF, [], MODERN_GROUPS, PQ_ADDKE),
        ([(12, 256), (12, 128)], MODERN_PRF, MODERN_INTEG, MODERN_GROUPS, PQ_ADDKE),
        ([(20, 256), (20, 128)], MODERN_PRF, [], MODERN_GROUPS, None),
        ([(12, 256), (12, 128)], MODERN_PRF, MODERN_INTEG, MODERN_GROUPS, None),
    ],
    # 只提供已淘汰的 MODP 1024／1536 群組，其他照常
    "legacy_group": [
        ([(20, 256), (20, 128)], MODERN_PRF, [], [2, 5], None),
        ([(12, 256), (12, 128)], MODERN_PRF + [2], MODERN_INTEG + [2], [2, 5], None),
    ],
    # 只提供 3DES 與 SHA-1，群組含已淘汰的 MODP 1024／1536（舊設備常見的整組設定）
    "legacy_cipher": [
        ([(3, None)], [2], [2], MODERN_GROUPS + [2, 5], None),
    ],
    # CNSA 2.0：AES-256-GCM、SHA-384 以上、P-384，加上必選的 ML-KEM-1024
    "cnsa2": [
        ([(20, 256)], [6, 7], [], [20], [37]),
        ([(12, 256)], [6, 7], [13, 14], [20], [37]),
    ],
}
BASE_MODES = ["default", "legacy_group", "legacy_cipher"]
PROFILE_MODES = {"cnsa2": ["cnsa2"]}


def _transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack("!HH", 0x8000 | _KEYLEN, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num, encr, prf, integ, groups, addke1, last=False):
    ts = [(ENCR, i, kl) for i, kl in encr] + [(PRF, i, None) for i in prf] + [(INTEG, i, None) for i in integ]
    ts += [(KE, g, None) for g in groups] + [(ADDKE[0], g, None) for g in (addke1 or [])]
    body = b"".join(_transform(t, i, kl, last=(n == len(ts) - 1)) for n, (t, i, kl) in enumerate(ts))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(ts)) + body


def _payload(next_type, body):
    return struct.pack("!BBH", next_type, 0, 4 + len(body)) + body


def keyshare(group):
    """主要金鑰交換的公鑰。MODP、Curve25519／448 用隨機值；NIST 曲線用 openssl 產生。"""
    if group in _MODP_LEN:
        b = bytearray(os.urandom(_MODP_LEN[group]))
        b[0] &= 0x7F  # 小於 p（MODP 質數最高位元組是 0xFF）
        b[-1] |= 1
        return bytes(b)
    if group in _RANDOM_LEN:
        return os.urandom(_RANDOM_LEN[group])
    if group in _EC_CURVE:
        curve, size = _EC_CURVE[group]
        key = subprocess.run([OPENSSL, "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}"],
                             capture_output=True, check=True).stdout
        der = subprocess.run([OPENSSL, "pkey", "-pubout", "-outform", "DER"], input=key, capture_output=True, check=True).stdout
        return der[-2 * size:]  # SubjectPublicKeyInfo 結尾是 04||x||y；IKEv2 只送 x||y
    raise ValueError(f"unsupported group {group}")


def build_init(spi, proposals, group, cookie=None, nonce=None):
    sa = b"".join(_proposal(n + 1, *p, last=(n == len(proposals) - 1)) for n, p in enumerate(proposals))
    ke = struct.pack("!HH", group, 0) + keyshare(group)
    payloads = [(33, sa), (34, ke), (40, nonce or os.urandom(32))]
    if any(p[4] for p in proposals):
        # RFC 9370：提出額外金鑰交換時必須同時宣告支援 IKE_INTERMEDIATE（RFC 9242），否則回應端回 NO_PROPOSAL_CHOSEN
        payloads.append((41, struct.pack("!BBH", 0, 0, INTERMEDIATE)))
    if cookie is not None:
        payloads.insert(0, (41, struct.pack("!BBH", 0, 0, COOKIE) + cookie))
    body = b""
    for i, (ptype, data) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        body += _payload(nxt, data)
    first = payloads[0][0]
    return struct.pack("!8s8sBBBBII", spi, b"\0" * 8, first, 0x20, 34, 0x08, 0, 28 + len(body)) + body


def _parse_sa(data):
    """回應的 SA 只會有一個提案；回傳 {encr, keylen, prf, integ, ke, addke}。"""
    if len(data) < 8:
        return None
    _, _, plen, _, _, spisize, ntrans = struct.unpack("!BBHBBBB", data[:8])
    off, out = 8 + spisize, {"addke": []}
    for _ in range(ntrans):
        if off + 8 > len(data):
            break
        _, _, tlen, ttype, _, tid = struct.unpack("!BBHBBH", data[off:off + 8])
        attrs = data[off + 8:off + tlen]
        keylen = struct.unpack("!H", attrs[2:4])[0] if len(attrs) >= 4 and struct.unpack("!H", attrs[:2])[0] == 0x8000 | _KEYLEN else None
        if ttype == ENCR:
            out["encr"], out["keylen"] = tid, keylen
        elif ttype == PRF:
            out["prf"] = tid
        elif ttype == INTEG:
            out["integ"] = tid
        elif ttype == KE:
            out["ke"] = tid
        elif ttype in ADDKE and tid:
            out["addke"].append(tid)
        off += max(tlen, 8)
    return out


def parse_response(msg, spi):
    """解析 IKE_SA_INIT 回應：{"sa", "ke", "notify": [(type, data)], "vendor_ids"}；不是這次請求的回應回傳 None。"""
    if len(msg) < 28 or msg[:8] != spi:
        return None
    nxt, ver, exch = msg[16], msg[17], msg[18]
    if exch != 34 or ver >> 4 != 2:
        return None
    off, out = 28, {"sa": None, "ke": None, "notify": [], "vendor_ids": []}
    while nxt and off + 4 <= len(msg):
        n2, _, plen = struct.unpack("!BBH", msg[off:off + 4])
        if plen < 4:
            break
        body = msg[off + 4:off + plen]
        if nxt == 33:
            out["sa"] = _parse_sa(body)
        elif nxt == 34 and len(body) >= 2:
            out["ke"] = struct.unpack("!H", body[:2])[0]
        elif nxt == 41 and len(body) >= 4:
            spisize, ntype = body[1], struct.unpack("!H", body[2:4])[0]
            out["notify"].append((ntype, body[4 + spisize:]))
        elif nxt == 43:
            out["vendor_ids"].append(body.hex())
        nxt, off = n2, off + plen
    return out


def _sendrecv(host, port, packet, timeout, tries=3):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(max(timeout / tries, 1))
        for _ in range(tries):
            s.sendto(packet, (host, port))
            try:
                while True:
                    data, _ = s.recvfrom(65535)
                    yield data
            except socket.timeout:
                continue
            return


def _describe(sa):
    if not sa:
        return None
    encr = ENCR_NAMES.get(sa.get("encr"), str(sa.get("encr")))
    if sa.get("keylen"):
        encr = f"{encr}-{sa['keylen']}"
    return {"encr": encr, "prf": PRF_NAMES.get(sa.get("prf"), sa.get("prf") and str(sa["prf"])),
            "integ": INTEG_NAMES.get(sa.get("integ")) if sa.get("integ") else None,
            "ke": GROUP_NAMES.get(sa.get("ke"), str(sa.get("ke"))),
            "addke": [GROUP_NAMES.get(x, str(x)) for x in sa.get("addke") or []],
            "ke_id": sa.get("ke"), "addke_ids": list(sa.get("addke") or [])}


def exchange(host, port, proposals, timeout=6, first_group=31):
    """送 IKE_SA_INIT，處理 COOKIE 與 INVALID_KE_PAYLOAD 重送，回傳單一模式的結果。"""
    groups = [g for p in proposals for g in p[3]]
    group = first_group if first_group in groups else groups[0]
    spi, cookie, tried = os.urandom(8), None, set()
    vids = []
    for _ in range(4):
        tried.add(group)
        try:
            packet = build_init(spi, proposals, group, cookie)
        except (subprocess.CalledProcessError, FileNotFoundError, ValueError) as e:
            return {"ok": False, "status": "error", "error": str(e)[:100]}
        resp = None
        try:
            for data in _sendrecv(host, port, packet, timeout):
                resp = parse_response(data, spi)
                if resp:
                    break
        except OSError as e:
            return {"ok": False, "status": "error", "error": str(e)[:100]}
        if not resp:
            return {"ok": False, "status": "no_response", "error": f"no IKEv2 response on UDP {port} within {timeout}s"}
        vids += [v for v in resp["vendor_ids"] if v not in vids]
        notes = {t: d for t, d in resp["notify"]}
        if COOKIE in notes and resp["sa"] is None:
            cookie = notes[COOKIE]
            continue
        if INVALID_KE in notes and len(notes[INVALID_KE]) >= 2:
            want = struct.unpack("!H", notes[INVALID_KE][:2])[0]
            if want in tried or want not in groups:
                return {"ok": False, "status": "invalid_ke", "error": f"responder wants group {GROUP_NAMES.get(want, want)}", "vendor_ids": vids}
            group = want
            continue
        base = {"notify": sorted(NOTIFY_NAMES.get(t, str(t)) for t in notes), "vendor_ids": vids}
        if resp["sa"]:
            return {"ok": True, "status": "accepted", "chosen": _describe(resp["sa"]), **base}
        if NO_PROPOSAL in notes:
            return {"ok": False, "status": "no_proposal", "error": "NO_PROPOSAL_CHOSEN", **base}
        return {"ok": False, "status": "rejected", "error": ", ".join(base["notify"]) or "no SA in response", **base}
    return {"ok": False, "status": "error", "error": "too many retries"}


def vendor(vids):
    for v in vids or []:
        if v in VENDOR_IDS:
            return VENDOR_IDS[v]
    return None


def probe(host, port=500, label=None, timeout=6, profile=None, modes=None):
    modes = modes or BASE_MODES + PROFILE_MODES.get(profile, [])
    res = {"label": label or f"{host}:{port}", "host": host, "port": port, "profile": profile, "modes": {}}
    pref = 31
    for mode in modes:
        # 先送回應端要的群組，減少 INVALID_KE_PAYLOAD 往返（每個被接受的請求都會在回應端留下一個半開 SA）
        first = 2 if mode.startswith("legacy") else (20 if mode == "cnsa2" else pref)
        res["modes"][mode] = exchange(host, port, MODES[mode], timeout, first_group=first)
        if mode == "default":
            if res["modes"][mode]["status"] in ("no_response", "error"):
                break  # 沒有 IKEv2 服務就不再送其他模式
            pref = (res["modes"][mode].get("chosen") or {}).get("ke_id") or pref
    d = res["modes"]["default"]
    res["chosen"] = d.get("chosen")
    res["vendor_ids"] = sorted({v for m in res["modes"].values() for v in m.get("vendor_ids") or []})
    res["vendor"] = vendor(res["vendor_ids"])
    printable = [bytes.fromhex(v).decode("ascii") for v in res["vendor_ids"]
                 if re.fullmatch(r"(?:[2-7][0-9a-f])+", v) and len(v) >= 8]
    if printable:
        res["vendor_strings"] = printable
    return res
