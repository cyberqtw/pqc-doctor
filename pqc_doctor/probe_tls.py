"""以 OpenSSL 3.5 以上的 s_client 做主動握手。只做匿名握手，不送應用層資料。"""

import concurrent.futures as cf
import os
import re
import socket
import subprocess
import time

from . import cnsa, groups

OPENSSL = os.environ.get("PQC_OPENSSL", "openssl")

MODES = {
    "default": [],
    "pqc_only": ["-groups", groups.PQ_PROBE_GROUPS],
    "classical_only": ["-groups", groups.CLASSICAL_PROBE_GROUPS],
    # supported_groups 宣告 ML-KEM，key_share 只預送 X25519，用來觀察伺服器會不會回 HRR
    "hrr": ["-groups", groups.HRR_PROBE_GROUPS],
    # TLS 1.2 只提供有限體 DHE 套件，檢查伺服器是否仍接受（NSA 公告舉例的已淘汰 DH 群組）
    "tls12_dhe": ["-tls1_2", "-cipher", "kEDH:@SECLEVEL=0"],
    # CNSA 2.0 設定檔：ML-KEM-1024（混合或純）、TLS 1.3 的 AES-256 套件
    "cnsa2_kex": ["-groups", cnsa.CNSA2_TLS_GROUPS],
    "cnsa2_cipher": ["-tls1_3", "-ciphersuites", cnsa.CNSA2_TLS_CIPHER],
    # NSA 2026-12 六步指引第 2 步：移除較弱的橢圓曲線與已淘汰的 DH 選項，TLS 1.2 只接受 CNSA 1.0 演算法
    # 只提供 X25519 與 P-256：能握手表示仍接受 CNSA 未核准的曲線
    "cnsa_weak_ec": ["-tls1_3", "-groups", cnsa.WEAK_EC_PROBE_GROUPS],
    # TLS 1.3 只提供 ffdhe2048（OpenSSL 3.5 的預設群組清單含 ffdhe2048、ffdhe3072）
    "cnsa_ffdhe": ["-tls1_3", "-groups", cnsa.FFDHE_PROBE_GROUPS],
    # TLS 1.2 只提供 CNSA 1.0 以外的加密套件（排除 AES-256-GCM-SHA384）
    "cnsa_tls12": ["-tls1_2", "-cipher", cnsa.TLS12_NON_CNSA_CIPHERS],
    # 只提供 TLS 1.0 與 1.1
    "legacy_proto": ["-no_tls1_3", "-no_tls1_2", "-cipher", "DEFAULT:@SECLEVEL=0"],
}
BASE_MODES = ["default", "pqc_only", "classical_only", "hrr", "tls12_dhe"]
PROFILE_MODES = {"cnsa2": ["cnsa2_kex", "cnsa2_cipher", "cnsa_weak_ec", "cnsa_ffdhe", "cnsa_tls12", "legacy_proto"]}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)

# 預設模式單獨先跑，其餘模式最多同時幾條連線
PARALLEL = 4
# TCP 連線檢查：每個位址的逾時與全部嘗試的總時限
TCP_TIMEOUT = 5
TCP_DEADLINE = 10
# 沒有收到 TLS alert、連線就被中斷（RST 或直接關閉）
CLOSED_RE = re.compile(r"errno=104|reset by peer|unexpected eof", re.I)

ERR_RE = re.compile(r"alert|errno|refused|unreachable|lookup|timed out|reset|no protocols|wrong version", re.I)


def openssl_version():
    out = subprocess.run([OPENSSL, "version"], capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return out, (tuple(int(x) for x in m.groups()) if m else (0, 0, 0))


def require_openssl(lang="zh"):
    text, ver = openssl_version()
    if ver < (3, 5, 0):
        if lang == "en":
            raise RuntimeError(f"OpenSSL 3.5 or later is needed to negotiate ML-KEM; found: {text or 'no openssl'}. Run the Docker image instead.")
        raise RuntimeError(f"需要 OpenSSL 3.5 以上才能協商 ML-KEM，目前是：{text or '找不到 openssl'}。請改用 Docker 映像執行。")
    return text


def _connect_arg(host, port):
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def _first(pattern, text):
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


def _group_from_tempkey(s):
    # "X25519, 253 bits" 或 "ECDH, prime256v1, 256 bits"
    parts = [p.strip() for p in s.split(",")]
    if parts[0] in ("ECDH", "DH") and len(parts) > 1:
        return groups.normalize(parts[1]) if parts[0] == "ECDH" else f"DH-{parts[1].split()[0]}"
    return groups.normalize(parts[0])


def parse_s_client(out):
    cipher = _first(r"^New, \S+, Cipher is (\S+)", out)
    if cipher == "(NONE)":
        cipher = None
    proto = _first(r"^\s*Protocol\s*:\s*(\S+)", out)
    group = _first(r"^Negotiated TLS1\.3 group: (\S+)", out)
    if not group or group == "<NULL>":
        tk = _first(r"^(?:Server|Peer) Temp Key: (.+)$", out)
        group = _group_from_tempkey(tk) if tk else None
    group = groups.normalize(group)
    client_hellos = _client_hellos(out)
    err = None
    for line in out.splitlines():
        if ERR_RE.search(line) and not line.startswith(("<<<", ">>>")):
            err = re.sub(r"^[0-9A-F]+:error:[0-9A-F]+:", "", line.strip())[:100]
            break
    pems = PEM_RE.findall(out)
    ok = cipher is not None
    return {
        "ok": ok,
        "protocol": proto if ok else None,
        "cipher": cipher,
        "group": group if ok else None,
        "group_class": groups.tls_class(group) if ok else None,
        "hrr": client_hellos >= 2,
        "peer_sig": _first(r"^Peer signature type: (\S+)", out) if ok else None,
        "server_key_bits": int(_first(r"^Server public key is (\d+) bit", out) or 0) or None,
        "alpn": _first(r"^ALPN protocol: (\S+)", out),
        "error": None if ok else (err or "handshake failed"),
        "_pems": pems,
    }


def cert_info(pem):
    if not pem:
        return None
    p = subprocess.run([OPENSSL, "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-fingerprint", "-sha256", "-text"],
                       input=pem, capture_output=True, encoding="utf-8", errors="replace")
    t = p.stdout
    alg = _first(r"Public Key Algorithm: (\S+)", t)
    return {
        "subject": _first(r"^subject=(.+)$", t),
        "issuer": _first(r"^issuer=(.+)$", t),
        "not_before": _first(r"^notBefore=(.+)$", t),
        "not_after": _first(r"^notAfter=(.+)$", t),
        "sha256": (_first(r"^(?:sha256|SHA256) Fingerprint=(\S+)$", t) or "").replace(":", "").lower() or None,
        "key_alg": {"id-ecPublicKey": "EC", "rsaEncryption": "RSA", "dsaEncryption": "DSA"}.get(alg, alg),
        "key_bits": int(_first(r"Public-Key: \((\d+) bit\)", t) or 0) or None,
        "curve": _first(r"NIST CURVE: (\S+)", t) or _first(r"ASN1 OID: (\S+)", t),
        "sig_alg": _first(r"Signature Algorithm: (\S+)", t),
        "pqc_signature": bool(alg and re.search(r"ML-DSA|SLH-DSA|mldsa|slhdsa", alg, re.I)),
    }


def handshake(host, port, sni, mode, timeout=12, starttls=None):
    cmd = [OPENSSL, "s_client", "-connect", _connect_arg(host, port), "-msg"]
    if starttls:
        cmd += ["-starttls", starttls]  # 郵件、目錄、資料庫服務不送 HTTP 的 ALPN
    else:
        cmd += ["-alpn", "h2,http/1.1"]
    if sni:
        cmd += ["-servername", sni]
    else:
        cmd += ["-noservername"]
    if mode == "default":
        cmd += ["-showcerts"]  # 取得伺服器送出的完整憑證鏈（通常不含根憑證）
    cmd += MODES[mode]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
        out = p.stdout + p.stderr
        r = parse_s_client(out)
        if not r["ok"]:
            r["_drop"] = _drop_kind(out)
        if starttls and not r["ok"] and "Didn't find STARTTLS" in out:
            r["error"] = "server did not offer STARTTLS"
        return r
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, (bytes, type(None))) else e.stdout
        return {"ok": False, "error": f"timeout {timeout}s", "hrr": False,
                "_drop": "timeout", "_second_hello": _client_hellos(out) >= 2}


def _client_hellos(out):
    return len(re.findall(r"^>>> .*Handshake.*ClientHello", out, re.M))


def _drop_kind(out):
    """握手失敗時，連線是不是被中斷而沒有任何 TLS alert：是回傳 "closed"，否則 None。"""
    return "closed" if CLOSED_RE.search(out) and not re.search(r"\balert\b", out, re.I) else None


def tcp_connect(host, port, timeout=TCP_TIMEOUT, deadline=TCP_DEADLINE):
    """先確認 TCP 連得上，連不上就不必等每一種握手各自逾時。回傳 (連得上的位址, None) 或 (None, 錯誤訊息)。

    後續握手都用這個位址：名稱只解析一次，各模式看到的是同一台伺服器，也不會因為其中一次 DNS 暫時失敗而誤判不支援。
    DNS 暫時失敗（EAI_AGAIN）在時限內持續重試，其他失敗重試一次。
    """
    end = time.monotonic() + deadline
    err, tries = "connection failed", 0
    while True:
        tries += 1
        again = False
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            err = f"cannot resolve host: {getattr(e, 'strerror', None) or e}"
            again = getattr(e, "errno", None) == socket.EAI_AGAIN
            infos = []
        for family, kind, proto, _, addr in infos:
            left = end - time.monotonic()
            if left <= 0:
                return None, err
            try:
                with socket.socket(family, kind, proto) as s:
                    s.settimeout(min(timeout, left))
                    s.connect(addr)
                return addr[0], None
            except TimeoutError:
                err = "connect timed out"
            except OSError as e:
                err = (e.strerror or str(e)).lower()
        if (tries >= 2 and not again) or time.monotonic() + 1 >= end:
            return None, err
        time.sleep(1 if again else 0.3)


def _large_hello(modes):
    """帶 ML-KEM key_share 的 ClientHello（約 1.5 KB，會拆成兩個以上的 TCP 區段）都被中斷或逾時，較小的卻能握手。

    HRR 模式先送小的 ClientHello：成功，或對方回 HRR、第二個（大的）ClientHello 才失敗，都符合這個現象。
    """
    d, p, c, h = (modes.get(k) or {} for k in ("default", "pqc_only", "classical_only", "hrr"))
    return bool(d.get("_drop") and p.get("_drop") and c.get("ok")
                and (h.get("ok") or h.get("hrr") or h.get("_second_hello")))


def probe(host, port=443, sni=None, label=None, modes=None, timeout=12, profile=None, starttls=None):
    """預設模式先跑，其餘模式平行。STARTTLS 維持依序：郵件伺服器常限制同一來源的同時連線數。"""
    modes = modes or BASE_MODES + PROFILE_MODES.get(profile, [])
    res = {"label": label or f"{host}:{port}", "host": host, "port": port, "sni": sni, "profile": profile, "modes": {}}
    if starttls:
        res["starttls"] = starttls
    addr, err = tcp_connect(host, port, timeout=min(TCP_TIMEOUT, timeout))
    if err:
        res["tcp_error"] = err
        res["modes"] = {m: {"ok": False, "error": err, "hrr": False} for m in modes}
        res["cert"], res["chain"] = None, []
        return res

    def hs(mode):
        return handshake(addr, port, sni, mode, timeout, starttls)

    first, rest = modes[0], modes[1:]
    got = {first: hs(first)}
    if starttls or len(rest) < 2:
        got.update((m, hs(m)) for m in rest)
    else:
        with cf.ThreadPoolExecutor(max_workers=PARALLEL) as ex:
            got.update(zip(rest, ex.map(hs, rest)))
        # 同時連線可能被對方限制而中斷，不能當成不支援：被中斷的模式逐一重試一次（逾時的不重試）
        for m in rest:
            if got[m].get("_drop") == "closed":
                got[m] = hs(m)
    if _large_hello(got):
        got["default"] = hs("default")  # 再試一次，排除暫時性錯誤
        if _large_hello(got):
            res["large_hello"] = True

    pems = []
    for mode in modes:
        r = got[mode]
        found = r.pop("_pems", None) or []
        for k in ("_drop", "_second_hello"):
            r.pop(k, None)
        if found and (mode == "default" or not pems):
            pems = found
        res["modes"][mode] = r
    chain = [c for c in (cert_info(p) for p in pems) if c]
    res["cert"] = chain[0] if chain else None
    res["chain"] = chain[1:]
    return res
