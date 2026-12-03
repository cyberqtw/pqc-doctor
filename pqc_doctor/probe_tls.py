"""以 OpenSSL 3.5 以上的 s_client 做主動握手。只做匿名握手，不送應用層資料。"""

import os
import re
import subprocess

from . import groups

OPENSSL = os.environ.get("PQC_OPENSSL", "openssl")

MODES = {
    "default": [],
    "pqc_only": ["-groups", groups.PQ_PROBE_GROUPS],
    "classical_only": ["-groups", groups.CLASSICAL_PROBE_GROUPS],
    # supported_groups 宣告 ML-KEM，key_share 只預送 X25519，用來觀察伺服器會不會回 HRR
    "hrr": ["-groups", groups.HRR_PROBE_GROUPS],
}

ERR_RE = re.compile(r"alert|errno|refused|unreachable|lookup|timed out|reset|no protocols|wrong version", re.I)


def openssl_version():
    out = subprocess.run([OPENSSL, "version"], capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return out, (tuple(int(x) for x in m.groups()) if m else (0, 0, 0))


def require_openssl():
    text, ver = openssl_version()
    if ver < (3, 5, 0):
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
        return groups.normalize(parts[1]) if parts[0] == "ECDH" else f"DH-{parts[1]}"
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
    client_hellos = len(re.findall(r"^>>> .*Handshake.*ClientHello", out, re.M))
    err = None
    for line in out.splitlines():
        if ERR_RE.search(line) and not line.startswith(("<<<", ">>>")):
            err = re.sub(r"^[0-9A-F]+:error:[0-9A-F]+:", "", line.strip())[:100]
            break
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S)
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
        "_pem": m.group(0) if m else None,
    }


def cert_info(pem):
    if not pem:
        return None
    p = subprocess.run([OPENSSL, "x509", "-noout", "-subject", "-issuer", "-enddate", "-text"],
                       input=pem, capture_output=True, encoding="utf-8", errors="replace")
    t = p.stdout
    alg = _first(r"Public Key Algorithm: (\S+)", t)
    return {
        "subject": _first(r"^subject=(.+)$", t),
        "issuer": _first(r"^issuer=(.+)$", t),
        "not_after": _first(r"^notAfter=(.+)$", t),
        "key_alg": {"id-ecPublicKey": "EC", "rsaEncryption": "RSA"}.get(alg, alg),
        "key_bits": int(_first(r"Public-Key: \((\d+) bit\)", t) or 0) or None,
        "curve": _first(r"NIST CURVE: (\S+)", t) or _first(r"ASN1 OID: (\S+)", t),
        "sig_alg": _first(r"Signature Algorithm: (\S+)", t),
        "pqc_signature": bool(alg and re.search(r"ML-DSA|SLH-DSA|mldsa|slhdsa", alg, re.I)),
    }


def handshake(host, port, sni, mode, timeout=12):
    cmd = [OPENSSL, "s_client", "-connect", _connect_arg(host, port), "-msg", "-alpn", "h2,http/1.1"]
    if sni:
        cmd += ["-servername", sni]
    else:
        cmd += ["-noservername"]
    cmd += MODES[mode]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
        return parse_s_client(p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout {timeout}s", "hrr": False}


def probe(host, port=443, sni=None, label=None, modes=None, timeout=12):
    modes = modes or list(MODES)
    res = {"label": label or f"{host}:{port}", "host": host, "port": port, "sni": sni, "modes": {}}
    pem = None
    for mode in modes:
        r = handshake(host, port, sni, mode, timeout)
        pem = pem or r.pop("_pem", None)
        r.pop("_pem", None)
        res["modes"][mode] = r
    res["cert"] = cert_info(pem)
    return res
