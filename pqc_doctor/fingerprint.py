"""由 HTTP 回應標頭、憑證與 SSH banner 推測伺服器軟體。只是推測，報告須標示證據來源。"""

import os
import re
import socket
import subprocess

from . import __version__

CURL = os.environ.get("PQC_CURL", "curl")
# 讓被檢測的一方知道連線來自哪個工具、去哪裡查
USER_AGENT = os.environ.get("PQC_USER_AGENT", f"pqc-doctor/{__version__} (+https://github.com/cyberqtw/pqc-doctor)")

HTTP_RULES = [
    # (software id, header 正則, 版本群組)
    ("cloudflare", r"^server:\s*cloudflare", None),
    ("nginx", r"^server:\s*nginx(?:/(\d+\.\d+\.\d+))?", 1),
    ("openresty", r"^server:\s*openresty(?:/(\S+))?", 1),
    ("apache", r"^server:\s*Apache(?:/(\d+\.\d+\.\d+))?", 1),
    ("caddy", r"^server:\s*Caddy", None),
    ("iis", r"^server:\s*Microsoft-IIS(?:/(\S+))?", 1),
    ("litespeed", r"^server:\s*LiteSpeed", None),
    ("envoy", r"^server:\s*envoy", None),
    ("traefik", r"^server:\s*traefik", None),
    ("haproxy", r"^server:\s*haproxy", None),
    ("jetty", r"^server:\s*Jetty(?:\((\S+)\))?", 1),
    ("tomcat", r"^server:\s*(?:Apache-Coyote|Apache Tomcat)(?:/(\S+))?", 1),
    ("express", r"^x-powered-by:\s*Express", None),
    ("aspnet", r"^x-powered-by:\s*ASP\.NET", None),
]

OS_HINTS = [("ubuntu", r"ubuntu"), ("debian", r"debian"), ("rhel", r"red ?hat|rhel|centos|rocky|alma"),
            ("alpine", r"alpine"), ("windows", r"win(32|64)|windows")]


def _http_headers(host, port, sni, timeout=8):
    name = sni or host
    url = f"https://{name}:{port}/"
    cmd = [CURL, "-skI", "-A", USER_AGENT, "--max-time", str(timeout), "-o", "/dev/null", "-D", "-", url]
    if sni and sni != host:
        cmd += ["--connect-to", f"{sni}:{port}:{host}:{port}"]
    try:
        p = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout + 3)
        return p.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def _match(rules, text):
    hits = []
    for sw, rx, vg in rules:
        m = re.search(rx, text, re.I | re.M)
        if m:
            ver = m.group(vg) if vg and m.lastindex and m.group(vg) else None
            hits.append({"software": sw, "version": ver, "evidence": m.group(0).strip()})
    return hits


def _cert_hints(cert):
    hits = []
    if cert:
        blob = f"{cert.get('subject') or ''} {cert.get('issuer') or ''}"
        if re.search(r"Fortinet|FortiGate", blob, re.I):
            hits.append({"software": "fortios", "version": None, "evidence": "certificate subject/issuer: Fortinet"})
        if re.search(r"portainer", blob, re.I):
            hits.append({"software": "portainer", "version": None, "evidence": "certificate subject: portainer"})
        if re.search(r"Caddy Local Authority", blob, re.I):
            hits.append({"software": "caddy", "version": None, "evidence": "certificate issuer: Caddy Local Authority"})
    return hits


def from_http(headers, cert=None):
    low = headers or ""
    hits = _match(HTTP_RULES, low)
    if re.search(r"^cf-ray:", low, re.I | re.M) and not any(h["software"] == "cloudflare" for h in hits):
        hits.insert(0, {"software": "cloudflare", "version": None, "evidence": "cf-ray header"})
    hits += _cert_hints(cert)
    os_hint = None
    srv = re.search(r"^server:.*$", low, re.I | re.M)
    if srv:
        for name, rx in OS_HINTS:
            if re.search(rx, srv.group(0), re.I):
                os_hint = name
                break
    behind_cdn = any(h["software"] == "cloudflare" for h in hits)
    return {"candidates": hits, "primary": hits[0]["software"] if hits else None,
            "version": hits[0]["version"] if hits else None, "os_hint": os_hint, "behind_cdn": behind_cdn}


def http(host, port, sni, cert=None):
    return from_http(_http_headers(host, port, sni), cert)


# STARTTLS 服務的明文歡迎訊息（SMTP 220、IMAP * OK、POP3 +OK、FTP 220）
GREETING_RULES = [
    ("postfix", r"\bESMTP Postfix\b", None),
    ("exim", r"\bExim (\d+\.\d+)", 1),
    ("sendmail", r"\bSendmail (\S+?)[/;\s]", 1),
    ("exchange", r"Microsoft ESMTP MAIL Service|Microsoft Exchange", None),
    ("dovecot", r"\bDovecot\b", None),
    ("courier", r"\bCourier-(?:IMAP|POP3)\b", None),
    ("cyrus", r"\bCyrus (?:IMAP|POP3)\b", None),
    ("vsftpd", r"\(vsFTPd (\S+?)\)", 1),
    ("proftpd", r"\bProFTPD (\S+)", 1),
    ("pure-ftpd", r"\bPure-FTPd\b", None),
    ("filezilla", r"\bFileZilla Server (\S+)", 1),
]
GREETING_PROTOS = ("smtp", "imap", "pop3", "ftp")
# 直接 TLS 但不是 HTTP 的常見埠：不送 HTTP 請求
NON_HTTP_TLS_PORTS = {465, 636, 853, 990, 993, 995, 5061, 5671, 6697, 8883}


def _greeting(host, port, timeout=6):
    """讀取明文歡迎訊息的第一行。只讀不寫，讀完即關閉連線。"""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(512)
    except OSError:
        return ""
    return data.decode("utf-8", "replace").splitlines()[0][:200] if data else ""


def from_greeting(line, cert=None):
    hits = _match(GREETING_RULES, line or "") + _cert_hints(cert)
    os_hint = None
    for name, rx in OS_HINTS:
        if line and re.search(rx, line, re.I):
            os_hint = name
            break
    return {"candidates": hits, "primary": hits[0]["software"] if hits else None,
            "version": hits[0]["version"] if hits else None, "os_hint": os_hint, "behind_cdn": False,
            "greeting": line or None}


def service(host, port, sni, cert=None, starttls=None, reachable=True):
    """依服務種類推測軟體：HTTPS 看回應標頭，SMTP／IMAP／POP3／FTP 看明文歡迎訊息，其他只看憑證。
    reachable=False（TCP 連不上）時不再連線，回傳同樣結構的空結果。"""
    if not reachable:
        return from_greeting("", cert) if starttls or port in NON_HTTP_TLS_PORTS else from_http("", cert)
    if starttls in GREETING_PROTOS:
        return from_greeting(_greeting(host, port), cert)
    if starttls or port in NON_HTTP_TLS_PORTS:
        return from_greeting("", cert)
    return http(host, port, sni, cert)


def from_ssh_banner(banner):
    if not banner:
        return {"primary": None, "version": None, "os_hint": None, "candidates": []}
    m = re.match(r"OpenSSH_(\d+\.\d+)(p\d+)?", banner)
    os_hint = None
    for name, rx in OS_HINTS:
        if re.search(rx, banner, re.I):
            os_hint = name
            break
    if m:
        return {"primary": "openssh", "version": m.group(1), "os_hint": os_hint,
                "candidates": [{"software": "openssh", "version": m.group(1), "evidence": banner}]}
    m = re.match(r"dropbear_(\S+)", banner, re.I)
    if m:
        return {"primary": "dropbear", "version": m.group(1), "os_hint": None,
                "candidates": [{"software": "dropbear", "version": m.group(1), "evidence": banner}]}
    return {"primary": None, "version": None, "os_hint": os_hint,
            "candidates": [{"software": "unknown", "version": None, "evidence": banner}]}
