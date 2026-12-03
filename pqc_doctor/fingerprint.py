"""由 HTTP 回應標頭、憑證與 SSH banner 推測伺服器軟體。只是推測，報告須標示證據來源。"""

import os
import re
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


def from_http(headers, cert=None):
    hits = []
    low = headers or ""
    for sw, rx, vg in HTTP_RULES:
        m = re.search(rx, low, re.I | re.M)
        if m:
            ver = m.group(vg) if vg and m.lastindex and m.group(vg) else None
            hits.append({"software": sw, "version": ver, "evidence": m.group(0).strip()})
    if re.search(r"^cf-ray:", low, re.I | re.M) and not any(h["software"] == "cloudflare" for h in hits):
        hits.insert(0, {"software": "cloudflare", "version": None, "evidence": "cf-ray header"})
    if cert:
        blob = f"{cert.get('subject') or ''} {cert.get('issuer') or ''}"
        if re.search(r"Fortinet|FortiGate", blob, re.I):
            hits.append({"software": "fortios", "version": None, "evidence": "certificate subject/issuer: Fortinet"})
        if re.search(r"portainer", blob, re.I):
            hits.append({"software": "portainer", "version": None, "evidence": "certificate subject: portainer"})
        if re.search(r"Caddy Local Authority", blob, re.I):
            hits.append({"software": "caddy", "version": None, "evidence": "certificate issuer: Caddy Local Authority"})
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
