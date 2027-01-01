"""把探測、指紋、判定、修補建議串起來。CLI、網頁、MCP 共用這一層。"""

import concurrent.futures as cf
import datetime as dt
import re
import unicodedata

from . import fingerprint, i18n, probe_ike, probe_ssh, probe_tls, remedies, verdict

SCHEMA = "pqc-doctor/2"


_KNOWN_SCHEME = re.compile(r"(?i)^(?:https?|ssh)(?::/*|//+)")
_OTHER_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def parse_target(s, default_port):
    """host、host:port、[v6]:port，或貼上的整段網址。

    寬鬆處理使用者常見的輸入：全形字（https：／／、ｅｘａｍｐｌｅ．ｃｏｍ、「。」）、
    大小寫不同的 http／https／ssh 前綴、少了冒號的 https//、帳號（user@）、路徑、查詢參數與錨點。
    其他協定（ftp:// 等）與不正確的埠號丟 ValueError。
    """
    s = unicodedata.normalize("NFKC", s or "").replace("。", ".").strip()
    m = _KNOWN_SCHEME.match(s)
    if m:
        s = s[m.end():]
    elif _OTHER_SCHEME.match(s):
        raise ValueError("unsupported scheme")
    s = re.split(r"[/?#\\]", s, maxsplit=1)[0].rsplit("@", 1)[-1].strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        p = rest[1:] if rest.startswith(":") else ""
    elif s.count(":") == 1:
        host, p = s.split(":")
    else:
        host, p = s, ""
    if not p:
        port = default_port
    elif p.isascii() and p.isdigit() and 0 < int(p) < 65536:
        port = int(p)
    else:
        raise ValueError("bad port")
    if not host:
        raise ValueError("empty host")
    return host.lower(), port


# STARTTLS：先以明文連線、再升級成 TLS 的服務（openssl s_client -starttls）
STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap", "postgres", "mysql", "xmpp")
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 389: "ldap",
                  5432: "postgres", 3306: "mysql", 5222: "xmpp"}
# 服務前綴：(STARTTLS 協定，None 表示直接 TLS；預設埠)
SCHEMES = {"smtp": ("smtp", 25), "submission": ("smtp", 587), "imap": ("imap", 143), "pop3": ("pop3", 110),
           "ftp": ("ftp", 21), "ldap": ("ldap", 389), "postgres": ("postgres", 5432), "postgresql": ("postgres", 5432),
           "mysql": ("mysql", 3306), "xmpp": ("xmpp", 5222),
           "smtps": (None, 465), "imaps": (None, 993), "pop3s": (None, 995), "ldaps": (None, 636), "ftps": (None, 990)}
_SVC_SCHEME = re.compile(r"(?i)^([a-z0-9]+)://")


def parse_endpoint(s, default_port=443, starttls="auto"):
    """CLI、目標清單與 MCP 用：parse_target 的寫法之外，也接受 smtp://、imap://、smtps:// 等服務前綴。

    回傳 (host, port, STARTTLS 協定或 None)。starttls：auto 依前綴或埠號判斷（25、587、143、110、21、389、
    5432、3306、5222 走 STARTTLS），none 一律直接 TLS，其他值指定協定。
    """
    raw = unicodedata.normalize("NFKC", s or "").strip()
    m = _SVC_SCHEME.match(raw)
    proto, by_scheme = None, False
    if m and m.group(1).lower() in SCHEMES:
        proto, default_port = SCHEMES[m.group(1).lower()]
        raw, by_scheme = raw[m.end():], True
    host, port = parse_target(raw, default_port)
    return host, port, (proto if by_scheme and starttls in (None, "auto") else resolve_starttls(port, starttls))


def resolve_starttls(port, starttls="auto"):
    """沒有服務前綴時的 STARTTLS 協定：auto 依埠號、none 不用、其他值為指定協定。"""
    if starttls == "none":
        return None
    if starttls and starttls != "auto":
        if starttls not in STARTTLS:
            raise ValueError("unsupported starttls")
        return starttls
    return STARTTLS_PORTS.get(port)


PROFILES = ("cnsa2",)


# 目標清單行尾的追蹤欄位：owner、priority（NSA 盤點），vendor、scenario、depends（數產署加密資產清單）
TAG_KEYS = ("owner", "priority", "vendor", "scenario", "depends")


def _tags(tags):
    """目標清單的追蹤欄位，只收短字串。"""
    return {k: str(v)[:100] for k, v in (tags or {}).items() if k in TAG_KEYS and v}


def tls_one(host, port=443, sni=None, label=None, include_unverified=False, timeout=12, profile=None, tags=None, starttls=None):
    sni = sni if sni is not None else (None if _is_ip(host) else host)
    if starttls and not label:
        label = f"{starttls}://{host}:{port}"
    r = probe_tls.probe(host, port, sni, label, timeout=timeout, profile=profile, starttls=starttls)
    fp = fingerprint.service(host, port, sni, r.get("cert"), starttls, reachable=not r.get("tcp_error"))
    v = verdict.tls(r, fp)
    rec = remedies.recommend_tls(v, fp, include_unverified)
    return i18n.annotate({"type": "tls", **r, **_tags(tags), "fingerprint": fp, "verdict": v, **rec})


def ssh_one(host, port=22, label=None, include_unverified=False, timeout=10, profile=None, tags=None):
    r = probe_ssh.probe(host, port, label, timeout)
    fp = fingerprint.from_ssh_banner(r.get("banner"))
    v = verdict.ssh(r, fp, profile)
    rec = remedies.recommend_ssh(v, fp, include_unverified)
    return i18n.annotate({"type": "ssh", **r, **_tags(tags), "fingerprint": fp, "verdict": v, **rec})


def ike_one(host, port=500, label=None, include_unverified=False, timeout=6, profile=None, tags=None):
    r = probe_ike.probe(host, port, label, timeout=timeout, profile=profile)
    sw = r.get("vendor")
    fp = {"primary": sw, "version": None, "os_hint": None,
          "candidates": [{"software": sw, "version": None, "evidence": "IKEv2 Vendor ID"}] if sw else []}
    v = verdict.ike(r, fp, profile)
    rec = remedies.recommend_ike(v, fp, include_unverified)
    return i18n.annotate({"type": "ike", **r, **_tags(tags), "fingerprint": fp, "verdict": v, **rec})


def run(jobs, workers=6):
    """jobs: [(func, kwargs)]，保持輸入順序。"""
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(fn, **kw) for fn, kw in jobs]
        results = []
        for f, (_, kw) in zip(futs, jobs):
            try:
                results.append(f.result())
            except Exception as e:  # 單一目標失敗不影響其他目標
                results.append({"type": "error", "label": kw.get("label") or kw.get("host"), "error": str(e)})
    return results


def envelope(results):
    return {
        "schema": SCHEMA,
        "generated_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "tools": {"openssl": probe_tls.openssl_version()[0], "ssh": probe_ssh.client_version()},
        "results": results,
    }


def _is_ip(h):
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False
