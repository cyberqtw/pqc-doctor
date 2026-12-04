"""把探測、指紋、判定、修補建議串起來。CLI、網頁、MCP 共用這一層。"""

import concurrent.futures as cf
import datetime as dt
import re
import unicodedata

from . import fingerprint, i18n, probe_ssh, probe_tls, remedies, verdict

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


PROFILES = ("cnsa2",)


def _tags(tags):
    """目標清單的 owner、priority（盤點表追蹤欄位），只收短字串。"""
    return {k: str(v)[:100] for k, v in (tags or {}).items() if k in ("owner", "priority") and v}


def tls_one(host, port=443, sni=None, label=None, include_unverified=False, timeout=12, profile=None, tags=None):
    sni = sni if sni is not None else (None if _is_ip(host) else host)
    r = probe_tls.probe(host, port, sni, label, timeout=timeout, profile=profile)
    fp = fingerprint.http(host, port, sni, r.get("cert"))
    v = verdict.tls(r, fp)
    rec = remedies.recommend_tls(v, fp, include_unverified)
    return i18n.annotate({"type": "tls", **r, **_tags(tags), "fingerprint": fp, "verdict": v, **rec})


def ssh_one(host, port=22, label=None, include_unverified=False, timeout=10, profile=None, tags=None):
    r = probe_ssh.probe(host, port, label, timeout)
    fp = fingerprint.from_ssh_banner(r.get("banner"))
    v = verdict.ssh(r, fp, profile)
    rec = remedies.recommend_ssh(v, fp, include_unverified)
    return i18n.annotate({"type": "ssh", **r, **_tags(tags), "fingerprint": fp, "verdict": v, **rec})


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
