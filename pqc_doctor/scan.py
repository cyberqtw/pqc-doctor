"""把探測、指紋、判定、修補建議串起來。CLI、網頁、MCP 共用這一層。"""

import concurrent.futures as cf
import datetime as dt

from . import fingerprint, i18n, probe_ssh, probe_tls, remedies, verdict

SCHEMA = "pqc-doctor/2"


def parse_target(s, default_port):
    """host、host:port、[v6]:port、https://host:port/。"""
    s = s.strip()
    for pre in ("https://", "http://", "ssh://"):
        if s.startswith(pre):
            s = s[len(pre):]
    s = s.split("/")[0]
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    else:
        host, port = s, default_port
    return host, port


PROFILES = ("cnsa2",)


def tls_one(host, port=443, sni=None, label=None, include_unverified=False, timeout=12, profile=None):
    sni = sni if sni is not None else (None if _is_ip(host) else host)
    r = probe_tls.probe(host, port, sni, label, timeout=timeout, profile=profile)
    fp = fingerprint.http(host, port, sni, r.get("cert"))
    v = verdict.tls(r, fp)
    rec = remedies.recommend_tls(v, fp, include_unverified)
    return i18n.annotate({"type": "tls", **r, "fingerprint": fp, "verdict": v, **rec})


def ssh_one(host, port=22, label=None, include_unverified=False, timeout=10, profile=None):
    r = probe_ssh.probe(host, port, label, timeout)
    fp = fingerprint.from_ssh_banner(r.get("banner"))
    v = verdict.ssh(r, fp, profile)
    rec = remedies.recommend_ssh(v, fp, include_unverified)
    return i18n.annotate({"type": "ssh", **r, "fingerprint": fp, "verdict": v, **rec})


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
