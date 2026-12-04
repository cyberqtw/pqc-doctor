"""修補知識庫。verified=false 的條目尚未在 lab 實測，預設不輸出成建議。"""

import pathlib
import tomllib

_DIR = pathlib.Path(__file__).parent

GENERIC_TLS = {
    "id": "generic-tls", "name": "未辨識的 TLS 伺服器", "verified": True, "verified_on": "通則",
    "summary": "無法由回應辨識伺服器軟體。是否支援 ML-KEM 取決於它使用的 TLS 函式庫版本與群組設定。",
    "steps": ["確認服務使用的 TLS 函式庫：OpenSSL 3.5 以上、Go 1.24 以上、BoringSSL／AWS-LC 近期版本預設支援 X25519MLKEM768。",
              "若前面有負載平衡器或 WAF，先確認訪客實際握手的是哪一台。",
              "設定中若有寫死群組或曲線清單，把 X25519MLKEM768 加在最前面。"],
    "snippet": "", "pitfalls": [], "verify": "pqc-doctor scan <host>", "sources": [],
    "en": {"name": "Unidentified TLS server", "verified_on": "General guidance",
           "summary": "The server software could not be identified from the response. ML-KEM support depends on the version of the TLS library it uses and its group configuration.",
           "steps": ["Check which TLS library the service uses: OpenSSL 3.5 or later, Go 1.24 or later, and recent BoringSSL/AWS-LC support X25519MLKEM768 by default.",
                     "If a load balancer or WAF sits in front, first confirm which device visitors actually handshake with.",
                     "If the configuration hard-codes a group or curve list, put X25519MLKEM768 first."]},
}


def load_all():
    return {p.stem: tomllib.loads(p.read_text()) for p in sorted(_DIR.glob("*.toml"))}


def get(rid):
    return load_all().get(rid)


def match(software_ids, protocol):
    out = []
    for r in load_all().values():
        if r.get("protocol") == protocol and set(r.get("detect", [])) & set(software_ids):
            out.append(r)
    return out


def recommend_tls(verdict, fp, include_unverified=False):
    needs_fix = verdict["kex"] in ("no_pqc", "pqc_not_preferred", "draft_kyber") or verdict.get("protocol_floor") == "tls12"
    ids = [c["software"] for c in (fp or {}).get("candidates", [])]
    if fp and fp.get("os_hint"):
        ids.append(fp["os_hint"])
    recs = []
    if fp and fp.get("behind_cdn"):
        recs += match(["cloudflare"], "tls")
    if needs_fix:
        found = [r for r in match(ids, "tls") if r["id"] != "cloudflare"]
        recs += found or [GENERIC_TLS]
    cn = verdict.get("cnsa2")
    if cn and not cn.get("kex"):
        recs += match(ids, "tls-cnsa2")
    if cn and cn.get("weak_accepted"):
        recs += match(ids, "tls-cnsa-strict")
    return _filter(recs, include_unverified)


def recommend_ssh(verdict, fp, include_unverified=False):
    if verdict["kex"] == "unreachable":
        return {"recommendations": [], "withheld": []}
    ids = [c["software"] for c in (fp or {}).get("candidates", [])]
    recs = []
    if verdict["kex"] != "pqc_mlkem":
        recs += match(ids, "ssh")
    if verdict.get("hostkey") == "flagged":
        recs += match(ids, "ssh-hostkey")
    return _filter(recs, include_unverified)


def _filter(recs, include_unverified):
    seen, keep, withheld = set(), [], []
    for r in recs:
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        (keep if (r.get("verified") or include_unverified) else withheld).append(r)
    return {"recommendations": keep, "withheld": [r["id"] for r in withheld]}
