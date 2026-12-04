"""比對兩次掃描（--json 的輸出），找出每個目標改善、退步或改變了什麼。

目標以 (類型, 主機, 埠, STARTTLS) 對應。比較的項目與好壞方向：
    kex        金鑰交換分類（沒有後量子 < 只有 sntrup／不是預設 < 預設 ML-KEM）
    floor      TLS 協定底線（TLS 1.2 以下 < TLS 1.3）
    action     NSA 處置分類（mitigate < upgrade < enable < reissue < ok）
    cnsa2      CNSA 2.0 狀態（not_ready < kex_ready／ike_kex_ok < compliant）
    reachable  能否連線
    non_cnsa   非 CNSA 項目（新增為退步、消失為改善）
    findings   高、中等級的項目（同上）
    cert       葉憑證（換憑證只記錄，不算好壞）
    group      預設協商的群組（只記錄）
有任何退步就是 regressed（即使同時有改善），否則有改善是 improved，只有記錄項目是 changed。
"""

from . import i18n, nsa, report, verdict

SCHEMA = "pqc-doctor-diff/1"

KEX_RANK = {
    "tls": {"no_pqc": 0, "draft_kyber": 0, "pqc_supported": 1, "pqc_not_preferred": 1, "pqc_default": 2},
    "ssh": {"no_pqc": 0, "pqc_sntrup_only": 1, "pqc_mlkem": 2},
    "ike": {"no_common": 0, "no_pqc": 0, "pqc_mlkem": 2},
}
ACTION_RANK = {"mitigate": 0, "upgrade": 1, "enable": 2, "reissue": 3, "ok": 4}
CNSA2_RANK = {"not_ready": 0, "kex_ready": 1, "ike_kex_ok": 1, "compliant": 2}
FLOOR_RANK = {"tls12": 1, "tls13": 2}


def key(r):
    if r.get("type") == "error":
        return ("error", str(r.get("label")), None, None)
    return (r.get("type"), r.get("host"), r.get("port"), r.get("starttls"))


def _reachable(r):
    return r.get("type") != "error" and (r.get("verdict") or {}).get("kex") not in (None, "unreachable")


def _ranked(field, old, new, rank):
    if old == new or old not in rank or new not in rank:
        return None if old == new else {"field": field, "old": old, "new": new, "dir": 0}
    return {"field": field, "old": old, "new": new, "dir": 1 if rank[new] > rank[old] else (-1 if rank[new] < rank[old] else 0)}


def _acting(r):
    return {f.get("code") for f in (r.get("verdict") or {}).get("findings") or [] if f.get("level") in ("high", "medium")}


def compare(old, new):
    """兩個同一目標的結果 → [{field, old, new, dir}]；dir 1 改善、-1 退步、0 只記錄。"""
    out = []
    ro, rn = _reachable(old), _reachable(new)
    if ro != rn:
        out.append({"field": "reachable", "old": ro, "new": rn, "dir": 1 if rn else -1})
    if not (ro and rn):
        return out
    vo, vn = old.get("verdict") or {}, new.get("verdict") or {}
    typ = new.get("type")
    for field, a, b, rank in (("kex", vo.get("kex"), vn.get("kex"), KEX_RANK.get(typ, {})),
                              ("floor", vo.get("protocol_floor"), vn.get("protocol_floor"), FLOOR_RANK),
                              ("action", (vo.get("nsa") or {}).get("action"), (vn.get("nsa") or {}).get("action"), ACTION_RANK),
                              ("cnsa2", (vo.get("cnsa2") or {}).get("status"), (vn.get("cnsa2") or {}).get("status"), CNSA2_RANK)):
        if a is None and b is None:
            continue
        c = _ranked(field, a, b, rank)
        if c:
            out.append(c)
    for field, a, b in (("non_cnsa", set(i18n.non_cnsa(old)), set(i18n.non_cnsa(new))), ("findings", _acting(old), _acting(new))):
        if b - a:
            out.append({"field": field, "old": None, "new": sorted(b - a), "dir": -1})
        if a - b:
            out.append({"field": field, "old": sorted(a - b), "new": None, "dir": 1})
    if typ == "tls":
        lo = (vo.get("inventory") or {}).get("leaf") or {}
        ln = (vn.get("inventory") or {}).get("leaf") or {}
        if (lo.get("desc"), lo.get("not_after")) != (ln.get("desc"), ln.get("not_after")):
            out.append({"field": "cert", "old": " ".join(x for x in (lo.get("desc"), lo.get("not_after")) if x) or None,
                        "new": " ".join(x for x in (ln.get("desc"), ln.get("not_after")) if x) or None, "dir": 0})
        go, gn = (vo.get("inventory") or {}).get("kex_negotiated"), (vn.get("inventory") or {}).get("kex_negotiated")
        if go != gn:
            out.append({"field": "group", "old": go, "new": gn, "dir": 0})
    return out


def status(changes):
    dirs = {c["dir"] for c in changes}
    if -1 in dirs:
        return "regressed"
    if 1 in dirs:
        return "improved"
    return "changed" if changes else "unchanged"


def diff(old_env, new_env):
    old = {key(r): r for r in old_env.get("results") or []}
    new = {key(r): r for r in new_env.get("results") or []}
    targets = []
    for k, rn in new.items():
        if k in old:
            ch = compare(old[k], rn)
            targets.append({"target": str(rn.get("label")), "type": rn.get("type"), "status": status(ch), "changes": ch})
    added = [str(r.get("label")) for k, r in new.items() if k not in old]
    removed = [str(r.get("label")) for k, r in old.items() if k not in new]
    summary = {s: sum(t["status"] == s for t in targets) for s in ("improved", "regressed", "changed", "unchanged")}
    summary.update(added=len(added), removed=len(removed))
    return {"schema": SCHEMA, "old": old_env.get("generated_at"), "new": new_env.get("generated_at"),
            "summary": summary, "targets": targets, "added": added, "removed": removed}


L = {
    "zh": {"title": "PQC 檢測比對", "period": "{old} → {new}", "improved": "改善", "regressed": "退步", "changed": "有變動",
           "unchanged": "沒有變動", "added": "新增目標", "removed": "移除目標", "none": "（無）",
           "fields": {"reachable": "可連線", "kex": "金鑰交換", "floor": "協定底線", "action": "處置", "cnsa2": "CNSA 2.0",
                      "non_cnsa": "非 CNSA 項目", "findings": "高、中等級項目", "cert": "葉憑證", "group": "預設協商群組"},
           "plus": "新增", "minus": "消失", "yes": "是", "no": "否"},
    "en": {"title": "PQC scan comparison", "period": "{old} → {new}", "improved": "Improved", "regressed": "Regressed", "changed": "Changed",
           "unchanged": "Unchanged", "added": "Added targets", "removed": "Removed targets", "none": "(none)",
           "fields": {"reachable": "Reachable", "kex": "Key exchange", "floor": "Protocol floor", "action": "Action", "cnsa2": "CNSA 2.0",
                      "non_cnsa": "Non-CNSA items", "findings": "High and medium items", "cert": "Leaf certificate", "group": "Default group"},
           "plus": "new", "minus": "gone", "yes": "yes", "no": "no"},
}


def _kex_table(typ, lang):
    if lang == "en":
        return {"tls": i18n.KEX, "ssh": i18n.SSH_KEX, "ike": i18n.IKE_KEX}.get(typ, i18n.KEX)
    return {"tls": verdict.KEX_LABEL, "ssh": report.SSH_KEX, "ike": verdict.IKE_KEX_LABEL}.get(typ, verdict.KEX_LABEL)


def _val(field, v, lang, typ=None):
    t = L[lang]
    if v is None:
        return "-"
    if isinstance(v, bool):
        return t["yes"] if v else t["no"]
    if isinstance(v, list):
        return ", ".join(v) if lang == "en" else "、".join(v)
    if field == "kex":
        return _kex_table(typ, lang).get(v, v)
    if field == "action":
        return nsa.action_label(v, lang)
    if field == "cnsa2":
        return i18n.CNSA2.get(v, v) if lang == "en" else {**verdict.CNSA2_LABEL, "ike_kex_ok": verdict.IKE_CNSA2_LABEL}.get(v, v)
    if field == "floor":
        return {"tls13": "TLS 1.3", "tls12": "TLS 1.2"}.get(v, v)
    return str(v)


def _change_line(c, lang, typ=None):
    t = L[lang]
    name = t["fields"].get(c["field"], c["field"])
    mark = {1: "+", -1: "-", 0: "~"}[c["dir"]]
    colon = ": " if lang == "en" else "："
    if c["field"] in ("non_cnsa", "findings"):
        if c["new"] is not None:
            return f"{mark} {name} {t['plus']}{colon}{_val(c['field'], c['new'], lang)}"
        return f"{mark} {name} {t['minus']}{colon}{_val(c['field'], c['old'], lang)}"
    return f"{mark} {name}{colon}{_val(c['field'], c['old'], lang, typ)} → {_val(c['field'], c['new'], lang, typ)}"


def text(d, lang="zh"):
    lang = "en" if lang == "en" else "zh"
    t = L[lang]
    sep = ", " if lang == "en" else "，"
    s = [t["title"], t["period"].format(old=d["old"], new=d["new"]),
         sep.join(f"{t[k]} {d['summary'][k]}" for k in ("improved", "regressed", "changed", "unchanged", "added", "removed")), ""]
    order = {"regressed": 0, "improved": 1, "changed": 2, "unchanged": 3}
    for x in sorted(d["targets"], key=lambda x: order[x["status"]]):
        if x["status"] == "unchanged":
            continue
        s.append(f"[{t[x['status']]}] {x['target']}")
        s += [f"  {_change_line(c, lang, x.get('type'))}" for c in x["changes"]]
    for k in ("added", "removed"):
        if d[k]:
            s.append(f"{t[k]}{': ' if lang == 'en' else '：'}{', '.join(d[k])}")
    return "\n".join(s)


def markdown(d, lang="zh"):
    lang = "en" if lang == "en" else "zh"
    t = L[lang]
    s = [f"# {t['title']}", "", t["period"].format(old=d["old"], new=d["new"]), "",
         "| " + " | ".join(t[k] for k in ("improved", "regressed", "changed", "unchanged", "added", "removed")) + " |",
         "|---|---|---|---|---|---|", "| " + " | ".join(str(d["summary"][k]) for k in ("improved", "regressed", "changed", "unchanged", "added", "removed")) + " |", ""]
    for st in ("regressed", "improved", "changed"):
        rows = [x for x in d["targets"] if x["status"] == st]
        if not rows:
            continue
        s += [f"## {t[st]}", ""]
        for x in rows:
            s.append(f"- **{x['target']}**")
            for c in x["changes"]:
                line = _change_line(c, lang, x.get("type"))
                s.append(f"  - `{line[0]}`{line[1:]}")
        s.append("")
    for k in ("added", "removed"):
        if d[k]:
            s += [f"## {t[k]}", "", *[f"- {x}" for x in d[k]], ""]
    return "\n".join(s)
