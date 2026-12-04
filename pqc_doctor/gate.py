"""--fail-on：依掃描結果決定結束碼，讓 CI 與排程把 pqc-doctor 當成閘門。

條件（逗號分隔，可組合）：
    no-mlkem      沒有 ML-KEM 金鑰交換（TLS 不接受 ML-KEM 混合群組、SSH 沒有 mlkem 演算法、IKEv2 沒有選 ML-KEM）
    high          有高等級的項目
    medium        有中或高等級的項目
    non-cnsa      有 CNSA 1.0 與 2.0 都未核准的演算法（盤點表的 non_cnsa 欄）
    cnsa2         不符合 CNSA 2.0（需要 --profile cnsa2）
    mitigate      處置分類是「評估緩解計畫」
    unreachable   無法連線或握手
    cert-days=N   葉憑證剩餘天數少於 N（只有 TLS）
    regressed     diff 用：與舊結果相比變差
任一目標符合任一條件就以結束碼 3 結束（1 為執行錯誤、2 為參數錯誤）。
"""

from . import report

EXIT_FAIL = 3
SCAN_CONDITIONS = ("no-mlkem", "high", "medium", "non-cnsa", "cnsa2", "mitigate", "unreachable", "cert-days")
DIFF_CONDITIONS = ("regressed",)

# 各類型「有 ML-KEM」的 kex 判定值
_HAS_MLKEM = {"tls": {"pqc_default", "pqc_not_preferred", "pqc_supported"}, "ssh": {"pqc_mlkem"}, "ike": {"pqc_mlkem"}}


def parse(spec, allowed=SCAN_CONDITIONS):
    """'no-mlkem,cert-days=30' → [('no-mlkem', None), ('cert-days', 30)]；格式錯誤丟 ValueError。"""
    out = []
    for item in (spec or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        name, sep, arg = item.partition("=")
        if name not in allowed:
            raise ValueError(name)
        if name == "cert-days":
            if not (sep and arg.isdigit()):
                raise ValueError(item)
            out.append((name, int(arg)))
        elif sep:
            raise ValueError(item)
        else:
            out.append((name, None))
    if not out:
        raise ValueError(spec)
    return out


def _hits(r, conds, now):
    v = r.get("verdict") or {}
    typ = r.get("type")
    unreachable = typ == "error" or v.get("kex") in ("unreachable", None)
    out = []
    for name, arg in conds:
        if name == "unreachable":
            hit = unreachable
        elif unreachable:
            hit = False
        elif name == "no-mlkem":
            hit = v.get("kex") not in _HAS_MLKEM.get(typ, set())
        elif name == "high":
            hit = any(f.get("level") == "high" for f in v.get("findings") or [])
        elif name == "medium":
            hit = any(f.get("level") in ("high", "medium") for f in v.get("findings") or [])
        elif name == "non-cnsa":
            hit = bool((v.get("inventory") or {}).get("non_cnsa"))
        elif name == "cnsa2":
            hit = (v.get("cnsa2") or {}).get("status") != "compliant"
        elif name == "mitigate":
            hit = (v.get("nsa") or {}).get("action") == "mitigate"
        elif name == "cert-days":
            leaf = (v.get("inventory") or {}).get("leaf") or {}
            left = report.days_left(leaf.get("not_after"), now) if typ == "tls" else None
            hit = left is not None and left < arg
        else:
            hit = False
        if hit:
            out.append(name if arg is None else f"{name}={arg}")
    return out


def check(env, conds):
    """回傳 {"conditions": [...], "failed": [{"target", "conditions"}]}，同時寫進 env["gate"]。"""
    failed = []
    for r in env.get("results") or []:
        hits = _hits(r, conds, env.get("generated_at"))
        if hits:
            failed.append({"target": str(r.get("label")), "conditions": hits})
    g = {"conditions": [n if a is None else f"{n}={a}" for n, a in conds], "failed": failed}
    env["gate"] = g
    return g


MSG = {
    "zh": {"fail": "閘門未通過（{conds}）：{n} 個目標", "row": "  {target}：{hits}", "pass": "閘門通過（{conds}）",
           "need_profile": "--fail-on cnsa2 需要同時加 --profile cnsa2", "bad": "--fail-on 條件不正確：{item}（可用：{allowed}）"},
    "en": {"fail": "Gate failed ({conds}): {n} target(s)", "row": "  {target}: {hits}", "pass": "Gate passed ({conds})",
           "need_profile": "--fail-on cnsa2 needs --profile cnsa2 as well", "bad": "invalid --fail-on condition: {item} (allowed: {allowed})"},
}


def summary(g, lang="zh"):
    m = MSG["en" if lang == "en" else "zh"]
    conds = ", ".join(g["conditions"])
    if not g["failed"]:
        return m["pass"].format(conds=conds)
    lines = [m["fail"].format(conds=conds, n=len(g["failed"]))]
    lines += [m["row"].format(target=f["target"], hits=", ".join(f["conditions"])) for f in g["failed"]]
    return "\n".join(lines)
