"""輸出格式：終端摘要、Markdown、HTML、CSV。每個格式都有 lang 參數（zh／en），英文字串在 i18n.py。"""

import csv
import datetime as dt
import html
import io

from . import cnsa, i18n, nsa, verdict

LEVEL = {"high": "高", "medium": "中", "info": "資訊"}
NSA_FOOTER = ("非 CNSA 指 CNSA 1.0 與 2.0 都未核准的演算法。NSA 2026-12-02 公告〈Immediate Actions to Push Toward Post-Quantum〉要求盤點這類項目，"
              "舉例 DSA、P-384 與 P-521 以外的橢圓曲線、EdDSA、已淘汰的 DH 群組、配對式密碼；RSA 低於 3072 位元不在舉例中，但同樣不符 CNSA 1.0。"
              "分類只表示需要盤點與規劃替換，不代表演算法已被攻破。")
SSH_KEX = {"pqc_mlkem": "支援 ML-KEM（FIPS 203）", "pqc_sntrup_only": "只有 sntrup761（非 NIST 標準）",
           "no_pqc": "不支援後量子金鑰交換", "unreachable": "無法連線"}
HRR = {"upgrade_via_hrr": "會回 HRR 要求改送 ML-KEM", "mlkem_without_hrr": "直接協商 ML-KEM",
       "inconclusive": "無法判斷（只提供 X25519 與 ML-KEM 時握手失敗）", "n/a": "不適用（TLS 1.2）",
       "accepts_classical_share": "直接接受 X25519，不回 HRR", None: "-"}


def _row(r, lang="zh"):
    if lang == "en":
        return _row_en(r)
    v = r.get("verdict") or {}
    if r["type"] == "tls":
        d = r["modes"].get("default", {})
        leaf = (v.get("inventory") or {}).get("leaf") or {}
        cdesc = f"{leaf['desc']}（{cnsa.LABEL[leaf['class']]}）" if leaf else "-"
        return {"type": "TLS", "target": r["label"], "status": v.get("kex_label"),
                "detail": f"{d.get('protocol') or '-'} / {d.get('group') or '-'}",
                "hrr": HRR.get(v.get("hrr"), v.get("hrr")), "cert": cdesc,
                "software": (r.get("fingerprint") or {}).get("primary") or "?",
                "non_cnsa": "；".join((v.get("inventory") or {}).get("non_cnsa") or []) or "-",
                "cnsa2": (v.get("cnsa2") or {}).get("label") or "-", "action": _action(v)}
    if r["type"] == "ssh":
        hk = r.get("server_hostkeys") or []
        return {"type": "SSH", "target": r["label"], "status": SSH_KEX.get(v.get("kex"), v.get("kex")),
                "detail": r.get("negotiated_kex") or "-", "hrr": "-", "cert": ", ".join(hk) or r.get("host_key_alg") or "-",
                "software": r.get("banner") or "?",
                "non_cnsa": "；".join((v.get("inventory") or {}).get("non_cnsa") or []) or "-",
                "cnsa2": (v.get("cnsa2") or {}).get("label") or "-", "action": _action(v)}
    if r["type"] == "ike":
        return _row_ike(r, "zh")
    return {"type": "ERR", "target": r.get("label"), "status": r.get("error"), "detail": "", "hrr": "", "cert": "",
            "software": "", "non_cnsa": "", "cnsa2": "", "action": ""}


def _ike_detail(r):
    ch = (r.get("verdict") or {}).get("chosen") or {}
    if not ch:
        return "-"
    ke = " + ".join([ch.get("ke") or "?", *(ch.get("addke") or [])])
    return " / ".join(x for x in (ch.get("encr"), ch.get("prf"), ke) if x)


def _row_ike(r, lang):
    v = r.get("verdict") or {}
    en = lang == "en"
    cn = v.get("cnsa2") or {}
    return {"type": "IKE", "target": r["label"],
            "status": (i18n.IKE_KEX if en else verdict.IKE_KEX_LABEL).get(v.get("kex"), v.get("kex")),
            "detail": _ike_detail(r), "hrr": "-", "cert": "-",
            "software": r.get("vendor") or ", ".join(r.get("vendor_strings") or []) or "?",
            "non_cnsa": ("; ".join(i18n.non_cnsa(r)) if en else "；".join((v.get("inventory") or {}).get("non_cnsa") or [])) or "-",
            "cnsa2": (i18n.CNSA2.get(cn.get("status"), "-") if en else cn.get("label")) or "-", "action": _action(v, lang)}


def _action(v, lang="zh"):
    """處置分類加上對應的 NSA 步驟，例如「調整設定（2、4）」。"""
    n = v.get("nsa") or {}
    if not n.get("action"):
        return "-"
    label = nsa.action_label(n["action"], lang)
    steps = n.get("steps") or []
    if not steps:
        return label
    return f"{label} ({', '.join(map(str, steps))})" if lang == "en" else f"{label}（{'、'.join(map(str, steps))}）"


def _row_en(r):
    v = r.get("verdict") or {}
    nc = "; ".join(i18n.non_cnsa(r)) or "-"
    cn = (v.get("cnsa2") or {}).get("status")
    if r["type"] == "tls":
        d = r["modes"].get("default", {})
        leaf = (v.get("inventory") or {}).get("leaf") or {}
        return {"type": "TLS", "target": r["label"], "status": i18n.KEX.get(v.get("kex"), v.get("kex_label")),
                "detail": f"{d.get('protocol') or '-'} / {d.get('group') or '-'}",
                "hrr": i18n.HRR.get(v.get("hrr"), v.get("hrr")),
                "cert": f"{leaf['desc']} ({i18n.CLASS[leaf['class']]})" if leaf else "-",
                "software": (r.get("fingerprint") or {}).get("primary") or "?", "non_cnsa": nc,
                "cnsa2": i18n.CNSA2.get(cn, "-"), "action": _action(v, "en")}
    if r["type"] == "ike":
        return _row_ike(r, "en")
    row = _row(r)
    row.update(non_cnsa=nc, cnsa2=i18n.CNSA2.get(cn, "-"), action=_action(v, "en") if r.get("type") in ("tls", "ssh") else "")
    if r["type"] == "ssh":
        row["status"] = i18n.SSH_KEX.get(v.get("kex"), v.get("kex"))
    return row


COLS = [("type", "類型"), ("target", "目標"), ("status", "金鑰交換"), ("detail", "預設協商"),
        ("hrr", "HRR 行為"), ("cert", "憑證／主機金鑰"), ("non_cnsa", "非 CNSA 項目"), ("software", "軟體（推測）"),
        ("action", "處置（NSA 步驟）")]


COLS_EN = [("type", "Type"), ("target", "Target"), ("status", "Key exchange"), ("detail", "Default negotiation"),
           ("hrr", "HRR behavior"), ("cert", "Certificate / host key"), ("non_cnsa", "Non-CNSA items"), ("software", "Software (guessed)"),
           ("action", "Action (NSA steps)")]


def _cols(env, lang="zh"):
    cols = COLS_EN if lang == "en" else COLS
    if any(r.get("profile") == "cnsa2" or (r.get("verdict") or {}).get("cnsa2") for r in env["results"]):
        return cols + [("cnsa2", "CNSA 2.0")]
    return cols


TEXT_EN = {"action": "Action (NSA steps)", "kex": "Key exchange", "detail": "Default negotiation", "cert": "Certificate", "hostkey": "Host key",
           "software": "Software", "non_cnsa": "Non-CNSA items", "rec": "Recommendation", "withheld": "Further recommendations not yet verified in the lab",
           "show": "use --include-unverified to show them"}


def _finding_msg(f, lang):
    return i18n.finding(f) if lang == "en" else f["msg"]


def _level(f, lang):
    return (i18n.LEVEL if lang == "en" else LEVEL).get(f["level"], f["level"])


CERT_LABEL = {"TLS": "憑證", "SSH": "主機金鑰", "IKE": "認證（未檢測）"}
CERT_LABEL_EN = {"TLS": "Certificate", "SSH": "Host key", "IKE": "Authentication (not checked)"}


def text(env, lang="zh"):
    if lang == "en":
        return _text_en(env)
    out = []
    for r in env["results"]:
        row = _row(r)
        out.append(f"[{row['type']}] {row['target']}\n  金鑰交換：{row['status']}\n  預設協商：{row['detail']}"
                   f"\n  HRR：{row['hrr']}　{CERT_LABEL.get(row['type'], '憑證')}：{row['cert']}　軟體：{row['software']}"
                   f"\n  非 CNSA 項目：{row['non_cnsa']}")
        if row.get("cnsa2") not in (None, "-", ""):
            out.append(f"  CNSA 2.0：{row['cnsa2']}")
        if row.get("action") not in (None, "-", ""):
            out.append(f"  處置（NSA 步驟）：{row['action']}")
        for f in (r.get("verdict") or {}).get("findings", []):
            out.append(f"  - [{LEVEL.get(f['level'], f['level'])}] {f['msg']}")
        for rec in r.get("recommendations", []):
            out.append(f"  > 建議（{rec['name']}）：{rec['summary']}")
        if r.get("withheld"):
            out.append(f"  > 另有未經 lab 驗證的建議：{', '.join(r['withheld'])}（加 --include-unverified 顯示）")
        out.append("")
    return "\n".join(out)


def _text_en(env):
    t, out = TEXT_EN, []
    for r in env["results"]:
        row = _row(r, "en")
        out.append(f"[{row['type']}] {row['target']}\n  {t['kex']}: {row['status']}\n  {t['detail']}: {row['detail']}"
                   f"\n  HRR: {row['hrr']}  {CERT_LABEL_EN.get(row['type'], t['cert'])}: {row['cert']}  {t['software']}: {row['software']}"
                   f"\n  {t['non_cnsa']}: {row['non_cnsa']}")
        if row.get("cnsa2") not in (None, "-", ""):
            out.append(f"  CNSA 2.0: {row['cnsa2']}")
        if row.get("action") not in (None, "-", ""):
            out.append(f"  {t['action']}: {row['action']}")
        for f in (r.get("verdict") or {}).get("findings", []):
            out.append(f"  - [{_level(f, 'en')}] {_finding_msg(f, 'en')}")
        for rec in r.get("recommendations", []):
            rec = i18n.remedy(rec)
            out.append(f"  > {t['rec']} ({rec['name']}): {rec['summary']}")
        if r.get("withheld"):
            out.append(f"  > {t['withheld']}: {', '.join(r['withheld'])} ({t['show']})")
        out.append("")
    return "\n".join(out)


def to_csv(env, lang="zh"):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=[k for k, _ in _cols(env, lang)], extrasaction="ignore")
    w.writeheader()
    for r in env["results"]:
        w.writerow(_row(r, lang))
    return buf.getvalue()


# 0.5.0 起在尾端加上追蹤欄位（NSA 六步指引第 1、4 步：排序、憑證到期與負責人、處置分類），舊欄位順序不變
INV_COLS = ["target", "host", "port", "type", "scanned_at", "software", "protocol", "kex_negotiated", "pqc_kex",
            "handshake_sig", "leaf_key", "leaf_class", "chain", "tls12_dhe", "ssh_hostkeys", "non_cnsa", "cnsa2",
            "leaf_issuer", "leaf_not_after", "days_left", "owner", "priority", "action", "nsa_steps",
            # 0.5.1：STARTTLS 協定（smtp、imap 等，直接 TLS 為空白）
            "starttls"]


def _not_after(s):
    """OpenSSL 的 notAfter（例如 "Mar  5 12:00:00 2027 GMT"）轉成 UTC datetime；無法解析回 None。"""
    try:
        return dt.datetime.strptime(" ".join((s or "").split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def days_left(not_after, now):
    end = _not_after(not_after)
    try:
        ref = dt.datetime.fromisoformat(now) if isinstance(now, str) else now
    except ValueError:
        ref = None
    if not end or not ref:
        return None
    return (end - ref).days


def inventory_rows(env, lang="zh"):
    """NSA 2026-12 公告要求的盤點欄位：金鑰建立、簽章、憑證各用什麼演算法，哪些不在 CNSA 範圍。
    欄名一律英文（給程式讀）；lang 只影響 non_cnsa 的文字與清單分隔符號。"""
    sep = "; " if lang == "en" else "；"
    rows = []
    for r in env["results"]:
        v = r.get("verdict") or {}
        inv = v.get("inventory") or {}
        n = v.get("nsa") or {}
        row = {"target": r.get("label"), "host": r.get("host"), "port": r.get("port"), "type": r.get("type"),
               "scanned_at": env["generated_at"], "cnsa2": inv.get("cnsa2") or "",
               "non_cnsa": sep.join(i18n.non_cnsa(r) if lang == "en" else inv.get("non_cnsa") or []),
               "owner": r.get("owner") or "", "priority": r.get("priority") or "",
               "action": n.get("action") or "", "nsa_steps": " ".join(map(str, n.get("steps") or [])),
               "starttls": r.get("starttls") or ""}
        if r.get("type") == "tls":
            leaf = inv.get("leaf") or {}
            row.update(software=(r.get("fingerprint") or {}).get("primary") or "", protocol=inv.get("protocol") or "",
                       kex_negotiated=inv.get("kex_negotiated") or "", pqc_kex=" ".join(inv.get("pqc_groups_accepted") or []),
                       handshake_sig=inv.get("handshake_sig") or "", leaf_key=leaf.get("desc", ""), leaf_class=leaf.get("class", ""),
                       chain=sep.join(f"{c['cn']}={c['desc']}" for c in inv.get("chain") or []), tls12_dhe=inv.get("tls12_dhe") or "",
                       leaf_issuer=leaf.get("issuer") or "", leaf_not_after=leaf.get("not_after") or "")
            left = days_left(leaf.get("not_after"), env["generated_at"])
            row["days_left"] = "" if left is None else left
        elif r.get("type") == "ike":
            inv_pq = " ".join(inv.get("pqc_kex") or [])
            row.update(software=r.get("vendor") or "", protocol="IKEv2", kex_negotiated=inv.get("kex_negotiated") or "", pqc_kex=inv_pq)
        elif r.get("type") == "ssh":
            row.update(software=r.get("banner") or "", protocol="SSH", kex_negotiated=inv.get("kex_negotiated") or "",
                       pqc_kex=" ".join(inv.get("pqc_kex_offered") or []), handshake_sig=r.get("host_key_alg") or "",
                       ssh_hostkeys=" ".join(inv.get("hostkeys") or []))
        else:
            row.update(non_cnsa=r.get("error") or "")
        rows.append(row)
    return rows


def to_inventory_csv(env, lang="zh", only_action=None):
    """only_action 指定時只輸出該處置分類的列（--mitigation 用 mitigate）。"""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=INV_COLS, extrasaction="ignore")
    w.writeheader()
    for row in inventory_rows(env, lang):
        if only_action and row.get("action") != only_action:
            continue
        w.writerow(row)
    return buf.getvalue()


def nsa_summary(env):
    """依 NSA 六步整理：[(步驟, [目標, ...]), ...]，只列有目標的步驟。"""
    out = []
    for step in nsa.STEPS:
        targets = [str(r.get("label")) for r in env["results"] if step in ((r.get("verdict") or {}).get("nsa") or {}).get("steps", [])]
        if targets:
            out.append((step, targets))
    return out


NSA_SECTION = {
    "zh": {"title": "依 NSA 六步整理", "cols": ("步驟", "NSA 要求", "涉及目標"),
           "note": "依 NSA〈Immediate Actions to Push Toward Post-Quantum〉的六個步驟整理高、中等級的項目。IPsec 只檢查 IKEv2 的金鑰交換提案（不含認證與 IKEv1），Wi-Fi 與程式碼簽章不在掃描範圍；"
                   "第 6 步的網路監控請用 passive 分析側錄。處置分類只依掃描看到的現象推斷，是否無法更新要由管理者確認。"},
    "en": {"title": "By the NSA six steps", "cols": ("Step", "What the NSA asks", "Targets"),
           "note": "High and medium items grouped by the six steps of the NSA guidance \"Immediate Actions to Push Toward Post-Quantum\". For IPsec only the IKEv2 key exchange proposals are checked (not authentication or IKEv1); Wi-Fi and code signing are outside the scan; "
                   "for the network monitoring in step 6, analyze a capture with passive. The action is inferred only from what the scan sees; administrators decide whether a system really cannot be updated."},
}


def _nsa_md(env, lang):
    rows = nsa_summary(env)
    if not rows:
        return []
    t = NSA_SECTION[lang]
    sep = ", " if lang == "en" else "、"
    s = [f"## {t['title']}", "", "| " + " | ".join(t["cols"]) + " |", "|---|---|---|"]
    for step, targets in rows:
        s.append(f"| {step} {nsa.step_name(step, lang)} | {nsa.ASK[lang][step]} | {sep.join(targets).replace('|', '/')} |")
    return s + ["", t["note"], ""]


def _nsa_html(env, lang):
    rows = nsa_summary(env)
    if not rows:
        return []
    e = html.escape
    t = NSA_SECTION[lang]
    sep = ", " if lang == "en" else "、"
    s = [f"<h2>{t['title']}</h2><div class='tw'><table><tr>" + "".join(f"<th>{c}</th>" for c in t["cols"]) + "</tr>"]
    for step, targets in rows:
        s.append(f"<tr><td>{step} {e(nsa.step_name(step, lang))}</td><td>{e(nsa.ASK[lang][step])}</td><td>{e(sep.join(targets))}</td></tr>")
    s.append(f"</table></div><p class='mut'>{e(t['note'])}</p>")
    return s


MD_EN = {"unverified": " (not verified in the lab)", "requires": "Requires", "note": "Note", "verify": "Verify",
         "verified_on": "Lab evidence", "source": "Reference", "title": "PQC scan report", "generated": "Generated",
         "tools": "Tools", "explain": "How to read the results"}


def _md_rec(rec, lang="zh"):
    if lang == "en":
        return _md_rec_en(i18n.remedy(rec))
    s = [f"#### {rec['name']}" + ("" if rec.get("verified") else "（未經 lab 驗證）"), "", rec["summary"], ""]
    if rec.get("requires"):
        s += [f"- 前提：{rec['requires']}"]
    s += [f"{i}. {x}" for i, x in enumerate(rec.get("steps", []), 1)]
    if rec.get("snippet", "").strip():
        s += ["", "```", rec["snippet"].strip(), "```"]
    s += [f"- 注意：{p}" for p in rec.get("pitfalls", [])]
    if rec.get("verify"):
        s += [f"- 驗證：`{rec['verify']}`"]
    if rec.get("verified_on"):
        s += [f"- 實測依據：{rec['verified_on']}"]
    s += [f"- 參考：{u}" for u in rec.get("sources", [])]
    return "\n".join(s) + "\n"


def _md_rec_en(rec):
    t = MD_EN
    s = [f"#### {rec['name']}" + ("" if rec.get("verified") else t["unverified"]), "", rec["summary"], ""]
    if rec.get("requires"):
        s += [f"- {t['requires']}: {rec['requires']}"]
    s += [f"{i}. {x}" for i, x in enumerate(rec.get("steps", []), 1)]
    if rec.get("snippet", "").strip():
        s += ["", "```", rec["snippet"].strip(), "```"]
    s += [f"- {t['note']}: {p}" for p in rec.get("pitfalls", [])]
    if rec.get("verify"):
        s += [f"- {t['verify']}: `{rec['verify']}`"]
    if rec.get("verified_on"):
        s += [f"- {t['verified_on']}: {rec['verified_on']}"]
    s += [f"- {t['source']}: {u}" for u in rec.get("sources", [])]
    return "\n".join(s) + "\n"


def markdown(env, lang="zh"):
    if lang == "en":
        return _markdown_en(env)
    s = ["# PQC 檢測報告", "", f"產生時間：{env['generated_at']}　工具：{env['tools']['openssl']}；{env['tools']['ssh']}", "",
         "| " + " | ".join(h for _, h in _cols(env)) + " |", "|" + "---|" * len(_cols(env))]
    for r in env["results"]:
        row = _row(r)
        s.append("| " + " | ".join(str(row[k]).replace("|", "/") for k, _ in _cols(env)) + " |")
    s.append("")
    s += _nsa_md(env, "zh")
    for r in env["results"]:
        v = r.get("verdict") or {}
        if not v.get("findings") and not r.get("recommendations"):
            continue
        s += [f"## {r.get('label')}", ""]
        s += [f"- **{LEVEL.get(f['level'], f['level'])}**：{f['msg']}" for f in v.get("findings", [])]
        s.append("")
        s += [_md_rec(rec) for rec in r.get("recommendations", [])]
    s += ["", "---", "判定說明：主動握手只代表掃描當下、從掃描位置看到的結果。CDN、負載平衡器之後的原站需要另外掃描。QUIC（HTTP/3）不在範圍內。",
          "", NSA_FOOTER]
    return "\n".join(s)


def _markdown_en(env):
    t, cols = MD_EN, _cols(env, "en")
    s = [f"# {t['title']}", "", f"{t['generated']}: {env['generated_at']}  {t['tools']}: {env['tools']['openssl']}; {env['tools']['ssh']}", "",
         "| " + " | ".join(h for _, h in cols) + " |", "|" + "---|" * len(cols)]
    for r in env["results"]:
        row = _row(r, "en")
        s.append("| " + " | ".join(str(row[k]).replace("|", "/") for k, _ in cols) + " |")
    s.append("")
    s += _nsa_md(env, "en")
    for r in env["results"]:
        v = r.get("verdict") or {}
        if not v.get("findings") and not r.get("recommendations"):
            continue
        s += [f"## {r.get('label')}", ""]
        s += [f"- **{_level(f, 'en')}**: {_finding_msg(f, 'en')}" for f in v.get("findings", [])]
        s.append("")
        s += [_md_rec(rec, "en") for rec in r.get("recommendations", [])]
    s += ["", "---", f"{t['explain']}: {i18n.SCOPE_NOTE}", "", i18n.NSA_FOOTER]
    return "\n".join(s)


CSS = """
:root{--bg:#fff;--fg:#1d2430;--mut:#5b6575;--line:#dfe3ea;--card:#f6f8fb;--hi:#b42318;--md:#b54708;--ok:#067647;--code:#eef1f6}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#11151c;--fg:#e6e9ef;--mut:#9aa4b2;--line:#2a313c;--card:#181e27;--hi:#f97066;--md:#fdb022;--ok:#47cd89;--code:#1f2632}}
:root[data-theme=dark]{--bg:#11151c;--fg:#e6e9ef;--mut:#9aa4b2;--line:#2a313c;--card:#181e27;--hi:#f97066;--md:#fdb022;--ok:#47cd89;--code:#1f2632}
body{background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,"Noto Sans TC",sans-serif;margin:0;padding:24px 16px;max-width:1100px;margin:auto}
h1{font-size:1.5rem;margin:0 0 4px}.mut{color:var(--mut);font-size:.85rem}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:16px 0;font-size:.9rem}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{color:var(--mut);font-weight:600}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin:12px 0}
.high{color:var(--hi)}.medium{color:var(--md)}.ok{color:var(--ok)}
pre{background:var(--code);padding:10px;border-radius:6px;overflow-x:auto;font-size:.85rem}
"""


def _cls(r):
    k = (r.get("verdict") or {}).get("kex")
    return "ok" if k in ("pqc_default", "pqc_mlkem") else ("medium" if k in ("pqc_not_preferred", "pqc_supported", "pqc_sntrup_only", "draft_kyber", "no_common") else "high")


T = {
    "zh": {"lang": "zh-Hant", "title": "PQC 檢測報告", "unverified": "（未經 lab 驗證）", "note": "注意：",
           "withheld": "另有未經 lab 驗證的建議：", "scope": "主動握手只代表掃描當下、從掃描位置看到的結果。CDN、負載平衡器之後的原站需要另外掃描。QUIC（HTTP/3）不在範圍內。",
           "nsa": NSA_FOOTER},
    "en": {"lang": "en", "title": "PQC scan report", "unverified": " (not verified in the lab)", "note": "Note: ",
           "withheld": "Further recommendations not yet verified in the lab: ", "scope": i18n.SCOPE_NOTE, "nsa": i18n.NSA_FOOTER},
}


def html_report(env, lang="zh"):
    e = html.escape
    t = T.get(lang, T["zh"])
    en = lang == "en"
    cols = _cols(env, lang)
    s = [f"<!doctype html><html lang='{t['lang']}'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>{t['title']}</title><style>{CSS}</style></head><body>",
         f"<h1>{t['title']}</h1>", f"<div class='mut'>{(' | ' if en else '｜').join(e(x) for x in (env['generated_at'], env['tools']['openssl'], env['tools']['ssh']))}</div>",
         "<div class='tw'><table><tr>" + "".join(f"<th>{h}</th>" for _, h in cols) + "</tr>"]
    for r in env["results"]:
        row = _row(r, lang)
        s.append("<tr>" + "".join(f"<td class='{_cls(r) if k == 'status' else ''}'>{e(str(row[k]))}</td>" for k, _ in cols) + "</tr>")
    s.append("</table></div>")
    s += _nsa_html(env, lang)
    for r in env["results"]:
        v = r.get("verdict") or {}
        if not v.get("findings") and not r.get("recommendations"):
            continue
        s.append(f"<div class='card'><h3>{e(str(r.get('label')))}</h3><ul>")
        for f in v.get("findings", []):
            lvl = (i18n.LEVEL if en else LEVEL).get(f["level"], f["level"])
            s.append(f"<li class='{f['level']}'>[{lvl}] {e(i18n.finding(f) if en else f['msg'])}</li>")
        s.append("</ul>")
        for rec in r.get("recommendations", []):
            rec = i18n.remedy(rec) if en else rec
            s.append(f"<h4>{e(rec['name'])}{'' if rec.get('verified') else t['unverified']}</h4><p>{e(rec['summary'])}</p><ol>")
            s += [f"<li>{e(x)}</li>" for x in rec.get("steps", [])]
            s.append("</ol>")
            if rec.get("snippet", "").strip():
                s.append(f"<pre>{e(rec['snippet'].strip())}</pre>")
            s += [f"<p class='mut'>{t['note']}{e(p)}</p>" for p in rec.get("pitfalls", [])]
        if r.get("withheld"):
            s.append(f"<p class='mut'>{t['withheld']}{e(', '.join(r['withheld']))}</p>")
        s.append("</div>")
    s.append(f"<p class='mut'>{e(t['scope'])}</p>")
    s.append(f"<p class='mut'>{e(t['nsa'])}</p></body></html>")
    return "\n".join(s)
