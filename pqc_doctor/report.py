"""輸出格式：終端摘要、Markdown、HTML、CSV。"""

import csv
import html
import io

LEVEL = {"high": "高", "medium": "中", "info": "資訊"}
SSH_KEX = {"pqc_mlkem": "支援 ML-KEM（FIPS 203）", "pqc_sntrup_only": "只有 sntrup761（非 NIST 標準）",
           "no_pqc": "不支援後量子金鑰交換", "unreachable": "無法連線"}
HRR = {"upgrade_via_hrr": "會回 HRR 要求改送 ML-KEM", "mlkem_without_hrr": "直接協商 ML-KEM",
       "inconclusive": "無法判斷（只提供 X25519 與 ML-KEM 時握手失敗）", "n/a": "不適用（TLS 1.2）",
       "accepts_classical_share": "直接接受 X25519，不回 HRR", None: "-"}


def _row(r):
    v = r.get("verdict") or {}
    if r["type"] == "tls":
        d = r["modes"].get("default", {})
        cert = v.get("cert") or {}
        cdesc = f"{cert.get('key_alg') or ''} {cert.get('curve') or cert.get('key_bits') or ''}".strip()
        return {"type": "TLS", "target": r["label"], "status": v.get("kex_label"),
                "detail": f"{d.get('protocol') or '-'} / {d.get('group') or '-'}",
                "hrr": HRR.get(v.get("hrr"), v.get("hrr")), "cert": cdesc or "-",
                "software": (r.get("fingerprint") or {}).get("primary") or "?"}
    if r["type"] == "ssh":
        return {"type": "SSH", "target": r["label"], "status": SSH_KEX.get(v.get("kex"), v.get("kex")),
                "detail": r.get("negotiated_kex") or "-", "hrr": "-", "cert": r.get("host_key_alg") or "-",
                "software": r.get("banner") or "?"}
    return {"type": "ERR", "target": r.get("label"), "status": r.get("error"), "detail": "", "hrr": "", "cert": "", "software": ""}


COLS = [("type", "類型"), ("target", "目標"), ("status", "金鑰交換"), ("detail", "預設協商"),
        ("hrr", "HRR 行為"), ("cert", "憑證／主機金鑰"), ("software", "軟體（推測）")]


def text(env):
    out = []
    for r in env["results"]:
        row = _row(r)
        out.append(f"[{row['type']}] {row['target']}\n  金鑰交換：{row['status']}\n  預設協商：{row['detail']}"
                   f"\n  HRR：{row['hrr']}　憑證：{row['cert']}　軟體：{row['software']}")
        for f in (r.get("verdict") or {}).get("findings", []):
            out.append(f"  - [{LEVEL.get(f['level'], f['level'])}] {f['msg']}")
        for rec in r.get("recommendations", []):
            out.append(f"  > 建議（{rec['name']}）：{rec['summary']}")
        if r.get("withheld"):
            out.append(f"  > 另有未經 lab 驗證的建議：{', '.join(r['withheld'])}（加 --include-unverified 顯示）")
        out.append("")
    return "\n".join(out)


def to_csv(env):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=[k for k, _ in COLS])
    w.writeheader()
    for r in env["results"]:
        w.writerow(_row(r))
    return buf.getvalue()


def _md_rec(rec):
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


def markdown(env):
    s = ["# PQC 檢測報告", "", f"產生時間：{env['generated_at']}　工具：{env['tools']['openssl']}；{env['tools']['ssh']}", "",
         "| " + " | ".join(h for _, h in COLS) + " |", "|" + "---|" * len(COLS)]
    for r in env["results"]:
        row = _row(r)
        s.append("| " + " | ".join(str(row[k]).replace("|", "/") for k, _ in COLS) + " |")
    s.append("")
    for r in env["results"]:
        v = r.get("verdict") or {}
        if not v.get("findings") and not r.get("recommendations"):
            continue
        s += [f"## {r.get('label')}", ""]
        s += [f"- **{LEVEL.get(f['level'], f['level'])}**：{f['msg']}" for f in v.get("findings", [])]
        s.append("")
        s += [_md_rec(rec) for rec in r.get("recommendations", [])]
    s += ["", "---", "判定說明：主動握手只代表掃描當下、從掃描位置看到的結果。CDN、負載平衡器之後的原站需要另外掃描。QUIC（HTTP/3）不在範圍內。"]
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
    return "ok" if k in ("pqc_default", "pqc_mlkem") else ("medium" if k in ("pqc_not_preferred", "pqc_sntrup_only", "draft_kyber") else "high")


def html_report(env):
    e = html.escape
    s = ["<!doctype html><html lang='zh-Hant'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>PQC 檢測報告</title><style>{CSS}</style></head><body>",
         "<h1>PQC 檢測報告</h1>", f"<div class='mut'>{e(env['generated_at'])}｜{e(env['tools']['openssl'])}｜{e(env['tools']['ssh'])}</div>",
         "<div class='tw'><table><tr>" + "".join(f"<th>{h}</th>" for _, h in COLS) + "</tr>"]
    for r in env["results"]:
        row = _row(r)
        s.append("<tr>" + "".join(f"<td class='{_cls(r) if k == 'status' else ''}'>{e(str(row[k]))}</td>" for k, _ in COLS) + "</tr>")
    s.append("</table></div>")
    for r in env["results"]:
        v = r.get("verdict") or {}
        if not v.get("findings") and not r.get("recommendations"):
            continue
        s.append(f"<div class='card'><h3>{e(str(r.get('label')))}</h3><ul>")
        s += [f"<li class='{f['level']}'>[{LEVEL.get(f['level'])}] {e(f['msg'])}</li>" for f in v.get("findings", [])]
        s.append("</ul>")
        for rec in r.get("recommendations", []):
            s.append(f"<h4>{e(rec['name'])}{'' if rec.get('verified') else '（未經 lab 驗證）'}</h4><p>{e(rec['summary'])}</p><ol>")
            s += [f"<li>{e(x)}</li>" for x in rec.get("steps", [])]
            s.append("</ol>")
            if rec.get("snippet", "").strip():
                s.append(f"<pre>{e(rec['snippet'].strip())}</pre>")
            s += [f"<p class='mut'>注意：{e(p)}</p>" for p in rec.get("pitfalls", [])]
        if r.get("withheld"):
            s.append(f"<p class='mut'>另有未經 lab 驗證的建議：{e(', '.join(r['withheld']))}</p>")
        s.append("</div>")
    s.append("<p class='mut'>主動握手只代表掃描當下、從掃描位置看到的結果。CDN、負載平衡器之後的原站需要另外掃描。QUIC（HTTP/3）不在範圍內。</p></body></html>")
    return "\n".join(s)
