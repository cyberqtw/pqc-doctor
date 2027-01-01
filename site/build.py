"""產生 GitHub Pages 靜態網站：首頁、修補知識庫、本機報告檢視器、實測與教學、MCP 設定、指引對照。

用法：python3 site/build.py <輸出目錄>

中文版在根目錄（既有連結不變），英文版在 en/，兩邊頁面一一對應，導覽列可切換。
共用檔案（site.css、viewer.js、sample.js、strings-en.js、shots/）只放根目錄一份。
網站不做線上掃描。修補知識庫只收 verified=true 的條目，與 CLI 預設行為一致。
所有頁面不含行內 script／style，以 meta CSP 禁止任何網路連線（connect-src 'none'）。
"""

import html
import json
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pqc_doctor import __version__, i18n, nsa, remedies, report, web  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
REPO = "https://github.com/cyberqtw/pqc-doctor"
ONLINE = "https://pqc.cyberq.tw/"
SITE = web.PAGES_URL
IMAGE = "ghcr.io/cyberqtw/pqc-doctor"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'none'; form-action 'none'; base-uri 'none'")
PROTOCOLS = {"zh": [("tls", "TLS：支援 ML-KEM"), ("tls-cnsa2", "TLS：CNSA 2.0（ML-KEM-1024）"),
                    ("tls-cnsa-strict", "TLS：移除弱選項（國家安全系統）"),
                    ("ssh", "SSH：金鑰交換"), ("ssh-hostkey", "SSH：主機金鑰")],
             "en": [("tls", "TLS: ML-KEM support"), ("tls-cnsa2", "TLS: CNSA 2.0 (ML-KEM-1024)"),
                    ("tls-cnsa-strict", "TLS: remove weaker options (national security systems)"),
                    ("ssh", "SSH: key exchange"), ("ssh-hostkey", "SSH: host keys")]}
ROOT_DOCS = ROOT / "docs" / "readme"
EXTRA_CSS = web.HEADER_CSS + """
.top nav a[aria-current]{color:#fff;font-weight:600}
.drop{border:2px dashed var(--line);border-radius:8px;padding:24px;text-align:center;margin:16px 0}
.drop.over{border-color:var(--ok)}
.err{color:var(--hi)}
button,input[type=file]{font:inherit}
button{padding:6px 12px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);cursor:pointer}
ul.list{padding-left:20px}
figure{margin:20px 0}figure img{max-width:100%;height:auto;border:1px solid var(--line);border-radius:6px;display:block}
figcaption{color:var(--mut);font-size:.85rem;margin-top:6px}
.toc{display:block;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin:16px 0}
.toc ol{margin:6px 0 0;padding-left:20px}.toc a{border:0}
h2[id]{scroll-margin-top:12px}.embed{color:var(--mut)}
"""

e = html.escape

UI = {
    "zh": {"hl": "zh-Hant", "kb": "修補知識庫", "viewer": "報告檢視器", "tutorial": "實測與教學", "online": "線上檢測",
           "mcp": "MCP", "guidance": "指引對照",
           "sep": "｜", "foot": "本網站不做線上掃描，也不傳送任何資料。", "switch": "English", "switch_hl": "en"},
    "en": {"hl": "en", "kb": "Remediation", "viewer": "Report viewer", "tutorial": "Field test and guide", "online": "Online checker",
           "mcp": "MCP", "guidance": "Guidance mapping",
           "sep": " | ", "foot": "This site does not scan anything and sends no data.", "switch": "中文", "switch_hl": "zh-Hant"},
}


def page(title, body, path, lang="zh", scripts=()):
    """path：頁面相對於語言根目錄的路徑，例如 remedies/nginx.html。英文頁輸出到 en/<path>。"""
    t = UI[lang]
    depth = path.count("/")
    up = "../" * depth                                   # 到同語言根目錄
    asset = "../" * (depth + (1 if lang == "en" else 0))  # 到共用檔案（根目錄）
    other = (asset + path) if lang == "en" else (up + "en/" + path)
    js = "".join(f"<script src='{asset}{s}'></script>" for s in scripts)
    links = [("remedies/index.html", t["kb"]), ("viewer.html", t["viewer"]), ("tutorial.html", t["tutorial"]),
             ("guidance.html", t["guidance"]), ("mcp.html", t["mcp"])]
    cur = "remedies/index.html" if path.startswith("remedies/") else path
    cur_attr = " aria-current='page'"
    public = "" if path == "index.html" else path.removesuffix("index.html")
    zh_url, en_url = SITE + public, SITE + "en/" + public
    alternates = (f"<link rel='canonical' href='{en_url if lang == 'en' else zh_url}'><link rel='alternate' hreflang='zh-Hant' href='{zh_url}'>"
                  f"<link rel='alternate' hreflang='en' href='{en_url}'>")
    nav = "".join(f"<a href='{up}{href}'{cur_attr if href == cur else ''}>{label}</a>" for href, label in links)
    return (f"<!doctype html><html lang='{t['hl']}'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{CSP}\">"
            f"<meta name='referrer' content='no-referrer'>"
            f"<title>{e(title)}{t['sep']}pqc-doctor</title><link rel='icon' href='{asset}logo.svg' type='image/svg+xml'>{alternates}"
            f"<link rel='stylesheet' href='{asset}site.css'>{js}</head><body>"
            f"<header class='top'><div class='wrap'><a class='brand' href='{up}index.html'>"
            f"<img src='{asset}logo.svg' alt='' width='40' height='40'><span>pqc-doctor</span></a>"
            f"<nav>{nav}<a href='{ONLINE}'>{t['online']}</a><a href='{REPO}'>GitHub</a>"
            f"<a class='lang' href='{other}' lang='{t['switch_hl']}'>{t['switch']}</a></nav></div></header>"
            f"<main class='wrap'>{body}</main>"
            f"<footer class='site'><div class='wrap'>pqc-doctor {e(__version__)}{t['sep']}Apache-2.0{t['sep']}{t['foot']}</div></footer></body></html>")


QUICK = """<pre>docker pull {image}:latest

docker run --rm {image} scan example.com
docker run --rm {image} ssh git.example.com
docker run --rm {image} scan example.com --profile cnsa2
docker run --rm -v $PWD/out:/out {image} scan -f /out/targets.txt --json /out/report.json --inventory /out/inventory.csv</pre>"""


def index_page(lang="zh"):
    if lang == "en":
        body = f"""<h1>pqc-doctor</h1>
<p>Checks whether TLS and SSH services support post-quantum key exchange (ML-KEM), gives lab-tested remediation steps for the detected server software,
and produces the algorithm inventory asked for by the NSA advisory of 2026-12-02, "Immediate Actions to Push Toward Post-Quantum". CNSA 2.0 checks are optional.</p>
<div class="card"><h3>What this site offers</h3><ul class="list">
<li><a href="remedies/index.html">Remediation knowledge base</a>: nginx, Apache, HAProxy, Caddy, Go/Traefik, Node.js, Java, OpenSSH and more, every entry tested in the lab.</li>
<li><a href="viewer.html">Report viewer</a>: open a JSON report or inventory CSV produced by the CLI and view it in the browser. Files are never uploaded.</li>
<li><a href="tutorial.html">Field test and guide</a>: results from 9 public websites, internal services and the lab, plus step-by-step guides for the inventory, an nginx fix, CNSA 2.0 and OpenSSH ML-DSA host keys.</li>
<li><a href="guidance.html">Guidance mapping</a>: what the scans and inventory provide for the NSA six steps and the Taiwanese PQC migration guides of the Administration for Digital Industries and the Financial Supervisory Commission.</li>
<li><a href="mcp.html">MCP server</a>: let AI agents such as Claude scan and look up remediation steps in your own environment.</li>
</ul><p class="mut">Scanning needs OpenSSL 3.5 or later to make several handshakes with chosen groups, which a browser cannot do, so run the CLI or container in your own environment.
To check a single public website without installing anything, use the <a href="{ONLINE}">online checker at pqc.cyberq.tw</a> (port 443 of domain names only).</p></div>
<h2>Quick start</h2>
{QUICK.format(image=IMAGE)}
<p class="mut">To build the image yourself: <code>git clone {REPO}.git &amp;&amp; cd pqc-doctor &amp;&amp; docker build -t pqc-doctor:dev .</code></p>
<p>Output follows the system locale: Traditional Chinese when LANG or LC_ALL starts with zh, English otherwise. Add <code>--lang en</code> or <code>--lang zh</code> to choose explicitly.</p>
<p>Drop the resulting <code>report.json</code> or <code>inventory.csv</code> into the <a href="viewer.html">report viewer</a>.</p>
<p class="mut">{e(i18n.NSA_FOOTER)}</p>"""
        return page("Post-quantum checks for TLS and SSH", body, "index.html", lang)
    body = f"""<h1>pqc-doctor</h1>
<p>檢查 TLS 與 SSH 服務是否支援後量子金鑰交換（ML-KEM），依偵測到的伺服器軟體給出經 lab 實測的修補步驟，
並產出 NSA 2026-12-02 公告〈Immediate Actions to Push Toward Post-Quantum〉要求的演算法盤點表，可選擇加做 CNSA 2.0 檢查。</p>
<div class="card"><h3>這個網站能做什麼</h3><ul class="list">
<li><a href="remedies/index.html">修補知識庫</a>：nginx、Apache、HAProxy、Caddy、Go／Traefik、Node.js、Java、OpenSSH 等，每一條都在 lab 實測過。</li>
<li><a href="viewer.html">報告檢視器</a>：開啟 CLI 產生的 JSON 報告或盤點 CSV，在瀏覽器內顯示。檔案不會上傳。</li>
<li><a href="tutorial.html">實測與教學</a>：9 個公開網站、內網服務與 lab 的實測結果，以及盤點表、nginx 修補、CNSA 2.0、OpenSSH ML-DSA 主機金鑰的操作步驟。</li>
<li><a href="guidance.html">指引對照</a>：掃描與盤點表可以替 NSA 六步指引、數位產業署與金管會的後量子遷移指引提供哪些資料。</li>
<li><a href="mcp.html">MCP 伺服器</a>：讓 Claude 等 AI 代理人在你的環境掃描並查詢修補步驟。</li>
</ul><p class="mut">掃描需要 OpenSSL 3.5 以上指定群組做多次握手，瀏覽器做不到，請在自己的環境用 CLI 或容器執行。
只想檢查一個公開網站，可以用不用安裝的<a href="{ONLINE}">線上檢測 pqc.cyberq.tw</a>（只檢測網域的 443 埠）。</p></div>
<h2>快速開始</h2>
{QUICK.format(image=IMAGE)}
<p class="mut">要自行建置映像：<code>git clone {REPO}.git &amp;&amp; cd pqc-doctor &amp;&amp; docker build -t pqc-doctor:dev .</code></p>
<p>輸出語言依系統語系：LANG 或 LC_ALL 以 zh 開頭時顯示繁體中文，其他為英文。容器預設沒有設定語系，會輸出英文，要中文請加 <code>--lang zh</code>。</p>
<p>產生的 <code>report.json</code> 或 <code>inventory.csv</code> 可以直接拖進<a href="viewer.html">報告檢視器</a>。</p>
<p class="mut">{e(report.NSA_FOOTER)}</p>"""
    return page("TLS／SSH 後量子檢測", body, "index.html", lang)


REC_LABEL = {"zh": {"requires": "前提：", "steps": "步驟", "snippet": "設定片段", "pitfalls": "注意", "verify": "驗證：",
                    "verified_on": "實測依據：", "sources": "參考"},
             "en": {"requires": "Requires: ", "steps": "Steps", "snippet": "Configuration snippet", "pitfalls": "Pitfalls",
                    "verify": "Verify: ", "verified_on": "Lab evidence: ", "sources": "References"}}


def _rec_html(r, lang="zh"):
    t = REC_LABEL[lang]
    if lang == "en":
        r = i18n.remedy(r)
    s = [f"<h1>{e(r['name'])}</h1><p>{e(r['summary'])}</p>"]
    if r.get("requires"):
        s.append(f"<p><strong>{t['requires']}</strong>{e(r['requires'])}</p>")
    if r.get("steps"):
        s.append(f"<h2>{t['steps']}</h2><ol>" + "".join(f"<li>{e(x)}</li>" for x in r["steps"]) + "</ol>")
    if (r.get("snippet") or "").strip():
        s.append(f"<h2>{t['snippet']}</h2><pre>{e(r['snippet'].strip())}</pre>")
    if r.get("pitfalls"):
        s.append(f"<h2>{t['pitfalls']}</h2><ul class='list'>" + "".join(f"<li>{e(x)}</li>" for x in r["pitfalls"]) + "</ul>")
    if r.get("verify"):
        s.append(f"<p><strong>{t['verify']}</strong><code>{e(r['verify'])}</code></p>")
    if r.get("verified_on"):
        s.append(f"<p class='mut'>{t['verified_on']}{e(r['verified_on'])}</p>")
    links = [u for u in r.get("sources", []) if u.startswith("https://")]
    if links:
        s.append(f"<h2>{t['sources']}</h2><ul class='list'>" + "".join(
            f"<li><a href='{e(u, quote=True)}' rel='noopener noreferrer'>{e(u)}</a></li>" for u in links) + "</ul>")
    return "".join(s)


def remedy_pages(lang="zh"):
    kb = {k: v for k, v in remedies.load_all().items() if v.get("verified")}
    name = (lambda v: i18n.remedy(v)["name"]) if lang == "en" else (lambda v: v["name"])
    out = {f"remedies/{k}.html": page(name(v), _rec_html(v, lang), f"remedies/{k}.html", lang) for k, v in kb.items()}
    if lang == "en":
        s = ["<h1>Remediation knowledge base</h1><p>Only entries tested in the lab are listed. The CLI picks them automatically from the detected server software; you can also browse them here.</p>"]
    else:
        s = ["<h1>修補知識庫</h1><p>只列出在 lab 實測過的條目。CLI 會依偵測到的伺服器軟體自動挑選；這裡可以直接瀏覽。</p>"]
    for proto, title in PROTOCOLS[lang]:
        items = sorted((name(v), k) for k, v in kb.items() if v.get("protocol") == proto)
        if items:
            s.append(f"<h2>{e(title)}</h2><ul class='list'>" + "".join(
                f"<li><a href='{e(k, quote=True)}.html'>{e(n)}</a></li>" for n, k in items) + "</ul>")
    out["remedies/index.html"] = page("Remediation knowledge base" if lang == "en" else "修補知識庫", "".join(s), "remedies/index.html", lang)
    return out


def viewer_page(lang="zh"):
    if lang == "en":
        body = """<h1>Report viewer</h1>
<p>Open a report written with <code>--json</code> or an inventory CSV written with <code>--inventory</code>. Files are read only inside your browser and never uploaded; this page blocks all network connections.</p>
<div class="drop" id="drop"><p>Drop a file here, or</p><input type="file" id="file" accept=".json,.csv,application/json,text/csv">
<p><button type="button" id="sample">Load the sample report</button></p></div>
<div id="msg" class="err" role="alert"></div><div id="out"></div>"""
        return page("Report viewer", body, "viewer.html", lang, scripts=("sample.js", "strings-en.js", "viewer.js"))
    body = """<h1>報告檢視器</h1>
<p>開啟 <code>--json</code> 產生的報告或 <code>--inventory</code> 產生的盤點 CSV。檔案只在瀏覽器內讀取，不會上傳；本頁禁止任何網路連線。</p>
<div class="drop" id="drop"><p>把檔案拖到這裡，或</p><input type="file" id="file" accept=".json,.csv,application/json,text/csv">
<p><button type="button" id="sample">載入範例報告</button></p></div>
<div id="msg" class="err" role="alert"></div><div id="out"></div>"""
    return page("報告檢視器", body, "viewer.html", lang, scripts=("sample.js", "viewer.js"))


def tutorial_page(lang="zh"):
    if lang == "en":
        # 英文版的圖片在共用的 shots/（根目錄），從 en/ 要往上一層
        body = (HERE / "tutorial" / "body.en.html").read_text(encoding="utf-8").replace('src="shots/', 'src="../shots/')
        return page("Field test and guide", body, "tutorial.html", lang)
    return page("實測與教學", (HERE / "tutorial" / "body.html").read_text(encoding="utf-8"), "tutorial.html", lang)


# 指引對照頁的 NSA 六步表：pqc-doctor 能提供什麼、不在範圍的是什麼
NSA_CAP = {
    "zh": {1: ("TLS、SSH 主動掃描與被動側錄分析；<code>--inventory</code> 盤點表含 <code>owner</code>、<code>priority</code> 欄位供排序。", "IPsec、Wi-Fi、應用程式內部的加密。"),
           2: ("判定是否協商 ML-KEM、TLS 1.2 底線與 DHE；<code>--profile cnsa2</code> 加查 ML-KEM-1024、AES-256、弱曲線、ffdhe、非 CNSA 1.0 的 TLS 1.2 套件與 TLS 1.0／1.1；修補知識庫給 lab 實測過的設定。", "負載平衡器之後的原站要另外掃描。"),
           3: ("分類伺服器送出的中繼憑證金鑰，以 RSA 3072／P-384 為基準。", "根憑證本身（伺服器通常不送）與 CA 系統內部。"),
           4: ("葉憑證金鑰分類、簽發者、到期日與剩餘天數；SSH 主機金鑰分類。", "程式碼簽章、韌體與更新套件簽章、用戶端憑證。"),
           5: ("推測伺服器軟體；處置分類區分「調整設定」與「更新軟體」。", "軟體版本盤點與廠商回覆。"),
           6: ("<code>passive</code> 分析側錄（TLS、SSH KEXINIT、QUIC），依來源設備列出沒有宣告後量子群組的連線；處置「評估緩解計畫」標出舊系統。", "持續監控平台本身；可把 <code>passive</code> 排入定期側錄。")},
    "en": {1: ("Active TLS and SSH scans and passive capture analysis; the <code>--inventory</code> list has <code>owner</code> and <code>priority</code> columns for sorting.", "IPsec, Wi-Fi, cryptography inside applications."),
           2: ("Whether ML-KEM is negotiated, the TLS 1.2 floor and DHE; <code>--profile cnsa2</code> adds ML-KEM-1024, AES-256, weaker curves, ffdhe, TLS 1.2 suites outside CNSA 1.0 and TLS 1.0/1.1; lab-tested settings in the remediation knowledge base.", "Origins behind load balancers need separate scans."),
           3: ("Classifies the keys of intermediate certificates the server sends, against the RSA 3072/P-384 baseline.", "Root certificates themselves (servers rarely send them) and CA internals."),
           4: ("Leaf certificate key class, issuer, expiry and days left; SSH host key classes.", "Code signing, firmware and update package signatures, client certificates."),
           5: ("Guesses the server software; the action tells \"change settings\" from \"update software\".", "Software version inventory and vendor answers."),
           6: ("<code>passive</code> analyzes captures (TLS, SSH KEXINIT, QUIC) and lists, per source device, connections that offer no post-quantum group; the \"assess for mitigation plan\" action marks legacy systems.", "A continuous monitoring platform; schedule <code>passive</code> on regular captures.")},
}


def nsa_table(lang="zh"):
    head = ("步驟", "NSA 要求", "pqc-doctor 能提供", "不在範圍") if lang == "zh" else ("Step", "What the NSA asks", "What pqc-doctor provides", "Out of scope")
    rows = "".join(f"<tr><td>{n} {e(nsa.step_name(n, lang))}</td><td>{e(nsa.ASK[lang][n])}</td><td>{NSA_CAP[lang][n][0]}</td><td>{NSA_CAP[lang][n][1]}</td></tr>"
                   for n in nsa.STEPS)
    return "<div class='tw'><table><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr>" + rows + "</table></div>"


def _body(name, lang):
    f = HERE / "pages" / (f"{name}.en.html" if lang == "en" else f"{name}.html")
    return f.read_text(encoding="utf-8").format(image=IMAGE, repo=REPO, nsa_table=nsa_table(lang))


def mcp_page(lang="zh"):
    return page("MCP server" if lang == "en" else "MCP 伺服器", _body("mcp", lang), "mcp.html", lang)


def guidance_page(lang="zh"):
    return page("Guidance mapping" if lang == "en" else "指引對照", _body("guidance", lang), "guidance.html", lang)


def strings_en():
    """檢視器英文版用的判定標籤，直接取自 i18n.py 與 report.py，避免兩邊各寫一份。"""
    data = {"KEX": i18n.KEX, "SSH_KEX": i18n.SSH_KEX, "CNSA2": i18n.CNSA2, "CLASS": i18n.CLASS, "LEVEL": i18n.LEVEL,
            "HRR": {k: v for k, v in i18n.HRR.items() if k is not None}, "COLS": report.COLS_EN, "SCOPE": i18n.SCOPE_NOTE,
            "ACTION": nsa.ACTION["en"], "STEP": nsa.NAME["en"], "ASK": nsa.ASK["en"], "NSA": report.NSA_SECTION["en"]}
    return "window.PQC_EN=" + json.dumps(data, ensure_ascii=False) + ";\n"


def build(dest):
    dest = pathlib.Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    files = {}
    for lang, prefix in (("zh", ""), ("en", "en/")):
        pages = {"index.html": index_page(lang), "viewer.html": viewer_page(lang), "tutorial.html": tutorial_page(lang),
                 "mcp.html": mcp_page(lang), "guidance.html": guidance_page(lang), **remedy_pages(lang)}
        files.update({prefix + k: v for k, v in pages.items()})
    for name, content in files.items():
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        (dest / name).write_text(content, encoding="utf-8")
    (dest / "site.css").write_text(report.CSS + EXTRA_CSS, encoding="utf-8")
    shutil.copy(HERE / "viewer.js", dest / "viewer.js")
    shutil.copy(HERE / "logo.svg", dest / "logo.svg")
    shutil.copytree(HERE / "tutorial" / "shots", dest / "shots")
    for f in ROOT_DOCS.glob("*.webp"):  # README 的英文截圖，英文教學頁也用
        shutil.copy(f, dest / "shots" / f.name)
    sample = json.loads((HERE / "sample.json").read_text(encoding="utf-8"))
    (dest / "sample.js").write_text("window.PQC_SAMPLE=" + json.dumps(sample, ensure_ascii=False) + ";\n", encoding="utf-8")
    (dest / "strings-en.js").write_text(strings_en(), encoding="utf-8")
    (dest / ".nojekyll").write_text("")
    return sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 site/build.py <output directory>")
    for f in build(sys.argv[1]):
        print(f)
