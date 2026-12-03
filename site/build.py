"""產生 GitHub Pages 靜態網站：首頁、修補知識庫、本機報告檢視器。

用法：python3 site/build.py <輸出目錄>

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

from pqc_doctor import __version__, remedies, report  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
REPO = "https://github.com/cyberqtw/pqc-doctor"
ONLINE = "https://pqc.cyberq.tw/"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'none'; form-action 'none'; base-uri 'none'")
PROTOCOLS = [("tls", "TLS：支援 ML-KEM"), ("tls-cnsa2", "TLS：CNSA 2.0（ML-KEM-1024）"),
             ("ssh", "SSH：金鑰交換"), ("ssh-hostkey", "SSH：主機金鑰")]
EXTRA_CSS = """
nav{display:flex;flex-wrap:wrap;gap:16px;margin:0 0 20px;font-size:.95rem}
a{color:inherit}nav a{text-decoration:none;border-bottom:1px solid var(--line)}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:12px}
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


def page(title, body, depth=0, scripts=()):
    up = "../" * depth
    js = "".join(f"<script src='{up}{s}'></script>" for s in scripts)
    return (f"<!doctype html><html lang='zh-Hant'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{CSP}\">"
            f"<meta name='referrer' content='no-referrer'>"
            f"<title>{e(title)}｜pqc-doctor</title><link rel='stylesheet' href='{up}site.css'>{js}</head><body>"
            f"<nav><a href='{up}index.html'>pqc-doctor</a><a href='{up}remedies/index.html'>修補知識庫</a>"
            f"<a href='{up}viewer.html'>報告檢視器</a><a href='{up}tutorial.html'>實測與教學</a>"
            f"<a href='{ONLINE}'>線上檢測</a><a href='{REPO}'>GitHub</a></nav>"
            f"{body}<footer class='mut'>pqc-doctor {e(__version__)}｜Apache-2.0｜"
            f"本網站不做線上掃描，也不傳送任何資料。</footer></body></html>")


def index_page():
    body = f"""<h1>pqc-doctor</h1>
<p>檢查 TLS 與 SSH 服務是否支援後量子金鑰交換（ML-KEM），依偵測到的伺服器軟體給出經 lab 實測的修補步驟，
並產出 NSA 2026-12-02 公告〈Immediate Actions to Push Toward Post-Quantum〉要求的演算法盤點表，可選擇加做 CNSA 2.0 檢查。</p>
<div class="card"><h3>這個網站能做什麼</h3><ul class="list">
<li><a href="remedies/index.html">修補知識庫</a>：nginx、Apache、HAProxy、Caddy、Go／Traefik、Node.js、Java、OpenSSH 等，每一條都在 lab 實測過。</li>
<li><a href="viewer.html">報告檢視器</a>：開啟 CLI 產生的 JSON 報告或盤點 CSV，在瀏覽器內顯示。檔案不會上傳。</li>
<li><a href="tutorial.html">實測與教學</a>：9 個公開網站、內網服務與 lab 的實測結果，以及盤點表、nginx 修補、CNSA 2.0、OpenSSH ML-DSA 主機金鑰的操作步驟。</li>
</ul><p class="mut">掃描需要 OpenSSL 3.5 以上指定群組做多次握手，瀏覽器做不到，請在自己的環境用 CLI 或容器執行。
只想檢查一個公開網站，可以用不用安裝的<a href="{ONLINE}">線上檢測 pqc.cyberq.tw</a>（只檢測網域的 443 埠）。</p></div>
<h2>快速開始</h2>
<pre>git clone {REPO}.git && cd pqc-doctor
docker build -t pqc-doctor:dev .

docker run --rm pqc-doctor:dev scan example.com
docker run --rm pqc-doctor:dev ssh git.example.com
docker run --rm pqc-doctor:dev scan example.com --profile cnsa2
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --json /out/report.json --inventory /out/inventory.csv</pre>
<p>產生的 <code>report.json</code> 或 <code>inventory.csv</code> 可以直接拖進<a href="viewer.html">報告檢視器</a>。</p>
<p class="mut">{e(report.NSA_FOOTER)}</p>"""
    return page("TLS／SSH 後量子檢測", body)


def _rec_html(r):
    s = [f"<h1>{e(r['name'])}</h1><p>{e(r['summary'])}</p>"]
    if r.get("requires"):
        s.append(f"<p><strong>前提：</strong>{e(r['requires'])}</p>")
    if r.get("steps"):
        s.append("<h2>步驟</h2><ol>" + "".join(f"<li>{e(x)}</li>" for x in r["steps"]) + "</ol>")
    if (r.get("snippet") or "").strip():
        s.append(f"<h2>設定片段</h2><pre>{e(r['snippet'].strip())}</pre>")
    if r.get("pitfalls"):
        s.append("<h2>注意</h2><ul class='list'>" + "".join(f"<li>{e(x)}</li>" for x in r["pitfalls"]) + "</ul>")
    if r.get("verify"):
        s.append(f"<p><strong>驗證：</strong><code>{e(r['verify'])}</code></p>")
    if r.get("verified_on"):
        s.append(f"<p class='mut'>實測依據：{e(r['verified_on'])}</p>")
    links = [u for u in r.get("sources", []) if u.startswith("https://")]
    if links:
        s.append("<h2>參考</h2><ul class='list'>" + "".join(
            f"<li><a href='{e(u, quote=True)}' rel='noopener noreferrer'>{e(u)}</a></li>" for u in links) + "</ul>")
    return "".join(s)


def remedy_pages():
    kb = {k: v for k, v in remedies.load_all().items() if v.get("verified")}
    out = {f"remedies/{k}.html": page(v["name"], _rec_html(v), depth=1) for k, v in kb.items()}
    s = ["<h1>修補知識庫</h1><p>只列出在 lab 實測過的條目。CLI 會依偵測到的伺服器軟體自動挑選；這裡可以直接瀏覽。</p>"]
    for proto, title in PROTOCOLS:
        items = sorted((v["name"], k) for k, v in kb.items() if v.get("protocol") == proto)
        if items:
            s.append(f"<h2>{e(title)}</h2><ul class='list'>" + "".join(
                f"<li><a href='{e(k, quote=True)}.html'>{e(n)}</a></li>" for n, k in items) + "</ul>")
    out["remedies/index.html"] = page("修補知識庫", "".join(s), depth=1)
    return out


def viewer_page():
    body = """<h1>報告檢視器</h1>
<p>開啟 <code>--json</code> 產生的報告或 <code>--inventory</code> 產生的盤點 CSV。檔案只在瀏覽器內讀取，不會上傳；本頁禁止任何網路連線。</p>
<div class="drop" id="drop"><p>把檔案拖到這裡，或</p><input type="file" id="file" accept=".json,.csv,application/json,text/csv">
<p><button type="button" id="sample">載入範例報告</button></p></div>
<div id="msg" class="err" role="alert"></div><div id="out"></div>"""
    return page("報告檢視器", body, scripts=("sample.js", "viewer.js"))


def tutorial_page():
    return page("實測與教學", (HERE / "tutorial" / "body.html").read_text(encoding="utf-8"))


def build(dest):
    dest = pathlib.Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    (dest / "remedies").mkdir(parents=True)
    files = {"index.html": index_page(), "viewer.html": viewer_page(), "tutorial.html": tutorial_page(), **remedy_pages()}
    for name, content in files.items():
        (dest / name).write_text(content, encoding="utf-8")
    (dest / "site.css").write_text(report.CSS + EXTRA_CSS, encoding="utf-8")
    shutil.copy(HERE / "viewer.js", dest / "viewer.js")
    shutil.copytree(HERE / "tutorial" / "shots", dest / "shots")
    sample = json.loads((HERE / "sample.json").read_text(encoding="utf-8"))
    (dest / "sample.js").write_text("window.PQC_SAMPLE=" + json.dumps(sample, ensure_ascii=False) + ";\n", encoding="utf-8")
    (dest / ".nojekyll").write_text("")
    return sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法：python3 site/build.py <輸出目錄>")
    for f in build(sys.argv[1]):
        print(f)
