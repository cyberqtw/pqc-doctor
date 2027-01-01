"""網頁服務（標準庫 http.server）。

兩種模式：
- 內部模式（預設）：給區網使用，可掃 IP、SSH、多個埠，私有網段要用 --allow 明確開放。
- 公開模式（--public）：給網際網路使用，只能查一個網域的 443，防濫用元件在 public.py。

共同防護：
- 目標解析後逐一檢查 IP：拒絕 loopback、link-local（含雲端 metadata）、multicast、保留位址；
  私有網段只允許 --allow 指定的 CIDR（公開模式一律拒絕）。
- 連線使用解析後的 IP，SNI 帶原主機名，避免 DNS rebinding 讓第二次解析指向內部位址。
- 只允許白名單埠；限制每個來源的次數與全域同時掃描數。
"""

import datetime as dt
import html
import http.cookies
import ipaddress
import json
import pathlib
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import i18n, __version__, probe_tls, public, remedies, report, scan

DEFAULT_PORTS = {443, 8443, 9443, 10443, 22, 2222}
RATE_PER_MIN = 10
MAX_CONCURRENT = 4
PUBLIC_CONCURRENT = 2
MAX_BODY = 8192
TURNSTILE_ORIGIN = "https://challenges.cloudflare.com"
CSP_INTERNAL = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
CSP_PUBLIC = (f"default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; script-src 'self' {TURNSTILE_ORIGIN}; frame-src {TURNSTILE_ORIGIN}; "
              "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

# 公開首頁的表單指令碼（CSP 不允許內嵌，由 /static/pqc-form.js 提供）：
# 人機驗證完成前按鈕停用；送出後顯示「檢測中」避免重複送出；從上一頁返回時重設驗證（權杖只能用一次）。
FORM_JS_NAME = "pqc-form.js"
PASS_COOKIE = "pqc_pass"
FORM_JS = b"""(function () {
  "use strict";
  function each(fn) { Array.prototype.forEach.call(document.querySelectorAll("form[data-pqc] button"), fn); }
  function wait(b) { b.disabled = true; b.textContent = b.getAttribute("data-label"); }
  window.pqcTsOk = function () { each(function (b) { b.disabled = false; b.textContent = b.getAttribute("data-label"); }); };
  window.pqcTsReset = function () { each(wait); };
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!f.hasAttribute || !f.hasAttribute("data-pqc")) { return; }
    var b = f.querySelector("button");
    if (!b) { return; }
    if (b.disabled) { ev.preventDefault(); return; }
    b.disabled = true;
    b.textContent = b.getAttribute("data-busy");
  });
  window.addEventListener("pageshow", function (ev) {
    if (!ev.persisted) { return; }
    if (window.turnstile && document.querySelector(".cf-turnstile")) { each(wait); window.turnstile.reset(); }
    else { each(function (b) { b.disabled = false; b.textContent = b.getAttribute("data-label"); }); }
  });
})();
"""


class ResolveError(ValueError):
    """kind：fail（無法解析）或 blocked（解析到不允許的位址）。"""

    def __init__(self, msg, kind):
        super().__init__(msg)
        self.kind = kind


class Policy:
    def __init__(self, allow_cidrs, ports=None):
        self.allow = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]
        self.ports = ports or DEFAULT_PORTS

    def check_ip(self, ip, lang="zh"):
        en = lang == "en"
        a = ipaddress.ip_address(ip)
        if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
            a = a.ipv4_mapped
        if any(a in n for n in self.allow):
            return None
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved:
            return f"{a} is an address that may not be scanned" if en else f"{a} 屬於不允許掃描的位址"
        if a.is_private or not a.is_global:
            return f"{a} is an internal address that is not in the allow list" if en else f"{a} 是內部位址，不在允許清單"
        return None

    def resolve(self, host, port, lang="zh"):
        en = lang == "en"
        if port not in self.ports:
            raise ValueError(f"Port {port} is not in the allow list {sorted(self.ports)}" if en
                             else f"埠 {port} 不在允許清單 {sorted(self.ports)}")
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ResolveError(resolve_message(host, e.errno, lang), "fail")
        ips = sorted({i[4][0] for i in infos})
        for ip in ips:
            err = self.check_ip(ip, lang)
            if err:
                raise ResolveError(err, "blocked")
        return prefer_ipv4(ips)


_EAI_NOADDR = {getattr(socket, n) for n in ("EAI_NODATA", "EAI_ADDRFAMILY") if hasattr(socket, n)}


def resolve_message(host, errno, lang="zh"):
    """把 getaddrinfo 的錯誤碼換成看得懂的說明，不顯示 [Errno -5] 這類原始字串。"""
    en = lang == "en"
    if errno in _EAI_NOADDR:
        return (f"{host} has no IP address (the DNS has no A or AAAA record). Check the spelling, or enter the host name "
                "the website actually uses, such as one starting with www." if en else
                f"找不到 {host} 的 IP 位址（DNS 沒有 A 或 AAAA 紀錄）。請確認網域拼字，或改填網站實際使用的主機名稱，例如 www 開頭的網址。")
    if errno == socket.EAI_NONAME:
        return (f"The domain {host} does not exist (DNS has no such name). Please check the spelling." if en else
                f"查不到 {host} 這個網域（DNS 沒有這個名稱），請確認拼字。")
    if errno == socket.EAI_AGAIN:
        return (f"DNS lookup for {host} failed temporarily. Please try again later." if en else
                f"查詢 {host} 的 DNS 暫時失敗，請稍後再試。")
    return f"Cannot resolve {host}." if en else f"無法解析 {host}。"


def prefer_ipv4(ips):
    """雙堆疊網域優先用 IPv4：很多部署環境沒有 IPv6 路由，挑到 IPv6 會誤判為無法連線。
    只有 IPv6 位址時照常使用。字串排序會讓 2xxx: 排在 3.x 之前，所以不能直接取第一個。"""
    v4 = [ip for ip in ips if ipaddress.ip_address(ip).version == 4]
    return (v4 or ips)[0]


class Limiter:
    def __init__(self, per_min, concurrent=MAX_CONCURRENT):
        self.per_min, self.hits, self.lock = per_min, {}, threading.Lock()
        self.sem = threading.BoundedSemaphore(concurrent)

    def allow(self, client):
        now = time.time()
        with self.lock:
            h = [t for t in self.hits.get(client, []) if now - t < 60]
            if len(h) >= self.per_min:
                self.hits[client] = h
                return False
            h.append(now)
            self.hits[client] = h
            return True




REPO_URL = "https://github.com/cyberqtw/pqc-doctor"
PAGES_URL = "https://cyberqtw.github.io/pqc-doctor/"
ACTION_URL = "https://github.com/marketplace/actions/pqc-doctor"
HSTS = "max-age=31536000"  # 只宣告本主機，不含子網域
SECURITY_TXT_DAYS = 180
SEM_WAIT = 30  # 公開模式等待檢測名額的秒數；加上檢測本身要低於反向代理的逾時（Cloudflare 約 100 秒）
ASSET_MAX = 1 << 20
ASSET_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
OG_SIZE = (1200, 630)


def load_brand(directory, lang="zh"):
    """讀取品牌素材目錄：logo.(png|jpg|webp) 與 og.png，啟動時讀進記憶體。
    素材不放在公開 repo，由部署端掛載；缺檔就不顯示對應元素。"""
    assets = {}
    if not directory:
        return assets
    d = pathlib.Path(directory)
    if not d.is_dir():
        raise RuntimeError(f"--brand-dir {directory} is not a directory" if lang == "en" else f"--brand-dir {directory} 不是目錄")
    for stem in ("logo", "og"):
        for ext, ctype in ASSET_TYPES.items():
            p = d / f"{stem}{ext}"
            if p.is_file():
                data = p.read_bytes()
                if len(data) > ASSET_MAX:
                    raise RuntimeError(f"{p} is larger than {ASSET_MAX} bytes" if lang == "en" else f"{p} 超過 {ASSET_MAX} 位元組")
                assets[stem] = (f"{stem}{ext}", data, ctype)
                break
    return assets


class PublicConfig:
    def __init__(self, guard, sitekey=None, trusted=("127.0.0.1/32", "::1/128"), contact="", base="",
                 public_url="", brand_name="", brand_url="", assets=None, research_ua=""):
        self.guard = guard
        self.sitekey = sitekey
        self.trusted = [ipaddress.ip_network(c, strict=False) for c in trusted]
        self.contact = contact
        self.base = base
        self.public_url = (public_url or "").rstrip("/")
        self.brand_name = brand_name
        self.brand_url = brand_url
        self.assets = assets or {}
        self.research_ua = research_ua  # 有值才開 /research（每週研究量測說明），頁面顯示這個 User-Agent


# 內部模式首頁。語言依 ?lang= 或 Accept-Language（i18n.pick）
PAGE_HEAD = """<!doctype html><html lang="{hl}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{css}
form{{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}}input,select,button{{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}}
input[name=target]{{flex:1 1 260px}}button{{cursor:pointer}}.lang{{float:right;font-size:.9rem}}.lang a{{color:inherit}}</style></head><body>"""
PAGE = {"zh": PAGE_HEAD + """<div class="lang"><b>中文</b>｜<a href="/?lang=en" lang="en">English</a></div>
<h1>PQC 檢測</h1><div class="mut">檢查 TLS／SSH 是否支援後量子金鑰交換（ML-KEM），並依伺服器軟體提供修補建議。只掃描你有權限檢測的目標。</div>
<form action="/scan" method="get"><input type="hidden" name="lang" value="zh">
<input name="target" placeholder="example.com 或 example.com:8443" required>
<input name="sni" placeholder="SNI（選填，掃 IP 時使用）">
<select name="type"><option value="tls">TLS</option><option value="ssh">SSH</option></select>
<select name="profile"><option value="">一般檢查</option><option value="cnsa2">加做 CNSA 2.0</option></select>
<button>檢測</button></form>
<p class="mut">API：GET /api/scan?target=&lt;host[:port]&gt;&amp;type=tls|ssh&amp;sni=&lt;name&gt;&amp;profile=cnsa2 回傳 JSON。</p>
</body></html>""",
        "en": PAGE_HEAD + """<div class="lang"><a href="/?lang=zh" lang="zh-Hant">中文</a> | <b>English</b></div>
<h1>PQC Check</h1><div class="mut">Checks whether TLS or SSH supports post-quantum key exchange (ML-KEM) and gives remediation advice for the server software. Only scan targets you are authorized to test.</div>
<form action="/scan" method="get"><input type="hidden" name="lang" value="en">
<input name="target" placeholder="example.com or example.com:8443" required>
<input name="sni" placeholder="SNI (optional)">
<select name="type"><option value="tls">TLS</option><option value="ssh">SSH</option></select>
<select name="profile"><option value="">Standard check</option><option value="cnsa2">Also check CNSA 2.0</option></select>
<button>Check</button></form>
<p class="mut">API: GET /api/scan?target=&lt;host[:port]&gt;&amp;type=tls|ssh&amp;sni=&lt;name&gt;&amp;profile=cnsa2 returns JSON.</p>
</body></html>"""}
PAGE_ARGS = {"zh": {"hl": "zh-Hant", "title": "PQC 檢測"}, "en": {"hl": "en", "title": "PQC Check"}}

# 內部模式的錯誤訊息
INTERNAL_MSG = {
    "zh": {"type": "type 只能是 tls 或 ssh", "profile": "profile 只能是 cnsa2", "empty": "缺少目標", "bad_target": "目標格式不正確，例如 example.com、example.com:8443 或 192.168.1.10",
           "rate": "每分鐘最多 {n} 次", "busy": "目前掃描數已滿，請稍後再試", "err_title": "無法檢測", "back": "返回", "again": "重新檢測"},
    "en": {"type": "type must be tls or ssh", "profile": "profile can only be cnsa2", "empty": "No target given", "bad_target": "The target is not valid, e.g. example.com, example.com:8443 or 192.168.1.10",
           "rate": "At most {n} scans per minute", "busy": "Too many scans are running. Please try again later.",
           "err_title": "Cannot check", "back": "Back", "again": "Check another target"},
}

# 深色頁首、內容區、頁尾：公開模式與專案網站（site/build.py）共用。沿用 report.CSS 的色彩變數。
HEADER_CSS = """
body{max-width:none;padding:0;margin:0}.wrap{max-width:1100px;margin:0 auto;padding-left:16px;padding-right:16px}
a{color:inherit}
.top{background:#0b0f14;border-bottom:2px solid #22b8d8;color:#e6edf3}
.top .wrap{display:flex;align-items:center;flex-wrap:wrap;gap:6px 14px;padding-top:10px;padding-bottom:10px}
.brand{display:flex;align-items:center;gap:10px;text-decoration:none;color:#fff;font-weight:700;font-size:1.15rem}
.brand img{width:40px;height:40px;border-radius:8px;display:block}
.by{color:#9fb3c8;font-size:.85rem;text-decoration:none}.by:hover{color:#fff}
.top nav{margin-left:auto;display:flex;align-items:center;flex-wrap:wrap;gap:6px 14px;font-size:.9rem}
.top nav a{color:#bfe6f2;text-decoration:none}.top nav a:hover{color:#fff;text-decoration:underline}.top nav b{color:#fff;font-weight:600}
main.wrap{padding-top:24px;padding-bottom:8px}
footer.site{border-top:1px solid var(--line);margin-top:32px;padding-top:14px;padding-bottom:24px;color:var(--mut);font-size:.85rem}
footer.site a{color:var(--fg)}
@media (max-width:600px){.top nav{margin-left:0;width:100%}}
"""

# 公開模式另外的版面：表單、說明欄、卡片。
PUBLIC_CSS = HEADER_CSS + """
.hero h1{font-size:1.75rem;margin:0 0 8px}.lead{font-size:1rem;margin:0 0 4px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:20px 0}
.panel form{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:0}
input,select,button{font:inherit;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg)}
input[name=target]{flex:1 1 260px}
button{cursor:pointer;background:#0e7490;border-color:#0e7490;color:#fff;font-weight:600;padding:9px 22px}button:hover{background:#155e75}
button:disabled,button:disabled:hover{background:#64748b;border-color:#64748b;cursor:not-allowed}
.cf-turnstile{flex-basis:100%}
.points{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:8px 0 16px}
.points div{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.points h3{font-size:.95rem;margin:0 0 4px}
.points p{margin:0;color:var(--mut);font-size:.88rem}
.more{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin:4px 0 20px}
.more a{display:block;text-decoration:none;border:1px solid var(--line);border-left:4px solid #22b8d8;border-radius:10px;padding:14px 16px;background:var(--card)}
.more a:hover{border-color:#22b8d8}.more b{display:block;font-size:1.05rem;color:#0e7490;margin-bottom:4px}
@media (prefers-color-scheme:dark){.more b{color:#5fd4ee}}.more span{display:block;font-size:.95rem;color:var(--fg)}
.back{margin:0 0 12px}
@media (max-width:600px){.hero h1{font-size:1.4rem}button{width:100%}}
"""

TXT = {
    "zh": {"hl": "zh-Hant", "name": "PQC 檢測", "locale": "zh_TW", "alt_locale": "en_US",
           "desc": "檢查網站的 TLS 是否支援後量子金鑰交換（ML-KEM），並提供經 lab 實測的修補建議。",
           "by": "由 {name} 提供", "github": "GitHub", "terms": "使用條款與隱私說明", "research": "研究量測說明", "foot_src": "開源專案", "back": "返回", "sep": "｜", "err_title": "無法檢測", "again": "重新檢測"},
    "en": {"hl": "en", "name": "PQC Check", "locale": "en_US", "alt_locale": "zh_TW",
           "desc": "Check whether a website's TLS supports post-quantum key exchange (ML-KEM) and get lab-tested remediation advice.",
           "by": "by {name}", "github": "GitHub", "terms": "Terms and privacy", "research": "Research scans", "foot_src": "Open source", "back": "Back", "sep": " | ", "err_title": "Cannot check", "again": "Check another site"},
}

# 首頁檢測按鈕：label 平常、busy 送出後、wait 人機驗證完成前的提示
BUTTON = {"zh": {"label": "檢測", "busy": "檢測中…", "wait": "請先完成下方的人機驗證"},
          "en": {"label": "Check", "busy": "Checking…", "wait": "Complete the human verification below first"}}

# 語言切換列：目前語言用粗體，另一個是連結
LANG_NAV = {"zh": '<b>中文</b><a href="{base}{path}?lang=en" lang="en">English</a>',
            "en": '<a href="{base}{path}?lang=zh" lang="zh-Hant">中文</a><b>English</b>'}

# 中文段落寫成一行：「。」後換行會被瀏覽器顯示成半形空白
HOME = {"zh": """<section class="hero"><h1>網站支援後量子加密了嗎？</h1>
<p class="lead">檢查網站的 TLS 是否支援後量子金鑰交換（ML-KEM），並依伺服器軟體提供經 lab 實測的修補建議。只能檢測網域的 443 埠，請只檢測你有權限檢測的網站。</p></section>
<div class="panel"><form action="{base}/scan" method="post" data-pqc><input type="hidden" name="lang" value="zh">
<input name="target" placeholder="example.com" required maxlength="253" autocomplete="off" aria-label="網域">
<select name="profile" aria-label="檢查項目"><option value="">一般檢查</option><option value="cnsa2">加做 CNSA 2.0</option></select>
{button}{turnstile_div}</form></div>
<div class="points"><div><h3>金鑰交換</h3><p>是否預設協商 X25519MLKEM768 等混合群組，以及伺服器的群組偏好與 HRR 行為。</p></div>
<div><h3>憑證與盤點</h3><p>葉憑證與憑證鏈的演算法，依 NSA 2026-12 公告分類為後量子、CNSA 1.0 過渡或非 CNSA。</p></div>
<div><h3>修補建議</h3><p>推測伺服器軟體（nginx、Apache、HAProxy、Caddy、Node.js、Java 等），只給 lab 實測過的設定。</p></div></div>
<div class="more"><a href="{repo}"><b>開源 CLI →</b><span>要掃描內部主機、IP、SSH 或大量目標，請使用開源 CLI（GitHub）。</span></a>
<a href="{pages}mcp.html"><b>MCP 伺服器 →</b><span>讓 Claude 等 AI 代理人在你的環境直接掃描 TLS 與 SSH，並查詢修補步驟。</span></a>
<a href="{pages}"><b>專案網站 →</b><span>修補知識庫、報告檢視器與實測教學。</span></a>
<a href="{action}"><b>GitHub Action →</b><span>在 CI 或排程中定期檢查，失去 ML-KEM 或憑證快到期時讓工作流程失敗。</span></a></div>
<p class="mut">每次檢測會對該網域的 443 埠進行 5 到 11 次 TLS 握手（連線中斷時會重試）並讀取 HTTP 回應標頭，不送出其他資料、不嘗試登入。同一網域的結果快取 15 分鐘。使用前請閱讀<a href="{base}/terms?lang=zh">使用條款與隱私說明</a>。</p>""",
"en": """<section class="hero"><h1>Is your website post-quantum ready?</h1>
<p class="lead">Checks whether a website's TLS supports post-quantum key exchange (ML-KEM), and gives lab-tested remediation advice for the server software. Only port 443 of a domain name can be checked. Please only check websites you are authorized to test.</p></section>
<div class="panel"><form action="{base}/scan" method="post" data-pqc><input type="hidden" name="lang" value="en">
<input name="target" placeholder="example.com" required maxlength="253" autocomplete="off" aria-label="Domain">
<select name="profile" aria-label="Checks"><option value="">Standard check</option><option value="cnsa2">Also check CNSA 2.0</option></select>
{button}{turnstile_div}</form></div>
<div class="points"><div><h3>Key exchange</h3><p>Whether hybrid groups such as X25519MLKEM768 are negotiated by default, plus the server's group preference and HRR behavior.</p></div>
<div><h3>Certificates and inventory</h3><p>Algorithms of the leaf and chain certificates, classified as post-quantum, CNSA 1.0 transitional or non-CNSA per the NSA December 2026 advisory.</p></div>
<div><h3>Remediation</h3><p>Guesses the server software (nginx, Apache, HAProxy, Caddy, Node.js, Java and more) and only gives settings verified in the lab.</p></div></div>
<div class="more"><a href="{repo}"><b>Open-source CLI →</b><span>To scan internal hosts, IP addresses, SSH or many targets, use the open-source CLI (GitHub).</span></a>
<a href="{pages}mcp.html"><b>MCP server →</b><span>Let AI agents such as Claude scan TLS and SSH in your own environment and look up remediation steps.</span></a>
<a href="{pages}"><b>Project site →</b><span>Remediation knowledge base, report viewer and field test guide.</span></a>
<a href="{action}"><b>GitHub Action →</b><span>Check on a schedule or in CI, and fail the workflow when ML-KEM is lost or a certificate is about to expire.</span></a></div>
<p class="mut">Each check performs 5 to 11 TLS handshakes with port 443 of the domain (retried if a connection is closed) and reads the HTTP response headers. Nothing else is sent and no login is attempted. Results for the same domain are cached for 15 minutes. Please read the <a href="{base}/terms?lang=en">terms of use and privacy notice</a> before use.</p>"""}

# 聯絡信箱包在 email_off 註解裡：Cloudflare 的 Email Obfuscation 會改寫信箱，解碼腳本又會被本頁 CSP 擋下
TERMS = {"zh": """<p class="back"><a href="{base}/?lang=zh">返回</a></p><h1>使用條款與隱私說明</h1>
<h2>用途與限制</h2><ul>
<li>本服務檢查網站的 TLS 是否支援後量子金鑰交換，並提供修補建議。請只檢測你擁有或已獲授權檢測的網站。</li>
<li>每次檢測對該網域的 443 埠進行 5 到 11 次 TLS 握手（連線中斷時會重試）並讀取 HTTP 回應標頭（User-Agent 標示為 pqc-doctor），不送出其他資料、不嘗試登入。</li>
<li>每個來源每 10 分鐘最多 {ip10} 次、每天最多 {ipday} 次（讀取快取結果與查不到位址的網域不計）；同一網域每天最多實際檢測 {tday} 次，結果快取 15 分鐘。</li>
<li>檢測結果只顯示給提出請求的人，本服務不公開任何檢測紀錄。</li>
<li>結果代表檢測當下、從本服務位置看到的狀態，僅供參考。</li></ul>
<h2>紀錄與保存</h2>
<p>為了防止濫用，本服務記錄來源 IP、時間、檢測的網域與結果代碼，保存 {days} 天後自動刪除，不做其他用途。人機驗證由 Cloudflare Turnstile 提供。{pass_note}</p>
<h2>不想被檢測</h2>
<p>網站管理者如果不希望網域被本服務檢測，請聯絡：<!--email_off-->{contact}<!--/email_off-->。我們會把網域加入排除名單。{research_note}</p>
<p class="mut">pqc-doctor {ver}｜Apache-2.0｜原始碼：<a href="{repo}">{repo}</a></p>""",
"en": """<p class="back"><a href="{base}/?lang=en">Back</a></p><h1>Terms of use and privacy notice</h1>
<h2>Purpose and limits</h2><ul>
<li>This service checks whether a website's TLS supports post-quantum key exchange and gives remediation advice. Only check websites you own or are authorized to test.</li>
<li>Each check performs 5 to 11 TLS handshakes with port 443 of the domain (retried if a connection is closed) and reads the HTTP response headers (User-Agent identifies as pqc-doctor). Nothing else is sent and no login is attempted.</li>
<li>Each source may run at most {ip10} checks per 10 minutes and {ipday} per day (cached results and domains that cannot be resolved do not count); each domain is actually scanned at most {tday} times per day, and results are cached for 15 minutes.</li>
<li>Results are shown only to the person who requested them. This service does not publish any scan records.</li>
<li>Results reflect what was seen at scan time from this service's location and are for reference only.</li></ul>
<h2>Logging and retention</h2>
<p>To prevent abuse, this service logs the source IP address, time, domain checked and result code. Logs are deleted automatically after {days} days and are not used for anything else. Human verification is provided by Cloudflare Turnstile.{pass_note}</p>
<h2>Opting out</h2>
<p>If you manage a website and do not want its domain checked by this service, contact <!--email_off-->{contact}<!--/email_off-->. We will add the domain to the exclusion list.{research_note}</p>
<p class="mut">pqc-doctor {ver} | Apache-2.0 | Source: <a href="{repo}">{repo}</a></p>"""}

# 每週研究量測的說明與退出方式；serve --public --research-ua 才開
RESEARCH = {"zh": """<p class="back"><a href="{base}/?lang=zh">返回</a></p><h1>研究量測說明</h1>
<p>本專案每週量測一次網站對後量子金鑰交換（ML-KEM）的支援情況，作為學術研究與公開統計的資料。量測對象是公開排行榜與公開名錄中的網域，包括 Tranco 全球前 1 萬、Chrome UX Report 台灣前 1 萬、政府機關、大專校院、上市櫃公司與金融機構的網站，以及公開的 API 服務。</p>
<h2>量測做什麼</h2><ul>
<li>每週日 05:15（台灣時間）開始，約一個半小時完成，目前從台灣的固定網路位置進行。</li>
<li>每個網域對 443 埠進行 1 到 3 次 TLS 握手，只記錄伺服器選擇的協定版本、金鑰交換群組與憑證演算法，握手完成即中斷，不送出應用資料。連線逾時會隔 2 秒重試一次；網域本身連不上時改試 www. 開頭的網址。</li>
<li>另外送出一次 HTTP HEAD 請求，讀取回應標頭以判斷是否經過 CDN，不讀取頁面內容、不嘗試登入、不測試任何漏洞。</li>
<li>對同一個 IP 位址最多同時 2 條連線。</li>
<li>HTTP 請求的 User-Agent 為：<code><!--email_off-->{ua}<!--/email_off--></code></li></ul>
<h2>資料用途</h2>
<p>只發表彙總統計（例如各類網站支援 ML-KEM 的比例），不公開個別網域的結果。原始資料只用於研究。</p>
<h2>退出量測</h2>
<p>網站管理者如果不希望網域被量測，請寫信到 <!--email_off-->{contact}<!--/email_off-->，註明網域即可。我們會把網域（含其子網域）加入排除名單，下一輪量測起不再連線，也會一併加入本站線上檢測的排除名單。</p>
<p class="mut">量測使用開源專案 <a href="{repo}">pqc-doctor</a>（Apache-2.0）的 TLS 探測程式。</p>""",
"en": """<p class="back"><a href="{base}/?lang=en">Back</a></p><h1>Research scans</h1>
<p>This project measures once a week how many websites support post-quantum key exchange (ML-KEM), for academic research and public statistics. The domains come from public rankings and public directories: the Tranco global top 10,000, the Chrome UX Report top 10,000 for Taiwan, websites of government agencies, universities, listed companies and financial institutions in Taiwan, and public API services.</p>
<h2>What the scan does</h2><ul>
<li>It starts every Sunday at 05:15 Taiwan time (Saturday 21:15 UTC) and takes about an hour and a half. It currently runs from a fixed network location in Taiwan.</li>
<li>Each domain receives 1 to 3 TLS handshakes on port 443. Only the protocol version, key exchange group and certificate algorithms are recorded; the connection is closed once the handshake completes and no application data is sent. A connection that times out is retried once after 2 seconds, and if the domain itself cannot be reached, the www. name is tried instead.</li>
<li>One HTTP HEAD request is also sent to read the response headers, to tell whether the site is behind a CDN. No page content is read, no login is attempted and no vulnerabilities are tested.</li>
<li>At most 2 connections are open to the same IP address at a time.</li>
<li>The User-Agent of the HTTP request is: <code><!--email_off-->{ua}<!--/email_off--></code></li></ul>
<h2>How the data is used</h2>
<p>Only aggregate statistics are published (for example, the share of each group of websites that supports ML-KEM). Results for individual domains are not published. Raw data is used for research only.</p>
<h2>Opting out</h2>
<p>If you manage a website and do not want its domain to be scanned, email <!--email_off-->{contact}<!--/email_off--> with the domain name. We will add the domain and its subdomains to the exclusion list, and it will not be contacted from the next scan on. It will also be added to the exclusion list of the online checker on this site.</p>
<p class="mut">The scan uses the TLS probe of the open-source <a href="{repo}">pqc-doctor</a> project (Apache-2.0).</p>"""}

# 條款頁「不想被檢測」段落尾端，有開 /research 才加
RESEARCH_NOTE = {"zh": '每週研究量測的說明與退出方式見<a href="{base}/research?lang=zh">研究量測說明</a>。',
                 "en": ' For the weekly research scan and how to opt out of it, see <a href="{base}/research?lang=en">research scans</a>.'}

# 條款頁的通行證 cookie 說明（--pass-minutes 0 時不顯示）
PASS_NOTE = {"zh": "驗證通過後，本服務會設定名為 pqc_pass 的 cookie，有效 {pass_min} 分鐘，只用來在這段期間內免除重複驗證；內容是到期時間與簽章，不含個人資料。", "en": " After you pass it, this service sets a cookie named pqc_pass that is valid for {pass_min} minutes and is only used to skip repeated verification during that time; it holds an expiry time and a signature, and no personal data."}

# 公開模式的英文錯誤訊息，依 Rejected.reason
REJECT_EN = {
    "ip_literal": "This public service only accepts domain names, not IP addresses.",
    "bad_host": "The domain name is not valid. Enter a domain name such as example.com.",
    "excluded": "The administrator of this domain has asked not to be checked.",
    "ip_10min": "At most {ip10} checks per 10 minutes. Please try again later.",
    "ip_day": "At most {ipday} checks per day.",
    "turnstile_missing": "Please complete the human verification first.",
    "turnstile_failed": "Human verification failed. Please reload the page and try again.",
    "disabled": "The service is paused. Please try again later.",
    "target_day": "This domain has reached today's check limit. Please try again another day.",
    "budget": "Today's total check budget has been used up. Please try again tomorrow.",
    "type": "This public service only offers TLS checks.",
    "profile": "profile can only be cnsa2.",
    "empty": "Please enter a domain name.",
    "bad_target": "The target is not valid. Enter a domain name such as example.com.",
    "port": "This public service only checks port 443.",
    "resolve_blocked": "The domain resolves to an address that is not public, so it cannot be checked.",
    "busy": "Too many checks are running. Please try again later.",
    "method": "Please submit checks from the form on the home page.",
    "length": "Content-Length is required.",
    "too_large": "Request too large.",
}



def make_handler(policy, limiter, pub=None):
    base = pub.base if pub else ""
    ebase = html.escape(base, quote=True)

    class H(BaseHTTPRequestHandler):
        server_version = "pqc-doctor"
        sys_version = ""
        timeout = 30
        head_only = False

        def log_message(self, fmt, *a):
            pass

        def _send(self, code, body, ctype, extra=None, cache="no-store"):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", cache)
            self.send_header("Vary", "Accept-Language")
            self.send_header("Content-Security-Policy", CSP_PUBLIC if pub else CSP_INTERNAL)
            if pub and pub.public_url.startswith("https://"):
                self.send_header("Strict-Transport-Security", HSTS)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            cookie, self._set_cookie = getattr(self, "_set_cookie", None), None
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            if not self.head_only:
                self.wfile.write(data)

        # ---- 公開模式版面 ----

        def _shell(self, lang, title, body, path="/", turnstile=False, index=False):
            """公開模式的完整頁面：head（og／icon）、頁首、內容、頁尾。index=False（報告與錯誤頁）不讓搜尋引擎收錄。"""
            t = TXT[lang]
            e = lambda s: html.escape(s, quote=True)  # noqa: E731
            brand = pub.brand_name
            full_title = f"{title}{t['sep']}{brand}" if brand else title
            head = [f'<!doctype html><html lang="{t["hl"]}"><head><meta charset="utf-8">',
                    '<meta name="viewport" content="width=device-width,initial-scale=1">',
                    f"<title>{e(full_title)}</title>", f'<meta name="description" content="{e(t["desc"])}">',
                    f'<meta property="og:type" content="website"><meta property="og:title" content="{e(full_title)}">',
                    f'<meta property="og:description" content="{e(t["desc"])}">',
                    f'<meta property="og:locale" content="{t["locale"]}"><meta property="og:locale:alternate" content="{t["alt_locale"]}">']
            if brand:
                head.append(f'<meta property="og:site_name" content="{e(brand)}">')
            if not index:
                head.append('<meta name="robots" content="noindex">')
            elif pub.public_url:
                url = e(pub.public_url + base + path)
                head.append(f'<link rel="canonical" href="{url}?lang={lang}"><link rel="alternate" hreflang="zh-Hant" href="{url}?lang=zh">'
                            f'<link rel="alternate" hreflang="en" href="{url}?lang=en"><link rel="alternate" hreflang="x-default" href="{url}">')
            if pub.public_url:
                head.append(f'<meta property="og:url" content="{e(pub.public_url + base + path)}">')
                if "og" in pub.assets:
                    img = pub.public_url + base + "/static/" + pub.assets["og"][0]
                    head.append(f'<meta property="og:image" content="{e(img)}"><meta property="og:image:width" content="{OG_SIZE[0]}">'
                                f'<meta property="og:image:height" content="{OG_SIZE[1]}"><meta property="og:image:alt" content="{e(t["name"])}">'
                                f'<meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="{e(img)}">')
            logo = ""
            if "logo" in pub.assets:
                src = f"{ebase}/static/{pub.assets['logo'][0]}"
                head.append(f'<link rel="icon" href="{src}">')
                logo = f'<img src="{src}" alt="{e(brand or "logo")}" width="40" height="40">'
            head.append(f"<style>{report.CSS}{PUBLIC_CSS}</style>")
            if path == "/" and pub.sitekey and body.find("data-pqc") >= 0:
                head.append(f'<script src="{ebase}/static/{FORM_JS_NAME}?v={html.escape(__version__)}"></script>')
            if turnstile:
                head.append(f'<script src="{TURNSTILE_ORIGIN}/turnstile/v0/api.js" async defer></script>')
            by = f'<a class="by" href="{e(pub.brand_url)}">{e(t["by"].format(name=brand))}</a>' if brand and pub.brand_url else ""
            top = (f'<header class="top"><div class="wrap"><a class="brand" href="{ebase}/?lang={lang}">{logo}<span>{t["name"]}</span></a>{by}'
                   f'<nav>{LANG_NAV[lang].format(base=ebase, path=path)}<a href="{REPO_URL}">{t["github"]}</a></nav></div></header>')
            sep = t["sep"]
            foot = []
            if brand and pub.brand_url:
                foot.append(f'<a href="{e(pub.brand_url)}">{e(brand)}</a>')
            foot += [f'{t["foot_src"]}：<a href="{REPO_URL}">cyberqtw/pqc-doctor</a>' if lang == "zh"
                     else f'{t["foot_src"]}: <a href="{REPO_URL}">cyberqtw/pqc-doctor</a>',
                     f'<a href="{ebase}/terms?lang={lang}">{t["terms"]}</a>',
                     *([f'<a href="{ebase}/research?lang={lang}">{t["research"]}</a>'] if pub.research_ua else []),
                     f"pqc-doctor {e(__version__)}"]
            return ("".join(head) + "</head><body>" + top + f'<main class="wrap">{body}</main>'
                    + f'<footer class="site"><div class="wrap">{sep.join(foot)}</div></footer></body></html>')

        def _has_pass(self, ip):
            if not pub or pub.guard.turnstile_secret is None:
                return False
            try:
                c = http.cookies.SimpleCookie(self.headers.get("Cookie") or "")
            except http.cookies.CookieError:
                return False
            m = c.get(PASS_COOKIE)
            return bool(m) and pub.guard.check_pass(m.value, ip)

        def _pass_cookie(self, ip):
            secure = "; Secure" if pub.public_url.startswith("https://") else ""
            return (f"{PASS_COOKIE}={pub.guard.issue_pass(ip)}; Max-Age={pub.guard.pass_ttl}; Path={base or '/'}; "
                    f"HttpOnly; SameSite=Lax{secure}")

        def _public_page(self, lang):
            div = ""
            ip = public.client_ip(self.client_address[0], self.headers, pub.trusted)
            need_ts = bool(pub.sitekey) and not self._has_pass(ip)
            if need_ts:
                tl = "en" if lang == "en" else "zh-tw"
                div = (f'<div class="cf-turnstile" data-sitekey="{html.escape(pub.sitekey, quote=True)}" data-language="{tl}" '
                       'data-callback="pqcTsOk" data-expired-callback="pqcTsReset" data-error-callback="pqcTsReset" '
                       'data-timeout-callback="pqcTsReset"></div>')
            b = BUTTON[lang]
            if need_ts:
                button = (f'<button disabled data-label="{b["label"]}" data-busy="{b["busy"]}" title="{b["wait"]}">{b["label"]}</button>')
            elif pub.sitekey:
                button = f'<button data-label="{b["label"]}" data-busy="{b["busy"]}">{b["label"]}</button>'
            else:
                button = f'<button>{b["label"]}</button>'
            body = HOME[lang].format(base=ebase, button=button, turnstile_div=div, repo=REPO_URL, action=ACTION_URL,
                                     pages=PAGES_URL + ("en/" if lang == "en" else ""))
            return self._shell(lang, TXT[lang]["name"], body, "/", turnstile=need_ts, index=True)

        def _terms_page(self, lang):
            g = pub.guard
            unset = "(not set)" if lang == "en" else "（未設定）"
            body = TERMS[lang].format(base=ebase, ip10=g.ip_short.limit, ipday=g.ip_long.limit, tday=g.target_day.limit,
                                      days=g.retention_days, contact=html.escape(pub.contact or unset), ver=__version__, repo=REPO_URL,
                                      pass_note=PASS_NOTE[lang].format(pass_min=g.pass_ttl // 60) if g.pass_ttl > 0 else "",
                                      research_note=RESEARCH_NOTE[lang].format(base=ebase) if pub.research_ua else "")
            title = "Terms of use and privacy notice" if lang == "en" else "使用條款與隱私說明"
            return self._shell(lang, f"{title}{TXT[lang]['sep']}{TXT[lang]['name']}", body, "/terms", index=True)

        def _research_page(self, lang):
            unset = "(not set)" if lang == "en" else "（未設定）"
            body = RESEARCH[lang].format(base=ebase, ua=html.escape(pub.research_ua), contact=html.escape(pub.contact or unset),
                                         repo=REPO_URL)
            title = "Research scans" if lang == "en" else "研究量測說明"
            return self._shell(lang, f"{title}{TXT[lang]['sep']}{TXT[lang]['name']}", body, "/research", index=True)

        # ---- 共用 ----

        def _error(self, code, msg, as_json, lang="zh", reason=None):
            if pub and lang == "en" and reason:
                g = pub.guard
                msg = REJECT_EN.get(reason, msg).format(ip10=g.ip_short.limit, ipday=g.ip_long.limit)
            if as_json:
                return self._send(code, json.dumps({"error": msg}, ensure_ascii=False), "application/json; charset=utf-8")
            if pub:
                t = TXT[lang]
                body = (f"<h1>{t['err_title']}</h1><p>{html.escape(msg)}</p>"
                        f"<p><a href='{ebase}/?lang={lang}'>{t['back']}</a></p>")
                return self._send(code, self._shell(lang, f"{t['err_title']}{t['sep']}{t['name']}", body, "/"), "text/html; charset=utf-8")
            t = INTERNAL_MSG[lang]
            self._send(code, f"<!doctype html><html lang='{PAGE_ARGS[lang]['hl']}'><meta charset=utf-8><meta name='viewport' content='width=device-width,initial-scale=1'>"
                             f"<style>{report.CSS}</style><h1>{t['err_title']}</h1><p>{html.escape(msg)}</p>"
                             f"<p><a href='{ebase}/?lang={lang}'>{t['back']}</a></p>", "text/html; charset=utf-8")

        def _lang(self, q):
            return i18n.pick(q.get("lang"), self.headers.get("Accept-Language"))

        def _route(self):
            """回傳去掉 base path 的路徑與查詢參數；不在 base path 底下回傳 None。"""
            u = urllib.parse.urlparse(self.path)
            path = u.path
            if base:
                if path == base:
                    return "", {}
                if not path.startswith(base + "/"):
                    return None, {}
                path = path[len(base):]
            return path, {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}

        def _result(self, env, as_json, lang="zh"):
            if as_json:
                return self._send(200, json.dumps(env, ensure_ascii=False, indent=2), "application/json; charset=utf-8")
            title = report.T[lang]["title"]
            rep = report.html_report(env, lang)
            if not pub:
                body = rep.replace(f"<h1>{title}</h1>", f"<h1>{title}</h1><p><a href='{ebase}/?lang={lang}'>{INTERNAL_MSG[lang]['again']}</a></p>", 1)
                return self._send(200, body, "text/html; charset=utf-8")
            inner = rep.split("<body>", 1)[1].rsplit("</body>", 1)[0]
            inner = inner.replace(f"<h1>{title}</h1>",
                                  f"<p class='back'><a href='{ebase}/?lang={lang}'>{TXT[lang]['again']}</a></p><h1>{title}</h1>", 1)
            return self._send(200, self._shell(lang, f"{title}{TXT[lang]['sep']}{TXT[lang]['name']}", inner, "/"),
                              "text/html; charset=utf-8")

        def _asset(self, path):
            """品牌素材：/static/<檔名>，以及瀏覽器預設要的 /favicon.ico。"""
            name = path[len("/static/"):] if path.startswith("/static/") else None
            if name == FORM_JS_NAME:
                self._send(200, FORM_JS, "text/javascript; charset=utf-8", cache="public, max-age=3600")
                return True
            for stem, (fname, data, ctype) in pub.assets.items():
                if name == fname or (path == "/favicon.ico" and stem == "logo"):
                    self._send(200, data, ctype, cache="public, max-age=86400")
                    return True
            return False

        def _well_known(self, path):
            """robots.txt、sitemap.xml、security.txt：需要 --public-url；security.txt 另外需要 --contact。回傳內容與型別，沒有就回 None。"""
            root = pub.public_url + base
            if not pub.public_url:
                return None
            if path == "/robots.txt":
                return (f"User-agent: *\nAllow: /\nDisallow: {base}/scan\nDisallow: {base}/api/\n\nSitemap: {root}/sitemap.xml\n",
                        "text/plain; charset=utf-8")
            if path == "/sitemap.xml":
                pages = ["/", "/terms"] + (["/research"] if pub.research_ua else [])
                langs = (("zh-Hant", "?lang=zh"), ("en", "?lang=en"), ("x-default", ""))
                urls = []
                for p in pages:
                    loc = html.escape(root + p, quote=True)
                    alt = "".join(f'<xhtml:link rel="alternate" hreflang="{hl}" href="{loc}{q}"/>' for hl, q in langs)
                    urls += [f"<url><loc>{loc}{q}</loc>{alt}</url>" for q in ("?lang=zh", "?lang=en")]
                return ('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
                        'xmlns:xhtml="http://www.w3.org/1999/xhtml">' + "".join(urls) + "</urlset>\n", "application/xml; charset=utf-8")
            if path == "/.well-known/security.txt" and pub.contact:
                contact = pub.contact if "://" in pub.contact else f"mailto:{pub.contact}"
                exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=SECURITY_TXT_DAYS)).strftime("%Y-%m-%dT00:00:00Z")
                return (f"Contact: {contact}\nExpires: {exp}\nPreferred-Languages: zh, en\n"
                        f"Canonical: {root}/.well-known/security.txt\nPolicy: {REPO_URL}/security/policy\n", "text/plain; charset=utf-8")
            return None

        def do_HEAD(self):
            path, _ = self._route()
            self.head_only = True
            if path in ("/scan", "/api/scan"):
                return self._error(405, "method not allowed", True)
            return self.do_GET()

        def do_GET(self):
            path, q = self._route()
            if path is None:
                return self._error(404, "not found", True)
            if path == "":
                return self._send(301, "", "text/plain", {"Location": base + "/"})
            if path == "/healthz":
                return self._send(200, "ok", "text/plain")
            if pub:
                lang = self._lang(q)
                if path == "/":
                    return self._send(200, self._public_page(lang), "text/html; charset=utf-8")
                if path == "/terms":
                    return self._send(200, self._terms_page(lang), "text/html; charset=utf-8")
                if path == "/research" and pub.research_ua:
                    return self._send(200, self._research_page(lang), "text/html; charset=utf-8")
                if path.startswith("/static/") or path == "/favicon.ico":
                    if not self._asset(path):
                        return self._error(404, "not found", True)
                    return
                known = self._well_known(path)
                if known:
                    return self._send(200, *known)
                if path in ("/scan", "/api/scan"):
                    return self._error(405, "請從首頁的表單送出檢測", path == "/api/scan", lang, "method")
                return self._error(404, "not found", True)
            lang = self._lang(q)
            if path == "/":
                return self._send(200, PAGE[lang].format(css=report.CSS, **PAGE_ARGS[lang]), "text/html; charset=utf-8")
            if path not in ("/scan", "/api/scan"):
                return self._error(404, "not found", True)
            return self._internal_scan(q, path == "/api/scan", lang)

        def do_POST(self):
            path, _ = self._route()
            if not pub or path not in ("/scan", "/api/scan"):
                return self._error(405 if path is not None else 404, "method not allowed", True)
            as_json = path == "/api/scan"
            hl = self._lang({})
            if self.headers.get("Transfer-Encoding"):
                return self._error(411, "需要 Content-Length", as_json, hl, "length")
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._error(413, "請求太大", as_json, hl, "too_large")
            body = self.rfile.read(n).decode("utf-8", "replace")
            q = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
            return self._public_scan(q, as_json)

        def _internal_scan(self, q, as_json, lang="zh"):
            m = INTERNAL_MSG[lang]
            kind = q.get("type", "tls")
            if kind not in ("tls", "ssh"):
                return self._error(400, m["type"], as_json, lang)
            profile = q.get("profile") or None
            if profile and profile not in scan.PROFILES:
                return self._error(400, m["profile"], as_json, lang)
            target = (q.get("target") or "").strip()
            if not target or len(target) > 255:
                return self._error(400, m["empty"], as_json, lang)
            try:
                host, port = scan.parse_target(target, 443 if kind == "tls" else 22)
            except ValueError:
                return self._error(400, m["bad_target"], as_json, lang)
            try:
                ip = policy.resolve(host, port, lang)
            except ValueError as e:
                return self._error(400, str(e), as_json, lang)
            if not limiter.allow(self.client_address[0]):
                return self._error(429, m["rate"].format(n=limiter.per_min), as_json, lang)
            if not limiter.sem.acquire(timeout=60):
                return self._error(503, m["busy"], as_json, lang)
            try:
                if kind == "tls":
                    sni = (q.get("sni") or "").strip() or (None if scan._is_ip(host) else host)
                    res = scan.tls_one(ip, port, sni=sni, label=f"{host}:{port}", profile=profile)
                else:
                    res = scan.ssh_one(ip, port, label=f"{host}:{port}", profile=profile)
            finally:
                limiter.sem.release()
            return self._result(scan.envelope([res]), as_json, lang)

        def _public_scan(self, q, as_json):
            g = pub.guard
            ip = public.client_ip(self.client_address[0], self.headers, pub.trusted)
            target = (q.get("target") or "").strip()[:300]
            profile = q.get("profile") or None
            log = {"ip": ip, "target": target, "profile": profile}
            lang = self._lang(q)
            try:
                if q.get("type", "tls") != "tls":
                    raise public.Rejected(400, "type", "公開服務只提供 TLS 檢測")
                if profile and profile not in scan.PROFILES:
                    raise public.Rejected(400, "profile", "profile 只能是 cnsa2")
                if not target:
                    raise public.Rejected(400, "empty", "缺少目標")
                try:
                    host, port = scan.parse_target(target, 443)
                except ValueError:
                    raise public.Rejected(400, "bad_target", "目標格式不正確，請輸入網域，例如 example.com")
                if port not in public.PUBLIC_PORTS:
                    raise public.Rejected(400, "port", "公開服務只檢測 443 埠")
                has_pass = self._has_pass(ip)
                host = g.admit(ip, host, q.get("cf-turnstile-response"), has_pass)
                if g.turnstile_secret is not None and not has_pass and g.pass_ttl > 0:
                    self._set_cookie = self._pass_cookie(ip)
                log["target"] = host
                log["pass"] = has_pass
                key = (host, port, profile)
                env = g.cached(key)
                log["cache"] = env is not None
                if env is not None:
                    g.refund(ip)
                else:
                    try:
                        addr = policy.resolve(host, port, lang)
                    except ValueError as e:
                        kind = getattr(e, "kind", "fail")
                        if kind == "fail":
                            g.refund(ip)
                        raise public.Rejected(400, "resolve_" + kind, str(e))
                    g.reserve(host)
                    if not limiter.sem.acquire(timeout=SEM_WAIT):
                        raise public.Rejected(503, "busy", "目前檢測數已滿，請稍後再試")
                    try:
                        res = scan.tls_one(addr, port, sni=host, label=f"{host}:{port}", profile=profile)
                    finally:
                        limiter.sem.release()
                    env = scan.envelope([res])
                    g.store(key, env)
                v = env["results"][0].get("verdict") or {}
                g.audit(**log, status=200, kex=v.get("kex"), lang=lang)
                return self._result(env, as_json, lang)
            except public.Rejected as e:
                g.audit(**log, status=e.code, reason=e.reason, lang=lang)
                return self._error(e.code, str(e), as_json, lang, e.reason)

    return H


def serve(bind, port, allow, ports=None, pub=None, lang="zh"):
    """lang 只影響啟動訊息；頁面語言依每個請求決定。"""
    probe_tls.require_openssl(lang)
    remedies.load_all()
    if pub:
        policy = Policy([], public.PUBLIC_PORTS)
        limiter = Limiter(RATE_PER_MIN, PUBLIC_CONCURRENT)
    else:
        policy = Policy(allow, ports)
        limiter = Limiter(RATE_PER_MIN)
    srv = ThreadingHTTPServer((bind, port), make_handler(policy, limiter, pub))
    ts = pub.guard.turnstile_secret is not None if pub else False
    if lang == "en":
        mode = (f"public mode, base={pub.base or '/'}, Turnstile={'on' if ts else 'off'}"
                if pub else f"internal mode, allowed internal ranges: {allow or 'none'}")
        print(f"pqc-doctor web listening on http://{bind}:{port}/ {mode}", flush=True)
    else:
        mode = (f"公開模式，base={pub.base or '/'}，Turnstile={'開' if ts else '關'}"
                if pub else f"內部模式，允許內部網段：{allow or '無'}")
        print(f"pqc-doctor web 監聽 http://{bind}:{port}/ {mode}", flush=True)
    srv.serve_forever()
