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

import html
import ipaddress
import json
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, probe_tls, public, remedies, report, scan

DEFAULT_PORTS = {443, 8443, 9443, 10443, 22, 2222}
RATE_PER_MIN = 10
MAX_CONCURRENT = 4
PUBLIC_CONCURRENT = 2
MAX_BODY = 8192
TURNSTILE_ORIGIN = "https://challenges.cloudflare.com"
CSP_INTERNAL = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
CSP_PUBLIC = (f"default-src 'none'; style-src 'unsafe-inline'; script-src {TURNSTILE_ORIGIN}; frame-src {TURNSTILE_ORIGIN}; "
              "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


class Policy:
    def __init__(self, allow_cidrs, ports=None):
        self.allow = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]
        self.ports = ports or DEFAULT_PORTS

    def check_ip(self, ip):
        a = ipaddress.ip_address(ip)
        if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
            a = a.ipv4_mapped
        if any(a in n for n in self.allow):
            return None
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved:
            return f"{a} 屬於不允許掃描的位址"
        if a.is_private or not a.is_global:
            return f"{a} 是內部位址，不在允許清單"
        return None

    def resolve(self, host, port):
        if port not in self.ports:
            raise ValueError(f"埠 {port} 不在允許清單 {sorted(self.ports)}")
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ValueError(f"無法解析 {host}：{e}")
        ips = sorted({i[4][0] for i in infos})
        for ip in ips:
            err = self.check_ip(ip)
            if err:
                raise ValueError(err)
        return prefer_ipv4(ips)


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


class PublicConfig:
    def __init__(self, guard, sitekey=None, trusted=("127.0.0.1/32", "::1/128"), contact="", base=""):
        self.guard = guard
        self.sitekey = sitekey
        self.trusted = [ipaddress.ip_network(c, strict=False) for c in trusted]
        self.contact = contact
        self.base = base


PAGE = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PQC 檢測</title><style>{css}
form{{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}}input,select,button{{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}}
input[name=target]{{flex:1 1 260px}}button{{cursor:pointer}}</style></head><body>
<h1>PQC 檢測</h1><div class="mut">檢查 TLS／SSH 是否支援後量子金鑰交換（ML-KEM），並依伺服器軟體提供修補建議。只掃描你有權限檢測的目標。</div>
<form action="/scan" method="get">
<input name="target" placeholder="example.com 或 example.com:8443" required>
<input name="sni" placeholder="SNI（選填，掃 IP 時使用）">
<select name="type"><option value="tls">TLS</option><option value="ssh">SSH</option></select>
<select name="profile"><option value="">一般檢查</option><option value="cnsa2">加做 CNSA 2.0</option></select>
<button>檢測</button></form>
<p class="mut">API：GET /api/scan?target=&lt;host[:port]&gt;&amp;type=tls|ssh&amp;sni=&lt;name&gt;&amp;profile=cnsa2 回傳 JSON。</p>
</body></html>"""

PUBLIC_PAGE = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PQC 檢測</title><style>{css}
form{{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0;align-items:center}}input,select,button{{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}}
input[name=target]{{flex:1 1 260px}}button{{cursor:pointer}}.cf-turnstile{{flex-basis:100%}}</style>
{turnstile_js}</head><body>
<h1>PQC 檢測</h1><div class="mut">檢查網站的 TLS 是否支援後量子金鑰交換（ML-KEM），並依伺服器軟體提供經 lab 實測的修補建議。
只能檢測網域的 443 埠，請只檢測你有權限檢測的網站。</div>
<form action="{base}/scan" method="post">
<input name="target" placeholder="example.com" required maxlength="253" autocomplete="off">
<select name="profile"><option value="">一般檢查</option><option value="cnsa2">加做 CNSA 2.0</option></select>
<button>檢測</button>{turnstile_div}</form>
<p class="mut">每次檢測會對該網域的 443 埠進行 5 到 7 次 TLS 握手並讀取 HTTP 回應標頭，不送出其他資料、不嘗試登入。
同一網域的結果快取 15 分鐘。使用前請閱讀<a href="{base}/terms">使用條款與隱私說明</a>。</p>
<p class="mut">要掃描內部主機、IP、SSH 或大量目標，請使用<a href="https://github.com/cyberqtw/pqc-doctor">開源 CLI</a>。
修補知識庫與報告檢視器在<a href="https://cyberqtw.github.io/pqc-doctor/">專案網站</a>。</p>
</body></html>"""

TERMS = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>使用條款與隱私說明｜PQC 檢測</title><style>{css}</style></head><body>
<p><a href="{base}/">返回</a></p><h1>使用條款與隱私說明</h1>
<h2>用途與限制</h2><ul>
<li>本服務檢查網站的 TLS 是否支援後量子金鑰交換，並提供修補建議。請只檢測你擁有或已獲授權檢測的網站。</li>
<li>每次檢測對該網域的 443 埠進行 5 到 7 次 TLS 握手並讀取 HTTP 回應標頭（User-Agent 標示為 pqc-doctor），不送出其他資料、不嘗試登入。</li>
<li>每個來源每 10 分鐘最多 {ip10} 次、每天最多 {ipday} 次；同一網域每天最多實際檢測 {tday} 次，結果快取 15 分鐘。</li>
<li>檢測結果只顯示給提出請求的人，本服務不公開任何檢測紀錄。</li>
<li>結果代表檢測當下、從本服務位置看到的狀態，僅供參考。</li></ul>
<h2>紀錄與保存</h2>
<p>為了防止濫用，本服務記錄來源 IP、時間、檢測的網域與結果代碼，保存 {days} 天後自動刪除，不做其他用途。人機驗證由 Cloudflare Turnstile 提供。</p>
<h2>不想被檢測</h2>
<p>網站管理者如果不希望網域被本服務檢測，請聯絡：{contact}。我們會把網域加入排除名單。</p>
<p class="mut">pqc-doctor {ver}｜Apache-2.0｜原始碼：https://github.com/cyberqtw/pqc-doctor</p>
</body></html>"""


def make_handler(policy, limiter, pub=None):
    base = pub.base if pub else ""

    class H(BaseHTTPRequestHandler):
        server_version = "pqc-doctor"
        sys_version = ""
        timeout = 30

        def log_message(self, fmt, *a):
            pass

        def _send(self, code, body, ctype, extra=None):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP_PUBLIC if pub else CSP_INTERNAL)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _error(self, code, msg, as_json):
            if as_json:
                self._send(code, json.dumps({"error": msg}, ensure_ascii=False), "application/json; charset=utf-8")
            else:
                self._send(code, f"<!doctype html><meta charset=utf-8><style>{report.CSS}</style><h1>無法檢測</h1><p>{html.escape(msg)}</p>"
                                 f"<p><a href='{html.escape(base, quote=True)}/'>返回</a></p>", "text/html; charset=utf-8")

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

        def _result(self, env, as_json):
            if as_json:
                return self._send(200, json.dumps(env, ensure_ascii=False, indent=2), "application/json; charset=utf-8")
            body = report.html_report(env).replace(
                "<h1>PQC 檢測報告</h1>", f"<h1>PQC 檢測報告</h1><p><a href='{html.escape(base, quote=True)}/'>重新檢測</a></p>", 1)
            return self._send(200, body, "text/html; charset=utf-8")

        def do_GET(self):
            path, q = self._route()
            if path is None:
                return self._error(404, "not found", True)
            if path == "":
                return self._send(301, "", "text/plain", {"Location": base + "/"})
            if path == "/healthz":
                return self._send(200, "ok", "text/plain")
            if pub:
                if path == "/":
                    return self._send(200, self._public_page(), "text/html; charset=utf-8")
                if path == "/terms":
                    g = pub.guard
                    return self._send(200, TERMS.format(css=report.CSS, base=html.escape(base, quote=True), ip10=g.ip_short.limit,
                                                        ipday=g.ip_long.limit, tday=g.target_day.limit, days=g.retention_days,
                                                        contact=html.escape(pub.contact or "（未設定）"), ver=__version__),
                                      "text/html; charset=utf-8")
                if path in ("/scan", "/api/scan"):
                    return self._error(405, "請從首頁的表單送出檢測", path == "/api/scan")
                return self._error(404, "not found", True)
            if path == "/":
                return self._send(200, PAGE.format(css=report.CSS), "text/html; charset=utf-8")
            if path not in ("/scan", "/api/scan"):
                return self._error(404, "not found", True)
            return self._internal_scan(q, path == "/api/scan")

        def do_POST(self):
            path, _ = self._route()
            if not pub or path not in ("/scan", "/api/scan"):
                return self._error(405 if path is not None else 404, "method not allowed", True)
            as_json = path == "/api/scan"
            if self.headers.get("Transfer-Encoding"):
                return self._error(411, "需要 Content-Length", as_json)
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._error(413, "請求太大", as_json)
            body = self.rfile.read(n).decode("utf-8", "replace")
            q = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
            return self._public_scan(q, as_json)

        def _public_page(self):
            if pub.sitekey:
                js = f'<script src="{TURNSTILE_ORIGIN}/turnstile/v0/api.js" async defer></script>'
                div = f'<div class="cf-turnstile" data-sitekey="{html.escape(pub.sitekey, quote=True)}"></div>'
            else:
                js = div = ""
            return PUBLIC_PAGE.format(css=report.CSS, base=html.escape(base, quote=True), turnstile_js=js, turnstile_div=div)

        def _internal_scan(self, q, as_json):
            kind = q.get("type", "tls")
            if kind not in ("tls", "ssh"):
                return self._error(400, "type 只能是 tls 或 ssh", as_json)
            profile = q.get("profile") or None
            if profile and profile not in scan.PROFILES:
                return self._error(400, "profile 只能是 cnsa2", as_json)
            target = (q.get("target") or "").strip()
            if not target or len(target) > 255:
                return self._error(400, "缺少目標", as_json)
            try:
                host, port = scan.parse_target(target, 443 if kind == "tls" else 22)
                ip = policy.resolve(host, port)
            except ValueError as e:
                return self._error(400, str(e), as_json)
            if not limiter.allow(self.client_address[0]):
                return self._error(429, f"每分鐘最多 {limiter.per_min} 次", as_json)
            if not limiter.sem.acquire(timeout=60):
                return self._error(503, "目前掃描數已滿，請稍後再試", as_json)
            try:
                if kind == "tls":
                    sni = (q.get("sni") or "").strip() or (None if scan._is_ip(host) else host)
                    res = scan.tls_one(ip, port, sni=sni, label=f"{host}:{port}", profile=profile)
                else:
                    res = scan.ssh_one(ip, port, label=f"{host}:{port}", profile=profile)
            finally:
                limiter.sem.release()
            return self._result(scan.envelope([res]), as_json)

        def _public_scan(self, q, as_json):
            g = pub.guard
            ip = public.client_ip(self.client_address[0], self.headers, pub.trusted)
            target = (q.get("target") or "").strip()[:300]
            profile = q.get("profile") or None
            log = {"ip": ip, "target": target, "profile": profile}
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
                    raise public.Rejected(400, "bad_target", "目標格式不正確")
                if port not in public.PUBLIC_PORTS:
                    raise public.Rejected(400, "port", "公開服務只檢測 443 埠")
                host = g.admit(ip, host, q.get("cf-turnstile-response"))
                log["target"] = host
                key = (host, port, profile)
                env = g.cached(key)
                log["cache"] = env is not None
                if env is None:
                    try:
                        addr = policy.resolve(host, port)
                    except ValueError as e:
                        raise public.Rejected(400, "resolve", str(e))
                    g.reserve(host)
                    if not limiter.sem.acquire(timeout=60):
                        raise public.Rejected(503, "busy", "目前檢測數已滿，請稍後再試")
                    try:
                        res = scan.tls_one(addr, port, sni=host, label=f"{host}:{port}", profile=profile)
                    finally:
                        limiter.sem.release()
                    env = scan.envelope([res])
                    g.store(key, env)
                v = env["results"][0].get("verdict") or {}
                g.audit(**log, status=200, kex=v.get("kex"))
                return self._result(env, as_json)
            except public.Rejected as e:
                g.audit(**log, status=e.code, reason=e.reason)
                return self._error(e.code, str(e), as_json)

    return H


def serve(bind, port, allow, ports=None, pub=None):
    probe_tls.require_openssl()
    remedies.load_all()
    if pub:
        policy = Policy([], public.PUBLIC_PORTS)
        limiter = Limiter(RATE_PER_MIN, PUBLIC_CONCURRENT)
    else:
        policy = Policy(allow, ports)
        limiter = Limiter(RATE_PER_MIN)
    srv = ThreadingHTTPServer((bind, port), make_handler(policy, limiter, pub))
    mode = (f"公開模式，base={pub.base or '/'}，Turnstile={'開' if pub.guard.turnstile_secret is not None else '關'}"
            if pub else f"內部模式，允許內部網段：{allow or '無'}")
    print(f"pqc-doctor web 監聽 http://{bind}:{port}/ {mode}", flush=True)
    srv.serve_forever()
