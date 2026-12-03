"""網頁服務（標準庫 http.server）。內部使用為主，公開前需另行評估。

防護：
- 目標解析後逐一檢查 IP：拒絕 loopback、link-local（含雲端 metadata）、multicast、保留位址；
  私有網段只允許 --allow 指定的 CIDR。
- 連線使用解析後的 IP，SNI 帶原主機名，避免 DNS rebinding 讓第二次解析指向內部位址。
- 只允許白名單埠；每個來源 IP 每分鐘次數上限；全域同時掃描數上限。
"""

import html
import ipaddress
import json
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import probe_tls, remedies, report, scan

DEFAULT_PORTS = {443, 8443, 9443, 10443, 22, 2222}
RATE_PER_MIN = 10
MAX_CONCURRENT = 4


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
    def __init__(self, per_min):
        self.per_min, self.hits, self.lock = per_min, {}, threading.Lock()
        self.sem = threading.BoundedSemaphore(MAX_CONCURRENT)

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


def make_handler(policy, limiter):
    class H(BaseHTTPRequestHandler):
        server_version = "pqc-doctor"

        def log_message(self, fmt, *a):
            pass

        def _send(self, code, body, ctype):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
            self.end_headers()
            self.wfile.write(data)

        def _error(self, code, msg, as_json):
            if as_json:
                self._send(code, json.dumps({"error": msg}, ensure_ascii=False), "application/json; charset=utf-8")
            else:
                self._send(code, f"<!doctype html><meta charset=utf-8><style>{report.CSS}</style><h1>無法檢測</h1><p>{html.escape(msg)}</p><p><a href='/'>返回</a></p>",
                           "text/html; charset=utf-8")

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if u.path == "/":
                return self._send(200, PAGE.format(css=report.CSS), "text/html; charset=utf-8")
            if u.path == "/healthz":
                return self._send(200, "ok", "text/plain")
            if u.path not in ("/scan", "/api/scan"):
                return self._error(404, "not found", True)
            as_json = u.path == "/api/scan"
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
            env = scan.envelope([res])
            if as_json:
                return self._send(200, json.dumps(env, ensure_ascii=False, indent=2), "application/json; charset=utf-8")
            body = report.html_report(env).replace("<h1>PQC 檢測報告</h1>", "<h1>PQC 檢測報告</h1><p><a href='/'>重新檢測</a></p>", 1)
            return self._send(200, body, "text/html; charset=utf-8")

    return H


def serve(bind, port, allow, ports=None):
    probe_tls.require_openssl()
    remedies.load_all()
    policy = Policy(allow, ports)
    srv = ThreadingHTTPServer((bind, port), make_handler(policy, Limiter(RATE_PER_MIN)))
    print(f"pqc-doctor web 監聽 http://{bind}:{port}/ 允許內部網段：{allow or '無'}", flush=True)
    srv.serve_forever()
