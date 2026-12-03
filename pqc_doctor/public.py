"""公開模式的防濫用元件：目標限制、次數與額度、結果快取、排除名單、Turnstile、稽核紀錄。

設計原則：一次只能查一個網域的 443，不能拿來掃 IP 段或 SSH；任何外部驗證失敗一律拒絕（fail closed）。
"""

import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import re
import threading
import time
import urllib.parse
import urllib.request

PUBLIC_PORTS = {443}
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
TURNSTILE_VERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


class Rejected(Exception):
    """拒絕請求。code 是 HTTP 狀態碼，reason 是稽核紀錄用的短代碼。"""

    def __init__(self, code, reason, msg):
        super().__init__(msg)
        self.code, self.reason = code, reason


def normalize_host(host):
    """只接受網域名稱：不收 IP、不收單一標籤名稱、不收底線；國際化網域轉成 punycode。"""
    h = (host or "").strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(h.strip("[]"))
        raise Rejected(400, "ip_literal", "公開服務只接受網域名稱，不接受 IP 位址")
    except ValueError:
        pass
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        raise Rejected(400, "bad_host", "網域名稱格式不正確，請輸入網域，例如 example.com")
    labels = h.split(".")
    if len(h) > 253 or len(labels) < 2 or not all(LABEL_RE.match(x) for x in labels) or labels[-1].isdigit():
        raise Rejected(400, "bad_host", "網域名稱格式不正確，請輸入網域，例如 example.com")
    return h


def load_exclusions(path):
    """排除名單：每行一個網域，# 為註解；比對網域本身與其子網域。"""
    if not path or not os.path.exists(path):
        return set()
    out = set()
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().rstrip(".").lower()
        if line:
            out.add(line)
    return out


def is_excluded(host, excl):
    parts = host.split(".")
    return any(".".join(parts[i:]) in excl for i in range(len(parts)))


class Window:
    """滑動視窗計數：key 在 window 秒內最多 limit 次。"""

    def __init__(self, limit, window):
        self.limit, self.window, self.hits = limit, window, {}

    def check(self, key, now):
        h = [t for t in self.hits.get(key, []) if now - t < self.window]
        self.hits[key] = h
        return len(h) < self.limit

    def add(self, key, now):
        self.hits.setdefault(key, []).append(now)

    def prune(self, now):
        for k in [k for k, h in self.hits.items() if not h or now - h[-1] >= self.window]:
            del self.hits[k]


class Guard:
    def __init__(self, daily_budget=500, per_target_day=10, ip_10min=10, ip_day=50, cache_ttl=900,
                 exclude_file=None, kill_file=None, audit_dir=None, retention_days=30,
                 turnstile_secret=None, verify_fn=None, clock=time.time, pass_ttl=1800, pass_key=None):
        self.lock = threading.Lock()
        self.clock = clock
        self.ip_short = Window(ip_10min, 600)
        self.ip_long = Window(ip_day, 86400)
        self.target_day = Window(per_target_day, 86400)
        self.daily_budget = daily_budget
        self.budget_day, self.budget_used = None, 0
        self.cache_ttl, self.cache = cache_ttl, {}
        self.exclude_file, self.kill_file = exclude_file, kill_file
        self.audit_dir = pathlib.Path(audit_dir) if audit_dir else None
        self.retention_days = retention_days
        self.turnstile_secret = turnstile_secret
        self.verify_fn = verify_fn or turnstile_verify
        # 驗證通行證：Turnstile 通過後發給瀏覽器的 cookie，有效期間內免再驗證。
        # 金鑰每次啟動隨機產生，不落地；重啟後大家重新驗證一次。
        self.pass_ttl = pass_ttl
        self.pass_key = pass_key or os.urandom(32)
        self._last_prune = 0
        if self.audit_dir:
            self.audit_dir.mkdir(parents=True, exist_ok=True)
            self.purge_audit()

    # 每次請求的檢查順序：開關 → 目標格式 → 排除名單 → 來源 IP 次數 → Turnstile（或通行證）→ 快取 → 目標次數 → 每日總量
    def admit(self, client_ip, host, token, has_pass=False):
        if self.kill_file and os.path.exists(self.kill_file):
            raise Rejected(503, "disabled", "服務暫停中，請稍後再試")
        host = normalize_host(host)
        if is_excluded(host, load_exclusions(self.exclude_file)):
            raise Rejected(403, "excluded", "這個網域的管理者已要求不要被檢測")
        now = self.clock()
        with self.lock:
            self._maybe_prune(now)
            if not self.ip_short.check(client_ip, now):
                raise Rejected(429, "ip_10min", f"每 10 分鐘最多 {self.ip_short.limit} 次，請稍後再試")
            if not self.ip_long.check(client_ip, now):
                raise Rejected(429, "ip_day", f"每天最多 {self.ip_long.limit} 次")
            self.ip_short.add(client_ip, now)
            self.ip_long.add(client_ip, now)
        if self.turnstile_secret is not None and not has_pass:
            if not token or len(token) > 4096:
                raise Rejected(403, "turnstile_missing", "請先完成人機驗證")
            if not self.verify_fn(self.turnstile_secret, token, client_ip):
                raise Rejected(403, "turnstile_failed", "人機驗證失敗，請重新整理頁面再試")
        return host

    def refund(self, client_ip):
        """快取命中或網域查不到位址時退回這次的來源 IP 次數：沒有實際檢測，不佔使用者額度。"""
        with self.lock:
            for w in (self.ip_short, self.ip_long):
                h = w.hits.get(client_ip)
                if h:
                    h.pop()

    def _pass_mac(self, exp, client_ip):
        return hmac.new(self.pass_key, f"{exp}|{client_ip}".encode(), hashlib.sha256).hexdigest()[:32]

    def issue_pass(self, client_ip):
        """通行證內容是「到期時間.簽章」，簽章綁定來源 IP，不含 IP 或其他個人資料。"""
        exp = int(self.clock()) + self.pass_ttl
        return f"{exp}.{self._pass_mac(exp, client_ip)}"

    def check_pass(self, value, client_ip):
        try:
            exp_s, mac = (value or "").split(".", 1)
            exp = int(exp_s)
        except ValueError:
            return False
        if exp <= self.clock() or exp > self.clock() + self.pass_ttl:
            return False
        return hmac.compare_digest(mac, self._pass_mac(exp, client_ip))

    def cached(self, key):
        with self.lock:
            hit = self.cache.get(key)
            if hit and self.clock() - hit[0] < self.cache_ttl:
                return hit[1]
        return None

    def reserve(self, host):
        """實際發起掃描前呼叫：檢查同目標與每日總量，通過才計數。"""
        now = self.clock()
        with self.lock:
            if not self.target_day.check(host, now):
                raise Rejected(429, "target_day", "這個網域今天的檢測次數已達上限，請改天再試")
            today = dt.date.fromtimestamp(now)
            if self.budget_day != today:
                self.budget_day, self.budget_used = today, 0
            if self.budget_used >= self.daily_budget:
                raise Rejected(503, "budget", "今天的總檢測額度已用完，請明天再試")
            self.target_day.add(host, now)
            self.budget_used += 1

    def store(self, key, env):
        with self.lock:
            self.cache[key] = (self.clock(), env)

    def _maybe_prune(self, now):
        if now - self._last_prune < 300:
            return
        self._last_prune = now
        for w in (self.ip_short, self.ip_long, self.target_day):
            w.prune(now)
        for k in [k for k, (t, _) in self.cache.items() if now - t >= self.cache_ttl]:
            del self.cache[k]
        self.purge_audit()

    # 稽核紀錄：每天一個 JSONL 檔，保存 retention_days 天
    def audit(self, **rec):
        if not self.audit_dir:
            return
        now = dt.datetime.fromtimestamp(self.clock()).astimezone()
        rec = {"ts": now.isoformat(timespec="seconds"), **rec}
        path = self.audit_dir / f"audit-{now.date().isoformat()}.jsonl"
        with self.lock, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def purge_audit(self):
        if not self.audit_dir:
            return
        cutoff = dt.date.fromtimestamp(self.clock()) - dt.timedelta(days=self.retention_days)
        for p in self.audit_dir.glob("audit-*.jsonl"):
            try:
                if dt.date.fromisoformat(p.stem[len("audit-"):]) < cutoff:
                    p.unlink()
            except ValueError:
                continue


def turnstile_verify(secret, token, remoteip, timeout=5):
    """Cloudflare Turnstile 伺服器端驗證。任何錯誤都視為失敗。"""
    data = urllib.parse.urlencode({"secret": secret, "response": token, "remoteip": remoteip}).encode()
    req = urllib.request.Request(TURNSTILE_VERIFY, data=data, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return bool(json.loads(r.read(65536)).get("success"))
    except Exception:
        return False


def client_ip(peer, headers, trusted):
    """只有直接連線的對象在信任清單內（例如本機的 cloudflared）時，才採用 CF-Connecting-IP。"""
    try:
        p = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if any(p in n for n in trusted):
        v = (headers.get("CF-Connecting-IP") or "").strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            pass
    return peer
