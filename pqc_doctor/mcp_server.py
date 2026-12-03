"""最小化 MCP 伺服器（stdio、JSON-RPC 2.0），不依賴第三方套件。

工具：scan_tls、scan_ssh、recommend_fix、list_remedies、analyze_pcap。
只能掃描使用者有權限檢測的目標；工具描述中已寫明，代理人應先向使用者確認。
"""

import json
import sys

from . import __version__, passive, probe_tls, remedies, report, scan

PROTOCOL_DEFAULT = "2025-06-18"
AUTH_NOTE = "只掃描使用者擁有或已取得授權的目標；不確定時先問使用者。"

INSTRUCTIONS = (
    "報告時把金鑰交換、協定底線（TLS 1.2 無法承載混合群組）、憑證簽章三軸分開說明，不要給單一的 ready／not ready。"
    "HRR 欄位只描述伺服器在用戶端只預送 X25519 時是否要求改送 ML-KEM，影響的是被動盤點的判讀，與協定降級無關。"
    "finding 的 high／medium 是對伺服器管理者的修補優先度，掃描第三方服務時改說「該服務尚未支援」。"
    "withheld 列出的是尚未經 lab 驗證的修補條目，不要當成建議。"
    "verdict.inventory 是 NSA 2026-12 公告要求的盤點欄位；non_cnsa 只表示 CNSA 1.0 與 2.0 都未核准，"
    "不要說成「已被攻破」。P-256、X25519、Ed25519 是否已被攻破沒有公開證據，只是部分專家的推論。"
    "混合群組 X25519MLKEM768 的安全性取決於 ML-KEM，仍是建議的金鑰交換；CNSA 2.0 另外要求 ML-KEM-1024，只在 profile=cnsa2 時檢查。"
)
PROFILE_PROP = {"type": "string", "enum": ["cnsa2"], "description": "額外檢查設定檔：cnsa2＝CNSA 2.0（給國家安全系統或其供應鏈）"}

TOOLS = [
    {"name": "scan_tls",
     "description": "對 TLS 服務做匿名握手（預設、只給 ML-KEM、只給傳統群組、HRR 測試、TLS 1.2 DHE），判定金鑰交換、協定底線與憑證三軸，產出 NSA 盤點欄位，並依偵測到的伺服器軟體附上經 lab 驗證的修補建議。" + AUTH_NOTE,
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"}, "description": "host、host:port 或 https://host:port"},
         "sni": {"type": "string", "description": "掃 IP 或 CDN 後方原站時指定的 SNI"},
         "include_unverified": {"type": "boolean", "default": False},
         "profile": PROFILE_PROP},
         "required": ["targets"]}},
    {"name": "scan_ssh",
     "description": "讀取 SSH 伺服器 KEXINIT 提供的金鑰交換與主機金鑰演算法清單，判定是否支援 mlkem768x25519-sha256（FIPS 203）或僅 sntrup761，以及是否提供 ML-DSA 主機金鑰。不嘗試登入。" + AUTH_NOTE,
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"}, "description": "host 或 host:port（預設 22）"},
         "profile": PROFILE_PROP},
         "required": ["targets"]}},
    {"name": "recommend_fix",
     "description": "查詢特定軟體的 PQC 修補步驟、設定片段、陷阱與驗證方式。software 可用 list_remedies 取得。",
     "inputSchema": {"type": "object", "properties": {"software": {"type": "string"}}, "required": ["software"]}},
    {"name": "list_remedies",
     "description": "列出修補知識庫的條目與驗證狀態。",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "analyze_pcap",
     "description": "分析伺服器端可讀取的 pcap（或 tshark 已抽出的 TSV 目錄），統計用戶端宣告與最終協商的群組。被動結果只能說『有觀察到／沒觀察到』，看不到 QUIC 與時間窗外的服務。",
     "inputSchema": {"type": "object", "properties": {
         "pcap": {"type": "string"}, "parsed_dir": {"type": "string"},
         "exclude_start": {"type": "number"}, "exclude_end": {"type": "number"}}}},
]


def _text(s, structured=None, is_error=False):
    r = {"content": [{"type": "text", "text": s}], "isError": is_error}
    if structured is not None:
        r["structuredContent"] = structured
    return r


def _profile(args):
    p = args.get("profile")
    if p and p not in scan.PROFILES:
        raise ValueError(f"profile 只能是 {', '.join(scan.PROFILES)}")
    return p or None


def call(name, args):
    if name == "scan_tls":
        probe_tls.require_openssl()
        jobs = []
        for t in args.get("targets", [])[:20]:
            h, p = scan.parse_target(t, 443)
            jobs.append((scan.tls_one, dict(host=h, port=p, sni=args.get("sni"), include_unverified=bool(args.get("include_unverified")),
                                            profile=_profile(args))))
        env = scan.envelope(scan.run(jobs))
        return _text(report.markdown(env), env)
    if name == "scan_ssh":
        jobs = []
        for t in args.get("targets", [])[:20]:
            h, p = scan.parse_target(t, 22)
            jobs.append((scan.ssh_one, dict(host=h, port=p, profile=_profile(args))))
        env = scan.envelope(scan.run(jobs))
        return _text(report.markdown(env), env)
    if name == "recommend_fix":
        r = remedies.get(args.get("software", ""))
        if not r:
            return _text(f"找不到 {args.get('software')}。可用：{', '.join(remedies.load_all())}", is_error=True)
        return _text(report._md_rec(r), r)
    if name == "list_remedies":
        rows = [{"id": k, "name": r["name"], "protocol": r["protocol"], "verified": r["verified"], "verified_on": r.get("verified_on", "")}
                for k, r in remedies.load_all().items()]
        return _text("\n".join(f"- {x['id']}：{x['name']}（{'已驗證' if x['verified'] else '未驗證'}）" for x in rows), {"remedies": rows})
    if name == "analyze_pcap":
        ex = (args["exclude_start"], args["exclude_end"]) if args.get("exclude_start") else None
        if not (args.get("pcap") or args.get("parsed_dir")):
            return _text("需要 pcap 或 parsed_dir", is_error=True)
        res = passive.analyze(pcap=args.get("pcap"), parsed_dir=args.get("parsed_dir"), exclude=ex)
        return _text(json.dumps(res, ensure_ascii=False, indent=2), res)
    return _text(f"未知工具 {name}", is_error=True)


def handle(msg):
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_DEFAULT,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "pqc-doctor", "version": __version__},
            "instructions": "TLS／SSH 後量子金鑰交換檢測與修補建議。" + AUTH_NOTE + INSTRUCTIONS}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            result = call(params.get("name"), params.get("arguments") or {})
        except Exception as e:  # 工具錯誤回給代理人，不中斷伺服器
            result = _text(f"執行失敗：{e}", is_error=True)
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if mid is None:  # notification
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
