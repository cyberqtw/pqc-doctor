"""最小化 MCP 伺服器（stdio、JSON-RPC 2.0），不依賴第三方套件。

工具：scan_tls、scan_ssh、recommend_fix、list_remedies、analyze_pcap。
只能掃描使用者有權限檢測的目標；工具描述中已寫明，代理人應先向使用者確認。
工具描述與 instructions 用英文（代理人不分語言都讀得懂）；回傳文字的語言由工具參數 lang 或伺服器語系（i18n.from_env）決定。
"""

import json
import sys

from . import __version__, i18n, passive, probe_tls, remedies, report, scan

PROTOCOL_DEFAULT = "2025-06-18"
AUTH_NOTE = " Only scan targets the user owns or is authorized to test; ask the user first when unsure."

INSTRUCTIONS = (
    "Report key exchange, the protocol floor (TLS 1.2 cannot carry hybrid groups) and certificate signatures as separate axes; do not give a single ready/not ready verdict. "
    "The HRR field only describes whether the server asks for ML-KEM when the client pre-sends only an X25519 share; it matters for reading passive inventories and has nothing to do with protocol downgrade. "
    "Finding levels high/medium are remediation priorities for the server's administrator; when scanning a third-party service, say that the service does not support it yet. "
    "withheld lists remediation entries not yet verified in the lab; do not present them as advice. "
    "verdict.inventory holds the inventory fields asked for by the NSA December 2026 advisory; non_cnsa only means approved by neither CNSA 1.0 nor CNSA 2.0, "
    "never call it broken. There is no public evidence that P-256, X25519 or Ed25519 are broken; that is only some experts' speculation. "
    "The security of the hybrid group X25519MLKEM768 rests on ML-KEM and it remains the recommended key exchange; CNSA 2.0 additionally requires ML-KEM-1024, checked only with profile=cnsa2. "
    "verdict.nsa maps each result to the NSA six-step guidance (1 inventory, 2 TLS, 3 roots of trust, 4 certificates, 5 software, 6 contain and monitor) "
    "and gives an action: mitigate (below even classical baselines; if the system cannot be updated, plan isolation and monitoring), upgrade (software lacks post-quantum key exchange), "
    "enable (settings only), reissue (certificate or host key), ok. The action is inferred from what the scan sees; the administrator decides whether a system really cannot be updated. "
    "With profile=cnsa2, cnsa2.weak_accepted lists weaker options the server still accepts (X25519/P-256 alone, ffdhe, TLS 1.2 suites outside CNSA 1.0, TLS 1.0/1.1); "
    "removing X25519 and P-256 is only for national security systems, never advise it for ordinary public websites. "
    "Every tool takes an optional lang (en or zh, Traditional Chinese) for the text it returns; answer in the user's language either way."
)
PROFILE_PROP = {"type": "string", "enum": ["cnsa2"], "description": "extra check profile: cnsa2 = CNSA 2.0 (for national security systems and their supply chain)"}
LANG_PROP = {"type": "string", "enum": ["en", "zh"], "description": "language of the returned text (zh = Traditional Chinese); defaults to the server's locale"}

TOOLS = [
    {"name": "scan_tls",
     "description": "Anonymous TLS handshakes (default, ML-KEM only, classical only, HRR test, TLS 1.2 DHE) that judge key exchange, protocol floor and certificate separately, "
                    "produce the NSA inventory fields and an NSA six-step action, and attach lab-verified remediation advice for the detected server software. "
                    "profile=cnsa2 adds six handshakes, including checks for weaker curves, ffdhe, TLS 1.2 suites outside CNSA 1.0 and TLS 1.0/1.1." + AUTH_NOTE,
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"},
                     "description": "host, host:port or https://host:port; smtp://, submission://, imap://, pop3://, ldap://, postgres:// and similar prefixes, "
                                    "or ports 25, 587, 143, 110, 21, 389, 5432, 3306 and 5222, use STARTTLS"},
         "sni": {"type": "string", "description": "SNI to send when scanning an IP address or an origin behind a CDN"},
         "starttls": {"type": "string", "enum": ["auto", "none", *scan.STARTTLS], "default": "auto",
                      "description": "STARTTLS protocol; auto decides by prefix or port"},
         "include_unverified": {"type": "boolean", "default": False},
         "profile": PROFILE_PROP, "lang": LANG_PROP},
         "required": ["targets"]}},
    {"name": "scan_ssh",
     "description": "Reads the key exchange and host key algorithm lists from the SSH server's KEXINIT and judges whether it supports mlkem768x25519-sha256 (FIPS 203) "
                    "or only sntrup761, and whether it offers ML-DSA host keys. Never attempts to log in." + AUTH_NOTE,
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"}, "description": "host or host:port (default 22)"},
         "profile": PROFILE_PROP, "lang": LANG_PROP},
         "required": ["targets"]}},
    {"name": "scan_ike",
     "description": "Sends only IKE_SA_INIT (UDP 500) to an IKEv2 / IPsec VPN responder and reports which proposal it selects: whether it picks an ML-KEM additional key exchange (RFC 9370), "
                    "whether it still accepts MODP 1024/1536 or 3DES/SHA-1, and with profile=cnsa2 whether it accepts a mandatory ML-KEM-1024. No authentication, no tunnel. "
                    "kex=no_common means every modern proposal was rejected, which often only means the responder accepts configured peers; do not call it insecure." + AUTH_NOTE,
     "inputSchema": {"type": "object", "properties": {
         "targets": {"type": "array", "items": {"type": "string"}, "description": "host or host:port (default UDP 500)"},
         "profile": PROFILE_PROP, "lang": LANG_PROP},
         "required": ["targets"]}},
    {"name": "recommend_fix",
     "description": "Looks up PQC remediation steps, configuration snippets, pitfalls and verification for a given software. Get the software IDs from list_remedies.",
     "inputSchema": {"type": "object", "properties": {"software": {"type": "string"}, "lang": LANG_PROP}, "required": ["software"]}},
    {"name": "list_remedies",
     "description": "Lists the remediation knowledge base entries and their verification status.",
     "inputSchema": {"type": "object", "properties": {"lang": LANG_PROP}}},
    {"name": "analyze_pcap",
     "description": "Analyzes a pcap readable on the server (or a directory of TSV files already extracted with tshark) and counts the groups offered by clients and finally negotiated, "
                    "for TLS over TCP and QUIC (by_transport), plus SSH KEXINIT negotiation in the ssh field (this is the monitoring part of NSA step 6). "
                    "Passive results can only say observed or not observed; they cannot see QUIC or services outside the capture window. "
                    "per_src and client_no_pq_by_src list source IPs so you can tell which device lacks PQC; set include_src to false to leave them out.",
     "inputSchema": {"type": "object", "properties": {
         "pcap": {"type": "string"}, "parsed_dir": {"type": "string"},
         "exclude_start": {"type": "number"}, "exclude_end": {"type": "number"},
         "include_src": {"type": "boolean", "description": "Include source IPs (default true)."}}}},
]

MSG = {"zh": {"not_found": "找不到 {name}。可用：{ids}", "verified": "已驗證", "unverified": "未驗證", "need_pcap": "需要 pcap 或 parsed_dir",
              "unknown": "未知工具 {name}", "failed": "執行失敗：{err}", "profile": "profile 只能是 {p}", "lang": "lang 只能是 en 或 zh"},
       "en": {"not_found": "{name} not found. Available: {ids}", "verified": "verified", "unverified": "unverified", "need_pcap": "pcap or parsed_dir is required",
              "unknown": "unknown tool {name}", "failed": "failed: {err}", "profile": "profile can only be {p}", "lang": "lang must be en or zh"}}

DEFAULT_LANG = i18n.from_env()


def _text(s, structured=None, is_error=False):
    r = {"content": [{"type": "text", "text": s}], "isError": is_error}
    if structured is not None:
        r["structuredContent"] = structured
    return r


def _lang(args):
    lang = args.get("lang") or DEFAULT_LANG
    if lang not in i18n.LANGS:
        raise ValueError(MSG[DEFAULT_LANG]["lang"])
    return lang


def _profile(args, lang):
    p = args.get("profile")
    if p and p not in scan.PROFILES:
        raise ValueError(MSG[lang]["profile"].format(p=", ".join(scan.PROFILES)))
    return p or None


def call(name, args):
    lang = _lang(args)
    m = MSG[lang]
    if name == "scan_tls":
        probe_tls.require_openssl(lang)
        jobs = []
        for t in args.get("targets", [])[:20]:
            h, p, st = scan.parse_endpoint(t, 443, args.get("starttls") or "auto")
            jobs.append((scan.tls_one, dict(host=h, port=p, sni=args.get("sni"), include_unverified=bool(args.get("include_unverified")),
                                            profile=_profile(args, lang), starttls=st)))
        env = scan.envelope(scan.run(jobs))
        return _text(report.markdown(env, lang), env)
    if name == "scan_ssh":
        jobs = []
        for t in args.get("targets", [])[:20]:
            h, p = scan.parse_target(t, 22)
            jobs.append((scan.ssh_one, dict(host=h, port=p, profile=_profile(args, lang))))
        env = scan.envelope(scan.run(jobs))
        return _text(report.markdown(env, lang), env)
    if name == "scan_ike":
        jobs = []
        for t in args.get("targets", [])[:20]:
            h, p = scan.parse_target(t, 500)
            jobs.append((scan.ike_one, dict(host=h, port=p, profile=_profile(args, lang))))
        env = scan.envelope(scan.run(jobs))
        return _text(report.markdown(env, lang), env)
    if name == "recommend_fix":
        r = remedies.get(args.get("software", ""))
        if not r:
            return _text(m["not_found"].format(name=args.get("software"), ids=", ".join(remedies.load_all())), is_error=True)
        return _text(report._md_rec(r, lang), i18n.remedy(r) if lang == "en" else r)
    if name == "list_remedies":
        rows = [{"id": k, "name": (i18n.remedy(r) if lang == "en" else r)["name"], "protocol": r["protocol"], "verified": r["verified"],
                 "verified_on": (i18n.remedy(r) if lang == "en" else r).get("verified_on", "")}
                for k, r in remedies.load_all().items()]
        sep = (": ", " (", ")") if lang == "en" else ("：", "（", "）")
        return _text("\n".join(f"- {x['id']}{sep[0]}{x['name']}{sep[1]}{m['verified'] if x['verified'] else m['unverified']}{sep[2]}" for x in rows),
                     {"remedies": rows})
    if name == "analyze_pcap":
        ex = (args["exclude_start"], args["exclude_end"]) if args.get("exclude_start") else None
        if not (args.get("pcap") or args.get("parsed_dir")):
            return _text(m["need_pcap"], is_error=True)
        res = passive.analyze(pcap=args.get("pcap"), parsed_dir=args.get("parsed_dir"), exclude=ex,
                              include_src=args.get("include_src", True) is not False)
        return _text(json.dumps(res, ensure_ascii=False, indent=2), res)
    return _text(m["unknown"].format(name=name), is_error=True)


def handle(msg):
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_DEFAULT,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "pqc-doctor", "version": __version__},
            "instructions": "Post-quantum key exchange checks for TLS and SSH, with remediation advice." + AUTH_NOTE + " " + INSTRUCTIONS}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            result = call(params.get("name"), params.get("arguments") or {})
        except Exception as e:  # 工具錯誤回給代理人，不中斷伺服器
            result = _text(MSG[DEFAULT_LANG]["failed"].format(err=e), is_error=True)
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if mid is None:  # notification
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main(lang=None):
    global DEFAULT_LANG
    if lang in i18n.LANGS:
        DEFAULT_LANG = lang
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
