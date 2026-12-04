"""pqc-doctor 命令列。只掃描你有權限檢測的目標。

輸出語言：--lang zh|en；沒有指定時看 LC_ALL、LC_MESSAGES、LANG（zh* 為繁體中文，其他為英文），見 i18n.from_env。
"""

import argparse
import json
import os
import re
import sys

from . import cbom, gate, i18n, moda, passive, probe_tls, remedies, report, scan


# 說明與訊息。key 對應 argparse help 或 sys.exit／stderr 訊息
MSG = {
    "zh": {
        "desc": "TLS／SSH 後量子金鑰交換檢測與修補建議", "lang": "輸出語言（預設依 LC_ALL／LANG：zh* 為繁體中文，其他為英文）",
        "json": "輸出 JSON（- 為標準輸出）", "md": "輸出 Markdown", "html": "輸出 HTML", "csv": "輸出 CSV",
        "inventory": "輸出 NSA 盤點格式的 CSV（金鑰交換、簽章、憑證鏈、非 CNSA 項目、憑證到期日、負責人、處置分類）",
        "mitigation": "只輸出處置分類為「評估緩解計畫」的盤點列（連傳統基準都不到的舊系統）",
        "profile": "額外檢查：cnsa2＝CNSA 2.0（ML-KEM-1024、AES-256、ML-DSA-87），並檢查弱曲線、ffdhe、非 CNSA 1.0 的 TLS 1.2 套件與 TLS 1.0／1.1",
        "unverified": "顯示尚未經 lab 驗證的修補建議", "workers": "同時掃描數", "file": "目標清單檔",
        "scan": "TLS 主動握手（預設五種模式，--profile cnsa2 再加六種）", "targets": "host、host:port、https://host:port，或 smtp://、imap:// 等服務前綴（STARTTLS）",
        "sni": "指定 SNI（掃 IP 或原站時使用）", "timeout": "每次握手逾時秒數",
        "ssh": "SSH 金鑰交換探測（不登入）", "ssh_targets": "host 或 host:port（預設 22）",
        "ike": "IKEv2（IPsec VPN）金鑰交換探測：只送 IKE_SA_INIT，不認證、不建立通道", "ike_targets": "host 或 host:port（預設 UDP 500）",
        "ike_timeout": "每次交換等待回應的秒數",
        "diff": "比對兩次掃描的 JSON（--json 的輸出），列出改善、退步與改變", "d_old": "舊的掃描結果（JSON）", "d_new": "新的掃描結果（JSON）",
        "d_fail": "閘門條件：regressed（任一目標退步就以結束碼 3 結束）", "d_bad_json": "{path} 不是 pqc-doctor 的 JSON 報告",
        "passive": "分析 pcap 或 tshark 抽出的 TSV", "pcap": "pcap 檔", "parsed": "含 clienthello.tsv、serverhello.tsv 的目錄",
        "ex_start": "排除時段起點（epoch 秒，例如主動測試期間）", "ex_end": "排除時段終點（epoch 秒）", "no_src": "輸出不含來源 IP（per_src、client_no_pq_by_src），報告要給外部時使用",
        "fix": "查詢修補知識庫", "software": "條目 ID 或軟體名稱，例如 nginx", "list": "列出所有條目",
        "serve": "啟動網頁服務", "bind": "聽取位址", "port": "聽取埠",
        "allow": "允許掃描的 CIDR（內部模式）",
        "public": "公開模式：只檢測網域的 443、需 Turnstile、限次數與額度、寫稽核紀錄",
        "base_path": "公開模式掛在子路徑時使用，例如 /pqc",
        "sitekey": "Turnstile site key；secret 由環境變數 PQC_TURNSTILE_SECRET 提供",
        "no_ts": "停用 Turnstile（只限測試）", "trust_proxy": "信任其 CF-Connecting-IP 的直接連線來源 CIDR，預設只有本機",
        "budget": "每天實際檢測總數上限", "per_target": "同一網域每天實際檢測上限",
        "ip_10min": "每個來源 IP 每 10 分鐘檢測上限", "ip_day": "每個來源 IP 每天檢測上限",
        "pass_min": "Turnstile 通過後免再驗證的分鐘數（cookie），0 表示每次都驗證",
        "exclude": "排除名單（每行一個網域，含子網域）", "kill": "此檔案存在時暫停檢測",
        "audit": "稽核紀錄目錄（每天一個 JSONL）", "retention": "稽核紀錄保存天數",
        "contact": "排除申請與濫用通報的聯絡方式，顯示在條款頁",
        "public_url": "公開網址（例如 https://pqc.example.com），用於 og:url 與 og:image 的絕對網址",
        "brand_name": "營運者名稱，顯示在頁首與頁尾", "brand_url": "營運者網站，頁首與頁尾連結",
        "brand_dir": "品牌素材目錄：logo.(png|jpg|webp) 顯示在頁首與當 favicon，og.png（1200×630）當社群預覽圖",
        "mcp": "以 stdio 啟動 MCP 伺服器",
        "cbom": "輸出 CycloneDX 1.6 CBOM（JSON）：協定、演算法、憑證與公鑰元件，判定結果放在 pqc-doctor: 開頭的 properties",
        "moda": "輸出數產署《後量子密碼遷移指引》格式的加密資產清單（CSV，含 Excel 用的 BOM）；資料位置、機密性等欄位留給組織填寫",
        "fail_on": "閘門條件，逗號分隔：no-mlkem、high、medium、non-cnsa、cnsa2、mitigate、unreachable、cert-days=N；任一目標符合就以結束碼 3 結束",
        "starttls": "STARTTLS 協定：auto（預設，依 smtp://、imap:// 等前綴或埠號 25、587、143、110、21、389、5432、3306、5222 判斷）、none，或 " + "、".join(scan.STARTTLS),
        "wrote": "已寫入 {path}", "no_targets": "沒有目標", "verified": "已驗證", "unverified_tag": "未驗證",
        "not_found": "找不到 {name}，用 --list 查看", "need_software": "請指定條目，或用 --list 查看",
        "e_public_allow": "--public 不能與 --allow 同時使用：公開模式一律拒絕內部位址",
        "e_base": "--base-path 格式為 /pqc 這類路徑",
        "e_turnstile": "公開模式需要 Turnstile：設定環境變數 PQC_TURNSTILE_SECRET 與 --turnstile-sitekey（只在測試時用 --insecure-no-turnstile）",
        "e_public_url": "--public-url 格式為 https://pqc.example.com（不含路徑；子路徑用 --base-path）",
    },
    "en": {
        "desc": "Post-quantum key exchange checks for TLS and SSH, with remediation advice",
        "lang": "output language (default from LC_ALL/LANG: zh* gives Traditional Chinese, anything else English)",
        "json": "write JSON (- for standard output)", "md": "write Markdown", "html": "write HTML", "csv": "write CSV",
        "inventory": "write a CSV in NSA inventory format (key exchange, signatures, certificate chain, non-CNSA items, certificate expiry, owner, action)",
        "mitigation": "write only the inventory rows whose action is mitigate (legacy systems below even classical baselines)",
        "profile": "extra checks: cnsa2 = CNSA 2.0 (ML-KEM-1024, AES-256, ML-DSA-87), plus weaker curves, ffdhe, TLS 1.2 suites outside CNSA 1.0 and TLS 1.0/1.1",
        "unverified": "also show remediation advice not yet verified in the lab", "workers": "parallel scans", "file": "file with a list of targets",
        "scan": "active TLS handshakes (five modes by default, six more with --profile cnsa2)", "targets": "host, host:port, https://host:port, or a service prefix such as smtp:// or imap:// (STARTTLS)",
        "sni": "SNI to send (when scanning an IP address or an origin)", "timeout": "timeout per handshake, in seconds",
        "ssh": "SSH key exchange probe (no login)", "ssh_targets": "host or host:port (default 22)",
        "ike": "IKEv2 (IPsec VPN) key exchange probe: sends only IKE_SA_INIT, no authentication, no tunnel", "ike_targets": "host or host:port (default UDP 500)",
        "ike_timeout": "seconds to wait for each exchange",
        "diff": "compare two scans (JSON from --json) and list what improved, regressed or changed", "d_old": "older scan result (JSON)", "d_new": "newer scan result (JSON)",
        "d_fail": "gate condition: regressed (exit with code 3 if any target regressed)", "d_bad_json": "{path} is not a pqc-doctor JSON report",
        "passive": "analyze a pcap or TSV files extracted with tshark", "pcap": "pcap file", "parsed": "directory with clienthello.tsv and serverhello.tsv",
        "ex_start": "start of a period to exclude (epoch seconds, for example while active tests ran)", "ex_end": "end of the period to exclude (epoch seconds)", "no_src": "leave out source IPs (per_src, client_no_pq_by_src), for reports shared outside",
        "fix": "look up the remediation knowledge base", "software": "entry ID or software name, for example nginx", "list": "list all entries",
        "serve": "start the web service", "bind": "address to listen on", "port": "port to listen on",
        "allow": "CIDR allowed as a scan target (internal mode)",
        "public": "public mode: only port 443 of domain names, requires Turnstile, rate and budget limits, audit log",
        "base_path": "sub-path when public mode is mounted below the site root, for example /pqc",
        "sitekey": "Turnstile site key; the secret comes from the environment variable PQC_TURNSTILE_SECRET",
        "no_ts": "disable Turnstile (testing only)", "trust_proxy": "CIDR of direct peers whose CF-Connecting-IP is trusted; only localhost by default",
        "budget": "maximum actual scans per day", "per_target": "maximum actual scans per domain per day",
        "ip_10min": "maximum checks per source IP per 10 minutes", "ip_day": "maximum checks per source IP per day",
        "pass_min": "minutes a passed Turnstile check stays valid (cookie); 0 verifies every check",
        "exclude": "exclusion list (one domain per line, subdomains included)", "kill": "pause scanning while this file exists",
        "audit": "audit log directory (one JSONL file per day)", "retention": "days to keep audit logs",
        "contact": "contact for opt-out requests and abuse reports, shown on the terms page",
        "public_url": "public URL (for example https://pqc.example.com), used for absolute og:url and og:image",
        "brand_name": "operator name, shown in the header and footer", "brand_url": "operator website, linked from the header and footer",
        "brand_dir": "brand asset directory: logo.(png|jpg|webp) for the header and favicon, og.png (1200x630) for social previews",
        "mcp": "start the MCP server on stdio",
        "cbom": "write a CycloneDX 1.6 CBOM (JSON): protocol, algorithm, certificate and public key components, with the verdicts in properties named pqc-doctor:*",
        "moda": "write a cryptographic inventory in the layout of Taiwan's MODA post-quantum migration guideline (CSV with a BOM for Excel); data location, confidentiality and similar columns are left for the organization",
        "fail_on": "gate conditions, comma separated: no-mlkem, high, medium, non-cnsa, cnsa2, mitigate, unreachable, cert-days=N; exits with code 3 if any target matches",
        "starttls": "STARTTLS protocol: auto (default; decided by prefixes such as smtp:// and imap:// or by ports 25, 587, 143, 110, 21, 389, 5432, 3306, 5222), none, or one of " + ", ".join(scan.STARTTLS),
        "wrote": "wrote {path}", "no_targets": "no targets", "verified": "verified", "unverified_tag": "unverified",
        "not_found": "{name} not found; use --list to see the entries", "need_software": "name an entry, or use --list",
        "e_public_allow": "--public cannot be combined with --allow: public mode always rejects internal addresses",
        "e_base": "--base-path must be a path such as /pqc",
        "e_turnstile": "public mode needs Turnstile: set the environment variable PQC_TURNSTILE_SECRET and --turnstile-sitekey (use --insecure-no-turnstile only for testing)",
        "e_public_url": "--public-url must look like https://pqc.example.com (no path; use --base-path for a sub-path)",
    },
}


def _lang_from_argv(argv):
    """在建立 parser 之前決定語言，讓 --help 也用對的語言。"""
    for i, a in enumerate(argv):
        if a == "--lang" and i + 1 < len(argv) and argv[i + 1] in i18n.LANGS:
            return argv[i + 1]
        if a.startswith("--lang=") and a[7:] in i18n.LANGS:
            return a[7:]
    return i18n.from_env()


TAG_KEYS = scan.TAG_KEYS


def _load_targets(path, default_port, starttls=None):
    """每行：label host port [sni]，或單一 host[:port]（TLS 也接受 smtp://host 等服務前綴）。# 開頭為註解。
    行尾可加 owner=… priority=… vendor=… scenario=… depends=…（不含空白），寫進結果與盤點表，
    給 NSA 六步指引的排序與負責人追蹤、數產署加密資產清單的供應商、應用場景與依賴關係用。
    starttls 不是 None 時（TLS 掃描）依 scan.parse_endpoint 判斷每一行要不要走 STARTTLS。"""
    jobs = []
    with open(path) as f:
        lines = f.read().splitlines()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts, tags = [], {}
        for x in line.split():
            k, sep, v = x.partition("=")
            if sep and k in TAG_KEYS:
                tags[k] = v
            else:
                parts.append(x)
        if not parts:
            continue
        if len(parts) >= 3:
            job = dict(label=parts[0], host=parts[1], port=int(parts[2]), sni=parts[3] if len(parts) > 3 else None)
            if starttls is not None:
                job["starttls"] = scan.resolve_starttls(job["port"], starttls)
        elif starttls is not None:
            h, p, st = scan.parse_endpoint(parts[0], default_port, starttls)
            job = dict(label=None, host=h, port=p, sni=None, starttls=st)
        else:
            h, p = scan.parse_target(parts[0], default_port)
            job = dict(label=None, host=h, port=p, sni=None)
        if tags:
            job["tags"] = tags
        jobs.append(job)
    return jobs


def _gate(args):
    """解析 --fail-on；cnsa2 條件需要 --profile cnsa2。"""
    spec = getattr(args, "fail_on", None)
    if not spec:
        return None
    m = gate.MSG[args.lang]
    try:
        conds = gate.parse(spec, gate.SCAN_CONDITIONS)
    except ValueError as e:
        sys.exit(m["bad"].format(item=e, allowed=", ".join(gate.SCAN_CONDITIONS)))
    if any(n == "cnsa2" for n, _ in conds) and getattr(args, "profile", None) != "cnsa2":
        sys.exit(m["need_profile"])
    return conds


def _finish(env, args, conds):
    """輸出報告；有閘門條件時把結果寫進 env["gate"]，未通過以結束碼 3 結束。"""
    g = gate.check(env, conds) if conds else None
    _emit(env, args)
    if g:
        print(gate.summary(g, args.lang), file=sys.stderr)
        if g["failed"]:
            sys.exit(gate.EXIT_FAIL)


def _emit(env, args):
    wrote = False
    lang, m = args.lang, MSG[args.lang]
    for attr, fn in (("json", lambda e: json.dumps(e, ensure_ascii=False, indent=2)),
                     ("md", lambda e: report.markdown(e, lang)), ("html", lambda e: report.html_report(e, lang)),
                     ("csv", lambda e: report.to_csv(e, lang)), ("inventory", lambda e: report.to_inventory_csv(e, lang)),
                     ("mitigation", lambda e: report.to_inventory_csv(e, lang, only_action="mitigate")),
                     ("cbom", cbom.to_json), ("moda", lambda e: moda.to_csv(e, lang))):
        path = getattr(args, attr, None)
        if path:
            data = fn(env)
            if attr == "moda" and path != "-":
                data = "\ufeff" + data  # Excel 才會用 UTF-8 開啟
            if path == "-":
                sys.stdout.write(data + "\n")
                wrote = True
            else:
                open(path, "w").write(data)
                print(m["wrote"].format(path=path), file=sys.stderr)
    if not wrote:
        print(report.text(env, lang))


def cmd_scan(args):
    probe_tls.require_openssl(args.lang)
    conds = _gate(args)
    jobs = []
    for t in args.targets:
        h, p, st = scan.parse_endpoint(t, 443, args.starttls)
        jobs.append(dict(label=None, host=h, port=p, sni=args.sni, starttls=st))
    if args.file:
        jobs += _load_targets(args.file, 443, args.starttls)
    if not jobs:
        sys.exit(MSG[args.lang]["no_targets"])
    env = scan.envelope(scan.run([(scan.tls_one, dict(**j, include_unverified=args.include_unverified, timeout=args.timeout,
                                                      profile=args.profile)) for j in jobs], args.workers))
    _finish(env, args, conds)


def cmd_ssh(args):
    jobs = []
    for t in args.targets:
        h, p = scan.parse_target(t, 22)
        jobs.append(dict(label=None, host=h, port=p))
    if args.file:
        jobs += [{k: j[k] for k in ("label", "host", "port", "tags") if k in j} for j in _load_targets(args.file, 22)]
    conds = _gate(args)
    env = scan.envelope(scan.run([(scan.ssh_one, dict(**j, include_unverified=args.include_unverified, profile=args.profile))
                                  for j in jobs], args.workers))
    _finish(env, args, conds)


def cmd_ike(args):
    conds = _gate(args)
    jobs = []
    for t in args.targets:
        h, p = scan.parse_target(t, 500)
        jobs.append(dict(label=None, host=h, port=p))
    if args.file:
        jobs += [{k: j[k] for k in ("label", "host", "port", "tags") if k in j} for j in _load_targets(args.file, 500)]
    if not jobs:
        sys.exit(MSG[args.lang]["no_targets"])
    env = scan.envelope(scan.run([(scan.ike_one, dict(**j, include_unverified=args.include_unverified, profile=args.profile,
                                                      timeout=args.timeout)) for j in jobs], args.workers))
    _finish(env, args, conds)


def cmd_diff(args):
    from . import diff
    m = MSG[args.lang]
    envs = []
    for path in (args.old, args.new):
        try:
            with open(path, encoding="utf-8") as f:
                e = json.load(f)
        except (OSError, ValueError):
            sys.exit(m["d_bad_json"].format(path=path))
        if not isinstance(e, dict) or not str(e.get("schema", "")).startswith("pqc-doctor/") or not isinstance(e.get("results"), list):
            sys.exit(m["d_bad_json"].format(path=path))
        envs.append(e)
    conds = None
    if args.fail_on:
        try:
            conds = gate.parse(args.fail_on, gate.DIFF_CONDITIONS)
        except ValueError as e:
            sys.exit(gate.MSG[args.lang]["bad"].format(item=e, allowed=", ".join(gate.DIFF_CONDITIONS)))
    d = diff.diff(*envs)
    wrote = False
    for attr, fn in (("json", lambda x: json.dumps(x, ensure_ascii=False, indent=2)), ("md", lambda x: diff.markdown(x, args.lang))):
        path = getattr(args, attr)
        if path:
            data = fn(d)
            if path == "-":
                sys.stdout.write(data + "\n")
                wrote = True
            else:
                open(path, "w").write(data)
                print(m["wrote"].format(path=path), file=sys.stderr)
    if not wrote:
        print(diff.text(d, args.lang))
    if conds and d["summary"]["regressed"]:
        sys.exit(gate.EXIT_FAIL)


def cmd_passive(args):
    ex = (args.exclude_start, args.exclude_end) if args.exclude_start else None
    res = passive.analyze(pcap=args.pcap, parsed_dir=args.parsed, exclude=ex, include_src=not args.no_src)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_fix(args):
    m = MSG[args.lang]
    if args.list:
        for rid, r in remedies.load_all().items():
            name = i18n.remedy(r)["name"] if args.lang == "en" else r["name"]
            print(f"{rid:21s} {m['verified'] if r.get('verified') else m['unverified_tag']:10s} {name}")
        return
    if not args.software:
        sys.exit(m["need_software"])
    r = remedies.get(args.software)
    if not r:
        sys.exit(m["not_found"].format(name=args.software))
    print(report._md_rec(r, args.lang))


def cmd_serve(args):
    from . import public, web
    m = MSG[args.lang]
    pub = None
    if args.public:
        if args.allow:
            sys.exit(m["e_public_allow"])
        base = (args.base_path or "").rstrip("/")
        if base and not re.fullmatch(r"(/[A-Za-z0-9._-]+)+", base):
            sys.exit(m["e_base"])
        secret = os.environ.get("PQC_TURNSTILE_SECRET")
        if not (secret and args.turnstile_sitekey) and not args.insecure_no_turnstile:
            sys.exit(m["e_turnstile"])
        if args.insecure_no_turnstile:
            secret = None
        guard = public.Guard(daily_budget=args.daily_budget, per_target_day=args.per_target_day,
                             ip_10min=args.ip_10min, ip_day=args.ip_day, pass_ttl=max(args.pass_minutes, 0) * 60,
                             exclude_file=args.exclude_file, kill_file=args.kill_file, audit_dir=args.audit_dir,
                             retention_days=args.retention_days, turnstile_secret=secret)
        public_url = (args.public_url or "").rstrip("/")
        if public_url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", public_url):
            sys.exit(m["e_public_url"])
        pub = web.PublicConfig(guard, sitekey=args.turnstile_sitekey if secret else None,
                               trusted=args.trust_proxy or ["127.0.0.1/32", "::1/128"], contact=args.contact, base=base,
                               public_url=public_url, brand_name=args.brand_name, brand_url=args.brand_url,
                               assets=web.load_brand(args.brand_dir, args.lang))
    web.serve(args.bind, args.port, args.allow, pub=pub, lang=args.lang)


def cmd_mcp(args):
    from . import mcp_server
    mcp_server.main(args.lang)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    lang = _lang_from_argv(argv)
    m = MSG[lang]
    ap = argparse.ArgumentParser(prog="pqc-doctor", description=m["desc"])
    ap.add_argument("--lang", choices=i18n.LANGS, default=lang, help=m["lang"])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, key):
        p = sub.add_parser(name, help=m[key], description=m[key])
        p.add_argument("--lang", choices=i18n.LANGS, default=argparse.SUPPRESS, help=m["lang"])
        return p

    def outputs(p):
        p.add_argument("--json", metavar="PATH", help=m["json"]); p.add_argument("--md", metavar="PATH", help=m["md"])
        p.add_argument("--html", metavar="PATH", help=m["html"]); p.add_argument("--csv", metavar="PATH", help=m["csv"])
        p.add_argument("--inventory", metavar="PATH", help=m["inventory"])
        p.add_argument("--mitigation", metavar="PATH", help=m["mitigation"])
        p.add_argument("--cbom", metavar="PATH", help=m["cbom"])
        p.add_argument("--moda", metavar="PATH", help=m["moda"])
        p.add_argument("--profile", choices=scan.PROFILES, help=m["profile"])
        p.add_argument("--include-unverified", action="store_true", help=m["unverified"])
        p.add_argument("--workers", type=int, default=6, help=m["workers"])
        p.add_argument("-f", "--file", help=m["file"])
        p.add_argument("--fail-on", metavar="CONDITIONS", help=m["fail_on"])

    p = add("scan", "scan")
    p.add_argument("targets", nargs="*", help=m["targets"])
    p.add_argument("--starttls", default="auto", choices=("auto", "none") + scan.STARTTLS, help=m["starttls"])
    p.add_argument("--sni", help=m["sni"])
    p.add_argument("--timeout", type=int, default=12, help=m["timeout"])
    outputs(p); p.set_defaults(fn=cmd_scan)

    p = add("ssh", "ssh")
    p.add_argument("targets", nargs="*", help=m["ssh_targets"])
    outputs(p); p.set_defaults(fn=cmd_ssh)

    p = add("ike", "ike")
    p.add_argument("targets", nargs="*", help=m["ike_targets"])
    p.add_argument("--timeout", type=int, default=6, help=m["ike_timeout"])
    outputs(p)
    p.set_defaults(fn=cmd_ike)

    p = add("diff", "diff")
    p.add_argument("old", help=m["d_old"]); p.add_argument("new", help=m["d_new"])
    p.add_argument("--json", metavar="PATH", help=m["json"]); p.add_argument("--md", metavar="PATH", help=m["md"])
    p.add_argument("--fail-on", metavar="regressed", help=m["d_fail"])
    p.set_defaults(fn=cmd_diff)

    p = add("passive", "passive")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--pcap", help=m["pcap"]); g.add_argument("--parsed", help=m["parsed"])
    p.add_argument("--exclude-start", type=float, help=m["ex_start"]); p.add_argument("--exclude-end", type=float, help=m["ex_end"])
    p.add_argument("--no-src", action="store_true", help=m["no_src"])
    p.set_defaults(fn=cmd_passive)

    p = add("fix", "fix")
    p.add_argument("software", nargs="?", help=m["software"]); p.add_argument("--list", action="store_true", help=m["list"])
    p.set_defaults(fn=cmd_fix)

    p = add("serve", "serve")
    p.add_argument("--bind", default="127.0.0.1", help=m["bind"]); p.add_argument("--port", type=int, default=8792, help=m["port"])
    p.add_argument("--allow", action="append", default=[], help=m["allow"])
    p.add_argument("--public", action="store_true", help=m["public"])
    p.add_argument("--base-path", default="", help=m["base_path"])
    p.add_argument("--turnstile-sitekey", help=m["sitekey"])
    p.add_argument("--insecure-no-turnstile", action="store_true", help=m["no_ts"])
    p.add_argument("--trust-proxy", action="append", help=m["trust_proxy"])
    p.add_argument("--daily-budget", type=int, default=500, help=m["budget"])
    p.add_argument("--per-target-day", type=int, default=10, help=m["per_target"])
    p.add_argument("--ip-10min", type=int, default=10, help=m["ip_10min"])
    p.add_argument("--ip-day", type=int, default=50, help=m["ip_day"])
    p.add_argument("--pass-minutes", type=int, default=30, help=m["pass_min"])
    p.add_argument("--exclude-file", help=m["exclude"])
    p.add_argument("--kill-file", help=m["kill"])
    p.add_argument("--audit-dir", help=m["audit"])
    p.add_argument("--retention-days", type=int, default=30, help=m["retention"])
    p.add_argument("--contact", default="", help=m["contact"])
    p.add_argument("--public-url", default="", help=m["public_url"])
    p.add_argument("--brand-name", default="", help=m["brand_name"])
    p.add_argument("--brand-url", default="", help=m["brand_url"])
    p.add_argument("--brand-dir", help=m["brand_dir"])
    p.set_defaults(fn=cmd_serve)

    p = add("mcp", "mcp")
    p.set_defaults(fn=cmd_mcp)

    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except (RuntimeError, ValueError) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
