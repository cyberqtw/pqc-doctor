"""pqc-doctor 命令列。只掃描你有權限檢測的目標。"""

import argparse
import json
import os
import re
import sys

from . import passive, probe_tls, remedies, report, scan


def _load_targets(path, default_port):
    """每行：label host port [sni]，或單一 host[:port]。# 開頭為註解。"""
    jobs = []
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            jobs.append(dict(label=parts[0], host=parts[1], port=int(parts[2]), sni=parts[3] if len(parts) > 3 else None))
        else:
            h, p = scan.parse_target(parts[0], default_port)
            jobs.append(dict(label=None, host=h, port=p, sni=None))
    return jobs


def _emit(env, args):
    wrote = False
    for attr, fn in (("json", lambda e: json.dumps(e, ensure_ascii=False, indent=2)), ("md", report.markdown),
                     ("html", report.html_report), ("csv", report.to_csv),
                     ("inventory", report.to_inventory_csv)):
        path = getattr(args, attr, None)
        if path:
            data = fn(env)
            if path == "-":
                sys.stdout.write(data + "\n")
                wrote = True
            else:
                open(path, "w").write(data)
                print(f"已寫入 {path}", file=sys.stderr)
    if not wrote:
        print(report.text(env))


def cmd_scan(args):
    probe_tls.require_openssl()
    jobs = []
    for t in args.targets:
        h, p = scan.parse_target(t, 443)
        jobs.append(dict(label=None, host=h, port=p, sni=args.sni))
    if args.file:
        jobs += _load_targets(args.file, 443)
    if not jobs:
        sys.exit("沒有目標")
    env = scan.envelope(scan.run([(scan.tls_one, dict(**j, include_unverified=args.include_unverified, timeout=args.timeout,
                                                      profile=args.profile)) for j in jobs], args.workers))
    _emit(env, args)


def cmd_ssh(args):
    jobs = []
    for t in args.targets:
        h, p = scan.parse_target(t, 22)
        jobs.append(dict(label=None, host=h, port=p))
    if args.file:
        jobs += [dict(label=j["label"], host=j["host"], port=j["port"]) for j in _load_targets(args.file, 22)]
    env = scan.envelope(scan.run([(scan.ssh_one, dict(**j, include_unverified=args.include_unverified, profile=args.profile))
                                  for j in jobs], args.workers))
    _emit(env, args)


def cmd_passive(args):
    ex = (args.exclude_start, args.exclude_end) if args.exclude_start else None
    res = passive.analyze(pcap=args.pcap, parsed_dir=args.parsed, exclude=ex)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_fix(args):
    if args.list:
        for rid, r in remedies.load_all().items():
            print(f"{rid:14s} {'已驗證' if r.get('verified') else '未驗證'}  {r['name']}")
        return
    r = remedies.get(args.software)
    if not r:
        sys.exit(f"找不到 {args.software}，用 --list 查看")
    print(report._md_rec(r))


def cmd_serve(args):
    from . import public, web
    pub = None
    if args.public:
        if args.allow:
            sys.exit("--public 不能與 --allow 同時使用：公開模式一律拒絕內部位址")
        base = (args.base_path or "").rstrip("/")
        if base and not re.fullmatch(r"(/[A-Za-z0-9._-]+)+", base):
            sys.exit("--base-path 格式為 /pqc 這類路徑")
        secret = os.environ.get("PQC_TURNSTILE_SECRET")
        if not (secret and args.turnstile_sitekey) and not args.insecure_no_turnstile:
            sys.exit("公開模式需要 Turnstile：設定環境變數 PQC_TURNSTILE_SECRET 與 --turnstile-sitekey（只在測試時用 --insecure-no-turnstile）")
        if args.insecure_no_turnstile:
            secret = None
        guard = public.Guard(daily_budget=args.daily_budget, per_target_day=args.per_target_day,
                             exclude_file=args.exclude_file, kill_file=args.kill_file, audit_dir=args.audit_dir,
                             retention_days=args.retention_days, turnstile_secret=secret)
        public_url = (args.public_url or "").rstrip("/")
        if public_url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", public_url):
            sys.exit("--public-url 格式為 https://pqc.example.com（不含路徑；子路徑用 --base-path）")
        pub = web.PublicConfig(guard, sitekey=args.turnstile_sitekey if secret else None,
                               trusted=args.trust_proxy or ["127.0.0.1/32", "::1/128"], contact=args.contact, base=base,
                               public_url=public_url, brand_name=args.brand_name, brand_url=args.brand_url,
                               assets=web.load_brand(args.brand_dir))
    web.serve(args.bind, args.port, args.allow, pub=pub)


def cmd_mcp(args):
    from . import mcp_server
    mcp_server.main()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqc-doctor", description="TLS／SSH 後量子金鑰交換檢測與修補建議")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def outputs(p):
        p.add_argument("--json"); p.add_argument("--md"); p.add_argument("--html"); p.add_argument("--csv")
        p.add_argument("--inventory", help="輸出 NSA 盤點格式的 CSV（金鑰交換、簽章、憑證鏈、非 CNSA 項目）")
        p.add_argument("--profile", choices=scan.PROFILES, help="額外檢查：cnsa2＝CNSA 2.0（ML-KEM-1024、AES-256、ML-DSA-87）")
        p.add_argument("--include-unverified", action="store_true", help="顯示尚未經 lab 驗證的修補建議")
        p.add_argument("--workers", type=int, default=6)
        p.add_argument("-f", "--file", help="目標清單檔")

    p = sub.add_parser("scan", help="TLS 主動握手（預設五種模式，--profile cnsa2 再加兩種）")
    p.add_argument("targets", nargs="*")
    p.add_argument("--sni", help="指定 SNI（掃 IP 或原站時使用）")
    p.add_argument("--timeout", type=int, default=12)
    outputs(p); p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("ssh", help="SSH 金鑰交換探測（不登入）")
    p.add_argument("targets", nargs="*")
    outputs(p); p.set_defaults(fn=cmd_ssh)

    p = sub.add_parser("passive", help="分析 pcap 或 tshark 抽出的 TSV")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--pcap"); g.add_argument("--parsed", help="含 clienthello.tsv、serverhello.tsv 的目錄")
    p.add_argument("--exclude-start", type=float); p.add_argument("--exclude-end", type=float)
    p.set_defaults(fn=cmd_passive)

    p = sub.add_parser("fix", help="查詢修補知識庫")
    p.add_argument("software", nargs="?"); p.add_argument("--list", action="store_true")
    p.set_defaults(fn=cmd_fix)

    p = sub.add_parser("serve", help="啟動網頁服務")
    p.add_argument("--bind", default="127.0.0.1"); p.add_argument("--port", type=int, default=8792)
    p.add_argument("--allow", action="append", default=[], help="允許掃描的 CIDR（內部模式）")
    p.add_argument("--public", action="store_true", help="公開模式：只檢測網域的 443、需 Turnstile、限次數與額度、寫稽核紀錄")
    p.add_argument("--base-path", default="", help="公開模式掛在子路徑時使用，例如 /pqc")
    p.add_argument("--turnstile-sitekey", help="Turnstile site key；secret 由環境變數 PQC_TURNSTILE_SECRET 提供")
    p.add_argument("--insecure-no-turnstile", action="store_true", help="停用 Turnstile（只限測試）")
    p.add_argument("--trust-proxy", action="append", help="信任其 CF-Connecting-IP 的直接連線來源 CIDR，預設只有本機")
    p.add_argument("--daily-budget", type=int, default=500, help="每天實際檢測總數上限")
    p.add_argument("--per-target-day", type=int, default=10, help="同一網域每天實際檢測上限")
    p.add_argument("--exclude-file", help="排除名單（每行一個網域，含子網域）")
    p.add_argument("--kill-file", help="此檔案存在時暫停檢測")
    p.add_argument("--audit-dir", help="稽核紀錄目錄（每天一個 JSONL）")
    p.add_argument("--retention-days", type=int, default=30, help="稽核紀錄保存天數")
    p.add_argument("--contact", default="", help="排除申請與濫用通報的聯絡方式，顯示在條款頁")
    p.add_argument("--public-url", default="", help="公開網址（例如 https://pqc.example.com），用於 og:url 與 og:image 的絕對網址")
    p.add_argument("--brand-name", default="", help="營運者名稱，顯示在頁首與頁尾")
    p.add_argument("--brand-url", default="", help="營運者網站，頁首與頁尾連結")
    p.add_argument("--brand-dir", help="品牌素材目錄：logo.(png|jpg|webp) 顯示在頁首與當 favicon，og.png（1200×630）當社群預覽圖")
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("mcp", help="以 stdio 啟動 MCP 伺服器")
    p.set_defaults(fn=cmd_mcp)

    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except RuntimeError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
