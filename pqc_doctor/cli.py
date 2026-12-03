"""pqc-doctor 命令列。只掃描你有權限檢測的目標。"""

import argparse
import json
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
    from . import web
    web.serve(args.bind, args.port, args.allow)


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
