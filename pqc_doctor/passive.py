"""被動分析：從 pcap（或 tshark 已抽出的 TSV）統計用戶端宣告與最終協商的群組。

結果只能說「有觀察到／沒觀察到」，看不到時間窗外的服務。
QUIC（HTTP/3）的 Initial 封包可由公開的連線 ID 推導金鑰解開，tshark 會重組其中的 ClientHello／ServerHello；
另存成 clienthello-quic.tsv、serverhello-quic.tsv（欄位同 TCP 版，第 1 欄改 udp.stream、第 6 欄改 udp.dstport），
連線編號加 q 前綴，每筆標 transport。沒有 QUIC 檔的舊目錄照樣可讀。
來源 IP（client_no_pq_by_src、per_src）用來認出是哪台設備；報告要給外部時用 include_src=False（CLI --no-src）拿掉。
clienthello.tsv 第 11、12 欄是 ipv6.src、ipv6.dst（0.4.1 起）；只有 10 欄的舊 TSV 照樣可讀。
"""

import collections
import csv
import os
import pathlib
import subprocess
import tempfile

from . import groups

TSHARK = os.environ.get("PQC_TSHARK", "tshark")

CH_FIELDS = ["tcp.stream", "frame.time_epoch", "tls.handshake.ja4", "ip.src", "ip.dst", "tcp.dstport",
             "tls.handshake.extensions_server_name", "tls.handshake.extensions.supported_version",
             "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
             "ipv6.src", "ipv6.dst"]
SH_FIELDS = ["tcp.stream", "ip.src", "tcp.srcport", "tls.handshake.random", "tls.handshake.ciphersuite",
             "tls.handshake.extensions.supported_version", "tls.handshake.extensions_key_share_group",
             "tls.handshake.extensions_key_share_selected_group"]
QCH_FIELDS = ["udp.stream" if f == "tcp.stream" else "udp.dstport" if f == "tcp.dstport" else f for f in CH_FIELDS]
QSH_FIELDS = ["udp.stream" if f == "tcp.stream" else "udp.srcport" if f == "tcp.srcport" else f for f in SH_FIELDS]
SUITES = {"0x1301": "TLS_AES_128_GCM_SHA256", "0x1302": "TLS_AES_256_GCM_SHA384", "0x1303": "TLS_CHACHA20_POLY1305_SHA256"}


def _tshark(pcap, flt, fields, out):
    cmd = [TSHARK, "-r", pcap, "-Y", flt, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in fields:
        cmd += ["-e", f]
    with open(out, "w") as fh:
        subprocess.run(cmd, stdout=fh, stderr=subprocess.DEVNULL, check=False)


def extract(pcap, outdir):
    _tshark(pcap, "tcp && tls.handshake.type==1", CH_FIELDS, f"{outdir}/clienthello.tsv")
    _tshark(pcap, "tcp && tls.handshake.type==2", SH_FIELDS, f"{outdir}/serverhello.tsv")
    _tshark(pcap, "quic && tls.handshake.type==1", QCH_FIELDS, f"{outdir}/clienthello-quic.tsv")
    _tshark(pcap, "quic && tls.handshake.type==2", QSH_FIELDS, f"{outdir}/serverhello-quic.tsv")


SSH_FIELDS = ["tcp.stream", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
              "ssh.kex_algorithms", "ssh.server_host_key_algorithms", "ipv6.src", "ipv6.dst"]
SSH_PQ = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
          "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}


def extract_ssh(pcap, outdir):
    """SSH KEXINIT 是明文：兩端各送一次，依 RFC 4253 7.1，選用戶端清單中第一個伺服器也支援的演算法。"""
    _tshark(pcap, "ssh.message_code==20", SSH_FIELDS, f"{outdir}/ssh-kexinit.tsv")


def ssh_sessions(parsed_dir, server_ports=("22", "2222")):
    by = {}
    for r in _read(f"{parsed_dir}/ssh-kexinit.tsv"):
        r += [""] * (10 - len(r))
        s, t, src, dst, sport, dport, kex, hk, src6, dst6 = r[:10]
        by.setdefault(s, []).append(dict(t=float(t or 0), src=src or src6, dst=dst or dst6, sport=sport, dport=dport,
                                         kex=[k for k in kex.split(",") if k], hk=[k for k in hk.split(",") if k]))
    rows = []
    for s, ks in by.items():
        cli = next((k for k in ks if k["dport"] in server_ports), None)
        srv = next((k for k in ks if k["sport"] in server_ports), None)
        if not cli and not srv:
            continue
        ckex = [k for k in (cli or {}).get("kex", []) if not k.startswith(("ext-info-", "kex-strict-"))]
        skex = [k for k in (srv or {}).get("kex", []) if not k.startswith(("ext-info-", "kex-strict-"))]
        neg = next((k for k in ckex if k in skex), None) if cli and srv else None
        rows.append(dict(stream=s, t=(cli or srv)["t"], client=(cli or {}).get("src") or (srv or {}).get("dst"),
                         server=(srv or {}).get("src") or (cli or {}).get("dst"),
                         client_offers_pq=any(k in SSH_PQ for k in ckex) if cli else None,
                         server_offers_pq=any(k in SSH_PQ for k in skex) if srv else None,
                         client_first=ckex[0] if ckex else None, negotiated=neg,
                         negotiated_class=groups.ssh_class(neg) if neg else None))
    return rows


def summarize_ssh(rows, include_src=True):
    out = {"sessions": len(rows),
           "negotiated": collections.Counter(r["negotiated"] or "unknown" for r in rows).most_common(),
           "client_offers_pq": sum(bool(r["client_offers_pq"]) for r in rows),
           "server_offers_pq": sum(bool(r["server_offers_pq"]) for r in rows)}
    if include_src:
        pairs = collections.Counter((r["client"], r["server"], r["negotiated"] or "unknown") for r in rows)
        out["pairs"] = [[c, sv, n, k] for (c, sv, n), k in pairs.most_common()]
    return out


def _ints(s):
    out = []
    for x in (s.split(",") if s else []):
        x = x.strip()
        if not x:
            continue
        v = int(x, 16) if x.startswith("0x") else int(x)
        if (v & 0x0F0F) == 0x0A0A:  # GREASE
            continue
        out.append(v)
    return out


def _read(path):
    p = pathlib.Path(path)
    return csv.reader(p.read_text().splitlines(), delimiter="\t") if p.exists() else []


def sessions(parsed_dir, exclude=None):
    """exclude: (start_epoch, end_epoch)，排除主動測試時段。"""
    ch, sh, transport = {}, {}, {}
    for suffix, prefix, tr in (("", "", "tcp"), ("-quic", "q", "quic")):
        for r in _read(f"{parsed_dir}/clienthello{suffix}.tsv"):
            r += [""] * (12 - len(r))
            s, t, ja4, src, dst, port, sni, ver, sg, ks, src6, dst6 = r[:12]
            s = prefix + s
            transport[s] = tr
            ch.setdefault(s, []).append(dict(t=float(t or 0), ja4=ja4, src=src or src6, dst=dst or dst6, port=port, sni=sni,
                                             sg=_ints(sg), ks=_ints(ks)))
        for r in _read(f"{parsed_dir}/serverhello{suffix}.tsv"):
            r += [""] * (8 - len(r))
            s, src, port, rnd, cs, ver, ks, sel = r[:8]
            sh.setdefault(prefix + s, []).append(dict(hrr=(rnd == groups.HRR_RANDOM), cs=cs, tls13=(ver == "0x0304"), ks=_ints(ks)))
    rows = []
    for s, chs in ch.items():
        c = chs[0]
        if exclude and exclude[0] <= c["t"] <= exclude[1]:
            continue
        shs = sh.get(s, [])
        final = [x for x in shs if not x["hrr"]]
        f = final[-1] if final else None
        neg = f["ks"][0] if (f and f["ks"]) else None
        rows.append(dict(
            stream=s, transport=transport.get(s, "tcp"), t=c["t"], ja4=c["ja4"][:10], sni=c["sni"], src=c["src"], dst=c["dst"], port=c["port"],
            adv_pq=any(g in groups.TLS_PQ_CODES for g in c["sg"]),
            ks_pq=any(g in groups.TLS_PQ_CODES for g in c["ks"]),
            ks_first=[groups.tls_name(g) for g in c["ks"]],
            hrr=any(x["hrr"] for x in shs),
            tls13=(f["tls13"] if f else None),
            suite=(SUITES.get(f["cs"], f["cs"]) if f else None),
            neg=(groups.tls_name(neg) if neg is not None else ("TLS1.2-or-none" if f else "no-ServerHello")),
            neg_pq=(neg in groups.TLS_PQ_CODES) if neg is not None else False,
        ))
    return rows


def _per_src(rows):
    acc = {}
    for r in rows:
        a = acc.setdefault(r.get("src") or "", [0, 0, 0, 0])
        a[0] += 1
        a[1] += r["adv_pq"]
        a[2] += not r["adv_pq"]
        a[3] += r["neg_pq"]
    # 沒宣告 PQC 的多的排前面；欄位：來源、連線數、有宣告、沒宣告、協商到 PQC
    return [[src] + v for src, v in sorted(acc.items(), key=lambda x: (-x[1][2], -x[1][0], x[0]))]


def summarize(rows, include_src=True):
    with_sh = [r for r in rows if r["suite"]]
    out = {
        "sessions": len(rows),
        "by_transport": collections.Counter(r.get("transport", "tcp") for r in rows).most_common(),
        "with_serverhello": len(with_sh),
        "negotiated": collections.Counter(r["neg"] for r in rows).most_common(),
        "suite_x_group": [[a, b, k] for (a, b), k in sorted(collections.Counter((r["suite"], r["neg"]) for r in with_sh).items(), key=lambda x: -x[1])],
        "client_advertised_pq": sum(r["adv_pq"] for r in rows),
        "client_sent_pq_share": sum(r["ks_pq"] for r in rows),
        "hrr": sum(r["hrr"] for r in rows),
        "adv_pq_but_classical": collections.Counter(r["sni"] for r in rows if r["adv_pq"] and r["tls13"] and not r["neg_pq"]).most_common(),
        "client_no_pq": collections.Counter((r["ja4"], r["sni"]) for r in rows if not r["adv_pq"]).most_common(),
        "tls12": collections.Counter(r["sni"] for r in rows if r["tls13"] is False).most_common(),
        "per_sni": [[sni, neg, k] for (sni, neg), k in collections.Counter((r["sni"], r["neg"]) for r in rows).most_common()],
    }
    if include_src:
        out["client_no_pq_by_src"] = [[src, ja4, sni, k] for (src, ja4, sni), k in
                                      collections.Counter((r.get("src") or "", r["ja4"], r["sni"]) for r in rows if not r["adv_pq"]).most_common()]
        out["per_src"] = _per_src(rows)
    return out


def _analyze_dir(d, exclude, include_src):
    out = summarize(sessions(d, exclude), include_src)
    ssh = [r for r in ssh_sessions(d) if not (exclude and exclude[0] <= r["t"] <= exclude[1])]
    if ssh:
        out["ssh"] = summarize_ssh(ssh, include_src)
    return out


def analyze(pcap=None, parsed_dir=None, exclude=None, include_src=True):
    if pcap:
        with tempfile.TemporaryDirectory() as td:
            extract(pcap, td)
            extract_ssh(pcap, td)
            return _analyze_dir(td, exclude, include_src)
    return _analyze_dir(parsed_dir, exclude, include_src)
