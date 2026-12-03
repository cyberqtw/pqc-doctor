"""被動分析：從 pcap（或 tshark 已抽出的 TSV）統計用戶端宣告與最終協商的群組。

結果只能說「有觀察到／沒觀察到」，看不到 QUIC，也看不到時間窗外的服務。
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
             "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group"]
SH_FIELDS = ["tcp.stream", "ip.src", "tcp.srcport", "tls.handshake.random", "tls.handshake.ciphersuite",
             "tls.handshake.extensions.supported_version", "tls.handshake.extensions_key_share_group",
             "tls.handshake.extensions_key_share_selected_group"]
SUITES = {"0x1301": "TLS_AES_128_GCM_SHA256", "0x1302": "TLS_AES_256_GCM_SHA384", "0x1303": "TLS_CHACHA20_POLY1305_SHA256"}


def _tshark(pcap, flt, fields, out):
    cmd = [TSHARK, "-r", pcap, "-Y", flt, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in fields:
        cmd += ["-e", f]
    with open(out, "w") as fh:
        subprocess.run(cmd, stdout=fh, stderr=subprocess.DEVNULL, check=False)


def extract(pcap, outdir):
    _tshark(pcap, "tls.handshake.type==1", CH_FIELDS, f"{outdir}/clienthello.tsv")
    _tshark(pcap, "tls.handshake.type==2", SH_FIELDS, f"{outdir}/serverhello.tsv")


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


def sessions(parsed_dir, exclude=None):
    """exclude: (start_epoch, end_epoch)，排除主動測試時段。"""
    ch = {}
    for r in csv.reader(pathlib.Path(f"{parsed_dir}/clienthello.tsv").read_text().splitlines(), delimiter="\t"):
        r += [""] * (10 - len(r))
        s, t, ja4, src, dst, port, sni, ver, sg, ks = r[:10]
        ch.setdefault(s, []).append(dict(t=float(t or 0), ja4=ja4, src=src, dst=dst, port=port, sni=sni,
                                         sg=_ints(sg), ks=_ints(ks)))
    sh = {}
    for r in csv.reader(pathlib.Path(f"{parsed_dir}/serverhello.tsv").read_text().splitlines(), delimiter="\t"):
        r += [""] * (8 - len(r))
        s, src, port, rnd, cs, ver, ks, sel = r[:8]
        sh.setdefault(s, []).append(dict(hrr=(rnd == groups.HRR_RANDOM), cs=cs, tls13=(ver == "0x0304"), ks=_ints(ks)))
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
            stream=s, ja4=c["ja4"][:10], sni=c["sni"], dst=c["dst"], port=c["port"],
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


def summarize(rows):
    with_sh = [r for r in rows if r["suite"]]
    return {
        "sessions": len(rows),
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


def analyze(pcap=None, parsed_dir=None, exclude=None):
    if pcap:
        with tempfile.TemporaryDirectory() as td:
            extract(pcap, td)
            return summarize(sessions(td, exclude))
    return summarize(sessions(parsed_dir, exclude))
