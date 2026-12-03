"""SSH 金鑰交換探測：ssh -vv 只走到 KEXINIT 與 kex，關閉所有認證方式，不登入。"""

import os
import re
import subprocess

from . import groups

SSH = os.environ.get("PQC_SSH", "ssh")


def _first(pattern, text):
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


def parse(out):
    server_kex, server_hostkeys = None, []
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if "peer server KEXINIT proposal" in line:
            for nxt in lines[i + 1:i + 5]:
                m = re.search(r"KEX algorithms: (.+)$", nxt)
                if m:
                    server_kex = [a for a in m.group(1).split(",") if a and not a.startswith(("kex-strict", "ext-info"))]
                m = re.search(r"host key algorithms: (.+)$", nxt)
                if m:
                    server_hostkeys = [a for a in m.group(1).strip().split(",") if a]
            break
    kex = _first(r"kex: algorithm: (\S+)", out)
    banner = _first(r"remote software version (.+)$", out)
    err = None
    if not server_kex:
        err = _first(r"^(ssh: .+|Connection .+|kex_exchange_identification: .+)$", out) or "no KEXINIT"
    return {
        "ok": bool(server_kex),
        "banner": banner,
        "negotiated_kex": kex,
        "negotiated_class": groups.ssh_class(kex),
        "host_key_alg": _first(r"kex: host key algorithm: (\S+)", out),
        "server_kex": server_kex or [],
        "server_hostkeys": server_hostkeys,
        "server_mlkem": sorted(set(server_kex or []) & groups.SSH_MLKEM),
        "server_sntrup": sorted(set(server_kex or []) & groups.SSH_SNTRUP),
        "error": err,
    }


def client_version():
    p = subprocess.run([SSH, "-V"], capture_output=True, encoding="utf-8", errors="replace")
    return (p.stderr or p.stdout).strip()


def probe(host, port=22, label=None, timeout=10):
    cmd = [SSH, "-vv", "-p", str(port),
           "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
           "-o", f"ConnectTimeout={timeout}", "-F", "/dev/null", f"pqc-probe@{host}", "true"]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, encoding="utf-8", errors="replace", timeout=timeout + 5)
        r = parse(p.stderr + p.stdout)
    except subprocess.TimeoutExpired:
        r = {"ok": False, "error": f"timeout {timeout}s", "server_kex": [], "server_hostkeys": [], "server_mlkem": [], "server_sntrup": []}
    r.update(label=label or f"{host}:{port}", host=host, port=port)
    return r
