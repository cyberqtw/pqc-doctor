"""語言選擇與英文字串（CLI、網頁、MCP、報告共用）。

規則：中文（繁體、簡體）顯示繁體中文，其他一律英文。
- 網頁：網址參數 lang=zh／en 優先；否則看 Accept-Language 第一順位。
- CLI 與 MCP：--lang 或工具參數 lang 優先；否則看 LC_ALL、LC_MESSAGES、LANG 第一個有值的變數。
報告的英文版由判定結果的代碼與 args 重新組句，不翻譯中文字串；沒有英文對應的項目退回中文原文。
新增或修改 finding 時要同步這裡的 FINDING 與 verdict.py 傳入的 args（tests 會檢查每個 code 都有英文）。
"""

import os

from . import cnsa

LANGS = ("zh", "en")


def pick(query_lang, accept_language):
    if query_lang in LANGS:
        return query_lang
    best, best_q = None, -1.0
    for i, part in enumerate((accept_language or "").split(",")[:20]):
        tag, _, params = part.strip().partition(";")
        tag = tag.strip().lower()
        if not tag or tag == "*":
            continue
        q = 1.0
        for p in params.split(";"):
            k, _, v = p.strip().partition("=")
            if k == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0
        if q > best_q:
            best, best_q = tag, q
    return "zh" if best and best_q > 0 and best.split("-")[0] == "zh" else "en"


def from_env(environ=None):
    """依 POSIX 語系變數決定 CLI 與 MCP 的預設語言：zh* 為中文，其他（含 C、POSIX、未設定）為英文。"""
    env = os.environ if environ is None else environ
    for k in ("LC_ALL", "LC_MESSAGES", "LANG"):
        v = (env.get(k) or "").strip()
        if v:
            return "zh" if v.lower().startswith("zh") else "en"
    return "en"


KEX = {
    "pqc_default": "ML-KEM negotiated by default",
    "pqc_not_preferred": "ML-KEM supported, but the server picks a classical group when the client also offers one",
    "pqc_supported": "ML-KEM supported (default-mode handshake failed, preference unknown)",
    "draft_kyber": "Only the deprecated Kyber draft group negotiated",
    "no_pqc": "ML-KEM hybrid groups not supported",
    "unreachable": "Handshake could not be completed",
}

IKE_KEX = {"pqc_mlkem": "ML-KEM additional key exchange selected (RFC 9370)", "no_pqc": "No ML-KEM additional key exchange selected",
           "no_common": "All modern proposals rejected (possibly limited to known peers; inconclusive)",
           "unreachable": "No IKEv2 response on UDP 500"}

SSH_KEX = {"pqc_mlkem": "ML-KEM supported (FIPS 203)", "pqc_sntrup_only": "sntrup761 only (not a NIST standard)",
           "no_pqc": "No post-quantum key exchange", "unreachable": "Could not connect"}

CNSA2 = {
    "compliant": "Compliant (ML-KEM-1024, AES-256, ML-DSA-87)",
    "kex_ready": "Key exchange and cipher suite compliant; certificate is still a CNSA 1.0 transitional algorithm",
    "not_ready": "Not compliant",
    "ike_kex_ok": "Key exchange and encryption compliant (ML-KEM-1024, AES-256, P-384; IKE authentication not checked)",
}

HRR = {"upgrade_via_hrr": "Sends HRR asking for ML-KEM", "mlkem_without_hrr": "Negotiates ML-KEM directly",
       "inconclusive": "Inconclusive (handshake failed when offering only X25519 and ML-KEM)", "n/a": "N/A (TLS 1.2)",
       "accepts_classical_share": "Accepts X25519 directly, no HRR", None: "-"}

CLASS = {cnsa.PQC: "post-quantum", cnsa.TRANSITIONAL: "CNSA 1.0 transitional", cnsa.FLAGGED: "non-CNSA"}

REASON = {
    "P-384、P-521 以外的橢圓曲線": "elliptic curve other than P-384 or P-521",
    "RSA 低於 3072 位元，不符 CNSA 1.0": "RSA below 3072 bits, not CNSA 1.0 compliant",
    "EdDSA": "EdDSA", "DSA": "DSA", "未知演算法": "unknown algorithm",
    "Kyber 草案群組": "Kyber draft group",
    "已淘汰的 Diffie-Hellman 群組": "deprecated Diffie-Hellman group",
    "Curve25519／Curve448 金鑰交換": "Curve25519/Curve448 key exchange",
    "已淘汰的加密或雜湊演算法": "deprecated cipher or hash",
    "SHA-1 簽章": "SHA-1 signature",
    "RSA（長度需另外確認 3072 位元以上）": "RSA (check separately that the key is at least 3072 bits)",
}

LEVEL = {"high": "High", "medium": "Medium", "info": "Info"}

NSA_NOTE = "The NSA December 2026 advisory asks organizations to inventory these items; this is a compliance classification, not a claim that the algorithm is broken."
CDN_NOTE = " This is the CDN edge certificate; its key type is chosen by the CDN."

FINDING = {
    "unreachable": "No handshake succeeded in any mode: {err}",
    "tcp_unreachable": "The TCP connection failed, so no TLS handshake was attempted: {err}",
    "no_sni": "Scanned by IP without SNI. Some servers (for example Caddy or multi-site nginx) return an internal error without SNI; put the domain name in SNI and try again.",
    "tls12_floor": "The server only negotiates TLS 1.2. TLS 1.2 cannot carry hybrid ML-KEM groups; upgrade to TLS 1.3 first.",
    "no_mlkem": "TLS 1.3 is enabled but X25519MLKEM768 is not accepted. Usually the TLS library is too old (before OpenSSL 3.5 or Go 1.24) or the group list is hard-coded. Hybrid key exchange groups are defined in RFC 10024.",
    "large_hello": "Connections that send a ClientHello with an ML-KEM key share time out or are closed without a TLS alert, while the smaller classical ClientHello completes the handshake; a retry gave the same result. "
                   "A firewall, load balancer, TLS inspection device on the path, or the server itself, probably cannot handle a ClientHello split across several TCP segments (about 1.5 KB), so it is not possible to tell whether the server supports ML-KEM. "
                   "Browsers that already send ML-KEM by default may also fail to connect or be slow; check the firmware and settings of these devices first.",
    "not_preferred": "The handshake works when only ML-KEM is offered, but the server picks a classical group when the client offers both. Check the server-side group preference order.",
    "default_failed": "The default-mode handshake failed ({err}), but it works when only ML-KEM is offered. This is usually transient; scan again to confirm the server's preference.",
    "draft_kyber": "Negotiated the Kyber draft group (0x6399), which is not FIPS 203 ML-KEM. Clients are removing support for it.",
    "no_hrr": "The server supports ML-KEM, but accepts X25519 directly when the client pre-sends only an X25519 share, without a HelloRetryRequest. Passive inventories that only look at client offers and the final result will wrongly conclude that PQC is rejected.",
    "cert_non_cnsa": "The certificate public key is {desc}, an algorithm approved by neither CNSA 1.0 nor CNSA 2.0 ({reason_en}). " + NSA_NOTE
                     + " Public CAs do not issue ML-DSA certificates yet; consider switching to a P-384 or RSA 3072 key and make sure it can be rotated quickly. For private PKI, evaluate ML-DSA.{cdn_en}",
    "cert_transitional": "The certificate public key is {desc}, a transitional option allowed by CNSA 1.0; in the long term it still needs to move to ML-DSA.{cdn_en}",
    "weak_rsa": "The RSA key is only {bits} bits.",
    "chain_non_cnsa": "Upper certificates sent by the server (intermediate or root) use non-CNSA keys: {chain_en}. Public CA chains are decided by the CA; private PKI should reissue them with RSA 3072 or P-384 or stronger.",
    "legacy_dhe_weak": "TLS 1.2 still accepts {bits}-bit finite-field DHE. Remove DHE from the cipher suite list.",
    "legacy_dhe": "TLS 1.2 still accepts finite-field DHE ({dhe}), a deprecated Diffie-Hellman group named in the NSA advisory. Clients rarely need it; consider removing it from the cipher suite list.",
    "behind_cdn": "The response comes from a CDN edge (Cloudflare). The result covers the visitor-to-edge leg; the CDN's connection back to the origin needs to be checked on the origin separately.",
    "cnsa2_kex": "CNSA 2.0 requires ML-KEM-1024: the handshake fails when only SecP384r1MLKEM1024 and MLKEM1024 are offered. OpenSSL 3.5's default groups include neither, so they must be configured explicitly.",
    "cnsa2_cipher": "CNSA 2.0 requires AES-256: the handshake fails when only TLS 1.3 TLS_AES_256_GCM_SHA384 is offered.",
    "cnsa2_cert_cnsa1": "Certificate {desc} is a CNSA 1.0 transitional algorithm; CNSA 2.0 requires ML-DSA-87.",
    "cnsa2_cert": "Certificate {desc} is ML-DSA, but CNSA 2.0 requires ML-DSA-87.",
    "ssh_unreachable": "Could not read KEXINIT: {err}",
    "mlkem_not_first": "The server supports {mlkem}, but the first algorithm in the server's list is {first}.",
    "sntrup_only": "The server only supports sntrup761x25519. It is post-quantum, but not a NIST standard; if compliance requires FIPS 203, upgrade to OpenSSH 9.9 or later and enable mlkem768x25519-sha256.",
    "ssh_no_pqc": "The server offers no post-quantum key exchange algorithm.",
    "ssh_hostkey_pqc": "The server offers post-quantum host keys {hostkeys}; clients use them only from OpenSSH 10.6 on.",
    "ssh_hostkey_non_cnsa": "The server's host key algorithms include items approved by neither CNSA 1.0 nor CNSA 2.0: {flagged_en}. " + NSA_NOTE
                            + " OpenSSH 10.6 supports ssh-mldsa44-ed25519 host keys (hybrid ML-DSA-44 and Ed25519); add one first and keep the old keys for older clients.",
    "cnsa2_ssh_kex": "CNSA 2.0 requires ML-KEM-1024 (mlkem1024nistp384-sha384), which the server does not offer. OpenSSH 10.6 does not have this algorithm yet either.",
    "cnsa2_ssh_hostkey": "{hostkeys} is ML-DSA-44; CNSA 2.0 requires ML-DSA-87.",
    "cnsa_weak_ec": "The handshake still works when only X25519 and P-256 are offered (negotiated {group}). Neither CNSA 1.0 nor CNSA 2.0 approves X25519 or curves other than P-384 and P-521, "
                    "and the NSA six-step guidance asks national security systems to remove weaker curves. Public websites can keep them for clients that do not support ML-KEM yet.",
    "cnsa_ffdhe": "TLS 1.3 still accepts the finite-field DH group {group}, a deprecated Diffie-Hellman option. In the lab, nginx using the OpenSSL 3.5 default groups accepts it; "
                  "configuring the group list explicitly removes it.",
    "cnsa_tls12": "TLS 1.2 still accepts cipher suites outside CNSA 1.0 (negotiated {cipher}). The NSA six-step guidance accepts TLS 1.2 as a fallback only with CNSA 1.0 algorithms "
                  "(ECDHE P-384 or DHE 3072 and above, with AES-256-GCM-SHA384).",
    "legacy_proto": "The server still accepts {proto}. TLS 1.0 and 1.1 are long deprecated; enable only TLS 1.2 and 1.3.",
    "ike_unreachable": "No IKEv2 response: {err}. There may be no IKEv2 service, it may accept only known sources, or it may listen only on UDP 4500.",
    "ike_mlkem": "The responder selected {ke} plus {mlkem} (RFC 9370 additional key exchange).",
    "ike_no_pqc": "The responder selected no ML-KEM additional key exchange, only {ke}. IPsec VPNs often carry data that must stay confidential for years, a prime target for harvest now, decrypt later; "
                  "check whether the device or software supports RFC 9370 and ML-KEM, add ML-KEM-768 (ML-KEM-1024 for CNSA 2.0) as an additional key exchange, and keep a proposal without ML-KEM for older peers.",
    "ike_no_common": "The responder rejected every modern proposal (AES-GCM/AES-CBC, SHA-2, Curve25519/ECP/MODP 2048 and above): {err}. "
                     "It commonly accepts only configured peer addresses or identities, or it may support only legacy algorithms; scan again from an authorized peer address to tell.",
    "ike_legacy": "The responder still accepts the deprecated DH group {group} (MODP 1024/1536 are long deprecated); remove it from the proposals.",
    "ike_legacy_cipher": "The responder still accepts a proposal offering only 3DES and SHA-1 ({algs}). Remove 3DES and SHA-1 from the proposals.",
    "ike_partial": "The {modes} probes got no response, probably because the responder limits half-open SAs or request rates, so those checks are incomplete; scan again later.",
    "cnsa2_ike_kex": "CNSA 2.0 requires ML-KEM-1024: the responder rejects a proposal offering only AES-256-GCM, SHA-384 or stronger, P-384 and a mandatory ML-KEM-1024.",
}

# 弱選項在盤點表的英文寫法（中文在 verdict.WEAK_ZH）
WEAK = {"ec": "TLS 1.3 accepts {} (curve not approved by CNSA)", "ffdhe": "TLS 1.3 accepts {} (deprecated Diffie-Hellman group)",
        "tls12": "TLS 1.2 accepts {} (cipher suite outside CNSA 1.0)", "legacy": "Accepts {} (deprecated protocol version)"}

NSA_FOOTER = ("Non-CNSA means an algorithm approved by neither CNSA 1.0 nor CNSA 2.0. The NSA advisory of 2026-12-02, "
              "\"Immediate Actions to Push Toward Post-Quantum\", asks organizations to inventory such items, naming DSA, elliptic curves other than P-384 and P-521, "
              "EdDSA, deprecated DH groups and pairing-based cryptography; RSA below 3072 bits is not named, but it is not CNSA 1.0 compliant either. "
              "The classification only means the item needs to be inventoried and replaced over time; it does not mean the algorithm is broken.")
SCOPE_NOTE = ("An active handshake shows only what was seen at scan time from the scanner's location. Origins behind a CDN or load balancer need to be scanned separately. "
              "QUIC (HTTP/3) is out of scope.")


def reason(r):
    return REASON.get(r, r)


def finding(f):
    """英文訊息；沒有對應或缺少參數時退回原本的中文。"""
    code = f.get("code")
    a = dict(f.get("args") or {})
    if code == "unreachable" and a.get("proto") in ("ssh", "ike", "tcp"):
        code = f"{a['proto']}_unreachable"
    tpl = FINDING.get(code)
    if not tpl:
        return f.get("msg", "")
    a["reason_en"] = reason(a.get("reason", ""))
    a["cdn_en"] = CDN_NOTE if a.get("cdn") else ""
    a["chain_en"] = ", ".join(f"{cn} ({desc})" for cn, desc in a.get("chain") or [])
    a["flagged_en"] = ", ".join(f"{alg} ({reason(why)})" for alg, why in a.get("flagged") or [])
    for k in ("mlkem", "hostkeys", "modes"):  # 清單參數轉成逗號分隔
        if isinstance(a.get(k), list):
            a[k] = ", ".join(a[k])
    try:
        return tpl.format(**a)
    except (KeyError, IndexError):
        return f.get("msg", "")


def non_cnsa(r):
    """由盤點欄位重新組出英文的非 CNSA 項目。"""
    v = r.get("verdict") or {}
    inv = v.get("inventory") or {}
    out = []
    if r.get("type") == "tls":
        g = inv.get("kex_negotiated")
        cls, why = cnsa.tls_group(g)
        if cls == cnsa.FLAGGED:
            out.append(f"Key exchange {g} ({reason(why)})")
        leaf = inv.get("leaf") or {}
        if leaf.get("class") == cnsa.FLAGGED:
            out.append(f"Certificate {leaf['desc']} ({reason(leaf.get('reason'))})")
        for c in inv.get("chain") or []:
            if c.get("class") == cnsa.FLAGGED:
                out.append(f"Upper certificate {c['cn']} {c['desc']} ({reason(c.get('reason'))})")
        dhe = inv.get("tls12_dhe")
        if dhe:
            bits = cnsa.dh_bits(dhe)
            if bits and bits < 2048:
                out.append(f"TLS 1.2 DHE {bits} bits (deprecated Diffie-Hellman group)")
            elif not bits or bits < 3072:
                out.append(f"TLS 1.2 DHE {dhe} (deprecated Diffie-Hellman group)")
        out += [WEAK[k].format(x) for k, x in inv.get("weak_accepted") or [] if k in WEAK]
        return out
    if r.get("type") == "ssh":
        if v.get("kex") == "no_pqc":
            out.append(f"Key exchange {r.get('negotiated_kex') or '?'} (no post-quantum algorithm)")
        for a in r.get("server_hostkeys") or []:
            cls, why = cnsa.ssh_hostkey(a)
            if cls == cnsa.FLAGGED:
                out.append(f"Host key {a} ({reason(why)})")
        return out
    if r.get("type") == "ike":
        cls, why = cnsa.ike_group(inv.get("kex_negotiated"))
        if cls == cnsa.FLAGGED:
            out.append(f"Key exchange {inv.get('kex_negotiated')} ({reason(why)})")
        for x in inv.get("legacy_accepted") or []:
            out.append(f"Accepts {x} ({'deprecated Diffie-Hellman group' if x.startswith('modp') else 'deprecated cipher or hash'})")
        return out
    return list(inv.get("non_cnsa") or [])


def annotate(r):
    """在掃描結果加上英文判定文字（finding 的 msg_en、inventory 的 non_cnsa_en），讓 JSON 本身就是雙語，
    GitHub Pages 的檢視器等不跑 Python 的讀者不必重做分類。原有欄位不變。"""
    v = r.get("verdict")
    if not isinstance(v, dict):
        return r
    for f in v.get("findings") or []:
        f["msg_en"] = finding(f)
    if isinstance(v.get("inventory"), dict):
        v["inventory"]["non_cnsa_en"] = non_cnsa(r)
    return r


def remedy(rec):
    """修補條目的英文版：[en] 表格覆蓋同名欄位，沒有就用原文。"""
    en = rec.get("en") or {}
    return {**rec, **{k: v for k, v in en.items() if v not in (None, "", [])}}
