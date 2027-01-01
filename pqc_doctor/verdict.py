"""判定規則。分金鑰交換、協定底線、憑證三軸，不給單一「通過／不通過」。

措辭規則參考 ExtraHop agent-skills extrahop-pqc-tls-readiness（MIT）：
主動握手可以說「支援／不支援」；被動資料只說「有觀察到／沒觀察到」。

憑證與主機金鑰依 NSA 2026-12-02 公告的盤點清單分類（見 cnsa.py）。分類只表示
「是否為 CNSA 核准的演算法」，訊息一律不寫「已被攻破」。
"""

import re

from . import cnsa, nsa

KEX_LABEL = {
    "pqc_default": "預設協商 ML-KEM",
    "pqc_not_preferred": "支援 ML-KEM，但用戶端同時提供傳統群組時伺服器選傳統",
    "pqc_supported": "支援 ML-KEM（預設模式握手失敗，無法判斷偏好）",
    "draft_kyber": "只協商到已淘汰的 Kyber 草案群組",
    "no_pqc": "不支援 ML-KEM 混合群組",
    "unreachable": "無法完成握手",
}

CNSA2_LABEL = {
    "compliant": "符合（ML-KEM-1024、AES-256、ML-DSA-87）",
    "kex_ready": "金鑰交換與加密套件符合，憑證仍為 CNSA 1.0 過渡演算法",
    "not_ready": "不符合",
}

NSA_NOTE = "NSA 2026-12 公告要求盤點這類項目；這是合規分類，不代表演算法已被攻破。"

IKE_KEX_LABEL = {
    "pqc_mlkem": "選用 ML-KEM 額外金鑰交換（RFC 9370）",
    "no_pqc": "沒有選用 ML-KEM 額外金鑰交換",
    "no_common": "拒絕所有現代提案（可能限定來源，無法判斷）",
    "unreachable": "UDP 500 沒有 IKEv2 回應",
}
IKE_CNSA2_LABEL = "金鑰交換與加密符合（ML-KEM-1024、AES-256、P-384；IKE 認證未檢測）"


def _f(level, code, msg, **args):
    """args 是訊息裡的變動值，給其他語言的輸出重新組句（見 i18n.py）。"""
    f = {"level": level, "code": code, "msg": msg}
    if args:
        f["args"] = args
    return f


def _cn(subject):
    m = re.search(r"CN\s*=\s*([^,/]+)", subject or "")
    return m.group(1).strip() if m else (subject or "?")


def _cert_class(c):
    return cnsa.cert_key(c.get("key_alg"), c.get("key_bits"), c.get("curve"))


def tls(r, fp=None):
    m = r["modes"]
    d, p, c, h = (m.get(k) or {} for k in ("default", "pqc_only", "classical_only", "hrr"))
    findings = []
    any_ok = any(x.get("ok") for x in (d, p, c, h))
    if not any_ok:
        err = d.get("error") or c.get("error")
        if r.get("tcp_error"):
            fs = [_f("info", "unreachable", f"TCP 連線失敗，沒有進行 TLS 握手：{err}", err=str(err), proto="tcp")]
        else:
            fs = [_f("info", "unreachable", f"所有模式都無法握手：{err}", err=str(err))]
        if not r.get("sni") and not r.get("tcp_error"):
            fs.append(_f("info", "no_sni", "以 IP 掃描且沒有帶 SNI。部分伺服器（例如 Caddy、多站台的 nginx）沒有 SNI 會直接回 internal error，請把網域名稱填進 SNI 再試。"))
        return {"kex": "unreachable", "kex_label": KEX_LABEL["unreachable"], "protocol_floor": None,
                "hrr": None, "cert": None, "findings": fs, "nsa": nsa.classify(fs, unreachable=True)}

    base = d if d.get("ok") else c
    proto = base.get("protocol")
    floor = "tls13" if proto == "TLSv1.3" else ("tls12" if proto == "TLSv1.2" else proto)

    if d.get("ok") and d.get("group_class") == "mlkem":
        kex = "pqc_default"
    elif p.get("ok") and p.get("group_class") == "mlkem":
        # 只有預設模式確實協商到傳統群組，才能說伺服器偏好傳統；預設模式失敗多半是暫時性錯誤
        kex = "pqc_not_preferred" if d.get("ok") else "pqc_supported"
    elif (d.get("group_class") == "draft") or (p.get("group_class") == "draft"):
        kex = "draft_kyber"
    else:
        kex = "no_pqc"

    if floor == "tls12":
        findings.append(_f("high", "tls12_floor", "伺服器只協商 TLS 1.2。TLS 1.2 無法承載混合 ML-KEM 群組，必須先升級到 TLS 1.3。"))
    large = kex == "no_pqc" and bool(r.get("large_hello"))
    if large:
        findings.append(_f("high", "large_hello", "帶 ML-KEM 的 ClientHello 送出後連線就逾時或中斷，沒有收到 TLS alert；較小的傳統 ClientHello 可以握手，重試後仍相同。"
                           "疑似路徑上的防火牆、負載平衡器、TLS 檢查設備或伺服器無法處理拆成多個 TCP 區段的 ClientHello（約 1.5 KB），因此無法判斷伺服器本身是否支援 ML-KEM。"
                           "已預設送出 ML-KEM 的瀏覽器也可能連不上或變慢，請優先檢查這些設備的韌體與設定。"))
    if kex == "no_pqc" and floor == "tls13" and not large:
        findings.append(_f("high", "no_mlkem", "TLS 1.3 已啟用但不接受 X25519MLKEM768。通常是 TLS 函式庫太舊（OpenSSL 3.5 以前、Go 1.24 以前）或群組清單被明確寫死。混合金鑰交換的群組定義見 RFC 10024。"))
    if kex == "pqc_not_preferred":
        findings.append(_f("medium", "not_preferred", "只提供 ML-KEM 時可以握手，但用戶端同時提供傳統群組時伺服器選了傳統群組。檢查伺服器端群組優先順序設定。"))
    if kex == "pqc_supported":
        findings.append(_f("info", "default_failed", f"預設模式握手失敗（{d.get('error')}），但只提供 ML-KEM 時可以握手。多半是暫時性錯誤，請重測確認伺服器偏好。", err=str(d.get("error"))))
    if kex == "draft_kyber":
        findings.append(_f("medium", "draft_kyber", "協商到 Kyber 草案群組（0x6399），不是 FIPS 203 ML-KEM，用戶端陸續移除支援。"))

    hrr = None
    if h.get("ok"):
        if h.get("group_class") == "mlkem" and h.get("hrr"):
            hrr = "upgrade_via_hrr"
        elif h.get("group_class") == "mlkem":
            hrr = "mlkem_without_hrr"
        else:
            hrr = "accepts_classical_share"
            if kex in ("pqc_default", "pqc_not_preferred"):
                findings.append(_f("info", "no_hrr", "伺服器支援 ML-KEM，但用戶端只預送 X25519 時直接接受，不回 HelloRetryRequest。被動盤點只看用戶端宣告與最終結果會誤判為拒絕 PQC。"))
    elif h:
        hrr = "inconclusive"
    if floor == "tls12":
        hrr = "n/a"

    non_cnsa = []
    g = d.get("group") if d.get("ok") else base.get("group")
    gcls, greason = cnsa.tls_group(g)
    if gcls == cnsa.FLAGGED:
        non_cnsa.append(f"金鑰交換 {g}（{greason}）")

    # 憑證軸：葉憑證與伺服器送出的中繼憑證
    cert = r.get("cert") or {}
    leaf = None
    if cert:
        cls, desc, reason = _cert_class(cert)
        leaf = {"desc": desc, "class": cls, "reason": reason, "issuer": _cn(cert.get("issuer")) if cert.get("issuer") else None,
                "not_after": cert.get("not_after")}
        cdn = "這是 CDN 邊緣的憑證，金鑰類型由 CDN 決定。" if (fp or {}).get("behind_cdn") else ""
        if cls == cnsa.FLAGGED:
            non_cnsa.append(f"憑證 {desc}（{reason}）")
            findings.append(_f("medium", "cert_non_cnsa",
                               f"憑證公鑰是 {desc}，屬 CNSA 1.0 與 2.0 都未核准的演算法（{reason}）。{NSA_NOTE}"
                               f"公開 CA 目前沒有 ML-DSA 憑證，可先改用 P-384 或 RSA 3072 金鑰並確保能快速輪替；私有 PKI 評估 ML-DSA。{cdn}",
                               desc=desc, reason=reason, cdn=bool(cdn)))
        elif cls == cnsa.TRANSITIONAL:
            findings.append(_f("info", "cert_transitional", f"憑證公鑰是 {desc}，屬 CNSA 1.0 允許的過渡選項，長期仍需改用 ML-DSA。{cdn}", desc=desc, cdn=bool(cdn)))
        if cert.get("key_alg") == "RSA" and (cert.get("key_bits") or 0) < 2048:
            findings.append(_f("high", "weak_rsa", f"RSA 金鑰只有 {cert.get('key_bits')} bit。", bits=cert.get("key_bits")))

    chain = []
    for ci in r.get("chain") or []:
        cls, desc, reason = _cert_class(ci)
        chain.append({"cn": _cn(ci.get("subject")), "desc": desc, "class": cls, "reason": reason})
    flagged_chain = [x for x in chain if x["class"] == cnsa.FLAGGED]
    if flagged_chain:
        non_cnsa += [f"上層憑證 {x['cn']} {x['desc']}（{x['reason']}）" for x in flagged_chain]
        findings.append(_f("info", "chain_non_cnsa",
                           "伺服器送出的上層憑證（中繼或根）含非 CNSA 金鑰：" + "、".join(f"{x['cn']}（{x['desc']}）" for x in flagged_chain)
                           + "。公開 CA 的憑證鏈由 CA 決定；私有 PKI 應以 RSA 3072 或 P-384 以上重新簽發。",
                           chain=[[x["cn"], x["desc"]] for x in flagged_chain]))

    # TLS 1.2 有限體 DHE
    dhe = None
    dm = m.get("tls12_dhe") or {}
    if dm.get("ok"):
        dhe = dm.get("group") or "DH"
        bits = cnsa.dh_bits(dhe)
        if bits and bits < 2048:
            findings.append(_f("high", "legacy_dhe_weak", f"TLS 1.2 仍接受 {bits} 位元的有限體 DHE。請從加密套件清單移除 DHE。", bits=bits))
            non_cnsa.append(f"TLS 1.2 DHE {bits} 位元（已淘汰的 Diffie-Hellman 群組）")
        elif not bits or bits < 3072:
            findings.append(_f("medium", "legacy_dhe", f"TLS 1.2 仍接受有限體 DHE（{dhe}），屬 NSA 公告舉例的已淘汰 Diffie-Hellman 群組。用戶端很少需要，建議從加密套件清單移除。", dhe=dhe))
            non_cnsa.append(f"TLS 1.2 DHE {dhe}（已淘汰的 Diffie-Hellman 群組）")

    if fp and fp.get("behind_cdn"):
        findings.append(_f("info", "behind_cdn", "回應來自 CDN 邊緣（Cloudflare）。結果代表訪客到邊緣這一段，CDN 回源到原站的連線需要另外檢查原站。"))

    pqc_groups = sorted({x.get("group") for x in m.values() if x.get("ok") and x.get("group_class") == "mlkem"})
    v = {"kex": kex, "kex_label": KEX_LABEL[kex], "protocol_floor": floor, "hrr": hrr,
         "negotiated_default": d.get("group"), "cert": cert or None, "findings": findings}
    if large:
        v["large_hello"] = True

    weak = []
    if r.get("profile") == "cnsa2":
        v["cnsa2"] = _cnsa2_tls(m, cert, findings)
        weak = _weak_options(m, findings)
        v["cnsa2"]["weak_accepted"] = weak
        non_cnsa += [WEAK_ZH[k].format(x) for k, x in weak]

    v["inventory"] = {
        "protocol": proto, "kex_negotiated": g, "pqc_groups_accepted": pqc_groups,
        "handshake_sig": d.get("peer_sig"), "leaf": leaf, "chain": chain, "tls12_dhe": dhe,
        "weak_accepted": weak, "non_cnsa": non_cnsa, "cnsa2": (v.get("cnsa2") or {}).get("status"),
    }
    v["nsa"] = nsa.classify(findings, protocol_floor=floor, behind_cdn=bool(fp and fp.get("behind_cdn")))
    return v


# 弱選項在盤點表的中文寫法（英文在 i18n.WEAK）
WEAK_ZH = {"ec": "TLS 1.3 接受 {}（CNSA 未核准的曲線）", "ffdhe": "TLS 1.3 接受 {}（已淘汰的 Diffie-Hellman 群組）",
           "tls12": "TLS 1.2 接受 {}（非 CNSA 1.0 加密套件）", "legacy": "接受 {}（已淘汰的協定版本）"}


def _weak_options(m, findings):
    """NSA 六步指引第 2 步：伺服器是否仍接受較弱的曲線、已淘汰的 DH、非 CNSA 1.0 的 TLS 1.2 套件與 TLS 1.0／1.1。
    回傳 [[種類, 協商到的值], ...]，只在 --profile cnsa2 檢查。"""
    out = []
    ec = m.get("cnsa_weak_ec") or {}
    if ec.get("ok"):
        g = ec.get("group") or "?"
        out.append(["ec", g])
        findings.append(_f("medium", "cnsa_weak_ec",
                           f"只提供 X25519 與 P-256 時仍可握手（協商 {g}）。CNSA 1.0 與 2.0 都不核准 X25519 及 P-384、P-521 以外的曲線，"
                           "NSA 六步指引要求國家安全系統移除較弱的曲線。一般公開網站為了相容尚未支援 ML-KEM 的用戶端，可以保留。", group=g))
    ff = m.get("cnsa_ffdhe") or {}
    if ff.get("ok"):
        g = ff.get("group") or "ffdhe2048"
        out.append(["ffdhe", g])
        findings.append(_f("medium", "cnsa_ffdhe",
                           f"TLS 1.3 仍接受有限體 DH 群組 {g}，屬已淘汰的 Diffie-Hellman 選項。lab 中沿用 OpenSSL 3.5 預設群組的 nginx 就會接受；"
                           "明確設定群組清單即可移除。", group=g))
    t12 = m.get("cnsa_tls12") or {}
    if t12.get("ok"):
        c = t12.get("cipher") or "?"
        out.append(["tls12", c])
        findings.append(_f("medium", "cnsa_tls12",
                           f"TLS 1.2 仍接受非 CNSA 1.0 的加密套件（協商 {c}）。NSA 六步指引只在使用 CNSA 1.0 演算法"
                           "（ECDHE P-384 或 DHE 3072 以上，搭配 AES-256-GCM-SHA384）時接受 TLS 1.2 作為退路。", cipher=c))
    lp = m.get("legacy_proto") or {}
    if lp.get("ok"):
        pr = lp.get("protocol") or "TLS 1.0/1.1"
        out.append(["legacy", pr])
        findings.append(_f("high", "legacy_proto", f"伺服器仍接受 {pr}。TLS 1.0 與 1.1 早已淘汰，請只開 TLS 1.2 與 1.3。", proto=pr))
    return out


def _cnsa2_tls(m, cert, findings):
    k, ci = m.get("cnsa2_kex") or {}, m.get("cnsa2_cipher") or {}
    kex_ok = bool(k.get("ok") and k.get("group") in cnsa.CNSA2_TLS_GROUP_SET)
    cipher_ok = bool(ci.get("ok") and ci.get("protocol") == "TLSv1.3")
    cls, desc, _ = _cert_class(cert) if cert else (None, "?", "")
    level = cnsa.mldsa_level(cert.get("key_alg")) if cert else None
    cert_state = "cnsa2" if level == 87 else ("cnsa1" if cls == cnsa.TRANSITIONAL else "no")

    if not kex_ok:
        findings.append(_f("high", "cnsa2_kex", "CNSA 2.0 要求 ML-KEM-1024：只提供 SecP384r1MLKEM1024 與 MLKEM1024 時無法握手。"
                           "OpenSSL 3.5 的預設群組不含這兩個，需要明確設定。"))
    if not cipher_ok:
        findings.append(_f("medium", "cnsa2_cipher", "CNSA 2.0 要求 AES-256：只提供 TLS 1.3 的 TLS_AES_256_GCM_SHA384 時無法握手。"))
    if cert_state == "cnsa1":
        findings.append(_f("info", "cnsa2_cert_cnsa1", f"憑證 {desc} 屬 CNSA 1.0 過渡演算法；CNSA 2.0 要求 ML-DSA-87。", desc=desc))
    elif cert_state == "no" and level:
        findings.append(_f("medium", "cnsa2_cert", f"憑證 {desc} 是 ML-DSA，但 CNSA 2.0 要求 ML-DSA-87。", desc=desc))

    status = "compliant" if (kex_ok and cipher_ok and cert_state == "cnsa2") else (
        "kex_ready" if (kex_ok and cipher_ok and cert_state == "cnsa1") else "not_ready")
    return {"status": status, "label": CNSA2_LABEL[status], "kex": kex_ok, "kex_group": k.get("group"),
            "aes256": cipher_ok, "cert": cert_state}


def ssh(r, fp=None, profile=None):
    if not r.get("ok"):
        fs = [_f("info", "unreachable", f"無法取得 KEXINIT：{r.get('error')}", err=str(r.get("error")), proto="ssh")]
        return {"kex": "unreachable", "findings": fs, "nsa": nsa.classify(fs, unreachable=True)}
    findings, non_cnsa = [], []
    if r["server_mlkem"]:
        kex = "pqc_mlkem"
        default_hint = (r.get("server_kex") or [None])[0]
        if default_hint not in r["server_mlkem"]:
            findings.append(_f("info", "mlkem_not_first", f"伺服器支援 {', '.join(r['server_mlkem'])}，但伺服器清單第一順位是 {default_hint}。",
                               mlkem=list(r["server_mlkem"]), first=default_hint))
    elif r["server_sntrup"]:
        kex = "pqc_sntrup_only"
        findings.append(_f("medium", "sntrup_only", "伺服器只支援 sntrup761x25519。它有後量子保護，但不是 NIST 標準；合規要求 FIPS 203 時需升級到 OpenSSH 9.9 以上並啟用 mlkem768x25519-sha256。"))
    else:
        kex = "no_pqc"
        findings.append(_f("high", "ssh_no_pqc", "伺服器沒有提供任何後量子金鑰交換演算法。"))
        non_cnsa.append(f"金鑰交換 {r.get('negotiated_kex') or '?'}（無後量子演算法）")

    # 主機金鑰軸
    hk = [(a, *cnsa.ssh_hostkey(a)) for a in r.get("server_hostkeys") or []]
    pqc_hk = [a for a, cls, _ in hk if cls == cnsa.PQC]
    flagged = [(a, why) for a, cls, why in hk if cls == cnsa.FLAGGED]
    non_cnsa += [f"主機金鑰 {a}（{why}）" for a, why in flagged]
    if pqc_hk:
        hostkey = "pqc"
        findings.append(_f("info", "ssh_hostkey_pqc", f"伺服器提供後量子主機金鑰 {', '.join(pqc_hk)}；用戶端需 OpenSSH 10.6 以上才會使用。", hostkeys=pqc_hk))
    elif flagged:
        hostkey = "flagged"
        findings.append(_f("medium", "ssh_hostkey_non_cnsa",
                           f"伺服器的主機金鑰演算法含 CNSA 1.0 與 2.0 都未核准的項目：{', '.join(f'{a}（{w}）' for a, w in flagged)}。{NSA_NOTE}"
                           "OpenSSH 10.6 已支援 ssh-mldsa44-ed25519 主機金鑰（ML-DSA-44 與 Ed25519 混合），可以先加入、保留舊金鑰相容舊用戶端。",
                           flagged=[list(x) for x in flagged]))
    elif hk:
        hostkey = "transitional"
    else:
        hostkey = None

    v = {"kex": kex, "negotiated": r.get("negotiated_kex"), "hostkey": hostkey, "findings": findings}
    if profile == "cnsa2":
        kex_ok = bool(set(r.get("server_kex") or []) & cnsa.CNSA2_SSH_KEX)
        if not kex_ok:
            findings.append(_f("high", "cnsa2_ssh_kex", "CNSA 2.0 要求 ML-KEM-1024（mlkem1024nistp384-sha384），伺服器沒有提供。OpenSSH 10.6 也還沒有這個演算法。"))
        mldsa87 = any("mldsa87" in a for a in pqc_hk)
        if pqc_hk and not mldsa87:
            findings.append(_f("medium", "cnsa2_ssh_hostkey", f"{', '.join(pqc_hk)} 是 ML-DSA-44；CNSA 2.0 要求 ML-DSA-87。", hostkeys=pqc_hk))
        status = "compliant" if (kex_ok and mldsa87) else "not_ready"
        v["cnsa2"] = {"status": status, "label": CNSA2_LABEL[status], "kex": kex_ok, "hostkey_mldsa87": mldsa87}
    v["inventory"] = {"kex_negotiated": r.get("negotiated_kex"),
                      "pqc_kex_offered": r["server_mlkem"] + r["server_sntrup"],
                      "hostkeys": r.get("server_hostkeys") or [], "non_cnsa": non_cnsa,
                      "cnsa2": (v.get("cnsa2") or {}).get("status")}
    # 沒有後量子金鑰交換、主機金鑰又只有 ssh-rsa（SHA-1）或 ssh-dss：OpenSSH 7.2 以前的舊系統
    bases = {re.sub(r"-cert(-v01@openssh\.com)?$", "", a) for a in r.get("server_hostkeys") or []}
    legacy = kex == "no_pqc" and bool(bases) and bases <= {"ssh-rsa", "ssh-dss"}
    v["nsa"] = nsa.classify(findings, extra_codes=("ssh_legacy_only",) if legacy else ())
    return v


MLKEM_IKE = {35, 36, 37}


def ike(r, fp=None, profile=None):
    """IKEv2：預設提案選了什麼（是否含 ML-KEM 額外金鑰交換）、是否仍接受舊群組與舊演算法、CNSA 2.0。
    認證（憑證、PSK、EAP）與 IKEv1 不在檢測範圍。"""
    m = r.get("modes") or {}
    d = m.get("default") or {}
    if d.get("status") in ("no_response", "error", None):
        err = d.get("error") or "no response"
        fs = [_f("info", "unreachable", f"IKEv2 沒有回應：{err}。可能沒有 IKEv2 服務、只接受特定來源，或只聽 UDP 4500。", err=str(err), proto="ike")]
        return {"kex": "unreachable", "kex_label": IKE_KEX_LABEL["unreachable"], "findings": fs, "nsa": nsa.classify(fs, unreachable=True)}
    findings, non_cnsa, extra = [], [], []
    ch = d.get("chosen") or {}
    if d.get("ok"):
        pq = [n for n, i in zip(ch.get("addke") or [], ch.get("addke_ids") or []) if i in MLKEM_IKE]
        if pq:
            kex = "pqc_mlkem"
            findings.append(_f("info", "ike_mlkem", f"回應端選了 {ch.get('ke')} 加上 {', '.join(pq)}（RFC 9370 額外金鑰交換）。", ke=ch.get("ke"), mlkem=pq))
        else:
            kex = "no_pqc"
            findings.append(_f("high", "ike_no_pqc",
                               f"回應端沒有選用 ML-KEM 額外金鑰交換，只用 {ch.get('ke')}。IPsec VPN 承載的資料常需長期保密，是「先收集後解密」的主要目標；"
                               "確認設備或軟體是否支援 RFC 9370 與 ML-KEM，在提案加入 ML-KEM-768（CNSA 2.0 為 ML-KEM-1024）作為額外金鑰交換，並保留不含 ML-KEM 的提案給舊的對端。",
                               ke=ch.get("ke")))
        cls, why = cnsa.ike_group(ch.get("ke"))
        if cls == cnsa.FLAGGED:
            non_cnsa.append(f"金鑰交換 {ch.get('ke')}（{why}）")
    else:
        kex = "no_common"
        findings.append(_f("info", "ike_no_common",
                           f"回應端拒絕了所有現代提案（AES-GCM／AES-CBC、SHA-2、Curve25519／ECP／MODP 2048 以上）：{d.get('error')}。"
                           "常見原因是只接受設定好的對端位址或身分，也可能只支援舊演算法；從授權的對端位址重測才能判斷。", err=str(d.get("error"))))
    legacy = []
    lvl = "medium" if d.get("ok") else "high"  # 現代提案都被拒、只接受舊演算法時更嚴重
    lg = m.get("legacy_group") or {}
    if lg.get("ok"):
        g = (lg.get("chosen") or {}).get("ke") or "modp1024"
        legacy.append(g)
        non_cnsa.append(f"接受 {g}（已淘汰的 Diffie-Hellman 群組）")
        findings.append(_f(lvl, "ike_legacy",
                           f"回應端仍接受已淘汰的 DH 群組 {g}（MODP 1024／1536 早已淘汰），請從提案移除。", group=g))
    lc = m.get("legacy_cipher") or {}
    if lc.get("ok"):
        c = lc.get("chosen") or {}
        algs = "/".join(x for x in (c.get("encr"), c.get("integ"), c.get("prf")) if x)
        legacy.append(algs)
        non_cnsa.append(f"接受 {algs}（已淘汰的加密或雜湊演算法）")
        findings.append(_f(lvl, "ike_legacy_cipher",
                           f"只提供 3DES 與 SHA-1 時回應端仍接受（{algs}）。請從提案移除 3DES 與 SHA-1。", algs=algs))
        g = c.get("ke")
        if c.get("ke_id") in (2, 5) and not lg.get("ok"):
            legacy.append(g)
            non_cnsa.append(f"接受 {g}（已淘汰的 Diffie-Hellman 群組）")
            findings.append(_f(lvl, "ike_legacy",
                               f"回應端仍接受已淘汰的 DH 群組 {g}（MODP 1024／1536 早已淘汰），請從提案移除。", group=g))
    silent = [k for k in ("legacy_group", "legacy_cipher", "cnsa2") if (m.get(k) or {}).get("status") == "no_response"]
    if silent:
        findings.append(_f("info", "ike_partial", f"{', '.join(silent)} 探測沒有回應，可能觸發回應端的半開連線或速率限制，這些檢查的結果不完整；請隔一段時間再測。",
                           modes=silent))
    if legacy and not d.get("ok"):
        extra.append("ike_legacy_only")  # 現代提案都被拒、舊提案卻接受：多半是舊設備
    v = {"kex": kex, "kex_label": IKE_KEX_LABEL[kex], "chosen": ch or None, "findings": findings}
    if profile == "cnsa2":
        c2 = m.get("cnsa2") or {}
        ok = bool(c2.get("ok") and 37 in ((c2.get("chosen") or {}).get("addke_ids") or []))
        if not ok:
            findings.append(_f("high", "cnsa2_ike_kex", "CNSA 2.0 要求 ML-KEM-1024：只提供 AES-256-GCM、SHA-384 以上、P-384 加上必選的 ML-KEM-1024 時回應端不接受。"))
        status = "ike_kex_ok" if ok else "not_ready"
        v["cnsa2"] = {"status": status, "label": IKE_CNSA2_LABEL if ok else CNSA2_LABEL["not_ready"], "kex": ok}
    v["inventory"] = {"protocol": "IKEv2", "kex_negotiated": ch.get("ke"), "pqc_kex": [x for x in ch.get("addke") or [] if x.startswith("ML-KEM")],
                      "encr": ch.get("encr"), "prf": ch.get("prf"), "integ": ch.get("integ"), "legacy_accepted": legacy,
                      "non_cnsa": non_cnsa, "cnsa2": (v.get("cnsa2") or {}).get("status")}
    v["nsa"] = nsa.classify(findings, extra_codes=tuple(extra))
    return v
