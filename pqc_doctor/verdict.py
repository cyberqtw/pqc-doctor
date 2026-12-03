"""判定規則。分金鑰交換、協定底線、憑證三軸，不給單一「通過／不通過」。

措辭規則參考 ExtraHop agent-skills extrahop-pqc-tls-readiness（MIT）：
主動握手可以說「支援／不支援」；被動資料只說「有觀察到／沒觀察到」。
"""

KEX_LABEL = {
    "pqc_default": "預設協商 ML-KEM",
    "pqc_not_preferred": "支援 ML-KEM，但用戶端同時提供傳統群組時伺服器選傳統",
    "draft_kyber": "只協商到已淘汰的 Kyber 草案群組",
    "no_pqc": "不支援 ML-KEM 混合群組",
    "unreachable": "無法完成握手",
}


def _f(level, code, msg):
    return {"level": level, "code": code, "msg": msg}


def tls(r, fp=None):
    m = r["modes"]
    d, p, c, h = (m.get(k) or {} for k in ("default", "pqc_only", "classical_only", "hrr"))
    findings = []
    any_ok = any(x.get("ok") for x in (d, p, c, h))
    if not any_ok:
        err = d.get("error") or c.get("error")
        fs = [_f("info", "unreachable", f"四種模式都無法握手：{err}")]
        if not r.get("sni"):
            fs.append(_f("info", "no_sni", "以 IP 掃描且沒有帶 SNI。部分伺服器（例如 Caddy、多站台的 nginx）沒有 SNI 會直接回 internal error，請把網域名稱填進 SNI 再試。"))
        return {"kex": "unreachable", "kex_label": KEX_LABEL["unreachable"], "protocol_floor": None,
                "hrr": None, "cert": None, "findings": fs}

    base = d if d.get("ok") else c
    proto = base.get("protocol")
    floor = "tls13" if proto == "TLSv1.3" else ("tls12" if proto == "TLSv1.2" else proto)

    if d.get("ok") and d.get("group_class") == "mlkem":
        kex = "pqc_default"
    elif p.get("ok") and p.get("group_class") == "mlkem":
        kex = "pqc_not_preferred"
    elif (d.get("group_class") == "draft") or (p.get("group_class") == "draft"):
        kex = "draft_kyber"
    else:
        kex = "no_pqc"

    if floor == "tls12":
        findings.append(_f("high", "tls12_floor", "伺服器只協商 TLS 1.2。TLS 1.2 無法承載混合 ML-KEM 群組，必須先升級到 TLS 1.3。"))
    if kex == "no_pqc" and floor == "tls13":
        findings.append(_f("high", "no_mlkem", "TLS 1.3 已啟用但不接受 X25519MLKEM768。通常是 TLS 函式庫太舊（OpenSSL 3.5 以前、Go 1.24 以前）或群組清單被明確寫死。"))
    if kex == "pqc_not_preferred":
        findings.append(_f("medium", "not_preferred", "只提供 ML-KEM 時可以握手，但用戶端同時提供傳統群組時伺服器選了傳統群組。檢查伺服器端群組優先順序設定。"))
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

    cert = r.get("cert") or {}
    if cert:
        desc = cert.get("key_alg") or "?"
        if cert.get("curve"):
            desc += f" {cert['curve']}"
        elif cert.get("key_bits"):
            desc += f" {cert['key_bits']}"
        if not cert.get("pqc_signature"):
            findings.append(_f("info", "classical_cert", f"憑證是 {desc}。簽章軸（ML-DSA）公開 CA 與瀏覽器生態仍在起步，建議與金鑰交換分開規劃。"))
        if cert.get("key_alg") == "RSA" and (cert.get("key_bits") or 0) < 2048:
            findings.append(_f("high", "weak_rsa", f"RSA 金鑰只有 {cert.get('key_bits')} bit。"))

    if fp and fp.get("behind_cdn"):
        findings.append(_f("info", "behind_cdn", "回應來自 CDN 邊緣（Cloudflare）。結果代表訪客到邊緣這一段，CDN 回源到原站的連線需要另外檢查原站。"))

    return {"kex": kex, "kex_label": KEX_LABEL[kex], "protocol_floor": floor, "hrr": hrr,
            "negotiated_default": d.get("group"), "cert": cert or None, "findings": findings}


def ssh(r, fp=None):
    if not r.get("ok"):
        return {"kex": "unreachable", "findings": [_f("info", "unreachable", f"無法取得 KEXINIT：{r.get('error')}")]}
    findings = []
    if r["server_mlkem"]:
        kex = "pqc_mlkem"
        default_hint = (r.get("server_kex") or [None])[0]
        if default_hint not in r["server_mlkem"]:
            findings.append(_f("info", "mlkem_not_first", f"伺服器支援 {', '.join(r['server_mlkem'])}，但伺服器清單第一順位是 {default_hint}。"))
    elif r["server_sntrup"]:
        kex = "pqc_sntrup_only"
        findings.append(_f("medium", "sntrup_only", "伺服器只支援 sntrup761x25519。它有後量子保護，但不是 NIST 標準；合規要求 FIPS 203 時需升級到 OpenSSH 9.9 以上並啟用 mlkem768x25519-sha256。"))
    else:
        kex = "no_pqc"
        findings.append(_f("high", "ssh_no_pqc", "伺服器沒有提供任何後量子金鑰交換演算法。"))
    return {"kex": kex, "negotiated": r.get("negotiated_kex"), "findings": findings}
