"""NSA〈Immediate Actions to Push Toward Post-Quantum〉的六個步驟，以及 finding 與處置分類的對應。

六步（依公告順序）：1 盤點與排序、2 TLS 升級、3 信任鏈現代化、4 憑證與程式碼簽章、5 軟體與韌體、6 隔離與監控。
每個掃描結果的 verdict 會帶 nsa = {"steps": [...], "action": ...}：
- steps：高、中等級 finding 對應到的步驟（CDN 後方另外標第 1 步，因為原站要另外盤點）。
- action：處置分類，取最嚴重的一項。
    mitigate  連傳統基準都不到（RSA 或 DH 低於 2048 位元、TLS 1.2 以下、SSH 只有 SHA-1／DSA 主機金鑰），
              多半是無法更新的舊系統；先確認能否更新，不能就列入緩解計畫（隔離、監控、汰換硬體）
    upgrade   軟體或 TLS 函式庫要更新才有後量子金鑰交換
    enable    現有軟體調整設定即可（群組順序、移除弱選項、CNSA 2.0 群組）
    reissue   憑證或主機金鑰要換成 CNSA 核准的演算法
    ok        沒有高、中等級的 finding
分類只依掃描看得到的現象推斷，是否「無法更新」仍要由管理者確認。
"""

STEPS = (1, 2, 3, 4, 5, 6)

NAME = {
    "zh": {1: "盤點與排序", 2: "TLS 升級", 3: "信任鏈現代化", 4: "憑證與程式碼簽章", 5: "軟體與韌體", 6: "隔離與監控"},
    "en": {1: "Inventory and prioritize", 2: "Upgrade TLS", 3: "Modernize roots of trust", 4: "Certificates and code signing",
           5: "Software and firmware", 6: "Contain and monitor"},
}

# 每一步 NSA 要求什麼（報告的整理表用）
ASK = {
    "zh": {1: "找出使用待更新演算法的系統與相依項目，任務關鍵與非 CNSA 的項目優先；連 CNSA 1.0 都做不到的列入緩解計畫。",
           2: "升級到 TLS 1.3 並啟用後量子設定，移除較弱的橢圓曲線與已淘汰的 DH 選項；TLS 1.2 只在使用 CNSA 1.0 演算法時可接受。",
           3: "自管的根憑證與 CA 先以 RSA 3072 或 P-384 為過渡基準，委外的向供應商確認更新時程。",
           4: "檢視所有 X.509 憑證、CA 與憑證資料，重新簽發依賴淘汰演算法的項目，並追蹤到期日與負責人。",
           5: "多數後量子功能已隨例行更新提供，只需要啟用；網際網路面與大量部署的產品優先，沒有更新就向廠商詢問。",
           6: "暫時無法更新的系統先隔離並列入緩解計畫，以 CNSA 1.0 過渡，並監控網路中仍在使用的舊密碼。"},
    "en": {1: "Find systems and dependencies that use algorithms needing an update; put mission-critical and non-CNSA items first, and anything that cannot reach even CNSA 1.0 into a mitigation plan.",
           2: "Move to TLS 1.3 with post-quantum settings and remove weaker elliptic curves and deprecated DH options; TLS 1.2 is acceptable only with CNSA 1.0 algorithms.",
           3: "Self-managed roots and CAs use RSA 3072 or P-384 as the interim baseline; ask providers about their plans otherwise.",
           4: "Review every X.509 certificate, authority and credential, reissue anything that relies on deprecated algorithms, and track expiry and ownership.",
           5: "Many post-quantum capabilities already ship in routine updates and only need to be enabled; internet-facing and widely deployed products first, and ask vendors when no update exists.",
           6: "Isolate systems that cannot be updated yet, put them in a mitigation plan with CNSA 1.0 as a stopgap, and monitor the network for legacy cryptography."},
}

ACTIONS = ("mitigate", "upgrade", "enable", "reissue", "ok")
ACTION = {
    "zh": {"mitigate": "評估緩解計畫", "upgrade": "更新軟體", "enable": "調整設定", "reissue": "更換憑證或金鑰", "ok": "無需處置"},
    "en": {"mitigate": "Assess for mitigation plan", "upgrade": "Update software", "enable": "Change settings",
           "reissue": "Replace certificate or key", "ok": "No action"},
}

# finding 代碼對應的步驟；不在表內的（無法連線、暫時性錯誤等）不對應任何步驟
FINDING_STEP = {
    "behind_cdn": 1,
    "tls12_floor": 2, "no_mlkem": 2, "large_hello": 2, "not_preferred": 2, "draft_kyber": 2, "legacy_dhe_weak": 2, "legacy_dhe": 2,
    "cnsa2_kex": 2, "cnsa2_cipher": 2, "cnsa_weak_ec": 2, "cnsa_ffdhe": 2, "cnsa_tls12": 2, "legacy_proto": 2,
    "chain_non_cnsa": 3,
    "cert_non_cnsa": 4, "cert_transitional": 4, "weak_rsa": 4, "cnsa2_cert_cnsa1": 4, "cnsa2_cert": 4,
    "ssh_hostkey_non_cnsa": 4, "ssh_hostkey_pqc": 4, "cnsa2_ssh_hostkey": 4,
    "ssh_no_pqc": 5, "sntrup_only": 5, "mlkem_not_first": 5, "cnsa2_ssh_kex": 5,
    "no_hrr": 6,
    "ike_no_pqc": 5, "ike_legacy": 5, "ike_legacy_cipher": 5, "cnsa2_ike_kex": 5,
}

_MITIGATE = {"weak_rsa", "legacy_dhe_weak", "ssh_legacy_only", "ike_legacy_only"}
_UPGRADE = {"no_mlkem", "large_hello", "draft_kyber", "tls12_floor", "ssh_no_pqc", "sntrup_only", "cnsa2_ssh_kex", "ike_no_pqc"}
_ENABLE = {"not_preferred", "legacy_dhe", "cnsa2_kex", "cnsa2_cipher", "cnsa_weak_ec", "cnsa_ffdhe", "cnsa_tls12", "legacy_proto",
           "ike_legacy", "ike_legacy_cipher", "cnsa2_ike_kex"}
_REISSUE = {"cert_non_cnsa", "ssh_hostkey_non_cnsa", "cnsa2_cert", "cnsa2_ssh_hostkey"}


def classify(findings, protocol_floor=None, unreachable=False, behind_cdn=False, extra_codes=()):
    """由 findings 算出 {"steps", "action"}。extra_codes 給判定時另外得出、但沒有寫成 finding 的狀態（例如 ssh_legacy_only）。"""
    if unreachable:
        return {"steps": [], "action": None}
    acting = [f for f in findings if f.get("level") in ("high", "medium")]
    steps = {FINDING_STEP[f["code"]] for f in acting if f.get("code") in FINDING_STEP}
    if behind_cdn:
        steps.add(1)
    codes = {f.get("code") for f in acting} | set(extra_codes)
    if protocol_floor and protocol_floor not in ("tls12", "tls13"):
        codes.add("legacy_floor")  # 只談得到 TLS 1.2 以下
    if codes & (_MITIGATE | {"legacy_floor"}):
        action = "mitigate"
    elif codes & _UPGRADE:
        action = "upgrade"
    elif codes & _ENABLE:
        action = "enable"
    elif codes & _REISSUE:
        action = "reissue"
    else:
        action = "ok"
    return {"steps": sorted(steps), "action": action}


def step_name(n, lang="zh"):
    return NAME["en" if lang == "en" else "zh"].get(n, str(n))


def action_label(a, lang="zh"):
    return ACTION["en" if lang == "en" else "zh"].get(a, a or "-")


def steps_text(steps, lang="zh"):
    sep = ", " if lang == "en" else "、"
    return sep.join(f"{n} {step_name(n, lang)}" for n in steps)
