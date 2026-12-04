"""數位產業署《後量子密碼遷移指引》（1.00 版，2025-04-16）格式的加密資產清單（CSV）。

指引沒有規定清單的欄位格式。這裡依它對「建立加密資產清單」與「管理資產清單」的說明安排欄位：
- 盤點範圍（外部供應商、內部系統）、應用場景（內部通訊、伺服器、公共網際網路）、
  清單內容（資料類型、資料位置、機密性、價值、分級、風險評估）、依賴關係。
- 掃描看得到的欄位由工具填入；看不到的（資料位置、機密性、價值、分級、風險評估）留空給組織填寫。
- 目標清單行尾的 owner=、priority=、vendor=、scenario=、depends= 會填進負責人、優先順序、供應商、應用場景、依賴關係。

「安全等級」借用指引附件範例的四個等級名稱（建議、安全、脆弱、不安全），判定規則是 pqc-doctor 自訂的，
不是指引或該範例工具的規則：
    建議    預設協商 ML-KEM（TLS 預設模式協商到 ML-KEM 群組；SSH 伺服器清單第一順位是 mlkem；IKEv2 選了 ML-KEM）
    安全    TLS 1.3、有前向保密，但沒有預設協商 ML-KEM
    脆弱    只到 TLS 1.2、TLS 1.2 預設套件沒有前向保密、仍接受 TLS 1.2 有限體 DHE、只有 Kyber 草案群組、IKEv2 接受舊演算法
    不安全  只到 TLS 1.1 以下或仍接受 TLS 1.0／1.1、RSA 或 DH 低於 2048 位元、SSH 只有 ssh-rsa／ssh-dss 主機金鑰
取最差的一項。無法連線的目標留空。
"""

import csv
import io

from . import nsa, report

GRADES = ("recommended", "secure", "weak", "insecure")
GRADE_LABEL = {"zh": {"recommended": "建議", "secure": "安全", "weak": "脆弱", "insecure": "不安全"},
               "en": {"recommended": "Recommended", "secure": "Secure", "weak": "Weak", "insecure": "Insecure"}}

# (欄位代碼, 中文欄名, 英文欄名)
COLS = [
    ("asset", "資產名稱", "Asset"), ("host", "主機", "Host"), ("port", "埠", "Port"),
    ("service", "服務協定", "Service"), ("version", "協定版本", "Protocol version"), ("cipher", "加密套件", "Cipher suite"),
    ("kex", "金鑰交換（預設協商）", "Key exchange (default)"), ("pqc_kex", "支援的後量子金鑰交換", "Post-quantum key exchange supported"),
    ("key", "憑證或主機金鑰", "Certificate or host key"), ("sig", "憑證簽章演算法", "Certificate signature algorithm"),
    ("issuer", "憑證簽發者", "Certificate issuer"), ("not_after", "憑證到期日", "Certificate expiry"),
    ("days_left", "憑證剩餘天數", "Days left"), ("grade", "安全等級", "Security level"),
    ("non_cnsa", "非 CNSA 項目", "Non-CNSA items"), ("action", "處置建議", "Action"), ("nsa_steps", "NSA 步驟", "NSA steps"),
    ("software", "推測軟體", "Software (guessed)"),
    ("scope", "盤點範圍", "Scope"), ("vendor", "供應商", "Vendor"), ("scenario", "應用場景", "Use scenario"),
    ("data_type", "資料類型", "Data type"), ("data_location", "資料位置", "Data location"),
    ("confidentiality", "機密性", "Confidentiality"), ("value", "價值", "Value"), ("classification", "分級", "Classification"),
    ("risk", "風險評估", "Risk assessment"), ("depends", "依賴關係", "Dependencies"),
    ("owner", "負責人", "Owner"), ("priority", "優先順序", "Priority"), ("scanned_at", "掃描時間", "Scanned at"),
]

SCOPE = {"zh": {"vendor": "外部供應商"}, "en": {"vendor": "External vendor"}}
DATA_IN_TRANSIT = {"zh": "傳輸中", "en": "In transit"}

_FS_PREFIX = ("ECDHE-", "DHE-", "EDH-", "TLS_")  # TLS 1.3 套件一律有前向保密


def _worst(*grades):
    return max((g for g in grades if g), key=GRADES.index, default=None)


def grade(r):
    """回傳 recommended／secure／weak／insecure，無法判定時 None。"""
    v = r.get("verdict") or {}
    kex = v.get("kex")
    if r.get("type") == "error" or kex in (None, "unreachable"):
        return None
    codes = {f.get("code") for f in v.get("findings") or []}
    if r.get("type") == "tls":
        floor = v.get("protocol_floor")
        g = "recommended" if kex == "pqc_default" else "secure"
        d = (r.get("modes") or {}).get("default") or {}
        weak = [floor == "tls12", kex == "draft_kyber", bool(codes & {"legacy_dhe"}),
                d.get("protocol") == "TLSv1.2" and d.get("cipher") and not d["cipher"].startswith(_FS_PREFIX)]
        insecure = [floor not in ("tls12", "tls13"), bool(codes & {"weak_rsa", "legacy_dhe_weak", "legacy_proto"})]
        return _worst(g, "weak" if any(weak) else None, "insecure" if any(insecure) else None)
    if r.get("type") == "ssh":
        g = "recommended" if kex == "pqc_mlkem" and "mlkem_not_first" not in codes else "secure"
        return _worst(g, "insecure" if (v.get("nsa") or {}).get("action") == "mitigate" else None)
    if r.get("type") == "ike":
        g = "recommended" if kex == "pqc_mlkem" else "secure"
        return _worst(g, "weak" if codes & {"ike_legacy", "ike_legacy_cipher"} else None,
                      "insecure" if (v.get("nsa") or {}).get("action") == "mitigate" else None)
    return None


def _service(r):
    if r.get("type") == "tls":
        return f"TLS（STARTTLS {r['starttls']}）" if r.get("starttls") else "TLS"
    return {"ssh": "SSH", "ike": "IKEv2"}.get(r.get("type"), r.get("type") or "")


def rows(env, lang="zh"):
    lang = "en" if lang == "en" else "zh"
    sep = "; " if lang == "en" else "；"
    out = []
    for r, inv_row in zip(env.get("results") or [], report.inventory_rows(env, lang)):
        v = r.get("verdict") or {}
        g = grade(r)
        row = {
            "asset": r.get("label"), "host": r.get("host"), "port": r.get("port"),
            "service": _service(r).replace("（", " (").replace("）", ")") if lang == "en" else _service(r),
            "version": inv_row.get("protocol") or "", "kex": inv_row.get("kex_negotiated") or "",
            "pqc_kex": inv_row.get("pqc_kex") or "", "grade": GRADE_LABEL[lang].get(g, ""),
            "non_cnsa": inv_row.get("non_cnsa") or "",
            "action": nsa.action_label(inv_row["action"], lang) if inv_row.get("action") else "",
            "nsa_steps": inv_row.get("nsa_steps") or "", "software": inv_row.get("software") or "",
            "scope": SCOPE[lang]["vendor"] if r.get("vendor") else "", "vendor": r.get("vendor") or "",
            "scenario": r.get("scenario") or "", "data_type": DATA_IN_TRANSIT[lang] if r.get("type") != "error" else "",
            "depends": r.get("depends") or "", "owner": r.get("owner") or "", "priority": r.get("priority") or "",
            "scanned_at": env.get("generated_at") or "",
        }
        if r.get("type") == "tls":
            d = (r.get("modes") or {}).get("default") or {}
            cert = r.get("cert") or {}
            row.update(cipher=d.get("cipher") or "", key=inv_row.get("leaf_key") or "", sig=cert.get("sig_alg") or "",
                       issuer=inv_row.get("leaf_issuer") or "", not_after=inv_row.get("leaf_not_after") or "",
                       days_left=inv_row.get("days_left", ""))
        elif r.get("type") == "ssh":
            row.update(key=inv_row.get("ssh_hostkeys") or "", version="SSH-2.0")
        elif r.get("type") == "ike":
            ch = r.get("chosen") or {}
            row.update(version="IKEv2", cipher=sep.join(x for x in (ch.get("encr"), ch.get("integ"), ch.get("prf")) if x))
        elif r.get("type") == "error":
            row["non_cnsa"] = r.get("error") or ""
        out.append(row)
    return out


def to_csv(env, lang="zh"):
    lang = "en" if lang == "en" else "zh"
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([zh if lang == "zh" else en for _, zh, en in COLS])
    for row in rows(env, lang):
        w.writerow([row.get(k, "") for k, _, _ in COLS])
    return buf.getvalue()

