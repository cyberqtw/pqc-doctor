"""修補知識庫。verified=false 的條目尚未在 lab 實測，預設不輸出成建議。"""

import pathlib
import tomllib

_DIR = pathlib.Path(__file__).parent

GENERIC_TLS = {
    "id": "generic-tls", "name": "未辨識的 TLS 伺服器", "verified": True, "verified_on": "通則",
    "summary": "無法由回應辨識伺服器軟體。是否支援 ML-KEM 取決於它使用的 TLS 函式庫版本與群組設定。",
    "steps": ["確認服務使用的 TLS 函式庫：OpenSSL 3.5 以上、Go 1.24 以上、BoringSSL／AWS-LC 近期版本預設支援 X25519MLKEM768。",
              "若前面有負載平衡器或 WAF，先確認訪客實際握手的是哪一台。",
              "設定中若有寫死群組或曲線清單，把 X25519MLKEM768 加在最前面。"],
    "snippet": "", "pitfalls": [], "verify": "pqc-doctor scan <host>", "sources": [],
    "en": {"name": "Unidentified TLS server", "verified_on": "General guidance",
           "summary": "The server software could not be identified from the response. ML-KEM support depends on the version of the TLS library it uses and its group configuration.",
           "steps": ["Check which TLS library the service uses: OpenSSL 3.5 or later, Go 1.24 or later, and recent BoringSSL/AWS-LC support X25519MLKEM768 by default.",
                     "If a load balancer or WAF sits in front, first confirm which device visitors actually handshake with.",
                     "If the configuration hard-codes a group or curve list, put X25519MLKEM768 first."]},
}


# 帶 ML-KEM 的 ClientHello 被丟棄（verdict.large_hello）：問題多半在路徑上的設備，不套用伺服器軟體的條目
LARGE_HELLO = {
    "id": "large-client-hello", "name": "無法處理較大的 ClientHello", "verified": True,
    "verified_on": "2027-01-01 lab：OpenSSL 3.5 伺服器前放一個丟棄大型 ClientHello 的代理，以及同一代理正常轉送，共兩案",
    "summary": "ML-KEM-768 的公鑰有 1,184 位元組，ClientHello 因此超過一個 TCP 區段。只讀第一個區段就做判斷的設備或舊版 TLS 實作會丟棄或中斷連線。",
    "steps": ["從內網直接掃描伺服器（pqc-doctor scan <內部 IP>:443 --sni <網域>）。直接連可以、經過設備就不行，問題在路徑上的設備。",
              "依序檢查訪客實際經過的防火牆、IPS、負載平衡器、WAF 與 TLS 檢查設備，向廠商確認是否支援多個 TCP 區段的 ClientHello，並更新韌體。",
              "可以分段排除時，暫時對這個服務停用 SNI 過濾或 TLS 檢查再掃描一次，找出是哪一項功能造成。",
              "若直接連伺服器也失敗，更新伺服器的 TLS 函式庫或應用程式。"],
    "snippet": "", "pitfalls": ["不要以停用用戶端的 ML-KEM 當作長期解法，主流瀏覽器已預設送出。"],
    "verify": "pqc-doctor scan <host>", "sources": ["https://tldr.fail/"],
    "en": {"name": "Large ClientHello not handled",
           "verified_on": "2027-01-01 lab, two cases: a proxy that drops large ClientHellos in front of an OpenSSL 3.5 server, and the same proxy forwarding normally",
           "summary": "An ML-KEM-768 public key is 1,184 bytes, so the ClientHello no longer fits in one TCP segment. Devices or old TLS implementations that decide after reading only the first segment drop or close the connection.",
           "steps": ["Scan the server directly from the internal network (pqc-doctor scan <internal IP>:443 --sni <domain>). If that works but going through the devices does not, the problem is on the path.",
                     "Check the firewall, IPS, load balancer, WAF and TLS inspection devices that visitors actually pass through, ask the vendors whether a ClientHello spanning several TCP segments is supported, and update the firmware.",
                     "Where possible, temporarily turn off SNI filtering or TLS inspection for this service and scan again to find the feature responsible.",
                     "If a direct connection to the server also fails, update the server's TLS library or application."],
           "pitfalls": ["Do not treat disabling ML-KEM on clients as a long-term fix; mainstream browsers already send it by default."]},
}


GENERIC_IKE = {
    "id": "generic-ike", "name": "未辨識的 IKEv2 回應端", "verified": True, "verified_on": "通則",
    "summary": "IKEv2 的後量子金鑰交換是 RFC 9370 的額外金鑰交換，加上 ML-KEM（RFC 9370 與 IANA 轉換 ID 35 到 37）。是否支援取決於 VPN 設備或軟體的版本與提案設定。",
    "steps": ["向設備廠商確認韌體是否支援 RFC 9370（Multiple Key Exchanges）、RFC 9242（IKE_INTERMEDIATE）與 ML-KEM。",
              "支援時在 IKE 提案加入 ML-KEM-768 作為第一個額外金鑰交換（ADDKE1），並保留一個不含 ML-KEM 的提案，讓尚未升級的對端仍能連線。",
              "移除 MODP 1024／1536 群組與 3DES、SHA-1；兩端都改好後再用本工具重測。",
              "strongSwan 的設定與實測結果見 `pqc-doctor fix strongswan`（strongSwan 預設不送 Vendor ID，所以通常無法自動辨識）。"],
    "snippet": "", "pitfalls": ["站對站 VPN 兩端都要支援才會用上 ML-KEM；只改一端時會退回傳統金鑰交換。"],
    "verify": "pqc-doctor ike <host>", "sources": ["https://www.rfc-editor.org/rfc/rfc9370"],
    "en": {"name": "Unidentified IKEv2 responder", "verified_on": "General guidance",
           "summary": "Post-quantum key exchange in IKEv2 is an RFC 9370 additional key exchange with ML-KEM (transform IDs 35 to 37 in the IANA registry). Support depends on the VPN device or software version and its proposals.",
           "steps": ["Ask the vendor whether the firmware supports RFC 9370 (multiple key exchanges), RFC 9242 (IKE_INTERMEDIATE) and ML-KEM.",
                     "If it does, add ML-KEM-768 to the IKE proposal as the first additional key exchange (ADDKE1), and keep a proposal without ML-KEM so peers that are not upgraded can still connect.",
                     "Remove MODP 1024/1536, 3DES and SHA-1; retest with this tool once both ends are changed.",
                     "For strongSwan settings and lab results see `pqc-doctor fix strongswan` (strongSwan sends no Vendor ID by default, so it usually cannot be identified automatically)."],
           "pitfalls": ["A site-to-site VPN uses ML-KEM only when both ends support it; changing one end alone falls back to classical key exchange."]},
}


def load_all():
    return {p.stem: tomllib.loads(p.read_text()) for p in sorted(_DIR.glob("*.toml"))}


def get(rid):
    return load_all().get(rid)


def match(software_ids, protocol):
    out = []
    for r in load_all().values():
        if r.get("protocol") == protocol and set(r.get("detect", [])) & set(software_ids):
            out.append(r)
    return out


def recommend_tls(verdict, fp, include_unverified=False):
    needs_fix = verdict["kex"] in ("no_pqc", "pqc_not_preferred", "draft_kyber") or verdict.get("protocol_floor") == "tls12"
    ids = [c["software"] for c in (fp or {}).get("candidates", [])]
    if fp and fp.get("os_hint"):
        ids.append(fp["os_hint"])
    recs = []
    if fp and fp.get("behind_cdn"):
        recs += match(["cloudflare"], "tls")
    if verdict.get("large_hello"):
        recs.append(LARGE_HELLO)
        needs_fix = verdict.get("protocol_floor") == "tls12"
    if needs_fix:
        found = [r for r in match(ids, "tls") if r["id"] != "cloudflare"]
        recs += found or [GENERIC_TLS]
    cn = verdict.get("cnsa2")
    if cn and not cn.get("kex"):
        recs += match(ids, "tls-cnsa2")
    if cn and cn.get("weak_accepted"):
        recs += match(ids, "tls-cnsa-strict")
    return _filter(recs, include_unverified)


def recommend_ssh(verdict, fp, include_unverified=False):
    if verdict["kex"] == "unreachable":
        return {"recommendations": [], "withheld": []}
    ids = [c["software"] for c in (fp or {}).get("candidates", [])]
    recs = []
    if verdict["kex"] != "pqc_mlkem":
        recs += match(ids, "ssh")
    if verdict.get("hostkey") == "flagged":
        recs += match(ids, "ssh-hostkey")
    return _filter(recs, include_unverified)


def recommend_ike(verdict, fp, include_unverified=False):
    if verdict["kex"] == "unreachable":
        return {"recommendations": [], "withheld": []}
    needs_fix = verdict["kex"] != "pqc_mlkem" or any(f["code"].startswith(("ike_legacy", "cnsa2_ike")) for f in verdict.get("findings") or [])
    if not needs_fix:
        return {"recommendations": [], "withheld": []}
    ids = [c["software"] for c in (fp or {}).get("candidates", [])]
    return _filter(match(ids, "ike") or [GENERIC_IKE], include_unverified)


def _filter(recs, include_unverified):
    seen, keep, withheld = set(), [], []
    for r in recs:
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        (keep if (r.get("verified") or include_unverified) else withheld).append(r)
    return {"recommendations": keep, "withheld": [r["id"] for r in withheld]}
