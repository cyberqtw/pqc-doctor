---
name: pqc-doctor
description: 檢查網站、API、管理介面與 SSH 主機是否支援後量子金鑰交換（ML-KEM），盤點憑證與主機金鑰演算法，並依偵測到的伺服器軟體給出經實驗驗證的修補步驟。使用者提到 PQC、後量子、ML-KEM、X25519MLKEM768、先收集後解密、NSA 後量子公告、CNSA 2.0、或要盤點 TLS／SSH 時使用。
---

# pqc-doctor 代理人手冊

資料來源是 pqc-doctor 掃描器（MCP 工具 `scan_tls`、`scan_ssh`、`scan_ike`、`recommend_fix`、`list_remedies`、`analyze_pcap`），
沒有 MCP 時改用 `docker run --rm pqc-doctor scan <host> --json -`。不需要任何 NDR 產品。

## 授權

只掃描使用者擁有或已取得授權的目標。使用者給的是第三方網域且沒說明授權時，先問。不要自行擴大範圍（例如從一個網域推到整個網段）。

## 流程

1. 收集目標：網域、IP:port、SSH 主機、郵件伺服器（`smtp://`、`imap://` 等前綴或 25、587、143 等埠會走 STARTTLS，`scan_tls` 的 `starttls` 參數可指定）。若網站在 CDN 後方，另外問原站 IP，用 `scan_tls` 帶 `sni` 掃原站。
2. 掃描：TLS 用 `scan_tls`，SSH 用 `scan_ssh`，IPsec VPN（IKEv2，UDP 500）用 `scan_ike`。一次最多 20 個目標。每個工具都可帶 `lang`（`en` 或 `zh`）選回傳文字的語言，不帶時依伺服器語系；回答一律用使用者的語言。使用者是國家安全系統、國防供應鏈或明確提到 CNSA 2.0 時，加 `profile: "cnsa2"`。
3. 解讀：照「報告規則」整理。
4. 修補：結果附的 `recommendations` 已依軟體挑好；需要細節時用 `recommend_fix`。
5. 修補後請使用者重跑同一個掃描確認，結果從非 ML-KEM 變成 `X25519MLKEM768`（SSH 為 `mlkem768x25519-sha256`）才算完成。

## 報告規則

- 三軸分開寫：**金鑰交換**（是否協商 ML-KEM）、**協定底線**（TLS 1.2 無法承載混合群組，要先升 TLS 1.3）、**憑證簽章**（目前幾乎都是 ECDSA／RSA，ML-DSA 另案規劃）。不要給單一的「PQC ready／not ready」。
- 主動掃描可以說「支援／不支援」，但要註明是掃描當下、從掃描位置看到的結果。被動分析（`analyze_pcap`）只能說「有觀察到／沒觀察到」。
- `analyze_pcap` 的 `per_src`、`client_no_pq_by_src` 含來源 IP（內部設備位址），用來指出是哪台設備沒宣告 PQC；要寫成給外部看的報告時先問使用者，或以 `include_src: false` 重跑。
- `kex = pqc_not_preferred`：伺服器支援 ML-KEM 但會選傳統群組，屬設定問題，不是函式庫問題。
- `large_hello = true`：帶 ML-KEM 的 ClientHello 送出後逾時或中斷，較小的握手正常。只能說「疑似路徑上的設備或伺服器無法處理較大的 ClientHello」，不要說伺服器不支援 ML-KEM；建議從內網直接掃伺服器來分段排除。
- `hrr = accepts_classical_share`：伺服器支援 ML-KEM，但用戶端只預送 X25519 時直接接受。這不是缺陷，只是被動盤點會誤判。
- `hrr = inconclusive`：只提供 X25519 與 ML-KEM 時握手失敗，常見於只支援 NIST 曲線的伺服器，不要解讀為拒絕 PQC。
- Kyber 草案群組（X25519Kyber768Draft00）與 ML-KEM 分開報告。
- SSH 只有 sntrup761x25519 時要說明「有後量子保護，但不是 NIST 標準」。
- `behind_cdn`：結果代表訪客到 CDN 邊緣，原站要另外掃。
- IKEv2 結果：`pqc_mlkem` 是回應端選了 ML-KEM 額外金鑰交換（RFC 9370）。`no_common` 是所有現代提案都被拒，多半只代表設備只接受設定好的對端，不要說成不安全，建議從授權的對端位址重測。`ike_partial` 表示部分探測沒有回應，結果不完整。只檢查 IKEv2 金鑰交換，不含認證與 IKEv1。
- STARTTLS 結果（`starttls` 欄位、標籤如 `smtp://mx:25`）代表外部寄件伺服器或郵件用戶端與該主機之間；MX 前面有郵件閘道時，閘道要另外掃。
- `withheld` 列出的修補條目尚未經 lab 驗證，不要當成建議輸出，可以提到「知識庫有未驗證條目」。
- `verdict.inventory` 對應 NSA 2026-12-02 公告要求的盤點欄位，使用者要「盤點表」時整理成表格。`non_cnsa` 表示 CNSA 1.0 與 2.0 都未核准，
  **不要說成「已被攻破」**：P-256、X25519、Ed25519 是否已被攻破沒有公開證據，只是部分專家依公告內容做的推論。
- RSA 不在 NSA 的舉例清單中；RSA 2048 列為非 CNSA 是因為低於 CNSA 1.0 的 3072 位元，說明時要講清楚。
- 金鑰交換已是 X25519MLKEM768 的服務，即使 X25519 有疑慮，安全性仍由 ML-KEM 支撐，不要建議拿掉混合群組。
- 公開網站的憑證目前拿不到 ML-DSA：建議是改用 P-384 或 RSA 3072 並準備快速輪替，而不是「換成 ML-DSA」。CDN 邊緣憑證由 CDN 決定。
- SSH `hostkey = flagged`：建議 OpenSSH 10.6 以上加入 ssh-mldsa44-ed25519 主機金鑰，保留舊金鑰給舊用戶端。
- `cnsa2.status`：`kex_ready` 代表金鑰交換與加密套件已符合，只差 ML-DSA-87 憑證；OpenSSH 目前無法符合 CNSA 2.0（沒有 ML-KEM-1024 金鑰交換與 ML-DSA-87 主機金鑰）。
- `cnsa2.weak_accepted`（`profile: "cnsa2"`）列出伺服器仍接受的弱選項：`ec`（只給 X25519／P-256 也能握手）、`ffdhe`（TLS 1.3 有限體 DH）、`tls12`（非 CNSA 1.0 的 TLS 1.2 套件）、`legacy`（TLS 1.0／1.1）。
  移除 X25519 與 P-256 只建議給國家安全系統或明確要求 CNSA 的環境；一般公開網站要保留，否則尚未支援 ML-KEM 的用戶端會連不上或退回 P-384。`legacy` 對任何網站都該關掉。

## NSA 六步與處置

- 每個結果的 `verdict.nsa` 有 `steps`（對應 NSA 六步：1 盤點、2 TLS、3 信任鏈、4 憑證與程式碼簽章、5 軟體與韌體、6 隔離與監控）與 `action`。
- `action`：`mitigate`（RSA 或 DH 低於 2048 位元、TLS 1.2 以下、SSH 只有 ssh-rsa／ssh-dss 主機金鑰，多半是舊系統）、`upgrade`（要更新軟體才有後量子金鑰交換）、`enable`（調整設定即可）、`reissue`（換憑證或主機金鑰）、`ok`。
  分類只依掃描現象推斷：`mitigate` 要說成「先確認能否更新，不能就列入緩解計畫（隔離、監控、汰換）」，不要直接斷定無法更新。
- 使用者要依 NSA、數位產業署或金管會指引整理時，用 `steps` 分組，並說明 IPsec、Wi-Fi、程式碼簽章不在掃描範圍。對照頁：https://cyberqtw.github.io/pqc-doctor/guidance.html 。
- 盤點表（CLI `--inventory`）有 `owner`、`priority`（目標清單行尾 `owner=… priority=…`）、`leaf_not_after`、`days_left`、`action`、`nsa_steps`，可直接排序；`--mitigation` 只輸出 `mitigate` 的列。使用者要 CBOM 時建議 CLI `--cbom`（CycloneDX 1.6，只涵蓋網路服務層）；要依數位產業署指引整理時用 `--moda`，其中「安全等級」是 pqc-doctor 自訂規則，資料位置、機密性等欄位要由組織填寫，不要自行推測。
- `analyze_pcap` 的 `by_transport` 分 TCP 與 QUIC，`ssh` 欄位是側錄中 SSH KEXINIT 的協商結果；這是第 6 步「監控網路中的舊密碼」能提供的資料，結論只能說「有觀察到／沒觀察到」。

## 範圍外

主動掃描的 QUIC（HTTP/3；被動分析看得到 QUIC 的 ClientHello）、IPsec、Wi-Fi、資料庫與應用層加密、根憑證庫與私有 CA 階層（工具只看伺服器送出的憑證鏈）、韌體與程式碼簽章、程式碼內的密碼學用法（可搭配 CycloneDX CBOM 工具）。遇到時直接說明不在範圍內。

## 改設定前提醒使用者

- 先確認 TLS 函式庫版本（OpenSSL 3.5 以上、Go 1.24 以上）。在 OpenSSL 3.0 上寫入 `X25519MLKEM768` 會讓 nginx `-t` 失敗、Apache 啟動失敗（`apachectl configtest` 不會抓到）。
- SSH 改 `KexAlgorithms` 前保留一個已登入的工作階段。
- 防火牆與負載平衡器改設定前先備份。
