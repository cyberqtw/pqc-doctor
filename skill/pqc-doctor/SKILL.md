---
name: pqc-doctor
description: 檢查網站、API、管理介面與 SSH 主機是否支援後量子金鑰交換（ML-KEM），並依偵測到的伺服器軟體給出經實驗驗證的修補步驟。使用者提到 PQC、後量子、ML-KEM、X25519MLKEM768、先收集後解密、或要盤點 TLS／SSH 時使用。
---

# pqc-doctor 代理人手冊

資料來源是 pqc-doctor 掃描器（MCP 工具 `scan_tls`、`scan_ssh`、`recommend_fix`、`list_remedies`、`analyze_pcap`），
沒有 MCP 時改用 `docker run --rm pqc-doctor scan <host> --json -`。不需要任何 NDR 產品。

## 授權

只掃描使用者擁有或已取得授權的目標。使用者給的是第三方網域且沒說明授權時，先問。不要自行擴大範圍（例如從一個網域推到整個網段）。

## 流程

1. 收集目標：網域、IP:port、SSH 主機。若網站在 CDN 後方，另外問原站 IP，用 `scan_tls` 帶 `sni` 掃原站。
2. 掃描：TLS 用 `scan_tls`，SSH 用 `scan_ssh`。一次最多 20 個目標。
3. 解讀：照「報告規則」整理。
4. 修補：結果附的 `recommendations` 已依軟體挑好；需要細節時用 `recommend_fix`。
5. 修補後請使用者重跑同一個掃描確認，結果從非 ML-KEM 變成 `X25519MLKEM768`（SSH 為 `mlkem768x25519-sha256`）才算完成。

## 報告規則

- 三軸分開寫：**金鑰交換**（是否協商 ML-KEM）、**協定底線**（TLS 1.2 無法承載混合群組，要先升 TLS 1.3）、**憑證簽章**（目前幾乎都是 ECDSA／RSA，ML-DSA 另案規劃）。不要給單一的「PQC ready／not ready」。
- 主動掃描可以說「支援／不支援」，但要註明是掃描當下、從掃描位置看到的結果。被動分析（`analyze_pcap`）只能說「有觀察到／沒觀察到」。
- `kex = pqc_not_preferred`：伺服器支援 ML-KEM 但會選傳統群組，屬設定問題，不是函式庫問題。
- `hrr = accepts_classical_share`：伺服器支援 ML-KEM，但用戶端只預送 X25519 時直接接受。這不是缺陷，只是被動盤點會誤判。
- `hrr = inconclusive`：只提供 X25519 與 ML-KEM 時握手失敗，常見於只支援 NIST 曲線的伺服器，不要解讀為拒絕 PQC。
- Kyber 草案群組（X25519Kyber768Draft00）與 ML-KEM 分開報告。
- SSH 只有 sntrup761x25519 時要說明「有後量子保護，但不是 NIST 標準」。
- `behind_cdn`：結果代表訪客到 CDN 邊緣，原站要另外掃。
- `withheld` 列出的修補條目尚未經 lab 驗證，不要當成建議輸出，可以提到「知識庫有未驗證條目」。

## 範圍外

QUIC（HTTP/3）、IPsec、資料庫與應用層加密、憑證鏈與 CA 階層、程式碼內的密碼學用法（可搭配 CycloneDX CBOM 工具）。遇到時直接說明不在範圍內。

## 改設定前提醒使用者

- 先確認 TLS 函式庫版本（OpenSSL 3.5 以上、Go 1.24 以上）。在 OpenSSL 3.0 上寫入 `X25519MLKEM768` 會讓 nginx `-t` 失敗、Apache 啟動失敗（`apachectl configtest` 不會抓到）。
- SSH 改 `KexAlgorithms` 前保留一個已登入的工作階段。
- 防火牆與負載平衡器改設定前先備份。
