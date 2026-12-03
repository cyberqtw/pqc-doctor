# pqc-doctor

檢查 TLS 與 SSH 服務是否支援後量子金鑰交換（ML-KEM），依偵測到的伺服器軟體給出**經 lab 實測**的修補步驟，並提供驗證指令。

狀態：v0.1.0。授權 Apache-2.0。

## 功能

| 功能 | 說明 |
|---|---|
| `scan` | TLS 四種模式握手：預設、只給 ML-KEM、只給傳統群組、HRR 測試（`X25519MLKEM768:*X25519`）。判定金鑰交換、協定底線、憑證三軸 |
| `ssh` | 讀取伺服器 KEXINIT 演算法清單，判定 mlkem768x25519（FIPS 203）、sntrup761（非 NIST）或無 PQC。不登入 |
| `passive` | 分析 pcap 或 tshark 抽出的 TSV，統計用戶端宣告與最終協商群組 |
| `fix` | 查詢修補知識庫（nginx、Apache、HAProxy、Caddy、Go／Traefik、Node.js、Java、OpenSSH、Cloudflare、FortiOS、OpenSSL 3.0 作業系統；IIS 未實測） |
| `serve` | 網頁服務，含 SSRF 防護（位址檢查、解析後以 IP 連線、埠白名單、速率限制） |
| `mcp` | stdio MCP 伺服器，給 Claude Code 等代理人使用；手冊在 `skill/pqc-doctor/SKILL.md` |

輸出格式：終端摘要、`--json`、`--md`、`--html`、`--csv`（`-` 代表標準輸出）。

## 使用

主機的 OpenSSL 通常不到 3.5（Ubuntu 24.04 是 3.0.13），一律用容器執行。

```bash
docker build -t pqc-doctor:dev .

docker run --rm pqc-doctor:dev scan example.com
docker run --rm pqc-doctor:dev scan 203.0.113.10:443 --sni example.com     # CDN 後方原站
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --html /out/report.html
docker run --rm pqc-doctor:dev ssh git.example.com
docker run --rm pqc-doctor:dev fix --list
docker run --rm -v $PWD/cap:/cap pqc-doctor:dev passive --pcap /cap/traffic.pcapng

# 網頁（內部網段需明確允許）
docker run -d -p 8792:8792 pqc-doctor:dev serve --bind 0.0.0.0 --allow 192.168.1.0/24

# Claude Code 暫時掛載（不寫入設定）
claude --mcp-config lab/mcp.json
```

目標清單檔格式：每行 `label host port [sni]` 或 `host[:port]`，`#` 為註解。

## 判定

| 欄位 | 值 |
|---|---|
| `verdict.kex` | `pqc_default` 預設協商 ML-KEM／`pqc_not_preferred` 支援但伺服器選傳統／`draft_kyber`／`no_pqc`／`unreachable` |
| `verdict.protocol_floor` | `tls13`／`tls12`（TLS 1.2 無法承載混合群組） |
| `verdict.hrr` | `upgrade_via_hrr`／`accepts_classical_share`（支援但不回 HRR，被動盤點會誤判）／`inconclusive`／`n/a` |
| SSH `verdict.kex` | `pqc_mlkem`／`pqc_sntrup_only`／`no_pqc` |

措辭規則參考 ExtraHop `agent-skills` 的 `extrahop-pqc-tls-readiness`（MIT）：主動掃描說「支援／不支援」，被動分析只說「有觀察到／沒觀察到」。

## 修補知識庫與 lab 驗證

知識庫在 `pqc_doctor/remedies/*.toml`。`verified = false` 的條目不會出現在建議中（`--include-unverified` 才顯示）。

`lab/run_matrix.py` 在本機 docker 網路內啟動 38 個案例：每種軟體都有「舊函式庫或舊版」、「新版預設」、「寫死傳統清單」、「套用修補片段」，
另外驗證在 OpenSSL 3.0 上套用片段會失敗。修改知識庫後必須重跑：

```bash
python3 lab/run_matrix.py            # 全部
python3 lab/run_matrix.py --only nginx --keep
```

2026-11-24 結果：38/38 通過（`lab/results-20261124.json`）。實測中發現的陷阱已寫入知識庫，例如：

- Ubuntu 24.04 的 Apache 加上 `SSLOpenSSLConfCmd Groups X25519MLKEM768...` 時 `apachectl configtest` 仍回 Syntax OK，但啟動失敗。
- OpenSSH 9.9 支援 mlkem768x25519 但預設仍把 sntrup761 排第一。
- HAProxy 3.4、Caddy 2.11、Traefik 3.8、Node 24、JDK 27 寫死舊曲線清單就會失去 ML-KEM。
- JDK 25 從 25.0.5 起預設支援 ML-KEM（25.0.4 以前不支援，且設定未知群組會被靜默忽略）。
- IIS（Schannel）無法在 Linux lab 驗證，條目標為未驗證，預設不輸出。

## 測試

```bash
python3 -m unittest discover -s tests       # 單元測試（含 1123 被動側錄回歸，基準不在時自動略過）
```

`tests/targets-example.txt` 是公開參考目標，取自 2026-11-23 的實測文章〈[ExtraHop PQC Readiness 實測](https://cyberq.tw/2026/11/24/extrahop-pqc-readiness-ai-skill-tls-field-test/)〉。被動分析回歸需要自備 tshark 抽出的 TSV 目錄，以環境變數 `PQC_DOCTOR_PASSIVE_BASE` 指定，未設定時自動略過。

## 範圍外

QUIC（HTTP/3）、IPsec、資料庫與應用層加密、憑證鏈與 CA 階層盤點、程式碼內密碼學用法（可搭配 CycloneDX CBOM）。

## 已知環境陷阱

- 部分 Docker 主機上，容器內 UID 10000 以上的程序呼叫 `getaddrinfo` 會得到 EPERM，映像因此使用 UID 1000。

## 網頁服務定位

`serve` 設計給內部網段使用，例如讓同事輸入網域就能檢查。它會主動對使用者輸入的目標發起握手，
雖然有位址檢查、埠白名單與速率限制，仍不建議直接對網際網路開放。只掃描你擁有或已取得授權的目標。

## 授權

Apache License 2.0，見 `LICENSE`。判定措辭規則參考 ExtraHop `agent-skills`（MIT），出處見 `NOTICE`。
