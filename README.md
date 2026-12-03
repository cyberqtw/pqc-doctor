# pqc-doctor

檢查 TLS 與 SSH 服務是否支援後量子金鑰交換（ML-KEM），依偵測到的伺服器軟體給出**經 lab 實測**的修補步驟，並提供驗證指令。
也能產出 NSA 2026-12-02 公告〈Immediate Actions to Push Toward Post-Quantum〉要求的演算法盤點表，並選擇性檢查 CNSA 2.0。

狀態：v0.3.2（公開模式改版、品牌與社群預覽圖）。授權 Apache-2.0。

網站：https://cyberqtw.github.io/pqc-doctor/ （修補知識庫與本機報告檢視器，不做線上掃描；由 `site/build.py` 產生，`.github/workflows/pages.yml` 部署）

## 功能

| 功能 | 說明 |
|---|---|
| `scan` | TLS 五種模式握手：預設、只給 ML-KEM、只給傳統群組、HRR 測試（`X25519MLKEM768:*X25519`）、TLS 1.2 有限體 DHE。判定金鑰交換、協定底線、憑證三軸，憑證鏈逐張分類 |
| `ssh` | 讀取伺服器 KEXINIT 的金鑰交換與主機金鑰清單，判定 mlkem768x25519（FIPS 203）、sntrup761（非 NIST）或無 PQC，以及是否提供 ML-DSA 主機金鑰。不登入 |
| `--inventory` | NSA 盤點格式 CSV：協商群組、交握簽章、葉憑證與上層憑證金鑰、TLS 1.2 DHE、SSH 主機金鑰、非 CNSA 項目 |
| `--profile cnsa2` | 額外檢查 CNSA 2.0：只給 SecP384r1MLKEM1024／MLKEM1024 能否握手、TLS 1.3 AES-256、ML-DSA-87 憑證 |
| `passive` | 分析 pcap 或 tshark 抽出的 TSV，統計用戶端宣告與最終協商群組 |
| `fix` | 查詢修補知識庫（nginx、Apache、HAProxy、Caddy、Go／Traefik、Node.js、Java、OpenSSH、Cloudflare、FortiOS、OpenSSL 3.0 作業系統；各伺服器的 CNSA 2.0 設定；OpenSSH ML-DSA 主機金鑰；IIS 未實測） |
| `serve` | 網頁服務，含 SSRF 防護（位址檢查、解析後以 IP 連線、埠白名單、速率限制）；`--public` 為公開模式，見下方「公開模式」 |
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
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --inventory /out/inventory.csv   # NSA 盤點表
docker run --rm pqc-doctor:dev scan example.com --profile cnsa2                    # 加做 CNSA 2.0
docker run --rm pqc-doctor:dev fix --list
docker run --rm -v $PWD/cap:/cap pqc-doctor:dev passive --pcap /cap/traffic.pcapng

# 網頁（內部網段需明確允許）
docker run -d -p 8792:8792 pqc-doctor:dev serve --bind 0.0.0.0 --allow 192.168.1.0/24

# Claude Code 暫時掛載（不寫入設定）
claude --mcp-config lab/mcp.json
```

目標清單檔格式：每行 `label host port [sni]` 或 `host[:port]`，`#` 為註解。

### 公開模式（`serve --public`）

給網際網路使用的網頁服務。只能一次查一個網域的 443，不能拿來掃 IP 段或 SSH。

| 項目 | 公開模式 |
|---|---|
| 目標 | 只收網域（國際化網域轉 punycode），不收 IP；只檢測 443；不提供 SSH（SSH 探測會發起登入，對方會當成暴力破解） |
| 位址 | 解析結果只要有一個不是公網位址就拒絕，沒有 `--allow` 例外 |
| 人機驗證 | Cloudflare Turnstile，伺服器端 siteverify，失敗一律拒絕；secret 只能用環境變數 `PQC_TURNSTILE_SECRET` 提供 |
| 次數 | 每個來源每 10 分鐘 5 次、每天 20 次；同一網域每天實際檢測 10 次（`--per-target-day`）；全站每天 500 次（`--daily-budget`）；同時 2 個 |
| 快取 | 同一網域與設定檔的結果快取 15 分鐘，命中不占網域與全站額度 |
| 來源 IP | 只有直接連線來自 `--trust-proxy`（預設本機，例如同機的 cloudflared）時才採用 `CF-Connecting-IP` |
| 排除名單 | `--exclude-file`，每行一個網域，含子網域；每次請求重新讀取 |
| 開關 | `--kill-file` 指定的檔案存在時回 503 |
| 稽核紀錄 | `--audit-dir`，每天一個 JSONL（時間、來源 IP、網域、設定檔、狀態碼、原因或結果），保存 `--retention-days` 天（預設 30） |
| 語言 | 依瀏覽器 Accept-Language：中文（繁體、簡體）顯示繁體中文，其他語言一律英文；頁面右上角可切換（`?lang=zh`、`?lang=en`）。報告、錯誤訊息與修補建議都有英文版（修補知識庫各條目的 `[en]` 表格） |
| 版面與品牌 | 每頁有頁首（語言切換、GitHub 連結）與頁尾（GitHub、條款、版本）。`--brand-name`、`--brand-url` 在頁首頁尾顯示營運者並連回其網站；`--brand-dir` 目錄放 `logo.(png\|jpg\|webp)`（頁首與 favicon）與 `og.png`（1200×630 社群預覽圖，可用 `site/make_og.py` 產生），由 `/static/<檔名>` 提供；`--public-url https://pqc.example.com` 讓 og:url、og:image 用絕對網址。素材不在 repo 內，未設定就不顯示 |
| 其他 | 只接受 POST 表單；GET 與 HEAD 可用於首頁、條款與靜態檔；`--base-path /pqc` 可掛在子路徑；條款與隱私說明在 `/terms`，聯絡方式由 `--contact` 設定；HTTP 請求的 User-Agent 為 `pqc-doctor/<版本> (+https://github.com/cyberqtw/pqc-doctor)` |

```bash
docker run -d -p 127.0.0.1:8792:8792 -e PQC_TURNSTILE_SECRET=<secret> -v $PWD/audit:/audit \
  pqc-doctor:dev serve --public --bind 0.0.0.0 --turnstile-sitekey <sitekey> \
  --audit-dir /audit --contact abuse@example.com --trust-proxy 172.16.0.0/12
# 加上營運者品牌（選用）：-v $PWD/brand:/brand:ro 並加
#   --public-url https://pqc.example.com --brand-name "Example" --brand-url https://example.com/ --brand-dir /brand
```

`--trust-proxy` 要設成反向代理（cloudflared）連進來的實際來源；放錯會讓任何人都能偽造來源 IP 繞過次數限制。
測試可以用 Cloudflare 公布的 Turnstile 測試金鑰（一律通過或一律失敗）。

## 判定

| 欄位 | 值 |
|---|---|
| `verdict.kex` | `pqc_default` 預設協商 ML-KEM／`pqc_not_preferred` 支援但伺服器選傳統／`pqc_supported` 支援但預設模式握手失敗／`draft_kyber`／`no_pqc`／`unreachable` |
| `verdict.protocol_floor` | `tls13`／`tls12`（TLS 1.2 無法承載混合群組） |
| `verdict.hrr` | `upgrade_via_hrr`／`accepts_classical_share`（支援但不回 HRR，被動盤點會誤判）／`inconclusive`／`n/a` |
| SSH `verdict.kex` | `pqc_mlkem`／`pqc_sntrup_only`／`no_pqc` |
| SSH `verdict.hostkey` | `pqc`（提供 ssh-mldsa44-ed25519）／`transitional`／`flagged` |
| `verdict.inventory.non_cnsa` | CNSA 1.0 與 2.0 都未核准的項目清單 |
| `verdict.cnsa2.status` | `compliant`／`kex_ready`（憑證仍為 CNSA 1.0）／`not_ready`，只在 `--profile cnsa2` 時出現 |

### 非 CNSA 分類

NSA 公告要求盤點 CNSA 1.0 與 2.0 都未核准的演算法，並舉例 DSA、P-384 與 P-521 以外的橢圓曲線（ECDH、ECDSA）、EdDSA、
已淘汰的 Diffie-Hellman 群組、配對式密碼；根憑證以 RSA 3072 或 P-384 為基準。pqc-doctor 依此把金鑰分成三類：

| 分類 | 例子 |
|---|---|
| `pqc` 後量子 | ML-DSA 憑證、ssh-mldsa44-ed25519、含 ML-KEM 的混合群組 |
| `transitional` CNSA 1.0 過渡 | EC P-384、P-521、RSA 3072 以上、ecdsa-sha2-nistp384 |
| `flagged` 非 CNSA | EC P-256、Ed25519、DSA、RSA 低於 3072、X25519 或 P-256 的純傳統金鑰交換、TLS 1.2 DHE 2048 |

RSA 不在 NSA 的舉例中，但低於 3072 位元不符 CNSA 1.0，因此同樣列為非 CNSA。
**分類只表示需要盤點與規劃替換，不代表演算法已被攻破。** X25519MLKEM768 這類混合群組的安全性取決於 ML-KEM，仍是建議的金鑰交換；
CNSA 2.0 另外要求 ML-KEM-1024，只在 `--profile cnsa2` 時檢查。

措辭規則參考 ExtraHop `agent-skills` 的 `extrahop-pqc-tls-readiness`（MIT）：主動掃描說「支援／不支援」，被動分析只說「有觀察到／沒觀察到」。

## 修補知識庫與 lab 驗證

知識庫在 `pqc_doctor/remedies/*.toml`。`verified = false` 的條目不會出現在建議中（`--include-unverified` 才顯示）。

`lab/run_matrix.py` 在本機 docker 網路內啟動 59 個案例：每種軟體都有「舊函式庫或舊版」、「新版預設」、「寫死傳統清單」、「套用修補片段」，
另外驗證在 OpenSSL 3.0 上套用片段會失敗，以及 CNSA 2.0 片段、TLS 1.2 DHE 偵測、OpenSSH 10.6 ML-DSA 主機金鑰。修改知識庫後必須重跑：

```bash
python3 lab/run_matrix.py            # 全部
python3 lab/run_matrix.py --only nginx --keep
```

2026-12-03 結果：59/59 通過（`lab/results-20261203.json`；2026-11-24 的 38 案見 `lab/results-20261124.json`）。實測中發現的陷阱已寫入知識庫，例如：

- Ubuntu 24.04 的 Apache 加上 `SSLOpenSSLConfCmd Groups X25519MLKEM768...` 時 `apachectl configtest` 仍回 Syntax OK，但啟動失敗。
- OpenSSH 9.9 支援 mlkem768x25519 但預設仍把 sntrup761 排第一。
- HAProxy 3.4、Caddy 2.11、Traefik 3.8、Node 24、JDK 27 寫死舊曲線清單就會失去 ML-KEM。
- JDK 25 從 25.0.5 起預設支援 ML-KEM（25.0.4 以前不支援，且設定未知群組會被靜默忽略）。
- IIS（Schannel）無法在 Linux lab 驗證，條目標為未驗證，預設不輸出。
- OpenSSL 3.5 的預設群組不含 ML-KEM-1024；nginx、Apache、HAProxy、Node 24、JDK 27 都要明確加入 SecP384r1MLKEM1024，加入後一般用戶端仍協商 X25519MLKEM768。
- Traefik 3.8（Go 1.27.4）預設就接受 SecP384r1MLKEM1024；Caddy 2.11.9 的 curves 不認得這個名稱，寫入後無法啟動。
- OpenSSH 10.6p2 的 `ssh-keygen -A` 會產生 ssh-mldsa44-ed25519 主機金鑰並預設提供；sshd_config 明確列出 HostKey 時要自己加上。OpenSSH 10.6 沒有 ML-KEM-1024 金鑰交換，也沒有 ML-DSA-87 主機金鑰，無法符合 CNSA 2.0。

## 測試

```bash
python3 -m unittest discover -s tests       # 單元測試（含 1123 被動側錄回歸，基準不在時自動略過）
```

`tests/targets-example.txt` 是公開參考目標，取自 2026-11-23 的實測文章〈[ExtraHop PQC Readiness 實測](https://cyberq.tw/2026/11/24/extrahop-pqc-readiness-ai-skill-tls-field-test/)〉。被動分析回歸需要自備 tshark 抽出的 TSV 目錄，以環境變數 `PQC_DOCTOR_PASSIVE_BASE` 指定，未設定時自動略過。

## 範圍外

QUIC（HTTP/3）、IPsec、資料庫與應用層加密、根憑證庫與私有 CA 階層（只看伺服器送出的憑證鏈）、韌體與程式碼簽章、程式碼內密碼學用法（可搭配 CycloneDX CBOM）。

## 已知環境陷阱

- 部分 Docker 主機上，容器內 UID 10000 以上的程序呼叫 `getaddrinfo` 會得到 EPERM，映像因此使用 UID 1000。

## 網頁服務定位

`serve` 設計給內部網段使用，例如讓同事輸入網域就能檢查。它會主動對使用者輸入的目標發起握手，
雖然有位址檢查、埠白名單與速率限制，仍不建議直接對網際網路開放。只掃描你擁有或已取得授權的目標。

## 授權

Apache License 2.0，見 `LICENSE`。判定措辭規則參考 ExtraHop `agent-skills`（MIT），出處見 `NOTICE`。
