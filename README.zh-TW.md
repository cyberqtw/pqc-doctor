# pqc-doctor

**繁體中文** | [English](README.md)

[![ci](https://github.com/cyberqtw/pqc-doctor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cyberqtw/pqc-doctor/actions/workflows/ci.yml) [![self-check](https://github.com/cyberqtw/pqc-doctor/actions/workflows/self-check.yml/badge.svg?branch=main)](https://github.com/cyberqtw/pqc-doctor/actions/workflows/self-check.yml)

檢查 TLS 與 SSH 服務是否支援後量子金鑰交換（ML-KEM），依偵測到的伺服器軟體給出**經 lab 實測**的修補步驟，並提供驗證指令。
也能產出 NSA 2026-12-02 公告〈Immediate Actions to Push Toward Post-Quantum〉要求的演算法盤點表，並選擇性檢查 CNSA 2.0。

狀態：v0.7.0（各握手模式平行進行，連不上的目標約 10 秒就回報；只有帶 ML-KEM 的 ClientHello 才中斷的連線會另外標示；GitHub Action 會寫出工作摘要）。先前版本的內容見 [Releases](https://github.com/cyberqtw/pqc-doctor/releases)。授權 Apache-2.0。

- 線上檢測：https://pqc.cyberq.tw/ （不用安裝，一次檢查一個網域的 443 埠；即本專案的 `serve --public`，由 CyberQ 賽博客營運）
- 容器映像：`ghcr.io/cyberqtw/pqc-doctor`（amd64 與 arm64，每個版本 tag 由 `.github/workflows/image.yml` 建置）。`X.Y.Z` 標籤不會變動；`latest`、`X.Y` 與 `X.Y.Z-YYYYMMDD` 每月 1 日以最新版本重建（`image-refresh.yml`），帶入 Alpine 的安全更新
- 給 AI 代理人的 MCP 伺服器：[設定說明](https://cyberqtw.github.io/pqc-doctor/mcp.html)
- [指引對照](https://cyberqtw.github.io/pqc-doctor/guidance.html)：掃描與盤點表可以替 NSA 六步指引、數位產業署《後量子密碼遷移指引》與金管會《金融業後量子密碼遷移參考指引》提供哪些資料
- 專案網站：https://cyberqtw.github.io/pqc-doctor/ （修補知識庫、本機報告檢視器、[實測與教學](https://cyberqtw.github.io/pqc-doctor/tutorial.html)；英文版在 https://cyberqtw.github.io/pqc-doctor/en/ ；不做線上掃描；由 `site/build.py` 產生，`.github/workflows/pages.yml` 部署）

語言：0.4.0 起全部功能都有繁體中文與英文。CLI 與 MCP 伺服器依系統語系決定（依序看 `LC_ALL`、`LC_MESSAGES`、`LANG`），以 `zh` 開頭時顯示繁體中文，其他（包括沒有設定語系，例如容器內）一律英文；要指定請加 `--lang zh` 或 `--lang en`，MCP 工具可帶 `lang` 參數。網頁服務（內部與公開模式）依瀏覽器 Accept-Language，可用 `?lang=` 切換。JSON 報告同時帶兩種語言：每個 finding 有 `msg`（中文）與 `msg_en`，盤點有 `non_cnsa` 與 `non_cnsa_en`，修補條目有 `en` 表格。

## 實測摘要（2026-12-03）

完整的測試說明、教學步驟與截圖在專案網站的[實測與教學](https://cyberqtw.github.io/pqc-doctor/tutorial.html)，原文刊於 CyberQ 賽博客〈[NSA 要盤點後量子密碼，從哪裡開始？](https://cyberq.tw/2026/12/03/pqc-doctor-hands-on-tutorial/)〉。

- **9 個公開網站**：5 個預設協商 X25519MLKEM768（cyberq.tw、www.cloudflare.com、www.gov.tw、www.google.com、www.apple.com），github.com 與 login.microsoftonline.com 的 TLS 1.3 沒有 ML-KEM，nginx.org 與 www.esunbank.com 只有 TLS 1.2。**9 個葉憑證全部是非 CNSA**（EC P-256 或 RSA 2048）；公開 CA 目前買不到 ML-DSA 憑證，能做的是改用 P-384 或 RSA 3072 並確保能快速輪替。
- **HRR 行為**：www.apple.com 支援 ML-KEM，但用戶端只預送 X25519 時直接接受、不回 HelloRetryRequest。對訪客沒有影響，但只看用戶端宣告與最終結果的被動盤點會誤判為「拒絕 PQC」。
- **內網 5 個服務**：三個 TLS 服務（Caddy、Portainer、FortiOS 管理介面）都已預設 ML-KEM；缺口在 SSH。Ubuntu 24.04 的 OpenSSH 9.6p1 只有 sntrup761（非 NIST 標準），另一台 sshd 仍提供 ssh-rsa 主機金鑰。SSH 掃描不登入，但伺服器日誌會記一筆 `Invalid user pqc-probe`，有暴力破解告警的環境要先通知監控人員。
- **nginx 修補**：Ubuntu 24.04 的 nginx 連結 OpenSSL 3.0，直接加 `X25519MLKEM768` 會讓 `nginx -t` 失敗，要先升函式庫；函式庫夠新但 `ssl_ecdh_curve` 寫死傳統曲線同樣不支援；套用 `fix nginx` 的片段後預設協商 X25519MLKEM768。
- **CNSA 2.0**：OpenSSL 3.5 預設不含 ML-KEM-1024，要明確加入 SecP384r1MLKEM1024；憑證換成 P-384 後判定為 `kex_ready`，完全符合還需要 ML-DSA-87 憑證。OpenSSH 10.6 的 `ssh-keygen -A` 會產生 ssh-mldsa44-ed25519 主機金鑰，但 SSH 目前無法完全符合 CNSA 2.0。

![pqc.cyberq.tw 線上檢測首頁](site/tutorial/shots/pqc-doctor-online-home-v032.webp)

![報告檢視器顯示 9 個公開網站的掃描結果](site/tutorial/shots/pqc-doctor-viewer-public.webp)

![nginx 寫死傳統曲線時不支援 ML-KEM，套用片段後預設協商 X25519MLKEM768](site/tutorial/shots/pqc-doctor-lab-nginx-fix.webp)

建議的順序：先用 `--inventory` 把對外服務與內網管理介面跑一輪，把「不支援 ML-KEM」與「只支援 TLS 1.2」列為第一批，SSH 主機金鑰與憑證輪替列為第二批，有 CNSA 2.0 要求的單位再加跑 `--profile cnsa2`。

## 功能

| 功能 | 說明 |
|---|---|
| `scan` | TLS 五種模式握手：預設、只給 ML-KEM、只給傳統群組、HRR 測試（`X25519MLKEM768:*X25519`）、TLS 1.2 有限體 DHE。判定金鑰交換、協定底線、憑證三軸，憑證鏈逐張分類，並對應 NSA 六步給出處置分類（`verdict.nsa`）。0.5.1 起也檢測 STARTTLS 服務：`smtp://`、`submission://`、`imap://`、`pop3://`、`ftp://`、`ldap://`、`postgres://`、`mysql://`、`xmpp://` 前綴，或埠號 25、587、143、110、21、389、5432、3306、5222（可用 `--starttls` 指定）；郵件與 FTP 伺服器軟體由明文歡迎訊息辨識 |
| `ssh` | 讀取伺服器 KEXINIT 的金鑰交換與主機金鑰清單，判定 mlkem768x25519（FIPS 203）、sntrup761（非 NIST）或無 PQC，以及是否提供 ML-DSA 主機金鑰。不登入 |
| `ike` | 0.6.0 起，IKEv2（IPsec VPN）金鑰交換：只以 UDP 500 送 IKE_SA_INIT（不認證、不建立通道），判定回應端是否選用 ML-KEM 額外金鑰交換（RFC 9370，ML-KEM-512／768／1024）、是否仍接受 MODP 1024／1536 或 3DES／SHA-1，加 `--profile cnsa2` 時檢查是否接受強制的 ML-KEM-1024。只回應設定好的對端的設備通常會拒絕所有提案（`no_common`），要從授權的對端位址測。不檢查 IKEv1 與認證 |
| `diff` | 0.6.0 起，比對同一批目標的兩份 `--json` 報告，逐一列出改善、退步與改變：金鑰交換分類、協定底線、NSA 處置、CNSA 2.0 狀態、可否連線、非 CNSA 項目、高與中等級項目（換憑證與群組只記錄、不算好壞）。`--fail-on regressed` 在任一目標變差時以結束碼 3 結束 |
| `--inventory` | NSA 盤點格式 CSV：協商群組、交握簽章、葉憑證與上層憑證金鑰、TLS 1.2 DHE、SSH 主機金鑰、非 CNSA 項目；0.5.0 起另有 `leaf_issuer`、`leaf_not_after`、`days_left`、`owner`、`priority`、`action`、`nsa_steps`（加在尾端，原有欄位不變） |
| `--cbom` | 0.5.2 起，輸出 CycloneDX 1.6 CBOM（JSON）：每個目標一個 protocol 元件（TLS、SSH，0.6.0 起含 IKEv2），指向它協商或接受的群組、簽章演算法與加密套件，憑證鏈輸出 certificate 與 public-key 元件；pqc-doctor 的判定放在 `pqc-doctor:` 開頭的 properties。已用 CycloneDX 1.6 官方 JSON Schema 驗證。只看得到網路端，函式庫版本、執行環境、金鑰存放位置不填 |
| `--moda` | 0.5.2 起，依數位產業署《後量子密碼遷移指引》（1.00 版，2025 年 4 月）說明安排欄位的加密資產清單，CSV 含 Excel 用的 BOM：掃描欄位，加上盤點範圍、供應商、應用場景、資料類型、依賴關係（目標清單行尾 `vendor=`、`scenario=`、`depends=`）與四級安全等級；資料位置、機密性、價值、分級、風險評估留空給組織填寫 |
| `--fail-on` | 0.5.1 起，給 CI 與排程用的閘門：`no-mlkem`、`high`、`medium`、`non-cnsa`、`cnsa2`、`mitigate`、`unreachable`、`cert-days=N`（逗號分隔）。任一目標符合就在寫完報告後以結束碼 3 結束，JSON 多一個 `gate` 欄位。另附 GitHub Action（`action.yml`） |
| `--mitigation` | 同一格式，只輸出處置分類為 `mitigate` 的列（RSA 或 DH 低於 2048 位元、TLS 1.2 以下、SSH 只有 ssh-rsa／ssh-dss 主機金鑰） |
| `--profile cnsa2` | 額外檢查 CNSA 2.0：只給 SecP384r1MLKEM1024／MLKEM1024 能否握手、TLS 1.3 AES-256、ML-DSA-87 憑證。0.5.0 起加查 NSA 六步第 2 步：伺服器是否仍接受只給 X25519／P-256、ffdhe2048、非 CNSA 1.0 的 TLS 1.2 套件或 TLS 1.0／1.1（共 11 次握手） |
| `passive` | 分析 pcap 或 tshark 抽出的 TSV，統計用戶端宣告與最終協商群組。0.4.1 起另列來源 IP（`per_src`：每台設備的連線數、有宣告 PQC、沒宣告 PQC、協商到 PQC；`client_no_pq_by_src`：來源、JA4、SNI），可以認出是哪台設備不支援；報告要給外部時加 `--no-src` 拿掉。0.5.0 起統計 QUIC 的 ClientHello（`by_transport`），SSH KEXINIT 的協商結果整理在 `ssh` |
| `fix` | 查詢修補知識庫（nginx、Apache、HAProxy、Caddy、Go／Traefik、Node.js、Java、OpenSSH、Postfix、Dovecot、strongSwan、Cloudflare、FortiOS、OpenSSL 3.0 作業系統；各伺服器的 CNSA 2.0 設定；國家安全系統移除弱選項的設定（nginx、Apache、HAProxy）；OpenSSH ML-DSA 主機金鑰；IIS 以 Windows Server 2025 VM 實測） |
| `serve` | 網頁服務，含 SSRF 防護（位址檢查、解析後以 IP 連線、埠白名單、速率限制）；`--public` 為公開模式，見下方「公開模式」 |
| `mcp` | stdio MCP 伺服器，給 Claude Code 等代理人使用（`claude mcp add pqc-doctor -- docker run --rm -i ghcr.io/cyberqtw/pqc-doctor:latest mcp`）；手冊在 `skill/pqc-doctor/SKILL.md`，其他用戶端的設定見 [MCP 頁](https://cyberqtw.github.io/pqc-doctor/mcp.html) |

輸出格式：終端摘要、`--json`、`--md`、`--html`、`--csv`（`-` 代表標準輸出）。

## 使用

主機的 OpenSSL 通常不到 3.5（Ubuntu 24.04 是 3.0.13），一律用容器執行。

```bash
docker pull ghcr.io/cyberqtw/pqc-doctor:latest
docker tag ghcr.io/cyberqtw/pqc-doctor:latest pqc-doctor:dev     # 或自行建置：docker build -t pqc-doctor:dev .

docker run --rm pqc-doctor:dev scan example.com
docker run --rm pqc-doctor:dev scan 203.0.113.10:443 --sni example.com     # CDN 後方原站
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --html /out/report.html
docker run --rm pqc-doctor:dev ssh git.example.com
docker run --rm pqc-doctor:dev ike vpn.example.com                          # IKEv2（UDP 500）
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --inventory /out/inventory.csv   # NSA 盤點表
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --mitigation /out/mitigation.csv # 只列要評估緩解計畫的項目
docker run --rm pqc-doctor:dev scan example.com --profile cnsa2                    # 加做 CNSA 2.0
docker run --rm pqc-doctor:dev scan smtp://mx.example.com imap://mail.example.com mail.example.com:993   # STARTTLS 與郵件埠
docker run --rm pqc-doctor:dev scan -f /out/targets.txt --fail-on no-mlkem,cert-days=30   # 任一目標符合就以結束碼 3 結束
docker run --rm -v $PWD/out:/out pqc-doctor:dev scan -f /out/targets.txt --cbom /out/cbom.json --moda /out/moda.csv   # CycloneDX CBOM、數產署格式清單
docker run --rm -v $PWD/out:/out pqc-doctor:dev diff /out/last-week.json /out/today.json --fail-on regressed   # 比對兩次掃描
docker run --rm pqc-doctor:dev fix --list
docker run --rm pqc-doctor:dev --lang zh scan example.com                    # 繁體中文輸出（容器預設英文）
docker run --rm -v $PWD/cap:/cap pqc-doctor:dev --lang zh passive --pcap /cap/traffic.pcapng
docker run --rm -v $PWD/cap:/cap pqc-doctor:dev --lang zh passive --pcap /cap/traffic.pcapng --no-src   # 不含來源 IP

# 網頁（內部網段需明確允許）
docker run -d -p 8792:8792 pqc-doctor:dev serve --bind 0.0.0.0 --allow 192.168.1.0/24

# Claude Code 暫時掛載（不寫入設定）
claude mcp add pqc-doctor -- docker run --rm -i ghcr.io/cyberqtw/pqc-doctor:latest mcp
claude --mcp-config lab/mcp.json     # 或暫時掛載（不寫入設定）
```

目標清單檔格式：每行 `label host port [sni]` 或 `host[:port]`，`#` 為註解。行尾可加 `owner=名稱 priority=數字`（值不含空白），會寫進結果與盤點表的同名欄位。

### 閘門與 GitHub Action

`--fail-on` 讓掃描變成 CI 或排程的檢查：結束碼 0 表示全部通過，3 表示至少一個目標符合條件（1 為執行錯誤、2 為參數錯誤）。報告照常寫出，摘要印在標準錯誤。

```yaml
# .github/workflows/pqc.yml
on:
  schedule: [{cron: "0 1 * * 1"}]
  workflow_dispatch:
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: cyberqtw/pqc-doctor@v0.7.0
        with:
          args: scan -f /work/targets.txt --fail-on no-mlkem,cert-days=21 --html report.html --inventory inventory.csv
      - uses: actions/upload-artifact@v7
        if: always()
        with: {name: pqc-doctor, path: pqc-doctor-out}
```

repo 以唯讀方式掛在 `/work`，報告寫到 `output-dir`（預設 `pqc-doctor-out`）。參數只依空白切分。0.7.0 起 `scan`、`ssh`、`ike`、`diff` 的 Markdown 報告也會寫進工作摘要（目標名稱不宜公開時用 `summary: false` 關閉），並提供 `exit-code` 與 `report-dir` 兩個 outputs 給後續步驟。只想在變差時失敗，可保留上次的 `--json` 報告，再加一步 `diff old.json new.json --fail-on regressed`。GitHub 代管的 runner 只連得到公開目標，內部服務請用自架 runner。

### 公開模式（`serve --public`）

給網際網路使用的網頁服務。只能一次查一個網域的 443，不能拿來掃 IP 段或 SSH。

| 項目 | 公開模式 |
|---|---|
| 目標 | 只收網域（國際化網域轉 punycode），不收 IP；只檢測 443；不提供 SSH（SSH 探測會發起登入，對方會當成暴力破解） |
| 位址 | 解析結果只要有一個不是公網位址就拒絕，沒有 `--allow` 例外 |
| 人機驗證 | Cloudflare Turnstile，伺服器端 siteverify，失敗一律拒絕；secret 只能用環境變數 `PQC_TURNSTILE_SECRET` 提供 |
| 次數 | 每個來源每 10 分鐘 10 次、每天 50 次（`--ip-10min`、`--ip-day`；讀取快取與查不到位址的網域不計）；人機驗證通過後 30 分鐘內免再驗證（`--pass-minutes`，綁定來源 IP 的簽章 cookie）；同一網域每天實際檢測 10 次（`--per-target-day`）；全站每天 500 次（`--daily-budget`）；同時 2 個 |
| 快取 | 同一網域與設定檔的結果快取 15 分鐘，命中不占網域與全站額度 |
| 來源 IP | 只有直接連線來自 `--trust-proxy`（預設本機，例如同機的 cloudflared）時才採用 `CF-Connecting-IP` |
| 排除名單 | `--exclude-file`，每行一個網域，含子網域；每次請求重新讀取 |
| 開關 | `--kill-file` 指定的檔案存在時回 503 |
| 稽核紀錄 | `--audit-dir`，每天一個 JSONL（時間、來源 IP、網域、設定檔、狀態碼、原因或結果），保存 `--retention-days` 天（預設 30） |
| 語言 | 依瀏覽器 Accept-Language：中文（繁體、簡體）顯示繁體中文，其他語言一律英文；頁面右上角可切換（`?lang=zh`、`?lang=en`）。報告、錯誤訊息與修補建議都有英文版（修補知識庫各條目的 `[en]` 表格） |
| 版面與品牌 | 每頁有頁首（語言切換、GitHub 連結）與頁尾（GitHub、條款、版本）。`--brand-name`、`--brand-url` 在頁首頁尾顯示營運者並連回其網站；`--brand-dir` 目錄放 `logo.(png\|jpg\|webp)`（頁首與 favicon）與 `og.png`（1200×630 社群預覽圖，可用 `site/make_og.py` 產生），由 `/static/<檔名>` 提供；`--public-url https://pqc.example.com` 讓 og:url、og:image 用絕對網址。素材不在 repo 內，未設定就不顯示 |
| 其他 | 只接受 POST 表單；GET 與 HEAD 可用於首頁、條款與靜態檔；`--base-path /pqc` 可掛在子路徑；條款與隱私說明在 `/terms`，聯絡方式由 `--contact` 設定；有設 `--public-url` 時另外提供 `/robots.txt`、`/sitemap.xml` 與 `/.well-known/security.txt`，網址為 https 時送出 HSTS；`--research-ua "<User-Agent>"` 會加上 `/research` 頁，說明營運者的每週研究量測、顯示該 User-Agent 與退出方式；HTTP 請求的 User-Agent 為 `pqc-doctor/<版本> (+https://github.com/cyberqtw/pqc-doctor)` |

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
| `verdict.large_hello` | 0.7.0 起，帶 ML-KEM 的握手逾時或在沒有 TLS alert 的情況下中斷、較小的握手卻成功，且重試後相同時為 `true`。疑似路徑上的設備或伺服器無法處理拆成多個 TCP 區段的 ClientHello。`verdict.kex` 仍是 `no_pqc`，finding 以 `large_hello` 取代 `no_mlkem` |
| SSH `verdict.kex` | `pqc_mlkem`／`pqc_sntrup_only`／`no_pqc` |
| SSH `verdict.hostkey` | `pqc`（提供 ssh-mldsa44-ed25519）／`transitional`／`flagged` |
| `verdict.inventory.non_cnsa` | CNSA 1.0 與 2.0 都未核准的項目清單 |
| `verdict.cnsa2.status` | `compliant`／`kex_ready`（憑證仍為 CNSA 1.0）／`not_ready`，只在 `--profile cnsa2` 時出現 |
| `verdict.cnsa2.weak_accepted` | 仍接受的弱選項：`ec`（只給 X25519／P-256）、`ffdhe`、`tls12`（非 CNSA 1.0 套件）、`legacy`（TLS 1.0／1.1）。移除 X25519 與 P-256 只適用國家安全系統，一般公開網站應保留 |
| `verdict.nsa.steps` | 高、中等級項目對應的 NSA 六步：1 盤點、2 TLS、3 信任鏈、4 憑證與程式碼簽章、5 軟體與韌體、6 隔離與監控 |
| `verdict.nsa.action` | `mitigate`／`upgrade`（缺後量子金鑰交換，要更新軟體）／`enable`（調整設定）／`reissue`（換憑證或主機金鑰）／`ok`。只依掃描現象推斷，是否無法更新由管理者確認 |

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

`lab/run_matrix.py` 在本機 docker 網路內啟動 86 個案例：每種軟體都有「舊函式庫或舊版」、「新版預設」、「寫死傳統清單」、「套用修補片段」，
另外驗證在 OpenSSL 3.0 上套用片段會失敗，以及 CNSA 2.0 片段、TLS 1.2 DHE 偵測、弱選項檢查、OpenSSH 10.6 ML-DSA 主機金鑰，STARTTLS 的 Postfix 與 Dovecot，以及 strongSwan 的 IKEv2。修改知識庫後必須重跑：

```bash
python3 lab/run_matrix.py            # 全部
python3 lab/run_matrix.py --only nginx --keep
python3 lab/run_matrix.py --jobs 8   # 案例平行執行，預設同時 4 個
```

2027-01-01 結果：86/86 通過（`lab/results-20270101.json`，含 0.7.0 新增的兩個大型 ClientHello 案例；2026-12-04 的 84 案在 `lab/results-20261204.json`，含 0.5.1 新增的 9 個 STARTTLS 案例與 0.6.0 新增的 9 個 strongSwan IKEv2 案例；2026-12-03 的 59 案見 `lab/results-20261203.json`，2026-11-24 的 38 案見 `lab/results-20261124.json`）。實測中發現的陷阱已寫入知識庫，例如：

- Ubuntu 24.04 的 Apache 加上 `SSLOpenSSLConfCmd Groups X25519MLKEM768...` 時 `apachectl configtest` 仍回 Syntax OK，但啟動失敗。
- OpenSSH 9.9 支援 mlkem768x25519 但預設仍把 sntrup761 排第一。
- HAProxy 3.4、Caddy 2.11、Traefik 3.8、Node 24、JDK 27 寫死舊曲線清單就會失去 ML-KEM。
- JDK 25 從 25.0.5 起預設支援 ML-KEM（25.0.4 以前不支援，且設定未知群組會被靜默忽略）。
- IIS（Schannel）不在 Linux lab 矩陣內，條目是 2026-12-03 在 Windows Server 2025 評估版 VM（組建 26100.1742 與 26100.33438）手動實測驗證。
- OpenSSL 3.5 的預設群組不含 ML-KEM-1024；nginx、Apache、HAProxy、Node 24、JDK 27 都要明確加入 SecP384r1MLKEM1024，加入後一般用戶端仍協商 X25519MLKEM768。
- Traefik 3.8（Go 1.27.4）預設就接受 SecP384r1MLKEM1024；Caddy 2.11.9 的 curves 不認得這個名稱，寫入後無法啟動。
- nginx、Apache、HAProxy 沿用 OpenSSL 3.5 預設群組時，TLS 1.3 只給 X25519／P-256 或只給 ffdhe2048 都能握手，TLS 1.2 也接受 ECDHE-ECDSA-CHACHA20-POLY1305 這類套件。套用 CNSA 嚴格設定後全部被拒，但 OpenSSL 3.5 的一般用戶端不送 SecP384r1MLKEM1024，會協商到沒有後量子保護的 secp384r1。
- OpenSSH 10.6p2 的 `ssh-keygen -A` 會產生 ssh-mldsa44-ed25519 主機金鑰並預設提供；sshd_config 明確列出 HostKey 時要自己加上。OpenSSH 10.6 沒有 ML-KEM-1024 金鑰交換，也沒有 ML-DSA-87 主機金鑰，無法符合 CNSA 2.0。
- Alpine 3.24 的 Postfix 3.11.8 預設 `tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT`，STARTTLS 會協商 ML-KEM；加固範本寫死 `X25519 prime256v1 secp384r1` 就失去。Postfix 會略過 OpenSSL 不認得的群組名稱，所以在 Ubuntu 24.04（OpenSSL 3.0）加上 X25519MLKEM768 不會報錯，仍只協商 X25519。
- Dovecot 2.4.5 的 `ssl_curve_list` 預設空白，沿用 OpenSSL 3.5 的預設清單；Ubuntu 24.04 的 Dovecot 2.3 只協商 X25519。
- Alpine 3.24 的 strongSwan 6.0.7 在 `proposals = default` 時不用 ML-KEM，作為回應端還會接受只提供 3DES 與 SHA-1 的提案。改成明確列出、含 `ke1_mlkem768-ke1_none` 的提案後兩者都解決，不支援 ML-KEM 的對端仍能連線。strongSwan 5.9（Ubuntu 24.04）不認得 `ke1_mlkem768`，會丟棄整個連線。發起端必須宣告支援 RFC 9242（IKE_INTERMEDIATE），否則 strongSwan 即使選了 ML-KEM 提案也回 NO_PROPOSAL_CHOSEN。

## 測試

```bash
python3 -m unittest discover -s tests       # 單元測試（含 1123 被動側錄回歸，基準不在時自動略過）
```

`tests/targets-example.txt` 是公開參考目標，取自 2026-11-23 的實測文章〈[ExtraHop PQC Readiness 實測](https://cyberq.tw/2026/11/24/extrahop-pqc-readiness-ai-skill-tls-field-test/)〉。2026-12-03 實測的 9 個公開網站結果見上方「實測摘要」與[實測與教學](https://cyberqtw.github.io/pqc-doctor/tutorial.html)，原文為〈[NSA 要盤點後量子密碼，從哪裡開始？](https://cyberq.tw/2026/12/03/pqc-doctor-hands-on-tutorial/)〉。被動分析回歸需要自備 tshark 抽出的 TSV 目錄，以環境變數 `PQC_DOCTOR_PASSIVE_BASE` 指定，未設定時自動略過。

## 範圍外

主動掃描的 QUIC（HTTP/3；被動分析看得到 QUIC 的 ClientHello）、IKEv1 與 IPsec 認證（`ike` 只檢查 IKEv2 金鑰交換提案）、Wi-Fi、資料庫與應用層加密、根憑證庫與私有 CA 階層（只看伺服器送出的憑證鏈）、韌體與程式碼簽章、程式碼內密碼學用法（可把 `--cbom` 與程式碼掃描工具產生的 CBOM 合併）。

## 已知環境陷阱

- 部分 Docker 主機上，容器內 UID 10000 以上的程序呼叫 `getaddrinfo` 會得到 EPERM，映像因此使用 UID 1000。

## 網頁服務定位

`serve` 預設的內部模式設計給內部網段使用，例如讓同事輸入網域就能檢查。它會主動對使用者輸入的目標發起握手，
雖然有位址檢查、埠白名單與速率限制，仍不建議直接對網際網路開放；要對外提供服務請用上方的公開模式。只掃描你擁有或已取得授權的目標。

## 授權

Apache License 2.0，見 `LICENSE`。判定措辭規則參考 ExtraHop `agent-skills`（MIT），出處見 `NOTICE`。
