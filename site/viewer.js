// pqc-doctor 報告檢視器：純前端讀取本機 JSON（schema pqc-doctor/*）或盤點 CSV。
// 所有內容一律以 textContent 寫入，不把檔案內容當成 HTML 解析；頁面 CSP 禁止任何網路連線。
// 英文頁（<html lang="en">）的判定標籤來自 strings-en.js（由 site/build.py 從 i18n.py 產生），
// 判定文字用 JSON 裡的 msg_en、non_cnsa_en（0.4.0 起的報告才有；舊報告退回中文）。
(function () {
  "use strict";
  var MAX_BYTES = 20 * 1024 * 1024;
  var LEVEL = { high: "高", medium: "中", info: "資訊" };
  var CNSA_LABEL = { pqc: "後量子", transitional: "CNSA 1.0 過渡", flagged: "非 CNSA" };
  var SSH_KEX = { pqc_mlkem: "支援 ML-KEM（FIPS 203）", pqc_sntrup_only: "只有 sntrup761（非 NIST 標準）",
    no_pqc: "不支援後量子金鑰交換", unreachable: "無法連線" };
  var HRR = { upgrade_via_hrr: "會回 HRR 要求改送 ML-KEM", mlkem_without_hrr: "直接協商 ML-KEM",
    inconclusive: "無法判斷（只提供 X25519 與 ML-KEM 時握手失敗）", "n/a": "不適用（TLS 1.2）",
    accepts_classical_share: "直接接受 X25519，不回 HRR" };
  var COLS = [["type", "類型"], ["target", "目標"], ["status", "金鑰交換"], ["detail", "預設協商"],
    ["hrr", "HRR 行為"], ["cert", "憑證／主機金鑰"], ["non_cnsa", "非 CNSA 項目"], ["software", "軟體（推測）"],
    ["action", "處置（NSA 步驟）"]];
  // NSA 六步（與 pqc_doctor/nsa.py、report.NSA_SECTION 相同；英文版由 strings-en.js 覆蓋）
  var ACTION = {"mitigate": "評估緩解計畫", "upgrade": "更新軟體", "enable": "調整設定", "reissue": "更換憑證或金鑰", "ok": "無需處置"};
  var STEP = {"1": "盤點與排序", "2": "TLS 升級", "3": "信任鏈現代化", "4": "憑證與程式碼簽章", "5": "軟體與韌體", "6": "隔離與監控"};
  var ASK = {"1": "找出使用待更新演算法的系統與相依項目，任務關鍵與非 CNSA 的項目優先；連 CNSA 1.0 都做不到的列入緩解計畫。", "2": "升級到 TLS 1.3 並啟用後量子設定，移除較弱的橢圓曲線與已淘汰的 DH 選項；TLS 1.2 只在使用 CNSA 1.0 演算法時可接受。", "3": "自管的根憑證與 CA 先以 RSA 3072 或 P-384 為過渡基準，委外的向供應商確認更新時程。", "4": "檢視所有 X.509 憑證、CA 與憑證資料，重新簽發依賴淘汰演算法的項目，並追蹤到期日與負責人。", "5": "多數後量子功能已隨例行更新提供，只需要啟用；網際網路面與大量部署的產品優先，沒有更新就向廠商詢問。", "6": "暫時無法更新的系統先隔離並列入緩解計畫，以 CNSA 1.0 過渡，並監控網路中仍在使用的舊密碼。"};
  var NSA = {"title": "依 NSA 六步整理", "cols": ["步驟", "NSA 要求", "涉及目標"], "note": "依 NSA〈Immediate Actions to Push Toward Post-Quantum〉的六個步驟整理高、中等級的項目。IPsec、Wi-Fi 與程式碼簽章不在掃描範圍；第 6 步的網路監控請用 passive 分析側錄。處置分類只依掃描看到的現象推斷，是否無法更新要由管理者確認。"};
  var NOTE = "主動握手只代表掃描當下、從掃描位置看到的結果。CDN、負載平衡器之後的原站需要另外掃描。QUIC（HTTP/3）不在範圍內。";
  var T = { title: "PQC 檢測報告", sep: "｜", unverified: "（未經 lab 驗證）", requires: "前提：", note: "注意：", verify: "驗證：",
    withheld: "另有未經 lab 驗證的建議：", csvEmpty: "CSV 是空的", inventory: "NSA 盤點表", rows: " 筆",
    notReport: "不是 pqc-doctor 的 JSON 報告（缺 schema 或 results）", file: "檔案：", cannot: "無法顯示 ", colon: "：",
    tooBig: "檔案超過 20 MB", readFail: "讀取失敗", sample: "範例報告", ncSep: "；" };
  var EN = document.documentElement.lang === "en" && window.PQC_EN;
  if (EN) {
    LEVEL = EN.LEVEL; CNSA_LABEL = EN.CLASS; SSH_KEX = EN.SSH_KEX; HRR = EN.HRR; COLS = EN.COLS; NOTE = EN.SCOPE;
    ACTION = EN.ACTION; STEP = EN.STEP; ASK = EN.ASK; NSA = EN.NSA;
    T = { title: "PQC scan report", sep: " | ", unverified: " (not verified in the lab)", requires: "Requires: ", note: "Note: ",
      verify: "Verify: ", withheld: "Further recommendations not yet verified in the lab: ", csvEmpty: "The CSV is empty",
      inventory: "NSA inventory", rows: " rows", notReport: "Not a pqc-doctor JSON report (schema or results missing)",
      file: "File: ", cannot: "Cannot show ", colon: ": ", tooBig: "The file is larger than 20 MB", readFail: "Could not read the file",
      sample: "sample report", ncSep: "; " };
  }

  function el(tag, text, cls) {
    var n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }
  function obj(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function arr(x) { return Array.isArray(x) ? x : []; }
  function str(x, d) { return x === undefined || x === null || x === "" ? (d === undefined ? "-" : d) : String(x); }

  function action(v) {
    var n = obj(obj(v).nsa);
    if (!n.action) return "-";
    var label = ACTION[n.action] || String(n.action), steps = arr(n.steps);
    if (!steps.length) return label;
    return EN ? label + " (" + steps.join(", ") + ")" : label + "（" + steps.join("、") + "）";
  }

  function row(r) {
    var v = obj(r.verdict), inv = obj(v.inventory);
    var nc = arr(EN && Array.isArray(inv.non_cnsa_en) ? inv.non_cnsa_en : inv.non_cnsa).join(T.ncSep) || "-";
    var c2 = EN ? (EN.CNSA2[obj(v.cnsa2).status] || "-") : (obj(v.cnsa2).label || "-");
    if (r.type === "tls") {
      var d = obj(obj(r.modes)["default"]), leaf = obj(inv.leaf);
      var paren = EN ? [" (", ")"] : ["（", "）"];
      return { type: "TLS", target: r.label, status: (EN && EN.KEX[v.kex]) || v.kex_label || v.kex,
        detail: str(d.protocol) + " / " + str(d.group), hrr: HRR[v.hrr] || str(v.hrr),
        cert: leaf.desc ? leaf.desc + paren[0] + (CNSA_LABEL[leaf["class"]] || leaf["class"]) + paren[1] : "-",
        software: obj(r.fingerprint).primary || "?", non_cnsa: nc, cnsa2: c2, action: action(v) };
    }
    if (r.type === "ssh") {
      return { type: "SSH", target: r.label, status: SSH_KEX[v.kex] || v.kex, detail: str(r.negotiated_kex),
        hrr: "-", cert: arr(r.server_hostkeys).join(", ") || str(r.host_key_alg), software: str(r.banner, "?"),
        non_cnsa: nc, cnsa2: c2, action: action(v) };
    }
    return { type: "ERR", target: r.label, status: r.error, detail: "", hrr: "", cert: "", software: "", non_cnsa: "", cnsa2: "", action: "" };
  }

  function kexClass(r) {
    var k = obj(r.verdict).kex;
    if (k === "pqc_default" || k === "pqc_mlkem") return "ok";
    if (["pqc_not_preferred", "pqc_supported", "pqc_sntrup_only", "draft_kyber"].indexOf(k) >= 0) return "medium";
    return "high";
  }

  function table(headers, rows, clsFn) {
    var wrap = el("div", null, "tw"), t = el("table"), tr = el("tr");
    headers.forEach(function (h) { tr.appendChild(el("th", h)); });
    t.appendChild(tr);
    rows.forEach(function (cells, i) {
      var r = el("tr");
      cells.forEach(function (c, j) { r.appendChild(el("td", str(c, ""), clsFn ? clsFn(i, j) : "")); });
      t.appendChild(r);
    });
    wrap.appendChild(t);
    return wrap;
  }

  function localized(rec) {
    if (!EN) return rec;
    var en = obj(rec.en), out = {}, k;
    for (k in rec) if (Object.prototype.hasOwnProperty.call(rec, k)) out[k] = rec[k];
    for (k in en) if (Object.prototype.hasOwnProperty.call(en, k) && en[k] !== null && en[k] !== "" &&
      !(Array.isArray(en[k]) && !en[k].length)) out[k] = en[k];
    return out;
  }

  function recBlock(rec) {
    var f = document.createDocumentFragment();
    rec = localized(rec);
    f.appendChild(el("h4", str(rec.name, "") + (rec.verified ? "" : T.unverified)));
    f.appendChild(el("p", str(rec.summary, "")));
    if (rec.requires) f.appendChild(el("p", T.requires + rec.requires, "mut"));
    var ol = el("ol");
    arr(rec.steps).forEach(function (s) { ol.appendChild(el("li", s)); });
    if (ol.childNodes.length) f.appendChild(ol);
    if (typeof rec.snippet === "string" && rec.snippet.trim()) f.appendChild(el("pre", rec.snippet.trim()));
    arr(rec.pitfalls).forEach(function (p) { f.appendChild(el("p", T.note + p, "mut")); });
    if (rec.verify) f.appendChild(el("p", T.verify + rec.verify, "mut"));
    return f;
  }

  function renderReport(env, out) {
    var results = arr(env.results), tools = obj(env.tools);
    out.appendChild(el("h2", T.title));
    out.appendChild(el("div", [str(env.generated_at), str(tools.openssl), str(tools.ssh)].join(T.sep), "mut"));
    var cols = COLS.slice();
    if (results.some(function (r) { return r.profile === "cnsa2" || obj(r.verdict).cnsa2; })) cols.push(["cnsa2", "CNSA 2.0"]);
    var rows = results.map(function (r) { var x = row(r); return cols.map(function (c) { return x[c[0]]; }); });
    out.appendChild(table(cols.map(function (c) { return c[1]; }), rows, function (i, j) {
      return cols[j][0] === "status" ? kexClass(results[i]) : "";
    }));
    nsaSection(results, out);
    results.forEach(function (r) {
      var v = obj(r.verdict), fs = arr(v.findings), recs = arr(r.recommendations);
      if (!fs.length && !recs.length) return;
      var card = el("div", null, "card");
      card.appendChild(el("h3", str(r.label)));
      var ul = el("ul");
      fs.forEach(function (f) {
        f = obj(f);
        var msg = EN && f.msg_en ? f.msg_en : f.msg;
        ul.appendChild(el("li", "[" + (LEVEL[f.level] || str(f.level)) + "] " + str(msg, ""), LEVEL[f.level] ? f.level : ""));
      });
      card.appendChild(ul);
      recs.forEach(function (rec) { card.appendChild(recBlock(obj(rec))); });
      if (arr(r.withheld).length) card.appendChild(el("p", T.withheld + arr(r.withheld).join(", "), "mut"));
      out.appendChild(card);
    });
    out.appendChild(el("p", NOTE, "mut"));
  }

  // 依 NSA 六步整理：只列有目標的步驟（0.5.0 起的報告才有 verdict.nsa）
  function nsaSection(results, out) {
    var rows = [];
    [1, 2, 3, 4, 5, 6].forEach(function (n) {
      var targets = results.filter(function (r) { return arr(obj(obj(obj(r).verdict).nsa).steps).indexOf(n) >= 0; })
        .map(function (r) { return str(r.label); });
      if (targets.length) rows.push([n + " " + STEP[n], ASK[n], targets.join(EN ? ", " : "、")]);
    });
    if (!rows.length) return;
    out.appendChild(el("h2", NSA.title));
    out.appendChild(table(NSA.cols, rows));
    out.appendChild(el("p", NSA.note, "mut"));
  }

  // RFC 4180 CSV：支援引號、引號內逗號與換行、"" 跳脫
  function parseCSV(text) {
    var rows = [], row = [], cell = "", q = false, i, ch;
    text = text.replace(/^﻿/, "");
    for (i = 0; i < text.length; i++) {
      ch = text[i];
      if (q) {
        if (ch === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
        else cell += ch;
      } else if (ch === '"') q = true;
      else if (ch === ",") { row.push(cell); cell = ""; }
      else if (ch === "\n" || ch === "\r") {
        if (ch === "\r" && text[i + 1] === "\n") i++;
        row.push(cell); rows.push(row); row = []; cell = "";
      } else cell += ch;
    }
    if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
    return rows.filter(function (r) { return r.length > 1 || r[0] !== ""; });
  }

  function renderCSV(text, out) {
    var rows = parseCSV(text);
    if (!rows.length) throw new Error(T.csvEmpty);
    var head = rows[0], ci = head.indexOf("leaf_class");
    out.appendChild(el("h2", head.indexOf("non_cnsa") >= 0 && head.indexOf("leaf_class") >= 0 ? T.inventory : "CSV"));
    out.appendChild(el("div", (rows.length - 1) + T.rows, "mut"));
    out.appendChild(table(head, rows.slice(1), function (i, j) {
      if (j !== ci) return "";
      var c = rows[i + 1][j];
      return c === "flagged" ? "high" : c === "transitional" ? "medium" : c === "pqc" ? "ok" : "";
    }));
  }

  function show(name, text) {
    var out = document.getElementById("out"), msg = document.getElementById("msg");
    out.textContent = ""; msg.textContent = "";
    try {
      var t = text.replace(/^﻿/, "").trimStart();
      if (t[0] === "{") {
        var env = JSON.parse(t);
        if (!/^pqc-doctor\//.test(str(env.schema, "")) || !Array.isArray(env.results)) throw new Error(T.notReport);
        renderReport(env, out);
      } else {
        renderCSV(text, out);
      }
      out.insertBefore(el("p", T.file + name, "mut"), out.firstChild);
    } catch (err) {
      out.textContent = "";
      msg.textContent = T.cannot + name + T.colon + err.message;
    }
  }

  function readFile(file) {
    if (!file) return;
    if (file.size > MAX_BYTES) { document.getElementById("msg").textContent = T.tooBig; return; }
    var fr = new FileReader();
    fr.onload = function () { show(file.name, String(fr.result)); };
    fr.onerror = function () { document.getElementById("msg").textContent = T.readFail; };
    fr.readAsText(file, "utf-8");
  }

  function loadSample() {
    if (window.PQC_SAMPLE) show(T.sample, JSON.stringify(window.PQC_SAMPLE));
  }

  document.addEventListener("DOMContentLoaded", function () {
    var drop = document.getElementById("drop"), input = document.getElementById("file");
    input.addEventListener("change", function () { readFile(input.files[0]); });
    document.getElementById("sample").addEventListener("click", loadSample);
    ["dragenter", "dragover"].forEach(function (ev) {
      drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); });
    });
    ["dragleave", "drop"].forEach(function (ev) {
      drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); });
    });
    drop.addEventListener("drop", function (e) { readFile(e.dataTransfer.files[0]); });
    if (location.hash === "#demo") loadSample();
  });

  window.PQCViewer = { parseCSV: parseCSV, row: row, show: show };
})();
