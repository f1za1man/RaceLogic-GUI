/* RaceLogic GUI — frontend controller */
"use strict";

const API = "/api";
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const PIPELINE = [
  { n: 1, label: "Crawl" },
  { n: 2, label: "API discovery" },
  { n: 3, label: "Auth" },
  { n: 4, label: "Classify" },
  { n: 5, label: "Race test" },
  { n: 6, label: "Analyze" },
  { n: 7, label: "Report" },
];
const STAGE_STEP = {
  queued: 0, discovering: 2, classifying: 4, testing: 5,
  reporting: 7, done: 7, error: 0, cancelled: 0,
};

let pollTimer = null;
let currentJobId = null;
let lastLogLen = 0;

/* ---------------- API helpers ---------------- */
async function api(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}

/* ---------------- Navigation ---------------- */
function showView(name) {
  $$(".view").forEach((v) => v.classList.remove("active"));
  const el = $("#view-" + name);
  if (el) el.classList.add("active");
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  if (name === "list") loadTargets();
  if (name === "history") loadHistory();
}

$$(".nav-item").forEach((b) =>
  b.addEventListener("click", () => {
    stopPolling();
    showView(b.dataset.view);
  })
);

/* ---------------- Auth field toggle ---------------- */
$("#authType").addEventListener("change", (e) => {
  ["bearer", "cookie", "login"].forEach((t) =>
    ($("#auth-" + t).hidden = e.target.value !== t)
  );
});

/* ---------------- Authorize gate ----------------
   Authorization is required only for active testing (which fires real
   state-changing requests). A discovery-only scan needs no affirmation. */
function updateGate() {
  const active = $("#activeTesting").checked;
  const authorized = $("#authorized").checked;
  // In discovery-only mode the authorization row is not required.
  $("#authorizeRow").hidden = !active;
  $("#discoveryNote").hidden = active;
  $("#startScanBtn").disabled = active && !authorized;
}
$("#authorized").addEventListener("change", updateGate);
$("#activeTesting").addEventListener("change", updateGate);
updateGate();

/* ---------------- Build config from form ---------------- */
function readConfig() {
  const authType = $("#authType").value;
  const auth = { type: authType };
  if (authType === "bearer") auth.token = $("#authToken").value.trim();
  if (authType === "cookie") auth.cookie = $("#authCookie").value.trim();
  if (authType === "login") {
    auth.login_url = $("#loginUrl").value.trim();
    auth.username = $("#loginUser").value.trim();
    auth.password = $("#loginPass").value;
  }
  const modes = $$(".mode:checked").map((c) => c.value);
  return {
    target_url: $("#targetUrl").value.trim(),
    label: $("#label").value.trim() || null,
    authorized: $("#authorized").checked,
    auth,
    concurrency: +$("#concurrency").value,
    runs: +$("#runs").value,
    max_endpoints_to_test: +$("#maxEndpoints").value,
    min_sensitivity: +$("#minSensitivity").value,
    max_pages: +$("#maxPages").value,
    max_depth: +$("#maxDepth").value,
    modes,
    active_testing: $("#activeTesting").checked,
  };
}

/* ---------------- Start scan ---------------- */
$("#startScanBtn").addEventListener("click", async () => {
  const cfg = readConfig();
  const err = $("#newScanError");
  err.textContent = "";
  if (!cfg.target_url.startsWith("http")) {
    err.textContent = "Enter a valid URL starting with http:// or https://";
    return;
  }
  if (!cfg.modes.length) { err.textContent = "Select at least one timing mode."; return; }
  try {
    const { id } = await api("/scans", { method: "POST", body: JSON.stringify(cfg) });
    toast("Scan started", "ok");
    openScan(id);
  } catch (e) {
    err.textContent = e.message;
  }
});

/* ---------------- Save target ---------------- */
$("#saveTargetBtn").addEventListener("click", async () => {
  const cfg = readConfig();
  if (!cfg.target_url.startsWith("http")) {
    $("#newScanError").textContent = "Enter a valid URL first."; return;
  }
  try {
    await api("/targets", {
      method: "POST",
      body: JSON.stringify({
        name: cfg.label || cfg.target_url,
        url: cfg.target_url,
        note: "",
        auth: cfg.auth,
      }),
    });
    toast("Saved to target list", "ok");
  } catch (e) { toast(e.message, "err"); }
});

/* ---------------- Target list ---------------- */
async function loadTargets() {
  const box = $("#targetList");
  box.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const targets = await api("/targets");
    if (!targets.length) {
      box.innerHTML = '<div class="empty-state">No saved targets yet. Add one from “New Scan”.</div>';
      return;
    }
    box.innerHTML = "";
    targets.forEach((t) => {
      const card = document.createElement("div");
      card.className = "t-card";
      card.innerHTML = `
        <div>
          <div class="t-name">${esc(t.name)}</div>
          <div class="t-url">${esc(t.url)}</div>
          <div class="t-meta">auth: ${esc(t.auth?.type || "none")} · saved ${fmtDate(t.created_at)}</div>
        </div>
        <div class="t-card-actions">
          <button class="btn primary" data-act="scan">Scan</button>
          <button class="btn ghost danger" data-act="del">Delete</button>
        </div>`;
      card.querySelector('[data-act="scan"]').onclick = () => scanSavedTarget(t);
      card.querySelector('[data-act="del"]').onclick = async () => {
        await api("/targets/" + t.id, { method: "DELETE" });
        loadTargets();
      };
      box.appendChild(card);
    });
  } catch (e) {
    box.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
}

async function scanSavedTarget(t) {
  // Scanning from the list requires the same authorization affirmation.
  if (!confirm(`Start an authorized scan of:\n${t.url}\n\nOnly proceed if you are authorized to test this target.`)) return;
  const cfg = {
    target_url: t.url, label: t.name, authorized: true, auth: t.auth || { type: "none" },
    concurrency: 20, runs: 5, max_endpoints_to_test: 8, min_sensitivity: 30,
    max_pages: 40, max_depth: 2,
    modes: ["sequential", "concurrent", "single_packet"], active_testing: true,
  };
  try {
    const { id } = await api("/scans", { method: "POST", body: JSON.stringify(cfg) });
    toast("Scan started", "ok");
    openScan(id);
  } catch (e) { toast(e.message, "err"); }
}

/* ---------------- History ---------------- */
async function loadHistory() {
  const box = $("#historyList");
  box.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const jobs = await api("/scans");
    if (!jobs.length) { box.innerHTML = '<div class="empty-state">No scans run yet.</div>'; return; }
    box.innerHTML = "";
    jobs.forEach((j) => {
      const card = document.createElement("div");
      card.className = "t-card";
      card.innerHTML = `
        <div>
          <div class="t-name">${esc(j.label || j.target)}</div>
          <div class="t-url">${esc(j.target)}</div>
          <div class="t-meta">${statusBadge(j.status)} · ${j.findings} findings · ${j.endpoints} endpoints · ${fmtDate(j.created_at)}</div>
        </div>
        <div class="t-card-actions">
          <button class="btn primary" data-act="open">Open</button>
          <button class="btn ghost danger" data-act="del">Delete</button>
        </div>`;
      card.querySelector('[data-act="open"]').onclick = () => openScan(j.id);
      card.querySelector('[data-act="del"]').onclick = async () => {
        await api("/scans/" + j.id, { method: "DELETE" });
        loadHistory();
      };
      box.appendChild(card);
    });
  } catch (e) {
    box.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
}

/* ---------------- Live scan view ---------------- */
function openScan(id) {
  currentJobId = id;
  lastLogLen = 0;
  $("#log").innerHTML = "";
  $("#findings").innerHTML = "";
  $("#epTable").querySelector("tbody").innerHTML = "";
  $("#dlJson").href = `${API}/scans/${id}/report.json`;
  $("#dlHtml").href = `${API}/scans/${id}/report.html`;
  renderPipeline(0);
  showView("scan");
  startPolling();
}

$("#backBtn").addEventListener("click", () => { stopPolling(); showView("history"); });
$("#cancelScanBtn").addEventListener("click", async () => {
  if (currentJobId) { await api(`/scans/${currentJobId}/cancel`, { method: "POST" }); toast("Cancelling…"); }
});

function startPolling() {
  stopPolling();
  tick();
  pollTimer = setInterval(tick, 1000);
}
function stopPolling() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }

async function tick() {
  if (!currentJobId) return;
  let job;
  try { job = await api("/scans/" + currentJobId); }
  catch (e) { return; }
  renderScan(job);
  if (["done", "error", "cancelled"].includes(job.status)) stopPolling();
}

function renderScan(job) {
  $("#scanTitle").textContent = job.config.label || "Scan";
  $("#scanTarget").textContent = job.config.target_url;

  const badge = $("#stageBadge");
  badge.textContent = job.current_stage || job.status;
  badge.className = "stage-badge " + job.status;
  $("#progressFill").style.width = job.percent + "%";
  $("#progressPct").textContent = job.percent + "%";
  $("#cancelScanBtn").hidden = !["queued", "discovering", "classifying", "testing", "reporting"].includes(job.status);

  renderPipeline(STAGE_STEP[job.status] ?? 0, job.status);
  renderStats(job);
  renderLog(job.log);
  renderFindings(job.findings);
  renderEndpoints(job.endpoints);
}

function renderPipeline(doneUpTo, status) {
  const box = $("#pipeline");
  box.innerHTML = "";
  PIPELINE.forEach((s) => {
    const div = document.createElement("div");
    let cls = "pstep";
    if (s.n < doneUpTo || status === "done") cls += " done";
    else if (s.n === doneUpTo) cls += " active";
    div.className = cls;
    div.innerHTML = `<span class="pnum">${s.n}</span>${s.label}`;
    box.appendChild(div);
  });
}

function renderStats(job) {
  const s = job.stats || {};
  const sev = s.by_severity || {};
  const cards = [
    { n: job.endpoints.length, l: "Discovered" },
    { n: (job.tested || []).length, l: "Tested" },
    { n: job.findings.length, l: "Findings" },
    { n: sev.critical || 0, l: "Critical", cls: "crit" },
    { n: sev.high || 0, l: "High", cls: "high" },
  ];
  $("#statCards").innerHTML = cards
    .map((c) => `<div class="stat ${c.cls || ""}"><div class="n">${c.n}</div><div class="l">${c.l}</div></div>`)
    .join("");
  $("#findCount").textContent = job.findings.length;
  $("#epCount").textContent = job.endpoints.length;
}

function renderLog(log) {
  if (!log || log.length === lastLogLen) return;
  const box = $("#log");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  for (let i = lastLogLen; i < log.length; i++) {
    const e = log[i];
    const line = document.createElement("div");
    line.className = "log-line " + (e.level || "info");
    line.innerHTML = `<span class="lt">${fmtTime(e.ts)}</span><span class="lm">[${esc(e.module)}]</span>${esc(e.message)}`;
    box.appendChild(line);
  }
  lastLogLen = log.length;
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function renderFindings(findings) {
  const box = $("#findings");
  if (!findings.length) {
    box.innerHTML = '<div class="empty-state">No race-condition signals yet.</div>';
    return;
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const abbr = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" };
  const sorted = [...findings].sort((a, b) => order[a.severity] - order[b.severity]);
  box.innerHTML = sorted.map((f) => `
    <div class="finding ${f.severity}">
      <div class="f-top">
        <div class="sev-rail ${f.severity}">${abbr[f.severity] || f.severity}</div>
        <div class="f-body">
          <h4>${esc(f.title)}</h4>
          <div class="f-ep">${esc(f.method)} ${esc(f.endpoint)}</div>
          <div class="f-meta">
            <span class="pill">${esc(f.category)}</span>
            <span class="pill">${esc(f.confidence)}</span>
            <span class="pill">${esc(f.cwe.join(" "))}</span>
          </div>
          <p>${esc(f.summary)}</p>
          <details><summary>Evidence &amp; recommendations</summary>
            <strong>Evidence</strong>
            <ul>${f.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>
            <strong>Recommendations</strong>
            <ul>${f.recommendations.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
          </details>
        </div>
      </div>
    </div>`).join("");
}

function renderEndpoints(endpoints) {
  const tbody = $("#epTable").querySelector("tbody");
  if (!endpoints.length) {
    tbody.innerHTML = '<tr><td colspan="6" style="color:var(--text-faint)">No endpoints discovered yet.</td></tr>';
    return;
  }
  const sorted = [...endpoints].sort((a, b) => b.sensitivity - a.sensitivity);
  tbody.innerHTML = sorted.map((e) => `
    <tr>
      <td><span class="method ${e.method}">${e.method}</span></td>
      <td class="url" title="${esc(e.url)}">${esc(e.url)}</td>
      <td><span class="cat-tag">${esc(e.category)}</span></td>
      <td><span class="sens-bar"><i style="width:${e.sensitivity}%"></i></span>${e.sensitivity}</td>
      <td>${e.state_changing ? '<span style="color:var(--high)">write</span>' : '<span style="color:var(--text-faint)">read</span>'}</td>
      <td>${esc(e.source)}</td>
    </tr>`).join("");
}

/* ---------------- About ---------------- */
$("#aboutContent").innerHTML = `
  <p><b>RaceLogic</b> is a business-logic race-condition scanner. It takes one
  authorized URL and runs a seven-module pipeline end to end.</p>
  <h3>Pipeline</h3>
  <ul>
    <li><b>01 Website Crawler</b> &nbsp; pages, links, forms, JavaScript files.</li>
    <li><b>02 API Discovery</b> &nbsp; HTML/JS mining, OpenAPI/Swagger, forms.</li>
    <li><b>03 Auth Handler</b> &nbsp; bearer tokens, cookies, CSRF, login sessions.</li>
    <li><b>04 Classifier</b> &nbsp; payment, wallet, coupon, stock, booking, order, account.</li>
    <li><b>05 Race Engine</b> &nbsp; sequential, concurrent, single-packet timing.</li>
    <li><b>06 Analyzer</b> &nbsp; compares behaviour across modes for race signals.</li>
    <li><b>07 Reporter</b> &nbsp; findings, evidence, severity, reproduction, fixes.</li>
  </ul>
  <h3>Detection Signal</h3>
  <p>A single-use action that succeeds more often under tight (single-packet)
  timing than under the sequential baseline is the signature of a
  time-of-check / time-of-use race (<code>CWE-362</code>, <code>CWE-367</code>).</p>
  <h3>Safety</h3>
  <p>Every request is checked against a host allowlist derived from the target.
  Private and metadata ranges are blocked by default. No scan runs without an
  explicit authorization affirmation. Detection signals are labelled probable
  and require manual business-impact verification.</p>
  <h3>Reference</h3>
  <p>James Kettle, "Smashing the state machine", PortSwigger Research, 2023.</p>`;

/* ---------------- Utilities ---------------- */
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function fmtTime(ts) { return new Date(ts * 1000).toLocaleTimeString(); }
function fmtDate(ts) { return new Date(ts * 1000).toLocaleString(); }
function statusBadge(s) { return s; }
function toast(msg, kind = "") {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 3200);
}

/* ---------------- Health check ---------------- */
async function healthCheck() {
  try {
    await api("/health");
    $("#serverDot").className = "status-dot ok";
    $("#serverStatus").textContent = "engine online";
  } catch {
    $("#serverDot").className = "status-dot bad";
    $("#serverStatus").textContent = "engine offline";
  }
}
healthCheck();
setInterval(healthCheck, 10000);
