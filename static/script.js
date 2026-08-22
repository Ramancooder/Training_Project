/* PhishGuard frontend interactions.
   All detection and persistence remain in the existing Flask/Python backend.
   This file only enhances presentation and operates on data already rendered by Flask. */
(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const safeText = (value) => String(value ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  let toastTimer = 0;
  const toast = (message) => {
    const node = $("#app-toast");
    if (!node) return;
    node.textContent = message;
    node.classList.add("is-visible");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => node.classList.remove("is-visible"), 2400);
  };

  // Scanner form: preserve the current POST route and provide clear loading feedback.
  const form = $("#scan-form");
  const scanButton = $("#scan-button");
  const urlInput = $("#url");
  const scanStatus = $("#scan-status");
  const urlLength = $("#url-length");
  const buttonLabel = $(".button-label", scanButton || document);
  const buttonArrow = $(".button-arrow", scanButton || document);
  const spinner = $(".button-spinner", scanButton || document);

  const updateLength = () => {
    if (urlInput && urlLength) urlLength.textContent = `${urlInput.value.length} / 4000`;
  };
  updateLength();
  urlInput?.addEventListener("input", () => {
    updateLength();
    if (scanStatus) scanStatus.textContent = "";
  });

  form?.addEventListener("submit", (event) => {
    if (!form.reportValidity()) {
      event.preventDefault();
      return;
    }
    if (scanButton) {
      scanButton.disabled = true;
      scanButton.setAttribute("aria-busy", "true");
    }
    if (buttonLabel) buttonLabel.textContent = "Analyzing URL…";
    if (buttonArrow) buttonArrow.hidden = true;
    if (spinner) spinner.hidden = false;
    if (scanStatus) scanStatus.textContent = "Inspecting URL structure and configured indicators. The destination website will not be opened.";
  });

  // Example strings fill the input only; users choose when to submit them.
  $$("[data-example]").forEach((button) => {
    button.addEventListener("click", () => {
      if (!urlInput) return;
      urlInput.value = button.dataset.example || "";
      updateLength();
      urlInput.focus();
      if (scanStatus) scanStatus.textContent = "Example loaded. Select Analyze URL to run the existing server-side checks.";
    });
  });

  // Theme preference affects only the local browser presentation.
  const themeToggle = $("#theme-toggle");
  try {
    if (localStorage.getItem("phishguard-theme") === "light") document.body.classList.add("light-theme");
  } catch (_) { /* Storage may be disabled; dark theme remains available. */ }
  themeToggle?.addEventListener("click", () => {
    document.body.classList.toggle("light-theme");
    try {
      localStorage.setItem("phishguard-theme", document.body.classList.contains("light-theme") ? "light" : "dark");
    } catch (_) { /* Ignore storage restrictions. */ }
  });

  // Derive overview cards and risk distribution from the real history table in the page.
  const historyRows = $$(".history-row");
  const historyData = historyRows.map((row) => ({
    row,
    risk: row.dataset.risk || "",
    score: Number(row.dataset.score || 0),
    url: row.dataset.url || "",
    date: row.dataset.date || "",
    findings: Number(row.dataset.findings || 0)
  }));
  const total = historyData.length;
  const highCount = historyData.filter((item) => item.risk === "high").length;
  const average = total ? Math.round(historyData.reduce((sum, item) => sum + item.score, 0) / total) : 0;
  const highest = total ? Math.max(...historyData.map((item) => item.score)) : 0;
  const putText = (selector, value) => { const el = $(selector); if (el) el.textContent = String(value); };
  putText("#stat-total", total);
  putText("#stat-high", highCount);
  const averageEl = $("#stat-average");
  if (averageEl) averageEl.innerHTML = total ? `${average}<small>/100</small>` : `—<small>/100</small>`;

  const distribution = ["high", "medium", "low", "no-obvious-indicators"];
  distribution.forEach((risk) => {
    const count = historyData.filter((item) => item.risk === risk).length;
    const row = $(`.distribution-row[data-risk="${risk}"]`);
    if (!row) return;
    const bar = $(".distribution-track i", row);
    const value = $("strong", row);
    if (bar) bar.style.width = total ? `${(count / total) * 100}%` : "0%";
    if (value) value.textContent = String(count);
  });
  putText("#distribution-total", `${total} ${total === 1 ? "record" : "records"}`);

  // Draw a small score trend using only the history records already rendered by Flask.
  const sparkline = $("#score-sparkline-line");
  const sparkPoints = $("#score-sparkline-points");
  const sparkEmpty = $("#score-trend-empty");
  if (sparkline && sparkPoints) {
    const ordered = [...historyData].reverse();
    if (ordered.length) {
      const coords = ordered.map((item, index) => ({ x: ordered.length === 1 ? 180 : 10 + (340 * index / (ordered.length - 1)), y: 66 - (Math.max(0, Math.min(100, item.score)) * .54), item }));
      sparkline.setAttribute("points", coords.map((point) => `${point.x},${point.y}`).join(" "));
      coords.forEach((point) => {
        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", point.x); circle.setAttribute("cy", point.y); circle.setAttribute("r", "3.4");
        circle.setAttribute("class", `spark-point spark-${point.item.risk}`);
        const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
        title.textContent = `${point.item.score}/100 · ${point.item.risk.replaceAll("-", " ")} · ${point.item.url}`;
        circle.appendChild(title); sparkPoints.appendChild(circle);
      });
      if (sparkEmpty) sparkEmpty.hidden = true;
    } else if (sparkEmpty) sparkEmpty.hidden = false;
  }

  // Finding severity filters only hide/show findings already returned by Flask.
  const findingButtons = $$("[data-finding-filter]");
  const findingRows = $$(".finding-row");
  const noFindingMatches = $("#no-filter-results");
  const severityCounts = { high: 0, medium: 0, low: 0 };
  findingRows.forEach((row) => {
    const severity = (row.dataset.severity || "").toLowerCase();
    if (Object.prototype.hasOwnProperty.call(severityCounts, severity)) severityCounts[severity] += 1;
  });
  Object.entries(severityCounts).forEach(([severity, count]) => {
    const value = $(`#finding-summary-strip .summary-${severity} strong`);
    if (value) value.textContent = String(count);
  });
  findingButtons.forEach((button) => {
    button.addEventListener("click", () => {
      findingButtons.forEach((item) => item.classList.toggle("active", item === button));
      const filter = button.dataset.findingFilter;
      let visible = 0;
      findingRows.forEach((row) => {
        const show = filter === "all" || row.dataset.severity === filter;
        row.hidden = !show;
        if (show) visible += 1;
      });
      if (noFindingMatches) noFindingMatches.hidden = visible !== 0;
    });
  });

  // Search and filter the history rows locally. No database rows are changed or deleted.
  const searchInput = $("#history-search");
  const historyFilterButtons = $$("[data-history-filter]");
  const emptyFilterState = $("#history-empty-filter");
  const visibleCount = $("#visible-history-count");
  let activeRisk = "all";
  const filterHistory = () => {
    const query = (searchInput?.value || "").toLowerCase().trim();
    let visible = 0;
    historyData.forEach((item) => {
      const matchesRisk = activeRisk === "all" || item.risk === activeRisk;
      const matchesQuery = !query || `${item.url} ${item.risk} ${item.date}`.toLowerCase().includes(query);
      const show = matchesRisk && matchesQuery;
      item.row.classList.toggle("is-hidden", !show);
      if (show) visible += 1;
    });
    if (visibleCount) visibleCount.textContent = String(visible);
    if (emptyFilterState) emptyFilterState.hidden = visible !== 0;
  };
  searchInput?.addEventListener("input", filterHistory);
  historyFilterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      activeRisk = button.dataset.historyFilter || "all";
      historyFilterButtons.forEach((item) => item.classList.toggle("active", item === button));
      filterHistory();
    });
  });
  const historySort = $("#history-sort");
  historySort?.addEventListener("change", () => {
    const mode = historySort.value;
    const compareDate = (a, b) => String(a.date).localeCompare(String(b.date));
    historyData.sort((a, b) => {
      if (mode === "highest") return b.score - a.score || compareDate(b, a);
      if (mode === "lowest") return a.score - b.score || compareDate(b, a);
      if (mode === "findings") return b.findings - a.findings || b.score - a.score;
      return compareDate(b, a);
    });
    const tbody = $("#history-table-body");
    historyData.forEach((item) => tbody?.appendChild(item.row));
    filterHistory();
    toast(`History sorted: ${historySort.options[historySort.selectedIndex].text}.`);
  });

  // A history action loads a previous URL back into the scanner without submitting it.
  $$(".row-rescan").forEach((button) => {
    button.addEventListener("click", () => {
      const row = button.closest(".history-row");
      if (!row || !urlInput) return;
      urlInput.value = row.dataset.url || "";
      updateLength();
      urlInput.focus();
      $("#scanner")?.scrollIntoView({ behavior: "smooth", block: "start" });
      if (scanStatus) scanStatus.textContent = "Previous URL loaded. Select Analyze URL to run a fresh scan.";
    });
  });

  // CSV export is generated from rows currently visible after local filtering.
  const csvCell = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  $("#export-history")?.addEventListener("click", () => {
    const records = historyData.filter((item) => !item.row.classList.contains("is-hidden"));
    if (!records.length) return;
    const lines = [
      ["URL", "Scanned at", "Risk level", "Risk score", "Indicator count"].map(csvCell).join(","),
      ...records.map((item) => [item.url, item.date, item.risk, item.score, item.findings].map(csvCell).join(","))
    ];
    downloadBlob("phishguard-recent-history.csv", lines.join("\r\n"), "text/csv;charset=utf-8");
  });

  // Compare exactly two visible history records using only their stored score/metadata.
  const compareChecks = $$(".compare-check");
  const compareBar = $("#compare-bar");
  const compareButton = $("#compare-button");
  const compareLabel = $("#compare-label");
  const compareResult = $("#compare-result");
  const clearCompareButton = $("#clear-compare");
  const selectedRecords = () => compareChecks.filter((check) => check.checked).map((check) => {
    const row = check.closest(".history-row");
    return historyData.find((item) => item.row === row);
  }).filter(Boolean);
  const refreshCompare = () => {
    const selected = selectedRecords();
    if (compareBar) compareBar.hidden = selected.length === 0;
    if (compareLabel) compareLabel.textContent = `${selected.length} of 2 records selected`;
    if (compareButton) compareButton.disabled = selected.length !== 2;
    if (compareResult) compareResult.hidden = true;
  };
  compareChecks.forEach((check) => check.addEventListener("change", () => {
    const checked = compareChecks.filter((item) => item.checked);
    if (checked.length > 2) {
      check.checked = false;
      if (compareLabel) compareLabel.textContent = "Select only two records to compare.";
      return;
    }
    refreshCompare();
  }));
  clearCompareButton?.addEventListener("click", () => {
    compareChecks.forEach((check) => { check.checked = false; });
    refreshCompare();
  });
  compareButton?.addEventListener("click", () => {
    const selected = selectedRecords();
    if (selected.length !== 2 || !compareResult) return;
    compareResult.replaceChildren();
    selected.forEach((item, index) => {
      const card = document.createElement("article");
      card.className = "compare-card";
      const url = document.createElement("small");
      url.textContent = item.url;
      const score = document.createElement("strong");
      score.textContent = String(item.score);
      const suffix = document.createElement("span");
      suffix.textContent = " / 100";
      score.appendChild(suffix);
      const meta = document.createElement("small");
      meta.textContent = `${item.risk.replaceAll("-", " ")} · ${item.findings} indicators · ${item.date}`;
      card.append(url, score, meta);
      compareResult.appendChild(card);
    });
    const delta = Math.abs(selected[0].score - selected[1].score);
    const note = document.createElement("div");
    note.className = "compare-delta";
    note.textContent = `Score difference: ${delta} points. This compares recorded heuristic scores only; it does not establish which destination is safe.`;
    compareResult.appendChild(note);
    compareResult.hidden = false;
    compareResult.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // Clipboard helper with a fallback for non-secure/local contexts.
  const copyText = async (value) => {
    const text = safeText(value);
    if (!text) return false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* Use the fallback below. */ }
    const temp = document.createElement("textarea");
    temp.value = text;
    temp.setAttribute("readonly", "");
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    document.body.appendChild(temp);
    temp.select();
    let copied = false;
    try { copied = document.execCommand("copy"); } catch (_) { copied = false; }
    temp.remove();
    return copied;
  };

  const resultPanel = $("#scan-results");
  $("#copy-scan-url")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const ok = await copyText(resultPanel?.dataset.reportUrl || "");
    button.textContent = ok ? "✓ Copied" : "Copy unavailable";
    window.setTimeout(() => { button.textContent = "↗ Copy URL"; }, 1800);
    toast(ok ? "Analyzed URL copied." : "Clipboard access is unavailable.");
  });

  // Copy parsed components and the visible findings without changing the server report.
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-value]");
    if (!button) return;
    const ok = await copyText(button.dataset.copyValue || "");
    button.textContent = ok ? "Copied" : "Unavailable";
    window.setTimeout(() => { button.textContent = "Copy"; }, 1400);
    toast(ok ? "URL component copied." : "Clipboard access is unavailable.");
  });
  const collectFindings = () => $$(".finding-row", resultPanel || document).map((row) => ({
    title: safeText($(".finding-name-row strong", row)?.textContent),
    severity: safeText($(".severity-tag", row)?.textContent),
    detail: safeText($(".finding-content p", row)?.textContent)
  }));
  $("#copy-findings")?.addEventListener("click", async () => {
    const findings = collectFindings();
    const text = findings.length ? findings.map((item) => `[${item.severity}] ${item.title}: ${item.detail}`).join("\n") : "No configured warning signs were returned by the current rules.";
    const ok = await copyText(text);
    toast(ok ? "Finding list copied." : "Clipboard access is unavailable.");
  });
  $("#print-report")?.addEventListener("click", () => window.print());

  // Export structured report fields as JSON for documentation or local review.
  $("#export-report-json")?.addEventListener("click", () => {
    if (!resultPanel) return;
    const anatomy = {};
    $$(".anatomy-cell", resultPanel).forEach((cell) => {
      const label = safeText($("span", cell)?.textContent).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
      anatomy[label] = safeText($("strong", cell)?.textContent);
    });
    const report = {
      product: "PhishGuard",
      report_type: "rule_based_url_text_analysis",
      url: resultPanel.dataset.reportUrl,
      risk_level: resultPanel.dataset.reportLevel,
      heuristic_score: Number(resultPanel.dataset.reportScore),
      summary: safeText($(".assessment-copy > p:first-of-type", resultPanel)?.textContent),
      url_components: anatomy,
      findings: collectFindings(),
      limitations: ["Heuristic score, not a probability", "URL text only", "No webpage fetch, DNS reputation, TLS verification, redirect analysis, or live threat intelligence"],
      exported_at: new Date().toISOString()
    };
    downloadBlob("phishguard-analysis.json", JSON.stringify(report, null, 2), "application/json;charset=utf-8");
    toast("Structured report exported as JSON.");
  });

  // Export a text summary assembled from the actual server-rendered report values.
  $("#download-report")?.addEventListener("click", () => {
    if (!resultPanel) return;
    const get = (selector) => safeText($(selector, resultPanel)?.textContent || "");
    const findings = $$(".finding-row", resultPanel).map((row) => {
      const title = safeText($(".finding-name-row strong", row)?.textContent || "");
      const severity = safeText($(".severity-tag", row)?.textContent || "");
      const detail = safeText($(".finding-content p", row)?.textContent || "");
      return `- [${severity}] ${title}: ${detail}`;
    });
    const content = [
      "PHISHGUARD — URL SECURITY ANALYSIS SUMMARY",
      "=============================================",
      `URL: ${safeText(resultPanel.dataset.reportUrl)}`,
      `Risk level: ${safeText(resultPanel.dataset.reportLevel)}`,
      `Heuristic score: ${safeText(resultPanel.dataset.reportScore)}/100`,
      `Summary: ${get(".assessment-copy > p:first-of-type")}`,
      "",
      "URL BREAKDOWN",
      ...$$(".anatomy-cell", resultPanel).map((cell) => `${safeText($("span", cell)?.textContent)}: ${safeText($("strong", cell)?.textContent)}`),
      "",
      "SECURITY INDICATORS",
      ...(findings.length ? findings : ["No configured warning signs were returned by the current rules."]),
      "",
      "LIMITATIONS",
      "This is a rule-based heuristic assessment of URL text only. It is not a probability or proof of malicious activity.",
      "The scanner does not verify website content, TLS certificates, DNS reputation, redirects, or live threat intelligence.",
      "",
      `Generated locally: ${new Date().toLocaleString()}`
    ].join("\n");
    downloadBlob("phishguard-analysis-summary.txt", content, "text/plain;charset=utf-8");
  });

  function downloadBlob(filename, content, type) {
    const blob = new Blob(["\ufeff", content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }


  // Browser-tab-local case workspace. This is deliberately separate from SQLite and the risk engine.
  const caseWorkspace = $("#case-workspace");
  if (caseWorkspace) {
    const caseUrl = caseWorkspace.dataset.caseUrl || resultPanel?.dataset.reportUrl || "";
    const hashKey = (value) => {
      let hash = 2166136261;
      for (let i = 0; i < value.length; i += 1) { hash ^= value.charCodeAt(i); hash = Math.imul(hash, 16777619); }
      return (hash >>> 0).toString(16);
    };
    const storageKey = `phishguard-case-v1-${hashKey(caseUrl)}`;
    const notesInput = $("#case-notes");
    const dispositionInput = $("#case-disposition");
    const checks = $$('[data-case-check]');
    const noteCount = $("#case-note-count");
    const saveState = $("#case-save-state");
    const progressLabel = $("#case-check-progress");
    const progressBar = $("#case-check-progress-bar");
    let saveTimer = 0;
    const getCaseState = () => ({
      url: caseUrl,
      disposition: dispositionInput?.value || "unreviewed",
      notes: notesInput?.value || "",
      checks: Object.fromEntries(checks.map((input) => [input.dataset.caseCheck, input.checked]))
    });
    const updateCaseProgress = () => {
      const completed = checks.filter((input) => input.checked).length;
      if (progressLabel) progressLabel.textContent = `${completed} / ${checks.length}`;
      if (progressBar) progressBar.style.width = `${checks.length ? completed / checks.length * 100 : 0}%`;
    };
    const updateNoteCount = () => { if (noteCount) noteCount.textContent = `${(notesInput?.value || "").length} / 1200`; };
    const saveCase = (announce = true) => {
      const serialized = JSON.stringify(getCaseState());
      try {
        sessionStorage.setItem(storageKey, serialized);
        if (saveState) saveState.textContent = "Saved in this browser tab";
        if (announce) toast("Case workspace saved for this tab session.");
      } catch (_) {
        if (saveState) saveState.textContent = "Preview mode: saved while this page stays open";
        if (announce) toast("Notes saved for this page session only.");
      }
    };
    try {
      const saved = JSON.parse(sessionStorage.getItem(storageKey) || "null");
      if (saved && saved.url === caseUrl) {
        if (notesInput) notesInput.value = String(saved.notes || "").slice(0, 1200);
        if (dispositionInput) dispositionInput.value = saved.disposition || "unreviewed";
        checks.forEach((input) => { input.checked = Boolean(saved.checks?.[input.dataset.caseCheck]); });
        if (saveState) saveState.textContent = "Restored from this browser tab";
      }
    } catch (_) { if (saveState) saveState.textContent = "Preview mode: page-only notes"; }
    updateNoteCount(); updateCaseProgress();
    notesInput?.addEventListener("input", () => {
      updateNoteCount();
      if (saveState) saveState.textContent = "Saving…";
      window.clearTimeout(saveTimer);
      saveTimer = window.setTimeout(() => saveCase(false), 350);
    });
    dispositionInput?.addEventListener("change", () => saveCase(true));
    checks.forEach((input) => input.addEventListener("change", () => { updateCaseProgress(); saveCase(false); }));
    $("#clear-case-notes")?.addEventListener("click", () => {
      if (notesInput) notesInput.value = "";
      updateNoteCount(); saveCase(true);
    });
    $("#export-case-file")?.addEventListener("click", () => {
      window.clearTimeout(saveTimer); saveCase(false);
      const payload = {
        product: "PhishGuard",
        record_type: "manual_review_notes",
        browser_session_only: true,
        url: caseUrl,
        risk_level: resultPanel?.dataset.reportLevel || "",
        heuristic_score: Number(resultPanel?.dataset.reportScore || 0),
        disposition: dispositionInput?.value || "unreviewed",
        notes: notesInput?.value || "",
        manual_checklist: getCaseState().checks,
        exported_at: new Date().toISOString(),
        notice: "These are user-entered review notes, not automated security findings. They are not stored in the PhishGuard SQLite database."
      };
      downloadBlob("phishguard-case-notes.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
      toast("Case notes exported.");
    });
    $("#copy-case-summary")?.addEventListener("click", async () => {
      const state = getCaseState();
      const completed = checks.filter((input) => input.checked).length;
      const text = [
        "PHISHGUARD — MANUAL REVIEW SUMMARY",
        `URL: ${caseUrl}`,
        `Risk level: ${resultPanel?.dataset.reportLevel || ""}`,
        `Heuristic score: ${resultPanel?.dataset.reportScore || ""}/100`,
        `Disposition: ${state.disposition}`,
        `Checklist: ${completed}/${checks.length} completed`,
        `Notes: ${state.notes || "(none)"}`,
        "Browser-tab local only; not written to SQLite."
      ].join("\n");
      const ok = await copyText(text);
      toast(ok ? "Manual review summary copied." : "Clipboard access is unavailable.");
    });
  }

  // Keyboard shortcuts: focus scanner (Ctrl/Cmd+K), submit URL (Ctrl/Cmd+Enter).
  document.addEventListener("keydown", (event) => {
    const modifier = event.ctrlKey || event.metaKey;
    if (!modifier) return;
    if (event.key.toLowerCase() === "k") {
      event.preventDefault();
      urlInput?.focus();
      $("#scanner")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    if (event.key === "Enter" && document.activeElement === urlInput && form) {
      event.preventDefault();
      if (form.reportValidity()) form.requestSubmit();
    }
  });

  // Focus the server-rendered result after a scan so keyboard users hear the outcome.
  const resultHeading = $("#results-title");
  if (resultHeading) window.requestAnimationFrame(() => resultHeading.focus({ preventScroll: true }));

  // Highlight the active navigation section as the page is scrolled.
  const navLinks = $$(".nav-link");
  const navTargets = navLinks.map((link) => $(link.getAttribute("href"))).filter(Boolean);
  if ("IntersectionObserver" in window && navTargets.length) {
    const observer = new IntersectionObserver((entries) => {
      const visible = entries.filter((entry) => entry.isIntersecting).sort((a,b) => b.intersectionRatio - a.intersectionRatio)[0];
      if (!visible) return;
      navLinks.forEach((link) => link.classList.toggle("active", link.getAttribute("href") === `#${visible.target.id}`));
    }, { rootMargin: "-18% 0px -68% 0px", threshold: [0, .15, .35] });
    navTargets.forEach((target) => observer.observe(target));
  }
})();
