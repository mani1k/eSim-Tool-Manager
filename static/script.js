/* ==========================================================================
   eSim Tool Manager — dashboard controller
   Vanilla JavaScript, no build step, no dependencies.
   Every control calls a real backend endpoint; dry-run simulation happens on
   the server and is labelled as such, never faked in the browser.
   ========================================================================== */
"use strict";

(function () {
  const STATUS_LABELS = {
    HEALTHY: "Up to date",
    NOT_INSTALLED: "Not installed",
    OPTIONAL_MISSING: "Not installed",
    UPDATE_AVAILABLE: "Update recommended",
    INCOMPATIBLE: "Incompatible",
    VERSION_UNKNOWN: "Version unknown",
    DETECTION_ERROR: "Detection error",
    INSTALLING: "Installing…",
    UPDATING: "Updating…",
    SIMULATED: "Simulation only",
    FAILED: "Failed",
    NEEDS_ELEVATION: "Needs administrator",
  };

  const STATUS_TONE = {
    HEALTHY: "is-good",
    UPDATE_AVAILABLE: "is-warn",
    INCOMPATIBLE: "is-bad",
    NOT_INSTALLED: "is-bad",
    OPTIONAL_MISSING: "is-muted",
    VERSION_UNKNOWN: "is-warn",
    DETECTION_ERROR: "is-bad",
    INSTALLING: "is-info",
    UPDATING: "is-info",
    SIMULATED: "is-warn",
    FAILED: "is-bad",
    NEEDS_ELEVATION: "is-warn",
  };

  const VERDICT_TONE = {
    healthy: "good",
    setup_needed: "warn",
    attention_required: "warn",
    critical: "bad",
  };

  const state = {
    mode: "dry_run",
    csrf: null,
    system: null,
    settings: null,
    server: null,
    tools: [],
    summary: null,
    health: null,
    activeJob: null,
    activeJobTool: null,
    logStream: null,
    jobStream: null,
    paused: false,
    seenLogIds: new Set(),
    logFilters: { level: "", tool_id: "", date: "" },
    configBackups: [],
    configBaseline: "",
    confirmResolver: null,
    consoleLines: 0,
    lastConsole: "",
  };

  const el = {};

  /* ---------------------------------------------------------------- utils */
  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function asDate(value) {
    if (!value) return null;
    const date = value instanceof Date ? value : new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  /** Full UTC timestamp used everywhere a date is shown or filtered. */
  function utcStamp(value) {
    const date = asDate(value);
    if (!date) return "—";
    const iso = date.toISOString();
    return iso.slice(0, 10) + " " + iso.slice(11, 19) + " UTC";
  }

  function utcTime(value) {
    const date = asDate(value);
    if (!date) return "--:--:--";
    return date.toISOString().slice(11, 19);
  }

  function localTime(value) {
    const date = asDate(value);
    return date ? date.toLocaleString() : "";
  }

  function localTooltip(value) {
    const local = localTime(value);
    return local ? "Local time: " + local : "";
  }

  function label(status) {
    return STATUS_LABELS[status] || String(status || "unknown").replace(/_/g, " ").toLowerCase();
  }

  function tone(status) {
    return "status-pill " + (STATUS_TONE[status] || "is-muted");
  }

  function isBusy(status) {
    return status === "INSTALLING" || status === "UPDATING";
  }

  function toast(title, message, kind) {
    const node = document.createElement("div");
    node.className = "toast" + (kind ? " is-" + kind : "");
    node.innerHTML = "<strong>" + escapeHtml(title) + "</strong>" + escapeHtml(message);
    el.toasts.appendChild(node);
    window.setTimeout(function () {
      node.remove();
    }, kind === "error" ? 8000 : 4500);
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (error) {
      ok = false;
    }
    area.remove();
    return ok;
  }

  async function api(path, options) {
    const opts = options || {};
    const method = (opts.method || "GET").toUpperCase();
    const init = { method: method, headers: { Accept: "application/json" } };
    if (method !== "GET" && state.csrf) {
      init.headers["X-CSRF-Token"] = state.csrf;
    }
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    const response = await fetch(path, init);
    let payload = null;
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }
    if (!response.ok || !payload || payload.ok !== true) {
      const info = (payload && payload.error) || {
        code: "HTTP_" + response.status,
        message: response.statusText || "Request failed",
      };
      const failure = new Error(info.message || "Request failed");
      failure.code = info.code;
      failure.details = info.details;
      failure.status = response.status;
      if (failure.code === "CSRF_TOKEN_INVALID" || failure.code === "HOST_REJECTED") {
        state.csrf = null;
        await ensureSession(true).catch(function () {});
      }
      throw failure;
    }
    return payload.data;
  }

  async function ensureSession(force) {
    if (state.csrf && !force) return state.csrf;
    const data = await api("/api/session");
    state.csrf = data.csrf_token;
    return state.csrf;
  }

  /* ---------------------------------------------------------- rendering */
  function renderSystem() {
    const system = state.system;
    if (!system) return;
    $("sys-os").textContent = system.os_name + " " + system.os_version;
    $("sys-os").title = system.kernel || "";
    $("sys-arch").textContent = system.arch + (system.is_rosetta ? " (Rosetta)" : "");
    const manager = (system.managers || []).find(function (item) {
      return item.id === system.preferred_manager;
    });
    $("sys-manager").textContent = manager
      ? manager.display_name + (manager.version ? " " + manager.version : "")
      : "no package manager";
    $("sys-manager").title = manager && manager.path ? manager.path : "No supported package manager detected";
    const server = state.server || {};
    $("footer-server").textContent = server.started_at
      ? "server pid " + server.pid + " · started " + utcStamp(server.started_at)
      : "";
    $("footer-server").title = server.started_at ? localTooltip(server.started_at) : "";
  }

  function renderMode() {
    const dry = $("mode-dry");
    const live = $("mode-live");
    dry.classList.toggle("is-active", state.mode === "dry_run");
    live.classList.toggle("is-active", state.mode === "live");
    dry.setAttribute("aria-pressed", String(state.mode === "dry_run"));
    live.setAttribute("aria-pressed", String(state.mode === "live"));
    $("console-mode").textContent =
      state.mode === "dry_run"
        ? "dry-run · simulated steps only · times UTC"
        : "live · executed after confirmation · times UTC";
    $("live-banner").hidden = state.mode !== "live";
  }

  function renderKpis() {
    const summary = state.summary || {};
    $("kpi-total").textContent = summary.total !== undefined ? summary.total : "—";
    $("kpi-healthy").textContent = summary.healthy !== undefined ? summary.healthy : "—";
    $("kpi-missing").textContent = summary.missing !== undefined ? summary.missing : "—";
    const attention =
      (summary.update_available || 0) +
      (summary.incompatible || 0) +
      (summary.unknown || 0) +
      (summary.errors || 0);
    const attentionNode = $("kpi-outdated");
    attentionNode.textContent = summary.total !== undefined ? attention : "—";
    attentionNode.classList.toggle("is-zero", attention === 0);

    const health = state.health;
    const score = health && typeof health.score === "number" ? health.score : null;
    const verdict = health ? health.verdict : null;
    $("kpi-health").textContent = score === null ? "—" : score;
    // Counts live in one place only (the Health doctor panel), so this hint
    // carries the verdict without repeating the same numbers.
    $("kpi-health-hint").textContent = health ? health.verdict_label : "doctor score / 100";
    const card = $("kpi-health-card");
    card.className = "kpi kpi-score";
    if (verdict === "healthy") card.classList.add("kpi-good");
    else if (verdict === "critical") card.classList.add("kpi-bad");
    else if (verdict) card.classList.add("kpi-warn");

    const pill = $("health-score");
    pill.textContent = score === null ? "—" : score + "/100";
    pill.classList.toggle("good", score !== null && score >= 80);
    pill.classList.toggle("warn", score !== null && score >= 50 && score < 80);
    pill.classList.toggle("bad", score !== null && score < 50);
    $("btn-health").textContent = "Run";
  }

  function renderVerdict() {
    const health = state.health;
    const pill = $("health-verdict");
    if (!health) {
      pill.textContent = "—";
      pill.className = "verdict-pill";
      $("health-verdict-reason").textContent = "Run the doctor for an overall verdict.";
      return;
    }
    pill.textContent = health.verdict_label;
    pill.className = "verdict-pill " + (VERDICT_TONE[health.verdict] || "");
    // One concise counts line; the qualitative reason is only used when there
    // are no counts to show, so the panel never repeats the same figure.
    const parts = [];
    if (health.missing_required) {
      parts.push(
        health.missing_required +
          " required " +
          (health.missing_required === 1 ? "dependency" : "dependencies") +
          " missing"
      );
    }
    if (health.missing_optional) {
      parts.push(
        health.missing_optional +
          " optional " +
          (health.missing_optional === 1 ? "dependency" : "dependencies") +
          " missing"
      );
    }
    $("health-verdict-reason").textContent = parts.length
      ? parts.join(" · ")
      : health.verdict_reason;
    $("score-summary").textContent = "Score breakdown · " + health.score + "/100";
  }

  function fact(name, value, extra) {
    return (
      '<div class="fact"><span class="fact-label">' + escapeHtml(name) + "</span>" +
      '<span class="fact-value' + (extra ? " " + extra : "") + '" title="' + escapeHtml(value) + '">' +
      escapeHtml(value) + "</span></div>"
    );
  }

  function actionsFor(tool, manualOnly) {
    const status = tool.display_status || tool.status;
    if (isBusy(status)) return "";
    const buttons = [];
    if (status === "NOT_INSTALLED" || status === "OPTIONAL_MISSING") {
      if (!manualOnly) buttons.push(["install", "Install"]);
      buttons.push(["check", "Check"]);
    } else if (status === "UPDATE_AVAILABLE" || status === "INCOMPATIBLE") {
      buttons.push(["update", "Update"]);
      buttons.push(["check", "Check"]);
    } else {
      buttons.push(["check", "Check"]);
    }
    buttons.push(["diagnose", "Diagnose"]);
    return buttons
      .map(function (entry) {
        // Install/Update are primary for required tools. Optional tools keep the
        // same actions but visually secondary, so an optional gap never competes
        // with a required dependency gap.
        const primary =
          (entry[0] === "install" || entry[0] === "update") && tool.required !== false;
        return (
          '<button type="button" class="' +
          (primary ? "primary-btn" : "ghost-btn") +
          ' btn-sm" data-action="' +
          entry[0] + '">' + escapeHtml(entry[1]) + "</button>"
        );
      })
      .join("");
  }

  function managerLabel(managerId) {
    if (!managerId) return "no supported package manager";
    const system = state.system || {};
    const manager = (system.managers || []).find(function (item) {
      return item.id === managerId;
    });
    return manager ? manager.display_name : managerId;
  }

  function renderTools() {
    const grid = $("tool-grid");
    if (!state.tools.length) {
      grid.innerHTML = '<p class="empty">No tools configured. Add entries in the configuration panel.</p>';
      return;
    }
    grid.innerHTML = state.tools
      .map(function (tool) {
        const status = tool.display_status || tool.status;
        const busy = isBusy(status) || tool.tool_id === state.activeJobTool;
        const missing = status === "NOT_INSTALLED" || status === "OPTIONAL_MISSING";
        const manualOnly = missing && tool.package_available === false;
        const operation = tool.last_operation;
        const opLine = operation
          ? '<p class="tool-last-op"><span class="op-label">Last operation:</span> ' +
            escapeHtml(operation.label) +
            '<br><span class="op-label">Execution mode:</span> ' +
            (operation.mode === "dry_run" ? "Dry-run (simulated)" : "Live") +
            ' · <span class="mono">' + escapeHtml(operation.job_id) + "</span> · " +
            '<span class="mono" title="' + escapeHtml(localTooltip(operation.ended_at)) + '">' +
            escapeHtml(utcStamp(operation.ended_at)) + "</span></p>"
          : "";
        const manualLine = manualOnly
          ? '<p class="tool-manual">Manual installation required — no ' +
            escapeHtml(tool.manager || "supported") +
            " package is configured for this tool on this platform. Install it from upstream and re-scan.</p>"
          : "";
        const advisory = tool.advisory
          ? '<p class="tool-advisory">' + escapeHtml(tool.advisory) + "</p>"
          : "";
        const details = [
          ["Executable", tool.path || "not found"],
          ["Resolved", tool.real_path || "—"],
          ["Package manager", tool.manager || "—"],
          [
            "Package availability",
            tool.package_available === false
              ? "no package published for " + managerLabel(tool.manager) + " on this platform"
              : "available via " + managerLabel(tool.manager),
          ],
          ["Version probe", (tool.probe_command || []).join(" ") || "not run"],
          ["Version policy", tool.policy === "minimum" ? "minimum (recommended is advisory)" : "recommended"],
          [
            "Last checked",
            tool.checked_at
              ? utcStamp(tool.checked_at) + " (" + localTime(tool.checked_at) + " local)"
              : "—",
          ],
                  ];
        if (tool.notes && tool.notes !== tool.reason) details.push(["Note", tool.notes]);
        const detailsHtml = details
          .map(function (pair) {
            return "<span><b>" + escapeHtml(pair[0]) + ":</b> " + escapeHtml(pair[1]) + "</span>";
          })
          .join("");
        return (
          '<article class="tool-card' + (busy ? " is-busy" : "") + '" data-tool="' + escapeHtml(tool.tool_id) + '">' +
          '<div class="tool-top"><div>' +
          '<div class="tool-name">' + escapeHtml(tool.name) +
          (tool.required ? "" : ' <span class="badge-optional">Optional</span>') + "</div>" +
          '<div class="tool-meta">' + escapeHtml(tool.category || "tool") + "</div>" +
          "</div>" +
          '<span class="' + tone(status) + '">' + escapeHtml(label(status)) + "</span>" +
          "</div>" +
          '<div class="tool-facts">' +
          fact("Installed", tool.detected_version || "—") +
          fact("Minimum", tool.min_version || "—") +
          fact("Recommended", tool.recommended_version || "—") +
          "</div>" +
          '<p class="tool-reason">' + escapeHtml(tool.reason || "") + "</p>" +
          manualLine +
          advisory +
          opLine +
          '<details class="tool-details"><summary>Technical details</summary>' +
          '<div class="details-body">' + detailsHtml + "</div></details>" +
          '<div class="tool-actions">' + actionsFor(tool, manualOnly) + "</div>" +
          "</article>"
        );
      })
      .join("");
    $("last-scan").textContent = state.lastScan ? "last scan " + utcStamp(state.lastScan) : "";
    $("last-scan").title = state.lastScan ? localTooltip(state.lastScan) : "";
    const summary = state.summary || {};
    // Same numbers the KPI cards use, generated from the one scan payload.
    const bits = [];
    if (summary.missing) bits.push(summary.missing + " required missing");
    if (summary.update_available) {
      bits.push(summary.update_available + " update recommended");
    }
    if (!bits.length) {
      bits.push((summary.total || state.tools.length) + " tools checked · all within policy");
    }
    $("tools-sub").textContent = bits.join(" · ");
  }

  function renderFactors() {
    const holder = $("health-factors");
    const health = state.health;
    if (!health || !health.components || !health.components.length) {
      holder.innerHTML = "";
      return;
    }
    holder.innerHTML = health.components
      .map(function (component) {
        const percent = Math.max(0, Math.min(100, Math.round(component.ratio * 100)));
        return (
          '<div class="factor" title="' + escapeHtml(component.detail || "") + '">' +
          '<span class="factor-label">' + escapeHtml(component.label) + " · " + component.weight + "%</span>" +
          '<span class="factor-points">' + component.points.toFixed(1) + "/" + component.weight + "</span>" +
          '<progress class="factor-bar" max="100" value="' + percent + '" aria-label="' +
          escapeHtml(component.label) + '"></progress>' +
          '<span class="factor-detail">' + escapeHtml(component.detail || "") + "</span>" +
          "</div>"
        );
      })
      .join("");
  }

  function findingTools(finding) {
    const ids = (finding.tool_ids || []).filter(Boolean);
    if (!ids.length && finding.tool_id) ids.push(finding.tool_id);
    return ids;
  }

  function toolName(toolId) {
    const tool = state.tools.find(function (item) {
      return item.tool_id === toolId;
    });
    return tool ? tool.name : toolId;
  }

  function fixButtons(finding) {
    if (finding.id !== "H1" && finding.id !== "H10") return "";
    if (String(finding.severity || "").toUpperCase() === "INFO") return "";
    const ids = findingTools(finding).slice(0, 4);
    if (!ids.length) return "";
    const buttons = ids
      .map(function (toolId) {
        const name = escapeHtml(toolName(toolId));
        return (
          '<button type="button" class="ghost-btn btn-sm" data-fix="preview" data-tool="' +
          escapeHtml(toolId) + '" title="Show the dry-run command for ' + name + '">Preview fix · ' +
          name + "</button>" +
          '<button type="button" class="ghost-btn btn-sm" data-fix="copy" data-tool="' +
          escapeHtml(toolId) + '" title="Copy the dry-run command for ' + name + '">Copy</button>'
        );
      })
      .join("");
    return '<div class="finding-actions">' + buttons + "</div>";
  }

  function renderFindings() {
    const list = $("health-list");
    const health = state.health;
    if (!health) {
      list.innerHTML =
        '<p class="empty">Run the doctor to inspect PATH, permissions, architecture and package managers.</p>';
      return;
    }
    if (!health.findings.length) {
      list.innerHTML = '<p class="empty">No problems detected across ' + health.checks_run + " checks.</p>";
      return;
    }
    list.innerHTML = health.findings
      .map(function (finding) {
        const severity = String(finding.severity || "INFO").toLowerCase();
        const severityLabel = { critical: "Critical", error: "Error", warning: "Warning", info: "Info" }[severity] || "Info";
        const evidence = (finding.evidence || [])
          .filter(Boolean)
          .slice(0, 5)
          .map(function (item) {
            return "<li>" + escapeHtml(item) + "</li>";
          })
          .join("");
        const actions = fixButtons(finding);
        return (
          '<article class="finding sev-' + severity + '" data-check="' + escapeHtml(finding.id || "") + '">' +
          '<div class="finding-head"><span class="finding-sev">' + escapeHtml(severityLabel) + "</span>" +
          '<span class="finding-title">' + escapeHtml(finding.title) + "</span></div>" +
          (finding.description
            ? '<p class="finding-body">' + escapeHtml(finding.description) + "</p>"
            : "") +
          (finding.likely_cause
            ? '<p class="finding-why"><span class="why-label">Cause</span>' +
              escapeHtml(finding.likely_cause) + "</p>"
            : "") +
          (finding.remediation
            ? '<p class="finding-why is-fix"><span class="why-label">Fix</span>' +
              escapeHtml(finding.remediation) + "</p>"
            : "") +
          (evidence ? '<ul class="finding-evidence">' + evidence + "</ul>" : "") +
          actions +
          "</article>"
        );
      })
      .join("");
  }

  function renderBackups() {
    const list = $("config-backups");
    if (!state.configBackups.length) {
      list.innerHTML = '<li class="muted">none yet</li>';
      return;
    }
    list.innerHTML = state.configBackups
      .slice(0, 6)
      .map(function (backup) {
        return (
          "<li><span class=\"mono\">" +
          escapeHtml(backup.name) +
          "</span> <span class=\"muted\">· " +
          Math.max(1, Math.round((backup.bytes || 0) / 102.4) / 10) +
          " kB</span></li>"
        );
      })
      .join("");
  }

  function renderConfigErrors(errors) {
    const list = $("config-errors");
    if (!errors || !errors.length) {
      list.innerHTML = "";
      return;
    }
    list.innerHTML = errors
      .map(function (item) {
        return "<li>" + escapeHtml(item.path) + ": " + escapeHtml(item.message) + "</li>";
      })
      .join("");
  }

  /* ------------------------------------------------------------ console */
  function appendConsole(level, message, timestamp) {
    const normalised = String(level || "INFO").toUpperCase().replace("MUTED", "SYSTEM");
    const key = normalised + "|" + message;
    if (key === state.lastConsole) return;
    state.lastConsole = key;

    const cssLevel = /^SYSTEM/.test(normalised)
      ? "level-system"
      : /SIMULATED/.test(normalised)
      ? "level-simulated"
      : /^ERROR|^CRITICAL/.test(normalised)
      ? "level-error"
      : /^WARN/.test(normalised)
      ? "level-warning"
      : /^RECOMMEND/.test(normalised)
      ? "level-recommendation"
      : /^SUCCESS|^OK/.test(normalised)
      ? "level-success"
      : "level-info";
    const node = document.createElement("div");
    node.className =
      "console-line " + cssLevel + (normalised === "SYSTEM" ? " is-system" : "");
    const when = timestamp || new Date();
    node.innerHTML =
      '<span class="ts" title="' + escapeHtml(utcStamp(when)) + '">' + escapeHtml(utcTime(when)) + "</span>" +
      '<span class="lv">' + escapeHtml(normalised) + "</span>" +
      '<span class="msg">' + escapeHtml(message) + "</span>";
    el.console.appendChild(node);
    state.consoleLines += 1;
    if (state.consoleLines > 900) {
      el.console.removeChild(el.console.firstElementChild);
      state.consoleLines -= 1;
    }
    el.console.scrollTop = el.console.scrollHeight;
  }

  function handleJobEvent(record) {
    if (!record || !record.message) return;
    appendConsole(record.level || "INFO", record.message, record.ts);
    if (record.diagnosis && record.diagnosis.suggested_resolution) {
      record.diagnosis.suggested_resolution.forEach(function (step, index) {
        appendConsole("RECOMMENDATION", index + 1 + ". " + step, record.ts);
      });
    }
  }

  /* -------------------------------------------------------------- logging */
  function matchesFilters(record) {
    const filters = state.logFilters;
    if (filters.level && String(record.level || "").toUpperCase() !== filters.level) return false;
    if (filters.tool_id && record.tool_id !== filters.tool_id) return false;
    if (filters.date && String(record.ts || "").slice(0, 10) !== filters.date) return false;
    return true;
  }

  function logRow(record) {
    const level = String(record.level || "INFO").toLowerCase();
    const row = document.createElement("tr");
    row.innerHTML =
      '<td class="mono" title="' + escapeHtml(localTooltip(record.ts)) + '">' +
      escapeHtml(utcStamp(record.ts)) + "</td>" +
      '<td><span class="log-level ' + escapeHtml(level) + '">' + escapeHtml(record.level) + "</span></td>" +
      '<td class="mono">' + escapeHtml(record.operation || record.event || "") + "</td>" +
      '<td class="mono">' + escapeHtml(record.tool_id || "—") + "</td>" +
      '<td class="mono">' + escapeHtml(record.mode || "—") + "</td>" +
      '<td class="msg">' + escapeHtml(record.message || "") + "</td>" +
      '<td class="mono">' +
      escapeHtml(record.exit_code === null || record.exit_code === undefined ? "—" : record.exit_code) +
      "</td>";
    return row;
  }

  function addLogRecord(record) {
    if (!record || state.seenLogIds.has(record.id)) return;
    state.seenLogIds.add(record.id);
    if (!matchesFilters(record)) return;
    const body = $("log-body");
    const placeholder = body.querySelector(".empty");
    if (placeholder) placeholder.parentElement.remove();
    body.insertBefore(logRow(record), body.firstChild);
    while (body.children.length > 300) {
      body.removeChild(body.lastChild);
    }
  }

  function startLogStream() {
    if (state.logStream) state.logStream.close();
    const stream = new EventSource("/api/logs/stream");
    state.logStream = stream;
    stream.addEventListener("log", function (event) {
      if (state.paused) return;
      try {
        addLogRecord(JSON.parse(event.data));
      } catch (error) {
        /* ignore malformed frame */
      }
    });
  }

  /* ---------------------------------------------------------------- loads */
  async function loadSystem() {
    const data = await api("/api/system");
    state.system = data.system;
    state.settings = data.settings;
    state.server = data.server;
    const liveDisabled = data.settings && data.settings.allow_live_execution === false;
    const liveNote =
      "Live execution is disabled in configuration. Enable allow_live_execution explicitly to use live operations.";
    $("mode-live").disabled = Boolean(liveDisabled);
    $("mode-live").title = liveDisabled ? liveNote : "";
    $("mode-note").hidden = !liveDisabled;
    $("mode-note").textContent = liveDisabled ? "Live disabled" : "";
    $("mode-note").title = liveDisabled ? liveNote : "";
    if (liveDisabled && state.mode === "live") state.mode = "dry_run";
    if (data.config_error) toast("Configuration", data.config_error.message, "error");
    renderSystem();
    renderMode();
  }

  async function scanTools(quiet) {
    const data = await api("/api/tools?trigger=auto");
    state.tools = data.tools || [];
    state.summary = data.summary;
    state.lastScan = data.last_scan;
    if (data.system) {
      state.system = data.system;
      renderSystem();
    }
    renderTools();
    renderKpis();
    renderToolFilter();
    if (!quiet) toast("Scan complete", (state.summary.total || 0) + " tools inspected.");
    return data;
  }

  async function loadHealth(quiet) {
    const data = await api("/api/health?trigger=" + (quiet ? "auto" : "manual"));
    state.health = data.health;
    renderVerdict();
    renderFactors();
    renderFindings();
    renderKpis();
    if (!quiet && data.health) {
      toast(
        "Health doctor",
        data.health.verdict_label + " · " + data.health.score + "/100 · " + data.health.findings.length + " finding(s)."
      );
    }
  }

  async function loadConfig() {
    const data = await api("/api/config");
    state.configBackups = data.backups || [];
    state.configBaseline = data.raw;
    const editor = $("config-editor");
    editor.value = data.raw;
    $("config-path").textContent = data.relative_path || data.path;
    $("config-path").title = data.path;
    renderBackups();
    syncDirty();
    const status = $("config-status");
    if (data.valid) {
      status.textContent = "Configuration is valid and loaded.";
      status.className = "config-status is-ok";
      renderConfigErrors([]);
    } else {
      status.textContent = "Configuration has " + data.errors.length + " validation problem(s).";
      status.className = "config-status is-error";
      renderConfigErrors(data.errors);
    }
  }

  function syncDirty() {
    const dirty = $("config-editor").value !== state.configBaseline;
    $("config-dirty").hidden = !dirty;
    $("btn-config-save").disabled = !dirty;
    $("btn-config-save").classList.toggle("is-armed", dirty);
    return dirty;
  }

  function renderToolFilter() {
    const select = $("filter-tool");
    const current = state.logFilters.tool_id;
    const options = ['<option value="">All</option>'].concat(
      state.tools.map(function (tool) {
        return '<option value="' + escapeHtml(tool.tool_id) + '">' + escapeHtml(tool.name) + "</option>";
      })
    );
    select.innerHTML = options.join("");
    select.value = current;
  }

  async function loadLogs() {
    const params = new URLSearchParams({ limit: "120" });
    if (state.logFilters.level) params.set("level", state.logFilters.level);
    if (state.logFilters.tool_id) params.set("tool_id", state.logFilters.tool_id);
    if (state.logFilters.date) params.set("date", state.logFilters.date);
    const data = await api("/api/logs?" + params.toString());
    state.seenLogIds = new Set();
    $("log-body").innerHTML = "";
    const events = (data.events || []).slice().reverse();
    if (!events.length) {
      $("log-body").innerHTML = '<tr><td colspan="7" class="empty">No records match these filters.</td></tr>';
      return;
    }
    events.forEach(addLogRecord);
  }

  /* ------------------------------------------------------------ operations */
  async function followJob(jobId) {
    if (state.jobStream) state.jobStream.close();
    state.activeJob = jobId;
    $("console-job").textContent = jobId;
    $("console-status").textContent = "running";
    $("btn-cancel-job").disabled = false;

    const stream = new EventSource("/api/jobs/" + encodeURIComponent(jobId) + "/stream");
    state.jobStream = stream;

    stream.addEventListener("log", function (event) {
      try {
        handleJobEvent(JSON.parse(event.data));
      } catch (error) {
        /* ignore */
      }
    });

    stream.addEventListener("end", function (event) {
      let payload = {};
      try {
        payload = JSON.parse(event.data);
      } catch (error) {
        payload = {};
      }
      stream.close();
      const finishedState = payload.state || "done";
      state.activeJob = null;
      state.activeJobTool = null;
      $("console-status").textContent = "finished · " + finishedState.replace(/_/g, " ");
      $("btn-cancel-job").disabled = true;
      appendConsole(
        finishedState === "succeeded" ? "SUCCESS" : finishedState === "simulated" ? "SIMULATED" : "WARNING",
        "Job " + jobId + " finished: " + finishedState.replace(/_/g, " ") + "."
      );
      refreshAfterOperation();
    });

    stream.onerror = function () {
      stream.close();
      if (state.activeJob === jobId) {
        state.activeJob = null;
        state.activeJobTool = null;
        $("console-status").textContent = "stream closed";
        $("btn-cancel-job").disabled = true;
      }
    };
  }

  async function refreshAfterOperation() {
    try {
      await scanTools(true);
      await loadHealth(true);
      await loadLogs();
    } catch (error) {
      toast("Refresh failed", error.message, "error");
    }
  }

  function confirmLive(plan, action, toolName) {
    return new Promise(function (resolve) {
      const commands = (plan.elevation_commands && plan.elevation_commands.length
        ? plan.elevation_commands
        : plan.display_commands || []
      ).join("\n");
      $("confirm-lead").textContent =
        action.toUpperCase() + " " + toolName + " with " +
        (plan.manager_display || plan.manager || "the package manager") +
        ". These exact commands would run on this computer:";
      $("confirm-commands").textContent = commands || "(no commands planned)";
      const warnings = (plan.warnings || []).slice();
      if (plan.needs_elevation) {
        warnings.push(
          "This manager needs administrator privileges, so nothing is executed. The command is shown for you to run and approve yourself."
        );
      }
      $("confirm-warn").textContent = warnings.join(" ");
      $("confirm-ok").textContent = plan.needs_elevation ? "Show command" : "Execute now";
      $("confirm-modal").hidden = false;
      state.confirmResolver = resolve;
    });
  }

  function closeConfirm(result) {
    $("confirm-modal").hidden = true;
    const resolver = state.confirmResolver;
    state.confirmResolver = null;
    if (resolver) resolver(result);
  }

  async function startOperation(toolId, action) {
    const tool = state.tools.find(function (item) {
      return item.tool_id === toolId;
    });
    const toolName = tool ? tool.name : toolId;

    try {
      if (state.mode === "live") {
        const preview = await api("/api/tools/plan/" + encodeURIComponent(toolId), {
          method: "POST",
          body: { action: action },
        });
        if (preview.plan.blocked) {
          appendConsole("ERROR", preview.plan.block_reason);
          toast("Cannot plan " + action, preview.plan.block_reason, "error");
          return;
        }
        const approved = await confirmLive(preview.plan, action, toolName);
        if (!approved) {
          appendConsole("WARNING", "Live " + action + " cancelled before execution.");
          return;
        }
      }

      appendConsole(
        "INFO",
        (state.mode === "dry_run" ? "Simulating " : "Starting ") + action + " for " + toolName + "…"
      );
      const data = await api("/api/tools/" + action + "/" + encodeURIComponent(toolId), {
        method: "POST",
        body: { mode: state.mode, confirm: state.mode === "live" },
      });
      state.activeJobTool = toolId;
      renderTools();
      $("console-status").textContent = "queued";
      followJob(data.job_id);
    } catch (error) {
      const details = error.details && error.details.errors ? error.details.errors : null;
      let message = error.message;
      if (details && details.length) {
        message += " (" + details.map(function (item) { return item.path; }).join(", ") + ")";
      }
      appendConsole("ERROR", message);
      toast(action + " failed", message, "error");
    }
  }

  async function checkTool(toolId) {
    try {
      const data = await api("/api/tools/scan", { method: "POST", body: { tool_id: toolId, trigger: "manual" } });
      const report = data.tools[0];
      state.tools = state.tools.map(function (item) {
        return item.tool_id === toolId ? report : item;
      });
      state.summary = data.summary;
      state.lastScan = data.last_scan;
      renderTools();
      renderKpis();
      appendConsole(
        report.status === "HEALTHY" ? "INFO" : "WARNING",
        report.name + ": " + label(report.display_status || report.status) + " · " +
          (report.detected_version || "version unknown")
      );
    } catch (error) {
      toast("Check failed", error.message, "error");
    }
  }

  async function diagnoseTool(toolId) {
    try {
      appendConsole("INFO", "Diagnosing " + toolId + "…");
      const data = await api("/api/tools/diagnose/" + encodeURIComponent(toolId), { method: "POST", body: {} });
      const report = data.report;
      appendConsole("INFO", report.name + " — " + label(report.status) + " · " + (report.reason || ""));
      if (report.probe_command) appendConsole("INFO", "Probe: " + report.probe_command.join(" "));
      (data.findings || []).forEach(function (finding) {
        appendConsole(finding.severity === "INFO" ? "INFO" : "WARNING", finding.title + " — " + (finding.remediation || ""));
      });
      if (data.install_plan && data.install_plan.display_commands.length) {
        appendConsole("RECOMMENDATION", "Suggested command: " + data.install_plan.display_commands.join(" && "));
      } else if (data.install_plan && data.install_plan.block_reason) {
        appendConsole("WARNING", data.install_plan.block_reason);
      }
      toast("Diagnosis ready", report.name + ": " + label(report.status));
    } catch (error) {
      toast("Diagnose failed", error.message, "error");
    }
  }

  async function previewFix(toolId, alsoCopy) {
    try {
      const data = await api("/api/tools/plan/" + encodeURIComponent(toolId), {
        method: "POST",
        body: { action: "install" },
      });
      const plan = data.plan;
      if (plan.blocked) {
        appendConsole("WARNING", "Fix preview blocked for " + toolId + ": " + plan.block_reason);
        toast("No automatic fix", plan.block_reason, "error");
        return;
      }
      const primary = (plan.display_commands || []).join(" && ");
      appendConsole("RECOMMENDATION", "Fix preview for " + toolId + " (dry-run only, nothing executed): " + primary);
      if (plan.needs_elevation && plan.elevation_commands && plan.elevation_commands.length) {
        appendConsole(
          "RECOMMENDATION",
          "Administrator approval required — run this yourself: " + plan.elevation_commands[0]
        );
      }
      if (alsoCopy) {
        const text = plan.needs_elevation && plan.elevation_commands.length
          ? plan.elevation_commands.join("\n")
          : primary;
        const copied = await copyText(text);
        toast(copied ? "Command copied" : "Copy failed", text.split("\n")[0], copied ? "success" : "error");
      } else {
        toast("Fix preview ready", "The command is in the console. Nothing was executed.");
      }
    } catch (error) {
      toast("Preview failed", error.message, "error");
    }
  }

  async function cancelJob() {
    if (!state.activeJob) return;
    try {
      await api("/api/jobs/" + encodeURIComponent(state.activeJob) + "/cancel", { method: "POST" });
      appendConsole("WARNING", "Cancellation requested.");
    } catch (error) {
      toast("Cancel failed", error.message, "error");
    }
  }

  /* --------------------------------------------------------------- config */
  function parseEditor() {
    try {
      return { doc: JSON.parse($("config-editor").value), error: null };
    } catch (error) {
      return { doc: null, error: error };
    }
  }

  async function validateConfig() {
    const parsed = parseEditor();
    const status = $("config-status");
    if (parsed.error) {
      status.textContent = "Invalid JSON: " + parsed.error.message;
      status.className = "config-status is-error";
      renderConfigErrors([{ path: "$", message: parsed.error.message }]);
      return false;
    }
    const data = await api("/api/config/validate", { method: "POST", body: parsed.doc });
    if (data.valid) {
      status.textContent = "Schema validation passed.";
      status.className = "config-status is-ok";
      renderConfigErrors([]);
      return true;
    }
    status.textContent = data.errors.length + " validation problem(s) found.";
    status.className = "config-status is-error";
    renderConfigErrors(data.errors);
    return false;
  }

  async function saveConfig() {
    const parsed = parseEditor();
    const status = $("config-status");
    if (parsed.error) {
      status.textContent = "Invalid JSON: " + parsed.error.message;
      status.className = "config-status is-error";
      renderConfigErrors([{ path: "$", message: parsed.error.message }]);
      return;
    }
    try {
      const data = await api("/api/config", { method: "PUT", body: parsed.doc });
      if (data.changed === false) {
        status.textContent = "No changes — the file on disk is already identical.";
        toast("Configuration unchanged", "Nothing was written, so no backup was created.", "info");
      } else {
        const backupName = data.backup ? data.backup.split("/").pop() : null;
        const changes = (data.summary || []).join("; ");
        status.textContent =
          "Saved. Backup: " +
          (backupName || "none (new file)") +
          (changes ? " · " + changes : "");
        toast(
          "Configuration saved",
          backupName
            ? "Previous file kept as " + backupName + "."
            : "Written as a new file; there was no previous configuration to back up.",
          "success"
        );
      }
      status.className = "config-status is-ok";
      renderConfigErrors([]);
      await loadConfig();
      await loadSystem();
      await scanTools(true);
    } catch (error) {
      const errors = (error.details && error.details.errors) || [{ path: "$", message: error.message }];
      status.textContent = "Save rejected: " + error.message;
      status.className = "config-status is-error";
      renderConfigErrors(errors);
      toast("Save rejected", error.message, "error");
    }
  }

  /* ----------------------------------------------------------- bootstrap */
  function bind() {
    el.console = $("console");
    el.toasts = $("toasts");

    $("mode-dry").addEventListener("click", function () {
      state.mode = "dry_run";
      renderMode();
      appendConsole("INFO", "Execution mode set to DRY-RUN: no command will be executed.");
    });
    $("mode-live").addEventListener("click", function () {
      if ($("mode-live").disabled) {
        toast(
          "Live mode is opt-in",
          "Set settings.allow_live_execution to true in the configuration editor, then reload. Nothing can execute until then.",
          "error"
        );
        return;
      }
      state.mode = "live";
      renderMode();
      appendConsole("WARNING", "LIVE mode selected: operations ask for confirmation and then change this system.");
    });

    $("btn-refresh").addEventListener("click", async function () {
      try {
        await loadSystem();
        await scanTools(true);
        await loadHealth(true);
        await loadLogs();
      } catch (error) {
        toast("Refresh failed", error.message, "error");
      }
    });

    $("tool-grid").addEventListener("click", function (event) {
      const button = event.target.closest("button[data-action]");
      if (!button) return;
      const card = button.closest("[data-tool]");
      if (!card) return;
      const toolId = card.getAttribute("data-tool");
      const action = button.getAttribute("data-action");
      if (action === "check") checkTool(toolId);
      else if (action === "diagnose") diagnoseTool(toolId);
      else startOperation(toolId, action);
    });

    $("health-list").addEventListener("click", function (event) {
      const button = event.target.closest("button[data-fix]");
      if (!button) return;
      const toolId = button.getAttribute("data-tool");
      previewFix(toolId, button.getAttribute("data-fix") === "copy");
    });

    $("btn-cancel-job").addEventListener("click", cancelJob);
    $("btn-clear-console").addEventListener("click", function () {
      el.console.innerHTML = "";
      state.consoleLines = 0;
      state.lastConsole = "";
      appendConsole("SYSTEM", "Console cleared.");
    });

    $("btn-health").addEventListener("click", async function () {
      try {
        await loadHealth();
      } catch (error) {
        toast("Health check failed", error.message, "error");
      }
    });

    $("btn-config-reload").addEventListener("click", async function () {
      try {
        await loadConfig();
        toast("Configuration reloaded", "Editor refreshed from disk.");
      } catch (error) {
        toast("Reload failed", error.message, "error");
      }
    });

    $("btn-config-format").addEventListener("click", function () {
      const parsed = parseEditor();
      if (parsed.error) {
        toast("Cannot format", parsed.error.message, "error");
        return;
      }
      $("config-editor").value = JSON.stringify(parsed.doc, null, 2);
      syncDirty();
      toast("Formatted", "JSON re-indented.");
    });

    $("btn-config-validate").addEventListener("click", async function () {
      try {
        await validateConfig();
      } catch (error) {
        toast("Validate failed", error.message, "error");
      }
    });

    $("config-editor").addEventListener("input", syncDirty);
    $("btn-config-save").addEventListener("click", saveConfig);

    $("btn-log-pause").addEventListener("click", function () {
      state.paused = !state.paused;
      $("btn-log-pause").textContent = state.paused ? "Resume" : "Pause";
      appendConsole("INFO", state.paused ? "Audit log streaming paused." : "Audit log streaming resumed.");
    });

    $("btn-filter-apply").addEventListener("click", async function () {
      state.logFilters = {
        level: $("filter-level").value,
        tool_id: $("filter-tool").value,
        date: $("filter-date").value,
      };
      try {
        await loadLogs();
      } catch (error) {
        toast("Filter failed", error.message, "error");
      }
    });

    $("btn-filter-clear").addEventListener("click", async function () {
      $("filter-level").value = "";
      $("filter-tool").value = "";
      $("filter-date").value = "";
      state.logFilters = { level: "", tool_id: "", date: "" };
      try {
        await loadLogs();
      } catch (error) {
        toast("Filter failed", error.message, "error");
      }
    });

    $("confirm-cancel").addEventListener("click", function () {
      closeConfirm(false);
    });
    $("confirm-ok").addEventListener("click", function () {
      closeConfirm(true);
    });
    $("confirm-modal").addEventListener("click", function (event) {
      if (event.target === $("confirm-modal")) closeConfirm(false);
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !$("confirm-modal").hidden) closeConfirm(false);
    });
  }

  async function boot() {
    bind();
    el.console.innerHTML = "";
    state.consoleLines = 0;
    try {
      await ensureSession();
      await loadSystem();
      await loadConfig();
      await scanTools(true);
      await loadHealth(true);
      await loadLogs();
      startLogStream();
      appendConsole(
        "SYSTEM",
        "Dashboard ready · " +
          (state.system ? state.system.os_name + " " + state.system.arch : "this host") +
          " · dry-run · timestamps UTC"
      );
      if (state.settings && state.settings.allow_live_execution === false) {
        appendConsole(
          "SYSTEM",
          "Live execution is disabled in configuration. Enable allow_live_execution explicitly to use live operations."
        );
      }
    } catch (error) {
      toast("Startup problem", error.message, "error");
      appendConsole("ERROR", "Startup failed: " + error.message);
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
