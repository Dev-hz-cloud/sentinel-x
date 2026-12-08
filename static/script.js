(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const tabs = $$(".tab");
  const views = $$(".view");
  const messageForm = $("#message-form");
  const messageInput = $("#message-input");
  const messageCount = $("#message-count");
  const messageSubmit = $("#message-submit");
  const messageResult = $("#message-result");
  const urlForm = $("#url-form");
  const urlInput = $("#url-input");
  const urlSubmit = $("#url-submit");
  const urlResult = $("#url-result");
  const networkForm = $("#network-form");
  const networkFile = $("#network-file");
  const networkSubmit = $("#network-submit");
  const networkResult = $("#network-result");
  const sampleNetworkBtn = $("#sample-network-btn");
  const dropzone = $("#dropzone");
  const dropTitle = $("#drop-title");
  const dropHint = $("#drop-hint");

  const MAX_CSV_BYTES = 2 * 1024 * 1024;

  const SAMPLES = {
    message:
      "URGENT: Your PayPal account has been limited due to unusual activity. " +
      "Verify your password within 24 hours at " +
      "http://192.168.44.7:8080/paypal/secure-login/verify-account?redirect=http://bit.ly/x " +
      "or your account will be permanently suspended. Click here to confirm your identity. " +
      "Dear customer, this is your final notice. — PayPal Security Team",
    url:
      "http://192.168.44.7:8080/paypal/secure-login/verify-account?redirect=http://bit.ly/x",
  };

  const MODULE_LABELS = {
    message: "Message",
    url: "URL",
    network: "Network",
  };

  const MODULE_CODES = {
    message: "MSG",
    url: "URL",
    network: "NET",
  };

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => {
      const map = {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      };
      return map[character];
    });
  }

  function clampScore(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return 0;
    return Math.max(0, Math.min(100, Math.round(number)));
  }

  function toneFor(classification) {
    if (classification === "High Risk") return "high";
    if (classification === "Suspicious") return "medium";
    return "low";
  }

  function riskHeadline(classification) {
    if (classification === "High Risk") return "Immediate review recommended";
    if (classification === "Suspicious") return "Manual verification advised";
    return "No strong indicators detected";
  }

  function shortIp(value) {
    const text = String(value || "unknown");
    return text.length > 13 ? `…${text.slice(-12)}` : text;
  }

  function formatNumber(value) {
    const number = Number(value);
    return Number.isFinite(number) ? number.toLocaleString("en-US") : "0";
  }

  function timeAgo(isoString) {
    const then = new Date(isoString).getTime();
    if (!Number.isFinite(then)) return "";
    const seconds = Math.max(0, Math.floor((Date.now() - then) / 1000));
    if (seconds < 45) return "just now";
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    if (seconds < 604800) return `${Math.floor(seconds / 86400)}d ago`;
    return new Date(isoString).toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
    });
  }

  function updateClock() {
    const clock = $("#clock");
    if (!clock) return;
    clock.textContent = new Date().toLocaleTimeString([], {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function setView(name) {
    const target = views.find((view) => view.id === `view-${name}`);
    if (!target) return;
    tabs.forEach((tab) => {
      tab.classList.toggle("is-active", tab.dataset.view === name);
    });
    views.forEach((view) => {
      view.classList.toggle("is-active", view === target);
    });
    if (name === "dashboard") {
      loadStats();
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => setView(tab.dataset.view));
  });

  $$("[data-goto]").forEach((button) => {
    button.addEventListener("click", () => setView(button.dataset.goto));
  });

  function setBusy(button, busy) {
    if (!button) return;
    button.disabled = busy;
    button.classList.toggle("is-loading", busy);
    const label = button.querySelector("span");
    if (!label) return;
    if (!button.dataset.label) {
      button.dataset.label = label.textContent;
    }
    label.textContent = busy ? button.dataset.loadingText || "Analysing" : button.dataset.label;
  }

  function renderLoading(container, label) {
    container.innerHTML = `
      <div class="loading-state">
        <div class="loading-head">${escapeHtml(label)}</div>
        <div class="skeleton short"></div>
        <div class="skeleton tall"></div>
        <div class="skeleton wide"></div>
        <div class="skeleton medium"></div>
        <div class="skeleton wide"></div>
        <div class="skeleton short"></div>
      </div>
    `;
  }

  function renderError(container, message) {
    container.innerHTML = `
      <div class="result-error">
        <p class="error-title">Analysis error</p>
        <p>${escapeHtml(message || "The request could not be completed.")}</p>
        <p class="muted">Check the input and try again.</p>
      </div>
    `;
  }

  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || "The analysis request failed.");
    }
    return data;
  }

  function renderIndicatorList(indicators) {
    if (!indicators.length) {
      return `<div class="explanation-box muted">No warning indicators were triggered by the rule engine.</div>`;
    }

    return `
      <ul class="indicator-list">
        ${indicators
          .map((indicator) => {
            const weight = clampScore(indicator.weight);
            const accent = weight >= 18 ? "is-high" : "";
            return `
              <li class="indicator-item ${accent}">
                <span class="indicator-dot"></span>
                <div>
                  <p class="indicator-label">${escapeHtml(indicator.label)}</p>
                  <p class="indicator-detail">${escapeHtml(indicator.detail)}</p>
                </div>
                <span class="indicator-weight mono">+${weight}</span>
              </li>
            `;
          })
          .join("")}
      </ul>
    `;
  }

  function renderPrecautions(precautions) {
    if (!precautions.length) return "";
    return `
      <section class="result-section">
        <h4>Recommended precautions</h4>
        <ul class="precautions">
          ${precautions.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}
        </ul>
      </section>
    `;
  }

  function renderScoreHeader(result) {
    const tone = toneFor(result.classification);
    const score = clampScore(result.risk_score);
    const circumference = (2 * Math.PI * 46).toFixed(2);
    const offset = (2 * Math.PI * 46 * (1 - score / 100)).toFixed(2);
    return `
      <div class="result-top">
        <div class="score-gauge ${tone}" role="img" aria-label="Risk score ${score} out of 100, ${escapeHtml(
      result.classification
    )}">
          <svg viewBox="0 0 108 108" aria-hidden="true">
            <circle class="gauge-track" cx="54" cy="54" r="46"></circle>
            <circle class="gauge-arc" cx="54" cy="54" r="46" style="--circ:${circumference};--offset:${offset}"></circle>
          </svg>
          <div class="gauge-center">
            <span class="gauge-number">${score}<small>/100</small></span>
            <span class="gauge-label">risk score</span>
          </div>
        </div>
        <div class="gauge-readout">
          <span class="badge ${tone}">${escapeHtml(result.classification)}</span>
          <p class="gauge-title">${riskHeadline(result.classification)}</p>
          <p class="gauge-caption">0–100 · rule-based assessment</p>
        </div>
      </div>
    `;
  }

  function renderUrlBreakdown(result) {
    const meta = result.meta || {};
    const indicators = Array.isArray(result.indicators) ? result.indicators : [];
    let parsed;
    try {
      parsed = new URL(String(meta.normalized || ""));
    } catch (_error) {
      return "";
    }

    const types = new Set(indicators.map((indicator) => indicator.type));
    const hostTypes = [
      "ip_host",
      "punycode",
      "hyphens",
      "subdomains",
      "digits",
      "tld",
      "shortener",
      "host_length",
    ];
    const pathTypes = [
      "redirect",
      "keywords",
      "encoding",
      "null_byte",
      "double_slash",
      "executable",
      "length",
    ];
    const hot = {
      scheme: types.has("https") || types.has("scheme"),
      host: hostTypes.some((type) => types.has(type)),
      port: types.has("port"),
      path: pathTypes.some((type) => types.has(type)),
    };

    const scheme = (parsed.protocol || "").replace(":", "").toUpperCase() || "—";
    const host = parsed.hostname || meta.host || "—";
    const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
    const path = `${parsed.pathname || "/"}${parsed.search || ""}${parsed.hash || ""}`;

    const parts = [
      { label: "Scheme", value: scheme, isHot: hot.scheme },
      { label: "Host", value: host, isHot: hot.host },
      { label: "Port", value: port, isHot: hot.port },
      { label: "Path / query", value: path, isHot: hot.path },
    ];

    return `
      <div class="url-breakdown" aria-label="URL structure">
        ${parts
          .map(
            (part) => `
              <div class="url-part${part.isHot ? " is-hot" : ""}">
                <span>${part.label}</span>
                <strong title="${escapeHtml(part.value)}">${escapeHtml(part.value)}</strong>
              </div>
            `
          )
          .join("")}
      </div>
    `;
  }

  function renderTextResult(container, result, kind) {
    const meta = result.meta || {};
    const indicators = Array.isArray(result.indicators) ? result.indicators : [];
    const precautions = Array.isArray(result.precautions) ? result.precautions : [];

    let metaParts;
    if (kind === "message") {
      metaParts = [
        `LINKS ${formatNumber(meta.links_found || 0)}`,
        `CHARS ${formatNumber(meta.characters || 0)}`,
        "RULE ENGINE",
        "NOT VERIFIED EXTERNALLY",
      ];
    } else {
      metaParts = [
        `HOST ${escapeHtml(meta.host || "—")}`,
        `SCHEME ${escapeHtml(String(meta.scheme || "").toUpperCase())}`,
        meta.is_ip ? "IP-BASED HOST" : "NAMED DOMAIN",
        "URL NOT VISITED",
      ];
    }

    container.innerHTML = `
      <span class="scan-sweep" aria-hidden="true"></span>
      ${renderScoreHeader(result)}
      ${kind === "url" ? renderUrlBreakdown(result) : ""}
      <section class="result-section">
        <h4>Detected indicators (${indicators.length})</h4>
        ${renderIndicatorList(indicators)}
      </section>
      <section class="result-section">
        <h4>Explanation</h4>
        <div class="explanation-box">${escapeHtml(result.explanation)}</div>
      </section>
      ${renderPrecautions(precautions)}
      <div class="result-meta">
        ${metaParts.map((part) => `<span>${part}</span>`).join("")}
      </div>
    `;
  }

  function renderNetworkViz(events) {
    if (!events.length) {
      return `
        <div class="net-viz">
          <div class="net-viz-head">
            <span>Flagged topology</span>
            <span>No flagged routes</span>
          </div>
          <div class="net-viz-grid">
            <svg class="topology-svg" viewBox="0 0 220 132" role="img" aria-label="No flagged network routes">
              <g class="topology-grid">
                ${Array.from({ length: 9 }, (_, index) => `<line x1="${(index + 1) * 22}" y1="0" x2="${(index + 1) * 22}" y2="132"></line>`).join("")}
                ${Array.from({ length: 5 }, (_, index) => `<line x1="0" y1="${(index + 1) * 22}" x2="220" y2="${(index + 1) * 22}"></line>`).join("")}
              </g>
              <circle class="topo-center" cx="110" cy="66" r="9"></circle>
            </svg>
            <div class="traffic-side">
              <span class="traffic-label">No flagged bytes</span>
              <svg class="traffic-wave" viewBox="0 0 220 84" preserveAspectRatio="none" aria-hidden="true">
                <path class="traffic-base" d="M0 74H220"></path>
              </svg>
            </div>
          </div>
        </div>
      `;
    }

    const sourceMap = new Map();
    events.forEach((event) => {
      const ip = event.source_ip || "unknown";
      const entry = sourceMap.get(ip) || { ip, count: 0, bytes: 0, high: false };
      entry.count += 1;
      entry.bytes += Number(event.bytes) || 0;
      entry.high = entry.high || event.severity === 2;
      sourceMap.set(ip, entry);
    });

    const sources = Array.from(sourceMap.values())
      .sort((a, b) => Number(b.high) - Number(a.high) || b.bytes - a.bytes)
      .slice(0, 7);

    const cx = 110;
    const cy = 66;
    const nodes = sources.map((source, index) => {
      const angle = -Math.PI / 2 + (index / Math.max(1, sources.length)) * Math.PI * 2;
      return {
        ...source,
        x: cx + Math.cos(angle) * 74,
        y: cy + Math.sin(angle) * 44,
      };
    });

    const grid = `
      <g class="topology-grid">
        ${Array.from({ length: 9 }, (_, index) => `<line x1="${(index + 1) * 22}" y1="0" x2="${(index + 1) * 22}" y2="132"></line>`).join("")}
        ${Array.from({ length: 5 }, (_, index) => `<line x1="0" y1="${(index + 1) * 22}" x2="220" y2="${(index + 1) * 22}"></line>`).join("")}
      </g>
    `;

    const links = nodes
      .map(
        (node) => `
          <line class="topo-link${node.high ? " hot" : ""}" x1="${cx}" y1="${cy}" x2="${node.x.toFixed(
          1
        )}" y2="${node.y.toFixed(1)}"></line>
        `
      )
      .join("");

    const nodeMarkup = nodes
      .map((node) => {
        const labelY = node.y < cy ? node.y - 7 : node.y + 11;
        return `
          ${
            node.high
              ? `<circle class="topo-halo" cx="${node.x.toFixed(1)}" cy="${node.y.toFixed(
                  1
                )}" r="7"></circle>`
              : ""
          }
          <circle class="topo-node${node.high ? " hot" : ""}" cx="${node.x.toFixed(1)}" cy="${node.y.toFixed(
          1
        )}" r="${node.high ? 4.2 : 3.2}"></circle>
          <text class="topo-label" x="${node.x.toFixed(1)}" y="${labelY.toFixed(
          1
        )}" text-anchor="middle">${escapeHtml(shortIp(node.ip))}</text>
        `;
      })
      .join("");

    const totalFlaggedBytes = events.reduce((sum, event) => sum + (Number(event.bytes) || 0), 0);
    const plotted = events.map((event, index) => ({
      x: events.length === 1 ? 110 : (index / (events.length - 1)) * 220,
      value: Math.log1p(Math.max(0, Number(event.bytes) || 0)),
      high: event.severity === 2,
    }));
    const maxValue = Math.max(...plotted.map((point) => point.value), 1);
    const wavePoints = plotted.map((point) => ({
      ...point,
      y: 74 - (point.value / maxValue) * 56,
    }));
    const linePath =
      wavePoints.length === 1
        ? `M0 74 L110 ${wavePoints[0].y.toFixed(1)} L220 74`
        : wavePoints
            .map((point, index) => `${index ? "L" : "M"}${point.x.toFixed(1)} ${point.y.toFixed(1)}`)
            .join(" ");
    const areaPath =
      wavePoints.length === 1
        ? `M0 80 L0 74 L110 ${wavePoints[0].y.toFixed(1)} L220 74 L220 80 Z`
        : `M0 80 L${wavePoints[0].x.toFixed(1)} ${wavePoints[0].y.toFixed(1)} ${linePath
            .split(" ")
            .slice(2)
            .join(" ")} L220 80 Z`;
    const waveDots = wavePoints
      .map(
        (point) => `
          <circle class="traffic-dot${point.high ? " hot" : ""}" cx="${point.x.toFixed(
          1
        )}" cy="${point.y.toFixed(1)}" r="${point.high ? 2 : 1.3}"></circle>
        `
      )
      .join("");

    return `
      <div class="net-viz" aria-label="Flagged network topology">
        <div class="net-viz-head">
          <span>Flagged topology</span>
          <span>${formatNumber(events.length)} events / ${formatNumber(sources.length)} sources</span>
        </div>
        <div class="net-viz-grid">
          <svg class="topology-svg" viewBox="0 0 220 132" role="img" aria-label="Flagged source IPs connected to the detection core">
            ${grid}
            <circle class="topo-ring" cx="${cx}" cy="${cy}" r="18"></circle>
            <circle class="topo-ring" cx="${cx}" cy="${cy}" r="30"></circle>
            ${links}
            <circle class="topo-center" cx="${cx}" cy="${cy}" r="9"></circle>
            <circle class="topo-core-dot" cx="${cx}" cy="${cy}" r="1.8"></circle>
            <text class="topo-core-label" x="${cx}" y="${cy + 18}" text-anchor="middle">SX</text>
            ${nodeMarkup}
          </svg>
          <div class="traffic-side">
            <span class="traffic-label">${formatNumber(totalFlaggedBytes)} flagged bytes</span>
            <svg class="traffic-wave" viewBox="0 0 220 84" preserveAspectRatio="none" aria-hidden="true">
              <path class="traffic-base" d="M0 74H220"></path>
              <path class="traffic-area" d="${areaPath}"></path>
              <path class="traffic-line" d="${linePath}"></path>
              ${waveDots}
            </svg>
          </div>
        </div>
      </div>
    `;
  }

  function renderNetworkResult(container, result) {
    const tone = toneFor(result.classification);
    const score = clampScore(result.risk_score);
    const events = Array.isArray(result.flagged_events) ? result.flagged_events : [];
    const reasons = Array.isArray(result.reasons_summary) ? result.reasons_summary : [];
    const precautions = Array.isArray(result.precautions) ? result.precautions : [];

    const reasonChips = reasons.length
      ? `
        <section class="result-section">
          <h4>Why events were flagged</h4>
          <div class="reason-chips">
            ${reasons
              .map(
                (reason) =>
                  `<span class="reason-chip">${escapeHtml(reason.label)}<b>${formatNumber(
                    reason.count
                  )}</b></span>`
              )
              .join("")}
          </div>
        </section>
      `
      : "";

    const table = events.length
      ? `
        <section class="result-section">
          <h4>Flagged events</h4>
          <div class="event-table-wrap">
            <table class="event-table">
              <thead>
                <tr>
                  <th>Row</th>
                  <th>Source / destination</th>
                  <th>Port</th>
                  <th>Bytes</th>
                  <th>Reasons</th>
                </tr>
              </thead>
              <tbody>
                ${events
                  .map((event) => {
                    const severityClass = event.severity === 2 ? "high" : "";
                    const reasonLines = (event.reasons || [])
                      .map((reason) => `<span>· ${escapeHtml(reason.text)}</span>`)
                      .join("");
                    return `
                      <tr>
                        <td class="num"><span class="severity-mark ${severityClass}"></span>${escapeHtml(
                          event.row
                        )}</td>
                        <td class="ip">${escapeHtml(event.source_ip || "unknown")}<br><span class="muted">${escapeHtml(
                          event.destination_ip || "—"
                        )}</span></td>
                        <td class="num">${escapeHtml(event.port)}<br><span class="muted">${escapeHtml(
                          event.protocol || "—"
                        )}</span></td>
                        <td class="num">${formatNumber(event.bytes)}</td>
                        <td><div class="event-reasons">${reasonLines}</div></td>
                      </tr>
                    `;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>
          ${
            result.flagged_events_total > events.length
              ? `<p class="more-note">Showing ${events.length} of ${formatNumber(
                  result.flagged_events_total
                )} flagged events.</p>`
              : ""
          }
        </section>
      `
      : "";

    container.innerHTML = `
      <span class="scan-sweep" aria-hidden="true"></span>
      ${renderScoreHeader(result)}
      ${renderNetworkViz(events)}
      <div class="network-summary">
        <div class="summary-tile">
          <span>Total events</span>
          <strong>${formatNumber(result.total_events)}</strong>
        </div>
        <div class="summary-tile">
          <span>Normal events</span>
          <strong class="tone-low">${formatNumber(result.normal_events)}</strong>
        </div>
        <div class="summary-tile">
          <span>Anomalous events</span>
          <strong class="tone-medium">${formatNumber(result.anomalous_events)}</strong>
        </div>
      </div>
      <section class="result-section">
        <h4>Analysis explanation</h4>
        <div class="explanation-box">${escapeHtml(result.explanation)}</div>
      </section>
      ${reasonChips}
      ${table}
      ${renderPrecautions(precautions)}
      ${
        result.note
          ? `<section class="result-section"><h4>Notes</h4><div class="explanation-box muted">${escapeHtml(
              result.note
            )}</div></section>`
          : ""
      }
      <div class="result-meta">
        <span>METHOD ${escapeHtml(result.method || "STATISTICAL")}</span>
        <span>EVENTS ${formatNumber(result.total_events)}</span>
        ${
          result.source_name
            ? `<span>SOURCE ${escapeHtml(result.source_name)}</span>`
            : ""
        }
        <span>HIGH SEVERITY ${formatNumber(result.high_severity_events || 0)}</span>
      </div>
    `;
  }

  async function loadStats() {
    try {
      const response = await fetch("/api/stats");
      if (!response.ok) throw new Error("stats request failed");
      const data = await response.json();
      renderStats(data.stats || {}, data.recent || []);
    } catch (_error) {
      const detail = $("#status-detail");
      if (detail) {
        detail.textContent =
          "Local history is unavailable right now. Detection modules can still be used.";
      }
    }
  }

  function renderStats(stats, recent) {
    $("#stat-total").textContent = formatNumber(stats.total_analyses || 0);
    $("#stat-threats").textContent = formatNumber(stats.threats || 0);
    $("#stat-anomalies").textContent = formatNumber(stats.network_anomalies || 0);
    $("#stat-suspicious").textContent = formatNumber(stats.suspicious || 0);

    const status = stats.status || {
      label: "Standby",
      level: "neutral",
      detail: "No analyses yet.",
    };
    const banner = $("#status-banner");
    banner.className = `status-banner level-${status.level || "neutral"}`;
    $("#status-label").textContent = status.label || "Standby";
    $("#status-detail").textContent = status.detail || "";
    $("#status-level").textContent =
      (status.level || "neutral").toUpperCase();

    const list = $("#recent-list");
    const historyCount = $("#history-count");
    historyCount.textContent = `${recent.length} ${recent.length === 1 ? "entry" : "entries"}`;

    if (!recent.length) {
      list.innerHTML = `<div class="activity-empty muted">No analyses recorded yet.</div>`;
      return;
    }

    list.innerHTML = recent
      .map((item) => {
        const tone = toneFor(item.classification);
        const moduleLabel = MODULE_LABELS[item.module] || item.module;
        const moduleCode = MODULE_CODES[item.module] || "?";
        const anomalyNote =
          item.module === "network" && item.anomalous_events
            ? ` · ${formatNumber(item.anomalous_events)} anomalies`
            : "";
        return `
          <article class="activity-row">
            <span class="activity-module">${escapeHtml(moduleCode)}</span>
            <div class="activity-main">
              <p class="activity-preview">${escapeHtml(item.input_preview || "Analysis")}</p>
              <p class="activity-meta">${escapeHtml(moduleLabel)} · ${clampScore(
                item.risk_score
              )}/100${anomalyNote}</p>
            </div>
            <div class="activity-side">
              <span class="badge ${tone}">${escapeHtml(item.classification)}</span>
              <span class="activity-time">${escapeHtml(timeAgo(item.created_at))}</span>
            </div>
          </article>
        `;
      })
      .join("");
  }

  messageInput.addEventListener("input", () => {
    messageCount.textContent = messageInput.value.length;
  });

  messageForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = messageInput.value.trim();
    if (!text) {
      renderError(messageResult, "Paste a message to analyse.");
      messageInput.focus();
      return;
    }

    setBusy(messageSubmit, true);
    messageSubmit.dataset.loadingText = "Analysing";
    renderLoading(messageResult, "Scanning message indicators");

    try {
      const data = await postJson("/api/analyze/message", { message: text });
      renderTextResult(messageResult, data.result, "message");
      loadStats();
    } catch (error) {
      renderError(messageResult, error.message);
    } finally {
      setBusy(messageSubmit, false);
    }
  });

  urlForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const url = urlInput.value.trim();
    if (!url) {
      renderError(urlResult, "Enter a URL to analyse.");
      urlInput.focus();
      return;
    }

    setBusy(urlSubmit, true);
    urlSubmit.dataset.loadingText = "Analysing";
    renderLoading(urlResult, "Parsing URL structure");

    try {
      const data = await postJson("/api/analyze/url", { url });
      renderTextResult(urlResult, data.result, "url");
      loadStats();
    } catch (error) {
      renderError(urlResult, error.message);
    } finally {
      setBusy(urlSubmit, false);
    }
  });

  $$("[data-sample]").forEach((button) => {
    button.addEventListener("click", () => {
      const sample = SAMPLES[button.dataset.sample];
      if (!sample) return;
      if (button.dataset.sample === "message") {
        messageInput.value = sample;
        messageCount.textContent = sample.length;
        messageInput.focus();
      } else {
        urlInput.value = sample;
        urlInput.focus();
        urlInput.setSelectionRange(0, 0);
        urlInput.scrollLeft = 0;
      }
    });
  });

  async function runNetwork(button, label, url, options) {
    setBusy(button, true);
    renderLoading(networkResult, label);
    try {
      const response = await fetch(url, options);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.error || "The log could not be analysed.");
      }
      renderNetworkResult(networkResult, data.result);
      loadStats();
    } catch (error) {
      renderError(networkResult, error.message);
    } finally {
      setBusy(button, false);
    }
  }

  function updateFileLabel() {
    const file = networkFile.files && networkFile.files[0];
    if (!file) {
      dropTitle.textContent = "Choose a CSV file or drop it here";
      dropHint.textContent = "source_ip, destination_port, bytes required · up to 5,000 rows";
      return;
    }
    dropTitle.textContent = file.name;
    dropHint.textContent = `${formatNumber(Math.round(file.size / 1024))} KB · click to replace`;
  }

  networkFile.addEventListener("change", updateFileLabel);

  ["dragenter", "dragover"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropzone.classList.add("is-dragging");
    });
  });

  ["dragleave", "dragend", "drop"].forEach((eventName) => {
    dropzone.addEventListener(eventName, (event) => {
      event.preventDefault();
      if (eventName !== "drop") {
        dropzone.classList.remove("is-dragging");
      }
    });
  });

  dropzone.addEventListener("drop", (event) => {
    dropzone.classList.remove("is-dragging");
    const files = event.dataTransfer && event.dataTransfer.files;
    if (!files || !files.length) return;
    try {
      const transfer = new DataTransfer();
      transfer.items.add(files[0]);
      networkFile.files = transfer.files;
    } catch (_error) {
      networkFile.files = files;
    }
    updateFileLabel();
  });

  networkForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const file = networkFile.files && networkFile.files[0];
    if (!file) {
      renderError(networkResult, "Choose a CSV network log to upload first.");
      return;
    }
    if (!file.name.toLowerCase().endsWith(".csv")) {
      renderError(networkResult, "Only .csv files are accepted.");
      return;
    }
    if (file.size > MAX_CSV_BYTES) {
      renderError(networkResult, "CSV file is too large. The maximum size is 2 MB.");
      return;
    }
    if (file.size === 0) {
      renderError(networkResult, "The selected CSV file is empty.");
      return;
    }

    const formData = new FormData();
    formData.append("file", file);
    networkSubmit.dataset.loadingText = "Analysing";
    runNetwork(networkSubmit, "Analysing uploaded network log", "/api/analyze/network", {
      method: "POST",
      body: formData,
    });
  });

  sampleNetworkBtn.addEventListener("click", () => {
    sampleNetworkBtn.dataset.loadingText = "Analysing";
    runNetwork(sampleNetworkBtn, "Running synthetic demonstration log", "/api/analyze/network/sample", {
      method: "POST",
    });
  });

  function initSentinelGlobe() {
    const canvas = $("#sentinel-globe");
    if (!canvas) return;
    const context = canvas.getContext("2d");
    if (!context) return;

    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const points = [];
    const count = 240;
    for (let index = 0; index < count; index += 1) {
      const y = 1 - (index / (count - 1)) * 2;
      const radius = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = index * 2.399963229728653;
      points.push({
        x: Math.cos(theta) * radius,
        y,
        z: Math.sin(theta) * radius,
        accent: index % 29 === 0 || index === 141,
      });
    }

    let size = 0;
    let dpr = 1;
    let frame = 0;
    let start = performance.now();
    let paused = document.hidden;

    function draw(timestamp) {
      if (!size) return;
      const elapsed = Math.max(0, timestamp - start);
      const rotation = motion.matches ? 0.72 : elapsed * 0.00015;
      const cos = Math.cos(rotation);
      const sin = Math.sin(rotation);
      const cx = size / 2;
      const cy = size / 2;
      const radius = size * 0.305;

      context.setTransform(dpr, 0, 0, dpr, 0, 0);
      context.clearRect(0, 0, size, size);

      context.save();
      context.translate(cx, cy);
      context.rotate(-0.42);
      context.beginPath();
      context.ellipse(0, 0, radius * 1.46, radius * 0.46, 0, 0, Math.PI * 2);
      context.strokeStyle = "rgba(255, 255, 255, 0.14)";
      context.lineWidth = 0.7;
      context.stroke();
      context.beginPath();
      context.ellipse(0, 0, radius * 1.24, radius * 0.68, 0, 0.18, Math.PI * 1.55);
      context.strokeStyle = "rgba(214, 41, 207, 0.38)";
      context.stroke();
      context.restore();

      context.beginPath();
      context.arc(cx, cy, radius, 0, Math.PI * 2);
      context.strokeStyle = "rgba(255, 255, 255, 0.18)";
      context.lineWidth = 0.8;
      context.stroke();

      [-0.55, 0, 0.55].forEach((latitude) => {
        const lineRadius = radius * Math.sqrt(1 - latitude * latitude);
        context.beginPath();
        context.ellipse(cx, cy + latitude * radius, lineRadius, lineRadius * 0.16, 0, 0, Math.PI * 2);
        context.strokeStyle = "rgba(255, 255, 255, 0.075)";
        context.lineWidth = 0.6;
        context.stroke();
      });

      [-0.58, 0, 0.58].forEach((tilt) => {
        context.save();
        context.translate(cx, cy);
        context.rotate(tilt);
        context.beginPath();
        context.ellipse(0, 0, radius * 0.34, radius, 0, 0, Math.PI * 2);
        context.strokeStyle = "rgba(255, 255, 255, 0.06)";
        context.lineWidth = 0.6;
        context.stroke();
        context.restore();
      });

      points.forEach((point) => {
        const x = point.x * cos - point.z * sin;
        const z = point.x * sin + point.z * cos;
        const depth = (z + 1) / 2;
        const px = cx + x * radius;
        const py = cy + point.y * radius;
        const alpha = 0.07 + depth * 0.5;
        const dotRadius = 0.55 + depth * 0.95;

        if (point.accent && depth > 0.48) {
          context.beginPath();
          context.arc(px, py, dotRadius + 2.4, 0, Math.PI * 2);
          context.fillStyle = "rgba(214, 41, 207, 0.11)";
          context.fill();
        }

        context.beginPath();
        context.arc(px, py, dotRadius, 0, Math.PI * 2);
        context.fillStyle = point.accent
          ? `rgba(214, 41, 207, ${0.28 + depth * 0.66})`
          : `rgba(245, 245, 245, ${alpha})`;
        context.fill();
      });

      if (!motion.matches) {
        const orbit = elapsed * 0.00035;
        context.save();
        context.translate(cx, cy);
        context.rotate(-0.42);
        context.beginPath();
        context.arc(
          Math.cos(orbit) * radius * 1.46,
          Math.sin(orbit) * radius * 0.46,
          1.7,
          0,
          Math.PI * 2
        );
        context.fillStyle = "rgba(214, 41, 207, 0.9)";
        context.fill();
        context.restore();
      }

      if (!motion.matches && !paused) {
        frame = requestAnimationFrame(draw);
      }
    }

    function resize() {
      const next = Math.round(canvas.clientWidth);
      if (!next || next === size) return;
      size = next;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(size * dpr);
      canvas.height = Math.round(size * dpr);
      if (motion.matches) {
        draw(0);
      } else if (!paused) {
        cancelAnimationFrame(frame);
        start = performance.now();
        frame = requestAnimationFrame(draw);
      }
    }

    resize();
    if ("ResizeObserver" in window) {
      new ResizeObserver(resize).observe(canvas);
    } else {
      window.addEventListener("resize", resize);
    }

    if (motion.matches) {
      if (size) draw(0);
    } else if (!frame) {
      start = performance.now();
      frame = requestAnimationFrame(draw);
    }

    document.addEventListener("visibilitychange", () => {
      paused = document.hidden;
      cancelAnimationFrame(frame);
      if (!paused && !motion.matches) {
        start = performance.now() - 1000;
        frame = requestAnimationFrame(draw);
      }
    });

    if (typeof motion.addEventListener === "function") {
      motion.addEventListener("change", () => {
        cancelAnimationFrame(frame);
        if (motion.matches) {
          draw(0);
        } else {
          start = performance.now();
          frame = requestAnimationFrame(draw);
        }
      });
    }
  }

  function initHeroParallax() {
    const banner = $("#status-banner");
    if (!banner) return;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const coarse = window.matchMedia("(pointer: coarse)");
    if (motion.matches || coarse.matches) return;

    let pending = 0;
    function apply(x, y) {
      pending = 0;
      banner.style.setProperty("--scene-x", x.toFixed(2));
      banner.style.setProperty("--scene-y", y.toFixed(2));
    }

    banner.addEventListener("pointermove", (event) => {
      const rect = banner.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const x = ((event.clientX - rect.left) / rect.width - 0.5) * 2;
      const y = ((event.clientY - rect.top) / rect.height - 0.5) * 2;
      if (pending) cancelAnimationFrame(pending);
      pending = requestAnimationFrame(() => apply(x, y));
    });

    banner.addEventListener("pointerleave", () => {
      if (pending) cancelAnimationFrame(pending);
      pending = requestAnimationFrame(() => apply(0, 0));
    });
  }

  function initViceParallax() {
    const gutters = $$(".vice-gutter");
    if (!gutters.length) return;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const coarse = window.matchMedia("(pointer: coarse)");
    if (motion.matches || coarse.matches) return;

    let pending = 0;
    function apply(x, y) {
      pending = 0;
      gutters.forEach((gutter) => {
        gutter.style.setProperty("--vice-x", x.toFixed(2));
        gutter.style.setProperty("--vice-y", y.toFixed(2));
      });
    }

    window.addEventListener(
      "pointermove",
      (event) => {
        const x = (event.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
        const y = (event.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
        if (pending) cancelAnimationFrame(pending);
        pending = requestAnimationFrame(() => apply(x, y));
      },
      { passive: true }
    );

    document.addEventListener("mouseleave", () => {
      if (pending) cancelAnimationFrame(pending);
      pending = requestAnimationFrame(() => apply(0, 0));
    });
  }

  initSentinelGlobe();
  initHeroParallax();
  initViceParallax();

  updateClock();
  setInterval(updateClock, 1000);
  loadStats();

  const initial = window.location.hash.replace("#", "");
  if (["dashboard", "message", "url", "network"].includes(initial)) {
    setView(initial);
  }
})();
