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
      "http://facebook.example.com/secure-login/verify-account?redirect=http://bit.ly/x",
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
    if (classification === "Critical Risk") return "critical";
    if (classification === "High Risk") return "high";
    if (classification === "Medium Risk" || classification === "Suspicious") return "medium";
    if (classification === "Low Risk" || classification === "Safe") return "low";
    return "unknown";
  }

  function riskHeadline(classification) {
    if (classification === "Critical Risk") return "Critical threat indicators detected";
    if (classification === "High Risk") return "Immediate review recommended";
    if (classification === "Medium Risk" || classification === "Suspicious") {
      return "Manual verification advised";
    }
    if (classification === "Unknown") return "Insufficient information";
    return "No strong indicators detected";
  }

  const RISK_LABELS = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    info: "Info",
  };

  const CATEGORY_LABELS = {
    similarity: "Domain similarity & brand impersonation",
    url: "URL structure",
    dns: "DNS & destination safety",
    reachability: "Reachability & redirects",
    https: "HTTPS",
    certificate: "TLS certificate",
    headers: "Security headers & cookies",
    content: "Website inspection",
    reputation: "Threat intelligence",
  };

  function humanDnsStatus(status) {
    return (
      {
        resolved: "Resolved",
        failed: "No DNS record",
        blocked: "Blocked",
        not_checked: "Not checked",
      }[status] || status || "Unknown"
    );
  }

  function humanReachStatus(status) {
    return (
      {
        reachable: "Reachable",
        http_error: "HTTP error",
        dns_failure: "DNS failure",
        timeout: "Timed out",
        unreachable: "Unreachable",
        blocked: "Blocked",
        tls_error: "TLS error",
        invalid_redirect: "Unsafe redirect",
        too_many_redirects: "Too many redirects",
        not_checked: "Not checked",
      }[status] || status || "Unknown"
    );
  }

  function humanReputationStatus(status) {
    return (
      {
        clean: "Clean",
        malicious: "Threat match",
        unavailable: "Unavailable",
        not_configured: "Not configured",
        inconclusive: "Inconclusive",
        not_checked: "Not checked",
      }[status] || status || "Unknown"
    );
  }

  function safeText(value, fallback = "—") {
    const text = String(value ?? "").trim();
    return text || fallback;
  }

  function statusTone(status) {
    if (["resolved", "reachable"].includes(status)) return "low";
    if (status === "clean") return "low";
    if (status === "malicious") return "critical";
    if (["tls_error", "invalid_redirect"].includes(status)) return "high";
    if (["failed", "unreachable", "timeout", "http_error"].includes(status)) return "medium";
    if (["blocked", "not_configured", "unavailable", "inconclusive"].includes(status)) {
      return "unknown";
    }
    return "unknown";
  }

  function summaryTile(label, value, tone, note) {
    return `
      <div class="url-summary-tile">
        <span>${escapeHtml(label)}</span>
        <strong class="tone-${escapeHtml(tone || "unknown")}">${escapeHtml(value)}</strong>
        ${note ? `<small>${escapeHtml(note)}</small>` : ""}
      </div>
    `;
  }

  function detailRow(label, value, tone) {
    return `
      <div class="detail-row">
        <span>${escapeHtml(label)}</span>
        <strong${tone ? ` class="tone-${escapeHtml(tone)}"` : ""}>${escapeHtml(safeText(value))}</strong>
      </div>
    `;
  }

  function urlPanel(index, title, summary, body, open = false) {
    return `
      <details class="analysis-block"${open ? " open" : ""}>
        <summary>
          <span class="analysis-index mono">${escapeHtml(index)}</span>
          <span class="analysis-title">${escapeHtml(title)}</span>
          <span class="analysis-summary">${escapeHtml(summary)}</span>
          <span class="analysis-chevron" aria-hidden="true"></span>
        </summary>
        <div class="analysis-body">${body}</div>
      </details>
    `;
  }

  function renderFindingCard(finding) {
    const level = String(finding.risk_level || "info").toLowerCase();
    const label = RISK_LABELS[level] || "Info";
    return `
      <article class="finding-card risk-${escapeHtml(level)}">
        <div class="finding-head">
          <span class="finding-dot"></span>
          <span class="finding-check">${escapeHtml(safeText(finding.check, "Check"))}</span>
          <span class="finding-risk ${escapeHtml(level)}">${escapeHtml(label)}</span>
        </div>
        <p class="finding-result">${escapeHtml(safeText(finding.result))}</p>
        <dl class="finding-meta">
          <div><dt>Why</dt><dd>${escapeHtml(safeText(finding.reason))}</dd></div>
          <div><dt>Evidence</dt><dd>${escapeHtml(safeText(finding.evidence))}</dd></div>
          <div><dt>Suggested action</dt><dd>${escapeHtml(safeText(finding.action))}</dd></div>
        </dl>
      </article>
    `;
  }

  function renderFindingsByCategory(findings) {
    if (!findings.length) {
      return `<div class="explanation-box muted">No findings were produced.</div>`;
    }
    const groups = new Map();
    findings.forEach((finding) => {
      const category = String(finding.category || "url");
      if (!groups.has(category)) groups.set(category, []);
      groups.get(category).push(finding);
    });
    const order = [
      "similarity",
      "reputation",
      "content",
      "certificate",
      "https",
      "headers",
      "reachability",
      "dns",
      "url",
    ];
    const categories = Array.from(groups.keys()).sort((a, b) => {
      const ia = order.indexOf(a);
      const ib = order.indexOf(b);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    return categories
      .map((category) => {
        const items = groups.get(category);
        const high = items.filter((item) => ["high", "critical"].includes(item.risk_level)).length;
        return `
          <div class="finding-group">
            <h5>${escapeHtml(CATEGORY_LABELS[category] || category)} <span class="mono">${items.length}${high ? ` · ${high} high` : ""}</span></h5>
            <div class="finding-stack">
              ${items.map(renderFindingCard).join("")}
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderSimilarityPanel(similarity) {
    const candidates = Array.isArray(similarity.candidates) ? similarity.candidates : [];
    const punycode = similarity.punycode || {};
    const official = Array.isArray(similarity.official_matches) ? similarity.official_matches : [];
    let rows = detailRow("Registrable domain", similarity.registrable_domain);
    rows += detailRow(
      "Official brand domain",
      similarity.is_official ? "Yes" : "No",
      similarity.is_official ? "low" : "unknown"
    );
    if (official.length) {
      rows += detailRow(
        "Matched brand",
        official.map((item) => `${item.brand} · ${item.official_domain}`).join(", ")
      );
    }
    if (punycode.present) {
      const decoded = (punycode.decoded_labels || [])
        .map((item) => `${item.label} → ${item.decoded || "?"}`)
        .join(", ");
      rows += detailRow("Punycode", decoded || "Present");
    }
    if ((similarity.lookalike_characters || []).length) {
      rows += detailRow("Look-alike characters", similarity.lookalike_characters.join(" "));
    }
    const candidateMarkup = candidates.length
      ? `<div class="candidate-list">
          ${candidates
            .map(
              (candidate) => `
                <div class="candidate-row">
                  <span class="candidate-kind">${escapeHtml(String(candidate.kind || "").replace(/_/g, " "))}</span>
                  <strong>${escapeHtml(safeText(candidate.candidate))}</strong>
                  <span class="muted">vs ${escapeHtml(safeText(candidate.official_domain))}</span>
                  <span class="candidate-distance mono">distance ${escapeHtml(String(candidate.distance ?? "—"))}</span>
                </div>
                <p class="candidate-explanation">${escapeHtml(safeText(candidate.explanation))}</p>
              `
            )
            .join("")}
        </div>`
      : `<div class="explanation-box muted">No edit-distance or brand-token similarity matches were found for the small built-in brand list.</div>`;
    return urlPanel(
      "01",
      "Domain & similarity",
      similarity.is_official ? "Official brand domain" : candidates.length ? `${candidates.length} similarity match(es)` : "No similarity match",
      `${rows}${candidateMarkup}`,
      true
    );
  }

  function renderNetworkStatusPanel(dns, reachability) {
    const a = Array.isArray(dns.a) ? dns.a : [];
    const aaaa = Array.isArray(dns.aaaa) ? dns.aaaa : [];
    const redirects = Array.isArray(reachability.redirects) ? reachability.redirects : [];
    let body = detailRow("DNS status", humanDnsStatus(dns.status), statusTone(dns.status));
    body += detailRow("A records", a.length ? a.join(", ") : "None");
    body += detailRow("AAAA records", aaaa.length ? aaaa.join(", ") : "None");
    if (dns.error) body += detailRow("DNS note", dns.error);
    body += detailRow(
      "Reachability",
      humanReachStatus(reachability.status),
      statusTone(reachability.status)
    );
    if (reachability.http_status != null) {
      body += detailRow("HTTP status", `${reachability.http_status} ${reachability.reason || ""}`.trim());
    }
    body += detailRow("Final URL", reachability.final_url);
    if (reachability.elapsed_ms != null) {
      body += detailRow("Request time", `${reachability.elapsed_ms} ms`);
    }
    if (reachability.error) body += detailRow("Network note", reachability.error);
    if (redirects.length) {
      body += `
        <div class="redirect-chain">
          <span class="mono">REDIRECT CHAIN</span>
          ${redirects
            .map(
              (hop) =>
                `<div class="redirect-hop mono">${escapeHtml(String(hop.status))} · ${escapeHtml(
                  safeText(hop.from)
                )} → ${escapeHtml(safeText(hop.to))}</div>`
            )
            .join("")}
        </div>
      `;
    }
    body += `<div class="analysis-note">An unreachable or unresolvable site is not automatically malicious. DNS and HTTP results describe availability, not intent.</div>`;
    return urlPanel(
      "02",
      "DNS & reachability",
      `${humanDnsStatus(dns.status)} · ${humanReachStatus(reachability.status)}`,
      body,
      true
    );
  }

  function renderHttpsPanel(https, cert) {
    let body = detailRow(
      "HTTPS availability",
      https.available === true ? "Available" : https.available === false ? "Unavailable" : "Not verified",
      https.available === true ? "low" : https.available === false ? "medium" : "unknown"
    );
    body += detailRow("Scheme used", https.scheme_used);
    if (https.note) body += detailRow("HTTPS note", https.note);
    body += detailRow(
      "Certificate",
      cert.valid === true ? "Valid" : cert.checked ? "Invalid / not trusted" : "Not checked",
      cert.valid === true ? "low" : cert.checked ? "high" : "unknown"
    );
    if (cert.expires_at) body += detailRow("Expires", cert.expires_at);
    if (cert.days_remaining != null) body += detailRow("Days remaining", cert.days_remaining);
    if (cert.issuer) body += detailRow("Issuer", cert.issuer);
    if (cert.subject) body += detailRow("Subject", cert.subject);
    if (cert.tls_version) body += detailRow("TLS version", cert.tls_version);
    if (cert.cipher) body += detailRow("Cipher", cert.cipher);
    if (cert.error) body += detailRow("Certificate error", cert.error);
    body += `<div class="analysis-note">A valid certificate proves the connection is encrypted to that hostname; it does not prove the site is trustworthy.</div>`;
    return urlPanel(
      "03",
      "HTTPS & certificate",
      https.available === true ? "HTTPS available" : https.checked ? "HTTPS not trusted" : "Not checked",
      body,
      true
    );
  }

  function renderInspectionPanel(inspection) {
    let body = "";
    if (!inspection.fetched) {
      body = `<div class="explanation-box muted">${escapeHtml(
        inspection.note || "The page body was not available for inspection."
      )}</div>`;
      return urlPanel("04", "Website inspection", "No page body", body);
    }
    body += detailRow("Page title", inspection.title);
    body += detailRow("Description", inspection.description);
    body += detailRow("Content type", inspection.content_type);
    body += detailRow(
      "Login form",
      inspection.login_form ? `Yes · ${inspection.password_fields} password field(s)` : "Not observed",
      inspection.login_form ? "medium" : "unknown"
    );
    body += detailRow(
      "Form destination",
      inspection.external_form ? "External host observed" : "Same host / not observed",
      inspection.external_form ? "medium" : "low"
    );
    body += detailRow("Scripts (not executed)", inspection.scripts);
    body += detailRow("Iframes", inspection.iframes);
    body += detailRow("Body bytes read", inspection.body_bytes);
    if (inspection.form_actions && inspection.form_actions.length) {
      body += detailRow("Form actions", inspection.form_actions.join(" · "));
    }
    const metadata = inspection.metadata || {};
    const metaKeys = Object.keys(metadata);
    if (metaKeys.length) {
      body += `
        <div class="metadata-list">
          ${metaKeys
            .slice(0, 8)
            .map(
              (key) =>
                `<div class="metadata-row"><span>${escapeHtml(key)}</span><strong>${escapeHtml(
                  String(metadata[key]).slice(0, 200)
                )}</strong></div>`
            )
            .join("")}
        </div>
      `;
    }
    body += `<div class="analysis-note">Downloaded JavaScript is never executed. Forms are never submitted and no credentials are entered.</div>`;
    return urlPanel(
      "04",
      "Website inspection",
      inspection.title ? inspection.title.slice(0, 60) : "Fetched, no title",
      body
    );
  }

  function renderHeaderPanel(security) {
    const headers = security.headers || {};
    if (!security.available) {
      return urlPanel(
        "05",
        "Security headers",
        "Not observed",
        `<div class="explanation-box muted">No response headers were available because the live request did not complete.</div>`
      );
    }
    const checks = [
      ["strict_transport_security", "HSTS", "hsts"],
      ["content_security_policy", "Content-Security-Policy", "csp"],
      ["x_content_type_options", "X-Content-Type-Options", "xcto"],
      ["x_frame_options", "X-Frame-Options", "xfo"],
      ["referrer_policy", "Referrer-Policy", "referrer"],
    ];
    const body = checks
      .map(([key, label, kind]) => {
        const item = headers[key] || {};
        const applicable = item.applicable !== false;
        let present = item.present;
        let detail = item.value || "";
        if (kind === "xfo" && !present) {
          const csp = headers.content_security_policy || {};
          if (csp.frame_ancestors) {
            present = true;
            detail = "Provided via CSP frame-ancestors";
          }
        }
        const statusLabel = !applicable
          ? "Not applicable over HTTP"
          : present
          ? "Present"
          : "Missing";
        const tone = !applicable ? "unknown" : present ? "low" : "medium";
        return `
          <div class="header-check">
            <div class="header-check-head">
              <span>${escapeHtml(label)}</span>
              <span class="header-state tone-${tone}">${escapeHtml(statusLabel)}</span>
            </div>
            ${detail ? `<p class="header-value mono">${escapeHtml(String(detail).slice(0, 180))}</p>` : ""}
          </div>
        `;
      })
      .join("");
    const cookies = security.cookies || {};
    const cookieMarkup = cookies.observed
      ? `
        <div class="cookie-summary">
          <span class="mono">COOKIES OBSERVED · ${escapeHtml(String(cookies.observed))}</span>
          <span>Secure ${escapeHtml(String(cookies.secure))} · HttpOnly ${escapeHtml(String(cookies.httponly))} · SameSite ${escapeHtml(String(cookies.samesite))}</span>
          ${
            (cookies.issues || []).length
              ? `<ul class="cookie-issues">${cookies.issues
                  .map((issue) => `<li>${escapeHtml(issue)}</li>`)
                  .join("")}</ul>`
              : ""
          }
        </div>
      `
      : `<div class="analysis-note">No cookies were observed on this response.</div>`;
    const missing = checks.filter(([key, , kind]) => {
      const item = headers[key] || {};
      if (item.applicable === false) return false;
      if (kind === "xfo") {
        return !item.present && !(headers.content_security_policy || {}).frame_ancestors;
      }
      return !item.present;
    }).length;
    return urlPanel(
      "05",
      "Security headers & cookies",
      missing ? `${missing} header(s) missing` : "Main headers present",
      `${body}${cookieMarkup}<div class="analysis-note">These checks describe observable configuration, not whether the website is secure overall.</div>`
    );
  }

  function renderReputationPanel(reputation) {
    let body = detailRow("Provider", reputation.provider);
    body += detailRow("Source", reputation.source);
    body += detailRow(
      "Status",
      humanReputationStatus(reputation.status),
      statusTone(reputation.status)
    );
    if (reputation.error) body += detailRow("Provider note", reputation.error);
    if (reputation.matches && reputation.matches.length) {
      body += `
        <div class="reputation-matches">
          ${reputation.matches
            .map(
              (match) => `
                <div class="reputation-match">
                  <strong>${escapeHtml(safeText(match.threat_type))}</strong>
                  <span class="mono">${escapeHtml(safeText(match.platform_type))}</span>
                  <p>${escapeHtml(safeText(match.url))}</p>
                </div>
              `
            )
            .join("")}
        </div>
      `;
    }
    body += `<div class="analysis-note">A clean reputation response is not proof of safety. If the provider is unavailable, the result is shown as unavailable, not clean. No reputation result is fabricated.</div>`;
    const summary =
      reputation.status === "malicious"
        ? "Threat match found"
        : reputation.status === "clean"
        ? "No match reported"
        : humanReputationStatus(reputation.status);
    return urlPanel("06", "Threat intelligence", summary, body);
  }

  function renderUrlResult(container, result) {
    const sections = result.sections || {};
    const domain = sections.domain || {};
    const dns = sections.dns || {};
    const reachability = sections.reachability || {};
    const https = sections.https || {};
    const cert = sections.certificate || {};
    const inspection = sections.inspection || {};
    const headers = sections.security_headers || {};
    const reputation = sections.reputation || {};
    const similarity = sections.similarity || {};
    const findings = Array.isArray(result.findings) ? result.findings : [];
    const precautions = Array.isArray(result.precautions) ? result.precautions : [];
    const candidates = Array.isArray(similarity.candidates) ? similarity.candidates : [];
    const highFindings = findings.filter((item) => ["high", "critical"].includes(item.risk_level)).length;

    const summary = `
      <div class="url-summary-grid">
        ${summaryTile(
          "Domain",
          domain.registrable_domain || domain.host || "—",
          similarity.is_official ? "low" : "unknown",
          similarity.is_official ? "Official brand domain" : "No official-brand match"
        )}
        ${summaryTile("DNS", humanDnsStatus(dns.status), statusTone(dns.status), `${(dns.a || []).length} A · ${(dns.aaaa || []).length} AAAA`)}
        ${summaryTile(
          "Website",
          humanReachStatus(reachability.status),
          statusTone(reachability.status),
          reachability.http_status != null ? `HTTP ${reachability.http_status}` : "No HTTP response"
        )}
        ${summaryTile(
          "HTTPS",
          https.available === true ? "Available" : https.available === false ? "Unavailable" : "Not verified",
          https.available === true ? "low" : https.available === false ? "medium" : "unknown",
          cert.valid === true ? "Certificate valid" : cert.checked ? "Certificate issue" : "Certificate not checked"
        )}
        ${summaryTile(
          "Reputation",
          humanReputationStatus(reputation.status),
          statusTone(reputation.status),
          reputation.provider || "Optional provider"
        )}
        ${summaryTile(
          "Findings",
          `${findings.length} total`,
          highFindings ? "high" : "unknown",
          highFindings ? `${highFindings} high or critical` : "No high-risk findings"
        )}
      </div>
    `;

    container.innerHTML = `
      <span class="scan-sweep" aria-hidden="true"></span>
      ${renderScoreHeader(result)}
      <div class="url-verdict-copy">
        <p class="url-verdict-line">${escapeHtml(result.verdict || riskHeadline(result.classification))}</p>
        <p>${escapeHtml(result.explanation || "")}</p>
        <div class="verdict-tags mono">
          <span>SCAN ${escapeHtml(String(result.scan_status || "unknown").toUpperCase())}</span>
          <span>CONFIDENCE ${escapeHtml(String(result.confidence || "limited").toUpperCase())}</span>
          <span>${escapeHtml(String(domain.scheme || "").toUpperCase())}://${escapeHtml(safeText(domain.host))}</span>
          ${candidates.length ? `<span>${escapeHtml(String(candidates.length))} SIMILARITY MATCH(ES)</span>` : ""}
        </div>
      </div>
      ${summary}
      ${renderSimilarityPanel(similarity)}
      ${renderNetworkStatusPanel(dns, reachability)}
      ${renderHttpsPanel(https, cert)}
      ${renderInspectionPanel(inspection)}
      ${renderHeaderPanel(headers)}
      ${renderReputationPanel(reputation)}
      ${urlPanel(
        "07",
        "Detailed findings",
        `${findings.length} finding(s) · ${highFindings} high or critical`,
        renderFindingsByCategory(findings),
        true
      )}
      ${renderPrecautions(precautions)}
      <div class="result-meta">
        <span>HOST ${escapeHtml(safeText(domain.host))}</span>
        <span>SCHEME ${escapeHtml(String(domain.scheme || "").toUpperCase())}</span>
        <span>PORT ${escapeHtml(String(domain.port ?? "—"))}</span>
        <span>DNS ${escapeHtml(humanDnsStatus(dns.status).toUpperCase())}</span>
        <span>LIVE ${escapeHtml(String(result.meta && result.meta.live_inspection ? "YES" : "NO"))}</span>
        <span>REPUTATION ${escapeHtml(humanReputationStatus(reputation.status).toUpperCase())}</span>
      </div>
    `;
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
    renderLoading(urlResult, "Validating domain and inspecting safely");

    try {
      const data = await postJson("/api/analyze/url", { url });
      renderUrlResult(urlResult, data.result);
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
