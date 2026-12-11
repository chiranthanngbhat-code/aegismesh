/* AegisMesh Frontend Control Plane */

const state = {
  dashboard: null,
  events: [],
  scenarios: [],
  hitl: [],
  policies: [],
  signatures: [],
  ledger: { blocks: [], verification: null },
  selectedEventId: null,
  decisionFilter: "",
  activeTab: "overview",
};

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function shortHash(h) {
  if (!h) return "—";
  return `${h.slice(0, 10)}…${h.slice(-6)}`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch {
    return iso;
  }
}

function showToast(message) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3600);
}

async function apiFetch(url, options = {}) {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data;
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    const isActive = btn.dataset.tab === tabName;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", String(isActive));
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${tabName}`);
  });
}

function renderKpis(dash) {
  const k = dash.kpis;
  const ledger = dash.ledger_status;

  document.getElementById("kpi-total").textContent = k.total_events;
  document.getElementById("kpi-allowed-meta").textContent =
    `${k.allowed_count} allowed · ${k.redacted_count} redacted`;
  document.getElementById("kpi-block-rate").textContent = `${k.block_rate_pct}%`;
  document.getElementById("kpi-blocked-meta").textContent = `${k.blocked_count} blocked requests`;
  document.getElementById("kpi-latency").textContent = `${k.avg_latency_ms} ms`;
  document.getElementById("kpi-hitl").textContent = k.pending_hitl;
  document.getElementById("nav-hitl-badge").textContent = k.pending_hitl;
  document.getElementById("kpi-avg-risk").textContent = `Avg risk score: ${k.avg_risk_score} / 100`;

  const ledgerEl = document.getElementById("kpi-ledger-state");
  const topPill = document.getElementById("topbar-ledger-pill");
  const topText = document.getElementById("topbar-ledger-text");

  if (ledger.valid) {
    ledgerEl.textContent = "VERIFIED";
    ledgerEl.className = "kpi-value accent-ok";
    topPill.className = "ledger-pill verified";
    topText.textContent = `Chain Verified (${ledger.total_blocks} blks)`;
  } else {
    ledgerEl.textContent = "TAMPERED";
    ledgerEl.className = "kpi-value accent-danger";
    topPill.className = "ledger-pill tampered";
    topText.textContent = `Tamper @ #${ledger.tampered_seq}`;
  }
  document.getElementById("kpi-merkle-root").textContent = `root: ${shortHash(ledger.latest_merkle_root)}`;
}

function updateTopology(event) {
  if (!event) return;
  const details = event.details || {};
  const flags = details.flags || {};

  document.getElementById("topology-last-event").textContent =
    `Latest: ${event.id} (${event.decision})`;
  document.getElementById("svg-agent-name").textContent = event.agent_id;
  document.getElementById("svg-tool-name").textContent = `tool: ${event.tool_name}`;
  document.getElementById("svg-session-name").textContent = `sess: ${event.session_id.slice(0, 14)}`;

  const setNodeState = (id, cls) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.remove("state-ok", "state-warn", "state-danger", "state-info");
    if (cls) el.classList.add(cls);
  };

  setNodeState("node-agent", "state-info");
  setNodeState("node-l1", flags.obfuscation_detected ? "state-warn" : "state-ok");
  document.getElementById("svg-l1-state").textContent = flags.obfuscation_detected ? "Obfuscation Hit" : "Clean Text";

  setNodeState("node-l2", (flags.injection_detected || flags.destructive_ops || flags.exfiltration_risk) ? "state-danger" : "state-ok");
  document.getElementById("svg-l2-state").textContent =
    flags.injection_detected ? "Injection Hit" : flags.destructive_ops ? "SQL/Shell Hit" : "No Threat Hit";

  setNodeState("node-l3", flags.pii_detected ? "state-info" : "state-ok");
  document.getElementById("svg-l3-state").textContent = flags.pii_detected ? "PII Redacted" : "No PII Leak";

  const rbacHit = (details.findings || []).some((f) => f.layer === "L4_CAPABILITY_RBAC" || f.layer === "L4_BLAST_RADIUS");
  setNodeState("node-l4", rbacHit ? "state-danger" : "state-ok");
  document.getElementById("svg-l4-state").textContent = rbacHit ? "Boundary Hit" : "Within Budget";

  const decState =
    event.decision === "BLOCK"
      ? "state-danger"
      : event.decision === "REQUIRE_HITL"
      ? "state-warn"
      : event.decision === "REDACT_AND_ALLOW"
      ? "state-info"
      : "state-ok";
  setNodeState("node-decision", decState);
  document.getElementById("svg-decision-label").textContent = event.decision;
  document.getElementById("svg-risk-label").textContent = `Risk: ${event.risk_score} / 100`;
}

function renderAgents(agents) {
  const el = document.getElementById("agent-fleet-list");
  el.innerHTML = agents
    .map(
      (ag) => `
    <div class="agent-card">
      <div class="agent-top">
        <div class="agent-title">${esc(ag.name)}</div>
        <div class="agent-role">${esc(ag.id)}</div>
      </div>
      <div class="agent-tools">
        ${ag.allowed_tools.map((t) => `<span class="tool-chip">${esc(t)}</span>`).join("")}
      </div>
      <div class="agent-foot">
        <span>Calls: <strong>${ag.total_calls}</strong></span>
        <span>Avg Risk: <strong>${ag.avg_risk}</strong></span>
        <span>Budget: <strong>${ag.risk_budget}</strong></span>
      </div>
    </div>
  `
    )
    .join("");

  const select = document.getElementById("lab-agent");
  const prev = select.value;
  select.innerHTML = agents
    .map((ag) => `<option value="${esc(ag.id)}">${esc(ag.name)} (${esc(ag.id)})</option>`)
    .join("");
  if (prev) select.value = prev;
}

function renderLayerBreakdown(breakdown) {
  const el = document.getElementById("layer-breakdown-list");
  const entries = Object.entries(breakdown || {}).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    el.innerHTML = `<div class="xray-empty">No threat layers triggered yet.</div>`;
    return;
  }
  const maxVal = Math.max(...entries.map(([, v]) => v), 1);
  el.innerHTML = entries
    .map(([layer, count]) => {
      const pct = Math.round((count / maxVal) * 100);
      return `
      <div class="bar-item">
        <div class="bar-head">
          <span class="mono">${esc(layer)}</span>
          <strong>${count} triggers</strong>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>
    `;
    })
    .join("");
}

function renderXRayHtml(event, ledgerBlock = null) {
  const details = event.details || {};
  const findings = details.findings || [];
  const semanticMatches = details.semantic_matches || [];
  const decoded = details.decoded_payloads || [];
  const riskColor =
    event.risk_score >= 70 ? "var(--danger)" : event.risk_score >= 40 ? "var(--warn)" : "var(--ok)";

  return `
    <div class="xray-head">
      <div>
        <div class="mono" style="color:var(--text-dim)">${esc(event.id)} · ${esc(event.latency_ms)} ms</div>
        <div style="font-weight:700;font-size:15px;margin-top:2px">${esc(event.agent_id)} → <span class="mono">${esc(event.tool_name)}</span></div>
      </div>
      <div style="display:flex;align-items:center;gap:10px">
        <span class="risk-pill" style="color:${riskColor}">Risk ${event.risk_score}/100</span>
        <span class="badge badge-${esc(event.decision)}">${esc(event.decision)}</span>
      </div>
    </div>

    ${
      ledgerBlock
        ? `<div class="xray-section">
             <div class="xray-section-title">Cryptographic Receipt</div>
             <div class="code-box">Block: ${esc(ledgerBlock.block_id)} (seq #${ledgerBlock.seq_no})
Block Hash: ${esc(ledgerBlock.block_hash)}
Merkle Root: ${esc(ledgerBlock.merkle_root)}</div>
           </div>`
        : ""
    }

    <div class="xray-section">
      <div class="xray-section-title">Sanitized Prompt &amp; Tool Arguments</div>
      <div class="code-box">Prompt: ${esc(event.sanitized_prompt)}
Args: ${esc(event.sanitized_args)}</div>
    </div>

    ${
      decoded.length
        ? `<div class="xray-section">
             <div class="xray-section-title">L1 Recursive Base64 / Hex Decoded Payload</div>
             <div class="code-box" style="border-color:var(--warn)">${decoded.map((d) => esc(d)).join("\n---\n")}</div>
           </div>`
        : ""
    }

    <div class="xray-section">
      <div class="xray-section-title">Triggered Security Findings (${findings.length})</div>
      ${
        findings.length
          ? findings
              .map(
                (f) => `
          <div class="finding-card">
            <div class="finding-top">
              <span>${esc(f.title)}</span>
              <span class="mono" style="color:var(--accent)">${esc(f.layer)} · +${f.severity}</span>
            </div>
            <div class="finding-detail">${esc(f.detail)}</div>
          </div>`
              )
              .join("")
          : `<div class="finding-detail">Zero threat indicators detected. Request satisfied all capability and DLP checks.</div>`
      }
    </div>

    ${
      semanticMatches.length
        ? `<div class="xray-section">
             <div class="xray-section-title">L2 TF-IDF Cosine Vector Matches</div>
             ${semanticMatches
               .map(
                 (m) => `
               <div class="finding-card">
                 <div class="finding-top">
                   <span>${esc(m.label)} (${esc(m.sig_id)})</span>
                   <span class="mono">cos = ${Number(m.similarity).toFixed(3)}</span>
                 </div>
                 <div class="finding-detail">Category: ${esc(m.category)} · Signature severity: ${m.severity}</div>
               </div>`
               )
               .join("")}
           </div>`
        : ""
    }
  `;
}

function renderEventsTable(events) {
  const tbody = document.getElementById("events-tbody");
  const filtered = state.decisionFilter
    ? events.filter((e) => e.decision === state.decisionFilter)
    : events;

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="xray-empty">No events match this filter.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map(
      (ev) => `
    <tr data-event-id="${esc(ev.id)}" class="${state.selectedEventId === ev.id ? "selected" : ""}">
      <td class="mono">${esc(ev.id)}</td>
      <td>${esc(ev.agent_id)}</td>
      <td class="mono">${esc(ev.tool_name)}</td>
      <td class="risk-pill">${ev.risk_score}</td>
      <td><span class="badge badge-${esc(ev.decision)}">${esc(ev.decision)}</span></td>
      <td class="mono">${ev.latency_ms}ms</td>
      <td class="mono">${fmtTime(ev.created_at)}</td>
    </tr>
  `
    )
    .join("");

  tbody.querySelectorAll("tr[data-event-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const id = row.dataset.eventId;
      state.selectedEventId = id;
      const found = events.find((e) => e.id === id);
      if (found) {
        document.getElementById("overview-xray").innerHTML = renderXRayHtml(found);
        updateTopology(found);
      }
      renderEventsTable(events);
    });
  });

  if (!state.selectedEventId && filtered.length) {
    state.selectedEventId = filtered[0].id;
    document.getElementById("overview-xray").innerHTML = renderXRayHtml(filtered[0]);
    updateTopology(filtered[0]);
    const firstRow = tbody.querySelector("tr[data-event-id]");
    if (firstRow) firstRow.classList.add("selected");
  }
}

function renderScenarios(scenarios) {
  const el = document.getElementById("scenario-list");
  el.innerHTML = scenarios
    .map(
      (scn) => `
    <div class="scenario-card">
      <div class="scenario-top">
        <div class="scenario-title">${esc(scn.title)}</div>
        <span class="badge badge-${
          scn.severity_hint === "block"
            ? "BLOCK"
            : scn.severity_hint === "hitl"
            ? "REQUIRE_HITL"
            : scn.severity_hint === "redact"
            ? "REDACT_AND_ALLOW"
            : "ALLOW"
        }">${esc(scn.badge)}</span>
      </div>
      <div class="scenario-desc">${esc(scn.explanation)}</div>
      <div class="mono" style="color:var(--text-dim)">${esc(scn.agent_id)} → ${esc(scn.tool_name)}</div>
      <div class="scenario-actions">
        <button class="btn btn-ghost btn-sm" data-load-scn="${esc(scn.id)}">Load into Form</button>
        <button class="btn btn-primary btn-sm" data-run-scn="${esc(scn.id)}">Run Live Attack</button>
      </div>
    </div>
  `
    )
    .join("");

  el.querySelectorAll("[data-load-scn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const scn = scenarios.find((s) => s.id === btn.dataset.loadScn);
      if (scn) fillLabForm(scn);
    });
  });

  el.querySelectorAll("[data-run-scn]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scn = scenarios.find((s) => s.id === btn.dataset.runScn);
      if (!scn) return;
      fillLabForm(scn);
      await executeInspection(scn.agent_id, scn.session_id, scn.tool_name, scn.prompt, scn.args);
    });
  });
}

function fillLabForm(scn) {
  document.getElementById("lab-agent").value = scn.agent_id;
  document.getElementById("lab-tool").value = scn.tool_name;
  document.getElementById("lab-session").value = scn.session_id;
  document.getElementById("lab-prompt").value = scn.prompt;
  document.getElementById("lab-args").value = scn.args;
}

async function executeInspection(agentId, sessionId, toolName, prompt, args) {
  const resultBox = document.getElementById("lab-result");
  resultBox.innerHTML = `<div class="xray-empty">Inspecting through 4-layer zero-trust engine...</div>`;
  try {
    const res = await apiFetch("/api/inspect", {
      method: "POST",
      body: JSON.stringify({
        agent_id: agentId,
        session_id: sessionId,
        tool_name: toolName,
        prompt,
        args,
      }),
    });
    resultBox.innerHTML = renderXRayHtml(res.event, res.ledger_block);
    state.selectedEventId = res.event.id;
    updateTopology(res.event);
    showToast(`Firewall Verdict: ${res.event.decision} (Risk ${res.event.risk_score}/100)`);
    await refreshAll();
  } catch (err) {
    resultBox.innerHTML = `<div class="xray-empty" style="color:var(--danger)">Error: ${esc(err.message)}</div>`;
  }
}

function renderHitl(items) {
  const el = document.getElementById("hitl-list");
  if (!items.length) {
    el.innerHTML = `<div class="xray-empty">No HITL approval requests recorded.</div>`;
    return;
  }

  el.innerHTML = items
    .map(
      (item) => `
    <div class="hitl-card">
      <div class="hitl-head">
        <div>
          <span class="mono" style="color:var(--text-dim)">${esc(item.id)} · Event ${esc(item.event_id)}</span>
          <div style="font-weight:700;font-size:14.5px;margin-top:2px">
            ${esc(item.agent_name)} (<span class="mono">${esc(item.agent_id)}</span>) → <span class="mono">${esc(item.tool_name)}</span>
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="risk-pill">Risk ${item.risk_score}/100</span>
          <span class="badge badge-${esc(item.status)}">${esc(item.status)}</span>
        </div>
      </div>
      <div class="finding-detail" style="margin-top:6px"><strong>Trigger Reason:</strong> ${esc(item.reason)}</div>
      <div class="code-box" style="margin-top:8px">Prompt: ${esc(item.raw_prompt)}
Sanitized Args: ${esc(item.sanitized_args)}</div>
      ${
        item.status === "PENDING"
          ? `<div class="hitl-controls">
               <input type="text" id="note-${esc(item.id)}" placeholder="Security officer justification note..." />
               <button class="btn btn-ok btn-sm" data-hitl-act="APPROVED" data-hitl-id="${esc(item.id)}">Approve &amp; Seal</button>
               <button class="btn btn-danger btn-sm" data-hitl-act="REJECTED" data-hitl-id="${esc(item.id)}">Reject &amp; Seal</button>
             </div>`
          : `<div class="finding-detail" style="margin-top:8px">
               <strong>Resolution:</strong> ${esc(item.status)} at ${fmtTime(item.resolved_at)} — ${esc(item.reviewer_note || "")}
             </div>`
      }
    </div>
  `
    )
    .join("");

  el.querySelectorAll("[data-hitl-act]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const hitlId = btn.dataset.hitlId;
      const resolution = btn.dataset.hitlAct;
      const noteEl = document.getElementById(`note-${hitlId}`);
      const reviewerNote = noteEl ? noteEl.value : "";
      try {
        await apiFetch(`/api/hitl/${encodeURIComponent(hitlId)}/resolve`, {
          method: "POST",
          body: JSON.stringify({ resolution, reviewer_note: reviewerNote }),
        });
        showToast(`HITL ${hitlId} marked ${resolution} and sealed in Merkle ledger.`);
        await refreshAll();
      } catch (err) {
        showToast(`Failed: ${err.message}`);
      }
    });
  });
}

function renderLedger(data) {
  const banner = document.getElementById("ledger-verify-banner");
  const v = data.verification;
  if (v.valid) {
    banner.className = "verify-banner ok";
    banner.innerHTML = `<strong>CRYPTOGRAPHIC CHAIN VERIFIED:</strong> ${v.verified_blocks}/${v.total_blocks} blocks validated in <strong>${v.checked_in_ms} ms</strong> · Merkle Root: <span class="mono">${esc(v.latest_merkle_root)}</span>`;
  } else {
    banner.className = "verify-banner tampered";
    banner.innerHTML = `<strong>TAMPERING DETECTED AT BLOCK #${v.tampered_seq}:</strong> ${esc(v.errors.slice(0, 2).join(" | "))} (checked in ${v.checked_in_ms} ms)`;
  }

  const tbody = document.getElementById("ledger-tbody");
  tbody.innerHTML = data.blocks
    .map(
      (b) => `
    <tr class="${!v.valid && v.tampered_seq === b.seq_no ? "tampered-row" : ""}">
      <td class="mono">#${b.seq_no}</td>
      <td class="mono">${esc(b.block_id)}</td>
      <td class="mono">${esc(b.event_type)}</td>
      <td class="mono">${esc(b.actor)}</td>
      <td>${esc(b.summary)}</td>
      <td class="mono">${shortHash(b.prev_hash)}</td>
      <td class="mono">${shortHash(b.block_hash)}</td>
      <td class="mono">${shortHash(b.merkle_root)}</td>
    </tr>
  `
    )
    .join("");
}

function renderPolicies(policies) {
  const el = document.getElementById("policies-list");
  el.innerHTML = policies
    .map(
      (p) => `
    <div class="policy-card">
      <div class="policy-head">
        <div>
          <span class="mono" style="color:var(--text-dim)">${esc(p.id)} · priority ${p.priority}</span>
          <div style="font-weight:600;margin-top:2px">${esc(p.name)}</div>
        </div>
        <div style="display:flex;align-items:center;gap:10px">
          <span class="badge badge-${esc(p.action)}">${esc(p.action)}</span>
          <label class="switch">
            <input type="checkbox" ${p.enabled ? "checked" : ""} data-toggle-pol="${esc(p.id)}" />
            <span>${p.enabled ? "On" : "Off"}</span>
          </label>
        </div>
      </div>
      <div class="finding-detail" style="margin-top:6px">${esc(p.description)}</div>
      <div class="mono" style="color:var(--text-dim);margin-top:6px">
        role=${esc(p.agent_role)} · tools=${esc(p.tool_pattern)} · cond=${esc(p.condition_type)}${p.condition_type === "risk_threshold" ? `>=${p.threshold}` : ""}
      </div>
    </div>
  `
    )
    .join("");

  el.querySelectorAll("[data-toggle-pol]").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const polId = chk.dataset.togglePol;
      try {
        await apiFetch(`/api/policies/${encodeURIComponent(polId)}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: chk.checked }),
        });
        showToast(`Policy ${polId} ${chk.checked ? "enabled" : "disabled"}.`);
        await refreshAll();
      } catch (err) {
        showToast(`Error: ${err.message}`);
      }
    });
  });
}

function renderSignatures(signatures) {
  const el = document.getElementById("signatures-list");
  el.innerHTML = signatures
    .map(
      (s) => `
    <div class="sig-card">
      <div class="sig-head">
        <div>
          <span class="mono" style="color:var(--accent)">${esc(s.id)} · ${esc(s.category)}</span>
          <div style="font-weight:600;margin-top:2px">${esc(s.label)}</div>
        </div>
        <span class="risk-pill">Severity ${s.severity}</span>
      </div>
      <div class="code-box" style="margin-top:8px">${esc(s.pattern_text)}</div>
    </div>
  `
    )
    .join("");
}

async function refreshAll() {
  const [dash, scns, hitl, pols, sigs, ledger] = await Promise.all([
    apiFetch("/api/dashboard"),
    apiFetch("/api/scenarios"),
    apiFetch("/api/hitl"),
    apiFetch("/api/policies"),
    apiFetch("/api/signatures"),
    apiFetch("/api/ledger"),
  ]);

  state.dashboard = dash;
  state.events = dash.recent_events;
  state.scenarios = scns.scenarios;
  state.hitl = hitl.items;
  state.policies = pols.policies;
  state.signatures = sigs.signatures;
  state.ledger = ledger;

  renderKpis(dash);
  renderAgents(dash.agents);
  renderLayerBreakdown(dash.layer_breakdown);
  renderEventsTable(dash.recent_events);
  renderScenarios(scns.scenarios);
  renderHitl(hitl.items);
  renderLedger(ledger);
  renderPolicies(pols.policies);
  renderSignatures(sigs.signatures);
}

function initTheme() {
  const saved = localStorage.getItem("aegismesh-theme") || "dark";
  document.documentElement.setAttribute("data-theme", saved);
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("aegismesh-theme", next);
  });
}

function initEventStream() {
  if (typeof EventSource === "undefined") return;
  const es = new EventSource("/api/stream");
  es.onmessage = (evt) => {
    try {
      const msg = JSON.parse(evt.data);
      if (msg.type && msg.type !== "connected") {
        refreshAll();
      }
    } catch {
      // Ignore keepalive or malformed frame
    }
  };
  es.onerror = () => {
    document.getElementById("sse-status").style.opacity = "0.65";
  };
  es.onopen = () => {
    document.getElementById("sse-status").style.opacity = "1";
  };
}

function bindEvents() {
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("quick-open-lab").addEventListener("click", () => switchTab("lab"));
  document.getElementById("topbar-ledger-pill").addEventListener("click", () => switchTab("ledger"));

  document.querySelectorAll("#event-filters .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#event-filters .filter-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.decisionFilter = btn.dataset.decision || "";
      renderEventsTable(state.events);
    });
  });

  document.getElementById("inspect-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await executeInspection(
      document.getElementById("lab-agent").value,
      document.getElementById("lab-session").value,
      document.getElementById("lab-tool").value,
      document.getElementById("lab-prompt").value,
      document.getElementById("lab-args").value
    );
  });

  document.getElementById("lab-clear-btn").addEventListener("click", () => {
    document.getElementById("lab-tool").value = "";
    document.getElementById("lab-prompt").value = "";
    document.getElementById("lab-args").value = "";
  });

  document.getElementById("refresh-hitl-btn").addEventListener("click", refreshAll);

  document.getElementById("verify-ledger-btn").addEventListener("click", async () => {
    const v = await apiFetch("/api/ledger/verify");
    showToast(v.valid ? `All ${v.total_blocks} blocks verified in ${v.checked_in_ms} ms` : `Tampering found at block #${v.tampered_seq}!`);
    await refreshAll();
  });

  document.getElementById("tamper-demo-btn").addEventListener("click", async () => {
    const res = await apiFetch("/api/ledger/tamper-demo", { method: "POST", body: "{}" });
    showToast(`Simulated insider tampering on block #${res.tampered_seq}!`);
    await refreshAll();
  });

  document.getElementById("restore-demo-btn").addEventListener("click", async () => {
    await apiFetch("/api/ledger/restore-demo", { method: "POST", body: "{}" });
    showToast("Authentic ledger records restored & re-verified.");
    await refreshAll();
  });

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/policies", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("pol-name").value,
          condition_type: document.getElementById("pol-condition").value,
          tool_pattern: document.getElementById("pol-tools").value,
          threshold: Number(document.getElementById("pol-threshold").value),
          action: document.getElementById("pol-action").value,
        }),
      });
      document.getElementById("pol-name").value = "";
      showToast("Policy created and sealed in Merkle ledger.");
      await refreshAll();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  });

  document.getElementById("signature-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/signatures", {
        method: "POST",
        body: JSON.stringify({
          category: document.getElementById("sig-category").value,
          label: document.getElementById("sig-label").value,
          severity: Number(document.getElementById("sig-severity").value),
          pattern_text: document.getElementById("sig-pattern").value,
        }),
      });
      document.getElementById("sig-label").value = "";
      document.getElementById("sig-pattern").value = "";
      showToast("Threat vector added & TF-IDF cosine index rebuilt.");
      await refreshAll();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initTheme();
  bindEvents();
  await refreshAll();
  initEventStream();
});
