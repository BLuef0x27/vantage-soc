// Vantage Cockpit — read-only. Renders the dual graph + findings the broker
// derives by replaying its own append-only logs. No external dependencies.
//
// Served by the broker at /cockpit/, so the API is same-origin. Override with
// ?api=http://host:port for local development against a remote broker.
"use strict";

const API = new URLSearchParams(location.search).get("api") || "";
const state = { graph: null, selected: null };

const byId = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

async function fetchJSON(path) {
  const res = await fetch(API + path, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${path} → ${res.status}`);
  return res.json();
}

function showError(msg) {
  const e = byId("error");
  e.textContent = msg;
  e.hidden = false;
  setTimeout(() => (e.hidden = true), 6000);
}

// ---- rendering --------------------------------------------------------------

function renderStats(stats = {}) {
  const items = [
    ["entities", "Assets"],
    ["investigation_nodes", "Investig."],
    ["findings", "Findings"],
    ["actions", "Actions"],
    ["anchors", "Anchors"],
  ];
  byId("stats").innerHTML = items
    .map(([k, label]) => `<div class="stat"><b>${stats[k] ?? 0}</b><span>${label}</span></div>`)
    .join("");
}

function findingNodeFor(caseId) {
  return (state.graph.nodes || []).find((n) => n.id === `finding:${caseId}`);
}

function renderMissions() {
  const cases = (state.graph.nodes || []).filter((n) => n.kind === "case");
  const ul = byId("missions");
  if (!cases.length) {
    ul.innerHTML = `<li class="empty">No missions yet.</li>`;
    return;
  }
  ul.innerHTML = cases
    .map((c) => {
      const id = c.attrs?.case_id || c.id.replace(/^case:/, "");
      const f = findingNodeFor(id);
      const disp = f?.attrs?.disposition
        ? `<span class="disp ${esc(f.attrs.disposition)}">${esc(f.attrs.disposition)}</span>`
        : "";
      const active = state.selected === id ? " is-active" : "";
      return `<li class="mission${active}" data-case="${esc(id)}"><span class="id">${esc(id)}</span>${disp}</li>`;
    })
    .join("");
  ul.querySelectorAll(".mission").forEach((li) =>
    li.addEventListener("click", () => selectCase(li.dataset.case))
  );
}

function chipEntity(e) {
  const t = esc(e.subtype || e.type || "");
  return `<span class="chip entity ${t}">${t}: ${esc(e.value)}</span>`;
}

function renderFindings(findings, fNode) {
  if (!findings.length) {
    if (fNode?.attrs?.disposition) {
      return `<div class="card"><h3>Finding</h3><span class="disp ${esc(fNode.attrs.disposition)}">${esc(fNode.attrs.disposition)}</span> — no detailed finding filed.</div>`;
    }
    return "";
  }
  const body = findings
    .map((f) => {
      const sev = esc((f.severity || "info").toLowerCase());
      const attack = (f.mitre || []).map((m) => `<span class="chip attack">${esc(m)}</span>`).join("");
      const ents = (f.entities || []).map(chipEntity).join("");
      const receipts = (f.evidence_audit_ids || []).join(", ");
      return `<div class="finding">
        <div class="row"><span class="sev ${sev}">${sev}</span><span class="summary">${esc(f.summary) || "(no summary)"}</span></div>
        <div class="chips">${attack}${ents}</div>
        ${receipts ? `<div class="receipts">receipts: ${esc(receipts)}</div>` : ""}
      </div>`;
    })
    .join("");
  return `<div class="card"><h3>Findings &amp; receipts</h3>${body}</div>`;
}

function renderFlow(nodes, edges) {
  const by = (id) => nodes.find((n) => n.id === id);
  const pivots = nodes.filter((n) => n.kind === "pivot");
  const actions = nodes.filter((n) => n.kind === "action");

  const pivotRows = pivots
    .map((p) => {
      const ev = edges.find((e) => e.src === p.id && e.rel === "produced");
      const count = ev ? by(ev.dst)?.attrs?.count ?? "?" : "?";
      const st = esc(p.attrs?.status || "ok");
      return `<div class="step"><span class="k">pivot</span>
        <span>${esc(p.attrs?.data_type || p.label)} · <b>${esc(count)}</b> hits</span>
        <span class="status ${st}">${st}</span>
        <span class="ref">${esc(p.attrs?.audit_id || "")}</span></div>`;
    })
    .join("");

  const actionRows = actions
    .map((a) => {
      const tgt = edges.find((e) => e.src === a.id && e.rel === "acts-on");
      const tv = tgt ? by(tgt.dst)?.attrs?.value : "";
      const st = esc(a.attrs?.status || "pending");
      const appr = a.attrs?.approver ? ` · ${esc(a.attrs.approver)}` : "";
      // two-person rule (BF4.1): show approvals / quorum when a quorum > 1 applies
      const q = Number(a.attrs?.quorum || 1);
      const n = Number(a.attrs?.approvals || 0);
      const quorum = q > 1 ? ` <span class="ref">${n}/${q} approvals</span>` : "";
      return `<div class="step"><span class="k">action</span>
        <span>${esc(a.attrs?.action || a.label)}${tv ? " → " + esc(tv) : ""}${appr}</span>${quorum}
        <span class="status ${st}">${st}</span></div>`;
    })
    .join("");

  if (!pivotRows && !actionRows) return "";
  return `<div class="card"><h3>Investigation &amp; response</h3><div class="flow">${pivotRows}${actionRows}</div></div>`;
}

async function renderMission(caseId) {
  const host = byId("mission-detail");
  host.classList.remove("empty");
  host.innerHTML = "Loading…";
  try {
    const [sub, fres] = await Promise.all([
      fetchJSON(`/cases/${encodeURIComponent(caseId)}/graph`),
      fetchJSON(`/cases/${encodeURIComponent(caseId)}/findings`),
    ]);
    const nodes = sub.nodes || [];
    const edges = sub.edges || [];
    const fNode = nodes.find((n) => n.kind === "finding");
    const disp = fNode?.attrs?.disposition
      ? `<span class="disp ${esc(fNode.attrs.disposition)}">${esc(fNode.attrs.disposition)}</span>`
      : "";
    const tech = (fNode?.attrs?.technique || []).map((m) => `<span class="chip attack">${esc(m)}</span>`).join("");
    const ents = nodes.filter((n) => n.kind === "entity");
    const scope = ents.length
      ? `<div class="card"><h3>In scope</h3><div class="chips">${ents.map((e) => chipEntity(e.attrs || {})).join("")}</div></div>`
      : "";

    host.innerHTML = `
      <div class="mission-head"><span class="big">${esc(caseId)}</span>${disp}</div>
      ${tech ? `<div class="chips" style="margin-bottom:14px">${tech}</div>` : ""}
      ${renderFindings(fres.findings || [], fNode)}
      ${renderFlow(nodes, edges)}
      ${scope}
    `;
  } catch (err) {
    host.innerHTML = `<div class="empty">Could not load mission ${esc(caseId)}.</div>`;
    showError(err.message);
  }
}

function renderAssets() {
  const nodes = state.graph.nodes || [];
  const edges = state.graph.edges || [];
  const ents = nodes.filter((n) => n.kind === "entity");
  const host = byId("assets");
  if (!ents.length) {
    host.innerHTML = `<div class="empty">No assets observed yet.</div>`;
    return;
  }
  const valueOf = (id) => nodes.find((n) => n.id === id)?.attrs?.value || id;
  host.classList.remove("empty");
  host.innerHTML = `<div class="asset-grid">${ents
    .map((e) => {
      const co = edges
        .filter((x) => x.rel === "co-in-case" && (x.src === e.id || x.dst === e.id))
        .map((x) => valueOf(x.src === e.id ? x.dst : x.src));
      const rel = co.length ? `<div class="rel">seen with: ${esc([...new Set(co)].join(", "))}</div>` : "";
      const t = esc(e.attrs?.subtype || "");
      return `<div class="asset"><span class="chip entity ${t}">${t}</span><div class="val">${esc(e.attrs?.value)}</div>${rel}</div>`;
    })
    .join("")}</div>`;
}

// ---- wiring -----------------------------------------------------------------

async function selectCase(caseId) {
  state.selected = caseId;
  renderMissions();
  switchTab("mission");
  await renderMission(caseId);
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("is-active", t.dataset.tab === name));
  document.querySelectorAll(".tabpane").forEach((p) => p.classList.toggle("is-active", p.id === `tab-${name}`));
}

async function load() {
  try {
    state.graph = await fetchJSON("/graph");
    renderStats(state.graph.stats);
    renderMissions();
    renderAssets();
    if (state.selected && (state.graph.nodes || []).some((n) => n.id === `case:${state.selected}`)) {
      await renderMission(state.selected);
    }
  } catch (err) {
    showError(`Cannot reach the broker: ${err.message}`);
  }
}

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => switchTab(t.dataset.tab)));
byId("refresh").addEventListener("click", load);
load();
