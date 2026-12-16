/* Squall controller dashboard — vanilla JS, no dependencies.
 *
 * Hash-routed multi-page console: #/overview #/fleet #/attacks #/campaigns
 * #/metrics #/logs. Initial state via /api/*, then live updates via SSE
 * /events (events: hello | topology | metrics | attacks | log).
 */
"use strict";

// Fallback list; the live registry (/api/methods) replaces it at boot so the
// dropdown always matches what the fleet actually accepts (plugins included).
let METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "H2", "WS",
               "SLOWLORIS", "SYN", "ACK", "FIN", "RST", "CONNECT",
               "UDP", "ICMP", "DNS", "MCHANDSHAKE", "MCLOGIN", "MCPING"];
const MAX_POINTS = 120;
const LOG_RING = 500;

const PAGES = ["overview", "fleet", "attacks", "campaigns", "metrics", "logs"];

// Shared secret from controller.toml [api] token (empty = open). Passed as a
// query parameter so it rides on fetch AND EventSource alike (SSE can't set
// headers). Copy it from the controller banner, or bookmark ?token=…
const TOKEN = new URLSearchParams(location.search).get("token") || "";
function apiUrl(u) {
  if (!TOKEN) return u;
  return u + (u.includes("?") ? "&" : "?")
         + "token=" + encodeURIComponent(TOKEN);
}

const state = {
  page: "overview",
  topology: { nodes: [], clients: [] },
  attacks: [],
  campaigns: [],
  runs: [],
  logs: [],                       // ring of {ts, level, msg}
  logFilter: { level: "all", q: "" },
  selectedAttack: null,
  snaps: {},                      // attack_id -> last merged snapshot dict
  charts: {},                     // attack_id -> {t,rps,bytes,p95,p99,p50,lastBytes}
};

// --------------------------------------------------------------------------- //
// helpers
// --------------------------------------------------------------------------- //
const $ = (sel) => document.querySelector(sel);
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else n.setAttribute(k, v);
  }
  for (const kid of kids) n.appendChild(kid);
  return n;
};
const svgEl = (tag, attrs = {}) => {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
};
const fmtDur = (secs) => {
  const s = Math.max(0, Math.floor(secs));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(s / 3600)}h${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
};
const fmtAge = (started) => started ? fmtDur(Date.now() / 1000 - started) : "-";
const fmtUptime = (ts) => {
  if (!ts) return "-";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
};
const fmtTs = (ts) => {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  return d.toTimeString().slice(0, 8);
};
const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");

// --------------------------------------------------------------------------- //
// status bar + identity
// --------------------------------------------------------------------------- //
function renderStatus() {
  const t = state.topology;
  const nodes = t.nodes || [];
  const up = nodes.filter((m) => m.connected).length;
  $("#kpi-nodes").textContent = `${up}/${nodes.length}`;
  $("#kpi-clients").textContent = String((t.clients || []).length);
  const running = (state.attacks || []).filter((a) => a.status === "running").length;
  $("#kpi-attacks").textContent = String(running);
  const camps = state.campaigns || [];
  $("#kpi-campaigns").textContent =
    `${camps.filter((c) => c.enabled).length}/${camps.length}`;
  const id = $("#ctrl-id");
  if (id) id.textContent = t.controller_id || "controller";
}

// --------------------------------------------------------------------------- //
// topology (SVG) — rendered into every plot present
// --------------------------------------------------------------------------- //
function drawTopologyInto(svg, t) {
  const nodes = t.nodes || [];
  const clients = t.clients || [];
  svg.textContent = "";
  // Measure the real plot box: the viewBox follows it, so 1 unit = 1 css px
  // at any viewport size (labels stay crisp, the graph fills its frame).
  // Hidden pages measure 0 — fall back to the default frame then.
  const box = svg.getBoundingClientRect();
  const W = Math.max(320, Math.round(box.width) || 900);
  const H = Math.max(220, Math.round(box.height) || 340);
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const margin = Math.min(110, Math.max(40, W * 0.12));
  const ctrlY = Math.round(H * 0.16);
  const nodeY = Math.round(H * 0.44);
  const clientY = Math.round(H * 0.80);

  const controller = svgEl("g");
  controller.appendChild(svgEl("circle", { cx: W / 2, cy: ctrlY, r: 14,
    fill: "#ededed", stroke: "#0a0a0a", "stroke-width": 2 }));
  const controllerLabel = svgEl("text", { x: W / 2, y: ctrlY - 18, "text-anchor": "middle",
    fill: "#ededed", "font-size": 11, "font-weight": 600 });
  controllerLabel.textContent = t.controller_id || "controller";
  controller.appendChild(controllerLabel);
  svg.appendChild(controller);

  const nodePos = {};
  const n = Math.max(nodes.length, 1);
  // Node circles sit at the centre of each client fan's band (bands tile
  // the usable width), so a fan always belongs to its own node and edge
  // fans never hang off the canvas.
  const bandW = (W - 2 * margin) / n;
  nodes.forEach((m, i) => {
    const x = nodes.length === 1
      ? W / 2
      : margin + bandW / 2 + i * ((W - 2 * margin - bandW) / (n - 1));
    nodePos[m.addr] = { x, y: nodeY, node: m };
  });

  for (const m of nodes) {
    const p = nodePos[m.addr];
    svg.appendChild(svgEl("line", {
      x1: W / 2, y1: ctrlY + 14, x2: p.x, y2: p.y - 16,
      stroke: m.connected ? "#4d4d4d" : "#262626",
      "stroke-width": m.connected ? 1.75 : 1,
      "stroke-dasharray": m.connected ? "" : "4 4",
    }));
  }

  const seen = new Set();
  for (const m of nodes) {
    const p = nodePos[m.addr];
    for (const peer of m.peers || []) {
      const q = nodePos[peer];
      if (!q) continue;
      const key = [m.addr, peer].sort().join("|");
      if (seen.has(key)) continue;
      seen.add(key);
      svg.appendChild(svgEl("line", {
        x1: p.x, y1: p.y, x2: q.x, y2: q.y,
        stroke: "#ffb020", "stroke-width": 1.5,
        "stroke-dasharray": "6 4", opacity: 0.8,
      }));
    }
  }

  for (const m of nodes) {
    const p = nodePos[m.addr];
    const g = svgEl("g");
    g.appendChild(svgEl("circle", {
      cx: p.x, cy: p.y, r: 13,
      fill: m.connected ? "#ff6b2b" : "#4d4d4d",
      stroke: "#0a0a0a", "stroke-width": 2,
    }));
    const label = svgEl("text", {
      x: p.x, y: p.y - 20, "text-anchor": "middle",
      fill: m.connected ? "#a3a3a3" : "#5c5c5c", "font-size": 11,
    });
    label.textContent = m.node_id || m.addr;
    g.appendChild(label);
    svg.appendChild(g);
  }

  const byNode = {};
  for (const c of clients) (byNode[c.node_addr] ||= []).push(c);
  for (const [addr, list] of Object.entries(byNode)) {
    const p = nodePos[addr];
    if (!p) continue;
    const k = list.length;
    // Every node owns a horizontal band: centring a 20-client fan on the
    // node pushed the outer clients onto clamped canvas-edge stacks far
    // from their node. A per-node band keeps attribution honest and the
    // circles from overlapping; dense fans shrink + label by stride.
    const bandW = (W - 2 * margin) / Math.max(nodes.length, 1);
    // The band is centred on the node circle by construction above.
    const x0 = p.x;
    const spacing = Math.min(96, (bandW - 8) / Math.max(k, 1));
    const r = Math.max(2.5, Math.min(7, spacing * 0.35));
    const stride = spacing >= 40 ? 1 : Math.ceil(42 / Math.max(spacing, 4));
    list.forEach((c, j) => {
      const x = Math.max(x0 - bandW / 2 + 6,
                         Math.min(x0 + bandW / 2 - 6,
                                  x0 + (j - (k - 1) / 2) * spacing));
      const y = clientY + 14 * Math.cos((j - (k - 1) / 2) * 0.5);
      const alive = p.node.connected;
      svg.appendChild(svgEl("line", {
        x1: p.x, y1: p.y + 13, x2: x, y2: y - 8,
        stroke: alive ? "#2a7f8c" : "#262626", "stroke-width": 1,
      }));
      const g = svgEl("g");
      g.appendChild(svgEl("circle", {
        cx: x, cy: y, r,
        fill: "#0a0a0a",
        stroke: alive ? "#35c4dc" : "#4d4d4d", "stroke-width": 1.5,
      }));
      if (j % stride === 0) {
        const label = svgEl("text", {
          x, y: y + 20, "text-anchor": "middle",
          fill: alive ? "#7a7a7a" : "#5c5c5c", "font-size": 9.5,
        });
        const cid = c.client_id || "";
        label.textContent = cid.length > 10 ? cid.slice(0, 9) + "…" : cid;
        g.appendChild(label);
      }
      svg.appendChild(g);
    });
  }

  if (!nodes.length) {
    const label = svgEl("text", {
      x: W / 2, y: Math.round(H * 0.65), "text-anchor": "middle",
      fill: "#5c5c5c", "font-size": 13,
    });
    label.textContent = "no nodes connected yet";
    svg.appendChild(label);
  }
}

function renderTopology() {
  for (const sel of ["#topo-ov", "#topo-fl"]) {
    const svg = $(sel);
    if (svg) drawTopologyInto(svg, state.topology);
  }
  renderStatus();
  renderClientSelect();
}

// --------------------------------------------------------------------------- //
// fleet page: node cards + clients table
// --------------------------------------------------------------------------- //
function renderNodeCards() {
  const host = $("#node-cards");
  if (!host) return;
  host.textContent = "";
  const nodes = state.topology.nodes || [];
  if (!nodes.length) {
    host.appendChild(el("div", { class: "card" },
      el("div", { class: "card-title", text: "no nodes connected yet" })));
    return;
  }
  for (const m of nodes) {
    const card = el("div", { class: "card" });
    const head = el("div", { class: "card-head" },
      el("span", { class: "card-title", text: m.node_id || m.addr }));
    head.appendChild(el("span", {
      class: m.connected ? "node-up" : "node-down",
      text: m.connected ? "UP" : "DOWN",
    }));
    card.appendChild(head);
    const row = (k, v) => {
      const vs = el("span", { class: "v", text: String(v) });
      // Ellipsised values (mesh peer lists at fleet scale) get a tooltip.
      if (String(v).length > 24) vs.title = String(v);
      return card.appendChild(el("div", { class: "card-row" },
        el("span", { class: "k", text: k }), vs));
    };
    row("addr", m.addr);
    row("up for", m.connected && m.since ? fmtUptime(m.since) : "-");
    row("clients served", m.client_count ?? 0);
    row("mesh peers", (m.peers || []).join(", ") || "-");
    const load = Math.max(0, Math.min(1, m.load || 0));
    const bar = el("div", { class: "loadbar" },
      el("i", { style: `width:${(load * 100).toFixed(0)}%` }));
    card.appendChild(el("div", { class: "card-row" },
      el("span", { class: "k", text: "load" }),
      el("span", { class: "v", text: load.toFixed(2) })));
    card.appendChild(bar);
    host.appendChild(card);
  }
}

function renderClientsTables() {
  const clients = state.topology.clients || [];
  const ov = $("#clients-table tbody");
  if (ov) {
    ov.textContent = "";
    for (const c of clients) {
      const tr = el("tr");
      tr.appendChild(el("td", { class: "mono", text: c.client_id }));
      tr.appendChild(el("td", { class: "mono", text: c.node_id || "-" }));
      tr.appendChild(el("td", { class: "mono", text: c.addr || "-" }));
      tr.appendChild(el("td", { class: "num",
                                text: Number(c.load ?? 0).toFixed(2) }));
      ov.appendChild(tr);
    }
  }
  const nt = $("#nodes-table tbody");
  if (nt) {
    nt.textContent = "";
    const nodes = state.topology.nodes || [];
    for (const m of nodes) {
      const tr = el("tr");
      tr.appendChild(el("td", { class: "mono", text: m.node_id || m.addr }));
      tr.appendChild(el("td", { class: "mono", text: m.addr }));
      tr.appendChild(el("td", { class: m.connected ? "node-up" : "node-down",
                                text: m.connected ? "up" : "down" }));
      tr.appendChild(el("td", { class: "num", text: String(m.client_count ?? 0) }));
      tr.appendChild(el("td", { class: "mono cell-ell",
                                text: (m.peers || []).join(", ") || "-" }));
      nt.appendChild(tr);
    }
    if (!nodes.length) {
      nt.appendChild(el("tr", {},
        el("td", { colspan: 5, text: "(no nodes yet)",
                   class: "empty-row" })));
    }
  }
  const fl = $("#clients-fl tbody");
  if (fl) {
    fl.textContent = "";
    for (const c of clients) {
      const tr = el("tr");
      tr.appendChild(el("td", { class: "mono", text: c.client_id }));
      tr.appendChild(el("td", { class: "mono", text: c.node_id || "-" }));
      tr.appendChild(el("td", { class: "mono", text: c.addr || "-" }));
      tr.appendChild(el("td", { class: "mono", text: fmtUptime(c.since) }));
      const load = Math.max(0, Math.min(1, c.load || 0));
      const td = el("td");
      const cell = el("div", { class: "load-cell" });
      cell.appendChild(el("div", { class: "loadbar" },
        el("i", { style: `width:${(load * 100).toFixed(0)}%` })));
      cell.appendChild(el("span", { class: "load-num",
        text: load.toFixed(2), title: "client load" }));
      td.appendChild(cell);
      tr.appendChild(td);
      fl.appendChild(tr);
    }
  }
}

// --------------------------------------------------------------------------- //
// attacks: forms, tables, detail
// --------------------------------------------------------------------------- //
function renderClientSelect() {
  const sel = $("#f-client");
  if (!sel) return;
  const current = sel.value;
  sel.textContent = "";
  sel.appendChild(el("option", { value: "all", text: "all clients" }));
  const ids = (state.topology.clients || []).map((c) => c.client_id);
  for (const id of ids) {
    sel.appendChild(el("option", { value: id, text: id }));
  }
  sel.value = ids.includes(current) ? current : "all";
}

// why this attack ended in a non-ok status — surfaced as hover titles.
// One client: its reason verbatim. Many: a count line, because folding
// every client's reason into one string turns into a wall of text.
function statusHelp(a) {
  const errs = Object.entries(a.client_errors || {});
  if (errs.length === 1) return errs[0][1];
  if (errs.length) {
    return `${errs.length} clients failed — pick the row for per-client reasons`;
  }
  if (a.status === "lost") return "node link lost mid-attack";
  if (a.status === "unreachable") return "no live node connection";
  return "";
}

function attackRow(a, opts = {}) {
  const { age = false, compact = false } = opts;
  const tr = el("tr", {
    class: "clickable", "data-aid": a.attack_id, tabindex: "0",
    "aria-label": `attack ${a.attack_id}, ${a.status}`,
  });
  tr.appendChild(el("td", {
    class: "mono cell-id", text: a.attack_id,
    title: `${a.attack_id} · ${a.method || "?"} ${a.target || ""}` +
           ` · ${fmtAge(a.started)} ago`,
  }));
  const stTd = el("td", { class: `status-${a.status}`, text: a.status });
  const help = statusHelp(a);
  if (help) {
    stTd.title = help;
    stTd.classList.add("has-help");
  }
  tr.appendChild(stTd);
  if (!compact) {
    tr.appendChild(el("td", { class: "mono", text: a.method || "-" }));
    tr.appendChild(el("td", { class: "cell-ell", text: a.target || "-" }));
  }
  tr.appendChild(el("td", { class: "mono cell-ell", text: a.client || "-" }));
  if (age) {
    tr.appendChild(el("td", { class: "mono", text: fmtAge(a.started) }));
  }
  const td = el("td");
  if (a.status === "running") {
    td.appendChild(el("button", { class: "mini mini-stop",
                                  "data-stop": a.attack_id, text: "stop" }));
  }
  tr.appendChild(td);
  return tr;
}

function renderAttacksTables() {
  pruneState();
  const ov = $("#attacks-table tbody");
  if (ov) {
    ov.textContent = "";
    for (const a of state.attacks) ov.appendChild(attackRow(a, { compact: true }));
    if (!state.attacks.length) {
      ov.appendChild(el("tr", {},
        el("td", { colspan: 4, text: "(no attacks yet)",
                   class: "empty-row" })));
    }
  }
  const full = $("#attacks-full tbody");
  if (full) {
    full.textContent = "";
    for (const a of state.attacks) full.appendChild(attackRow(a, { age: true }));
    if (!state.attacks.length) {
      full.appendChild(el("tr", {},
        el("td", { colspan: 7, text: "(no attacks yet)",
                   class: "empty-row" })));
    }
  }
  for (const tr of document.querySelectorAll("tr[data-aid]")) {
    tr.classList.toggle("sel", tr.getAttribute("data-aid") ===
                                   state.selectedAttack);
  }
  renderAttackSelects();
  renderDetail();
  renderStatus();
}

function renderAttackSelects() {
  const running = state.attacks.filter((a) => a.status === "running");
  const pool = running.length ? running : state.attacks.slice(0, 10);
  for (const sel of [$("#attack-select"), $("#attack-select-m")]) {
    if (!sel) continue;
    const prev = sel.value;
    sel.textContent = "";
    sel.appendChild(el("option", { value: "",
      text: pool.length ? "(pick attack)" : "(none)" }));
    for (const a of pool) {
      sel.appendChild(el("option", {
        value: a.attack_id,
        text: `${a.attack_id} · ${a.method || "?"} ${a.target || ""}`.slice(0, 60),
      }));
    }
    if (prev && pool.some((a) => a.attack_id === prev)) sel.value = prev;
    else if (state.selectedAttack &&
             pool.some((a) => a.attack_id === state.selectedAttack)) {
      sel.value = state.selectedAttack;
    }
  }
}

function selectAttack(id) {
  state.selectedAttack = id || null;
  if (id) ensureChart(id);
  for (const sel of [$("#attack-select"), $("#attack-select-m")]) {
    if (!sel) continue;
    const has = id && [...sel.options].some((o) => o.value === id);
    sel.value = has ? id : "";
  }
  for (const tr of document.querySelectorAll("tr[data-aid]")) {
    tr.classList.toggle("sel", tr.getAttribute("data-aid") === id);
  }
  renderDetail();
  drawAllCharts();
  if (state.page === "metrics") loadRollups();
}

function detailCell(k, v) {
  return el("div", { class: "detail-cell" },
    el("span", { class: "k", text: k }),
    el("span", { class: "v", text: String(v) }));
}

function renderDetail() {
  const body = $("#detail-body");
  const hint = $("#detail-hint");
  if (!body) return;
  body.textContent = "";
  const a = (state.attacks || []).find((x) => x.attack_id === state.selectedAttack);
  if (!a) {
    if (hint) hint.textContent = "pick a row";
    body.appendChild(el("p", { class: "empty", text: "(no attack selected)" }));
    return;
  }
  if (hint) hint.textContent = a.attack_id;
  const snap = state.snaps[a.attack_id] || {};
  const lat = snap.latency || {};
  const grid = el("div", { class: "detail-grid" });
  grid.appendChild(detailCell("status", a.status));
  grid.appendChild(detailCell("method", a.method || "-"));
  grid.appendChild(detailCell("target", a.target || "-"));
  grid.appendChild(detailCell("clients", a.client || "-"));
  grid.appendChild(detailCell("started", fmtTs(a.started)));
  grid.appendChild(detailCell("age", a.ended
    ? `${fmtDur(a.ended - a.started)} runtime` : fmtAge(a.started)));
  body.appendChild(grid);

  const grid2 = el("div", { class: "detail-grid" });
  grid2.appendChild(detailCell("sent", fmtNum(snap.sent)));
  grid2.appendChild(detailCell("ok", fmtNum(snap.ok)));
  grid2.appendChild(detailCell("error", fmtNum(snap.error)));
  grid2.appendChild(detailCell("shed", fmtNum(snap.shed)));
  grid2.appendChild(detailCell("bytes in", fmtNum(snap.bytes_in)));
  grid2.appendChild(detailCell("bytes out", fmtNum(snap.bytes_out)));
  grid2.appendChild(detailCell("p50 / p95", `${lat.p50 ?? "-"} / ${lat.p95 ?? "-"} ms`));
  grid2.appendChild(detailCell("p99", `${lat.p99 ?? "-"} ms`));
  grid2.appendChild(detailCell("peak rps",
    snap.rate_rps != null ? Number(snap.rate_rps).toFixed(1) : "-"));
  body.appendChild(grid2);

  const per = a.per_client || {};
  if (Object.keys(per).length) {
    body.appendChild(el("div", { class: "detail-sub",
                                 text: "per-client status" }));
    const chips = el("div", { class: "chips" });
    const cerrs = a.client_errors || {};
    for (const [cid, st] of Object.entries(per)) {
      const chip = el("span", { class: `chip ${st}` },
        el("b", { text: cid }), el("span", { text: ` ${st}` }));
      if (cerrs[cid]) {
        chip.title = cerrs[cid];
        chip.classList.add("has-help");
      }
      chips.appendChild(chip);
    }
    body.appendChild(chips);
  }
}

// --------------------------------------------------------------------------- //
// campaigns + runs
// --------------------------------------------------------------------------- //
function schedText(s) {
  s = s || {};
  return s.kind + (s.kind === "interval" ? `:${s.interval_s}s`
            : s.kind === "cron" ? `:${s.time}` : "");
}

function renderCampaignsTables() {
  const camps = state.campaigns || [];
  const fill = (tbody, withCtl) => {
    if (!tbody) return;
    tbody.textContent = "";
    for (const c of camps) {
      const tr = el("tr");
      tr.appendChild(el("td", { text: c.name }));
      tr.appendChild(el("td", { class: c.enabled ? "state-on" : "state-off",
                                text: c.enabled ? "on" : "off" }));
      tr.appendChild(el("td", { class: "mono cell-ell",
                                text: schedText(c.schedule) }));
      tr.appendChild(el("td", { class: "num",
                                text: String((c.plan || []).length) }));
      if (withCtl) {
        tr.appendChild(el("td", { class: "mono",
                                  text: fmtTs(c.last_run_ts) }));
        tr.appendChild(el("td", { class: "mono",
                                  text: fmtTs(c.next_run_ts) }));
        const td = el("td");
        td.appendChild(el("button", { class: "mini mini-run",
          "data-camp-run": c.name, text: "run" }));
        td.appendChild(document.createTextNode(" "));
        td.appendChild(el("button", { class: "mini mini-stop",
          "data-camp-stop": c.name, text: "stop" }));
        td.appendChild(document.createTextNode(" "));
        td.appendChild(el("button", { class: "mini",
          "data-camp-toggle": c.name,
          text: c.enabled ? "off" : "on" }));
        td.appendChild(document.createTextNode(" "));
        td.appendChild(el("button", { class: "mini mini-del",
          "data-camp-del": c.name, text: "del" }));
        tr.appendChild(td);
      } else {
        tr.appendChild(el("td", { class: "mono cell-ell",
                                  text: fmtTs(c.next_run_ts) }));
      }
      tbody.appendChild(tr);
    }
    if (!camps.length) {
      tbody.appendChild(el("tr", {},
        el("td", { colspan: withCtl ? 7 : 5, text: "(no campaigns yet)",
                   class: "empty-row" })));
    }
  };
  fill($("#campaigns-table tbody"), false);
  fill($("#campaigns-fl tbody"), true);
  renderStatus();
}

function renderRuns() {
  const tbody = $("#runs-table tbody");
  if (!tbody) return;
  tbody.textContent = "";
  for (const r of state.runs || []) {
    const tr = el("tr");
    tr.appendChild(el("td", { class: "mono cell-id", text: r.id,
                              title: r.id }));
    tr.appendChild(el("td", { text: r.campaign || "-" }));
    tr.appendChild(el("td", { class: "mono", text: r.client_id || "-" }));
    tr.appendChild(el("td", { class: "mono", text: r.method || "-" }));
    tr.appendChild(el("td", { class: "cell-ell", text: r.url || "-" }));
    tr.appendChild(el("td", { class: `status-${r.status}`, text: r.status }));
    tr.appendChild(el("td", { class: "mono", text: fmtTs(r.started_ts) }));
    tr.appendChild(el("td", { class: "mono", text: fmtTs(r.ended_ts) }));
    tbody.appendChild(tr);
  }
  if (!(state.runs || []).length) {
    tbody.appendChild(el("tr", {},
      el("td", { colspan: 8, text: "(no runs yet)", class: "empty-row" })));
  }
}

async function refreshCampaignsRuns() {
  try {
    state.campaigns = await fetchJSON("/api/campaigns");
    renderCampaignsTables();
  } catch { /* keep last */ }
  try {
    state.runs = await fetchJSON("/api/runs?limit=60");
    renderRuns();
  } catch { /* keep last */ }
}

// --------------------------------------------------------------------------- //
// charts
// --------------------------------------------------------------------------- //
function ensureChart(attackId) {
  if (!attackId) return;
  if (!state.charts[attackId]) {
    state.charts[attackId] = { t: [], rps: [], bytes: [], p95: [], p99: [],
                               p50: [], lastBytes: null };
  }
}

// keep long-lived controllers bounded: charts/snapshots for the newest 20
// attacks only (the server prunes its own ledger the same way)
function pruneState() {
  const keep = new Set(state.attacks.slice(0, 20).map((a) => a.attack_id));
  for (const k of Object.keys(state.charts)) {
    if (!keep.has(k)) delete state.charts[k];
  }
  for (const k of Object.keys(state.snaps)) {
    if (!keep.has(k)) delete state.snaps[k];
  }
}

function pushMetrics(snap) {
  const id = snap.attack_id;
  state.snaps[id] = snap;
  ensureChart(id);
  const ch = state.charts[id];
  const now = Date.now() / 1000;
  const bytesTotal = (snap.bytes_in || 0) + (snap.bytes_out || 0);
  let bytesPerSec = 0;
  // Merged snapshots arrive in bursts (one event per client, ~2s tick):
  // adjacent events are milliseconds apart. Zeroing the rate on a tiny dt
  // collapsed the EMA to 0 between ticks; instead hold the last rate and
  // only re-sample on a spaced tick.
  if (ch.lastBytes) {
    const dt = now - ch.lastBytes.ts;
    if (dt > 0.5) {
      bytesPerSec = Math.max(0, (bytesTotal - ch.lastBytes.v) / dt);
      ch.lastBytes = { v: bytesTotal, ts: now };
    } else {
      bytesPerSec = ch.holdBps || 0;
    }
  } else {
    ch.lastBytes = { v: bytesTotal, ts: now };
  }
  ch.holdBps = bytesPerSec;
  // the raw delta between ~2s ticks is spiky (burst-then-idle); plot a
  // lightly smoothed series instead
  const prevB = ch.bytes.length ? ch.bytes[ch.bytes.length - 1] : null;
  if (prevB != null) bytesPerSec = prevB + 0.35 * (bytesPerSec - prevB);
  const lat = snap.latency || {};
  ch.t.push(now);
  ch.rps.push(snap.rate_rps || 0);
  ch.bytes.push(bytesPerSec);
  ch.p95.push(lat.p95 || 0);
  ch.p99.push(lat.p99 || 0);
  ch.p50.push(lat.p50 || 0);
  for (const key of ["t", "rps", "bytes", "p95", "p99", "p50"]) {
    if (ch[key].length > MAX_POINTS) ch[key].shift();
  }
  if (id === state.selectedAttack) drawAllCharts();
  if (state.page === "attacks") renderDetail();
}

function drawChart(canvas, values, color, unitFmt, opts = {}) {
  if (!canvas || !canvas.clientWidth) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  const h = canvas.clientHeight || parseInt(canvas.getAttribute("height"), 10) || 120;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);

  const max = Math.max(...values, ...(opts.extra ? opts.extra.values : []), 1e-9);
  ctx.strokeStyle = "#1f1f1f";
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) {
    const y = (h / 4) * i;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
  if (values.length < 2 && (!opts.extra || opts.extra.values.length < 2)) {
    ctx.fillStyle = "#5c5c5c";
    ctx.font = "11px monospace";
    ctx.fillText("waiting for metrics…", 8, h / 2);
    return;
  }
  const series = [{ values, color, dash: opts.dash || "", fill: opts.fill !== false }];
  if (opts.extra) series.push(opts.extra);
  for (const s of series) {
    if (s.values.length < 2) continue;
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    const dash = Array.isArray(s.dash)
      ? s.dash
      : String(s.dash || "").split(/\s+/).filter(Boolean).map(Number);
    ctx.setLineDash(dash);
    ctx.beginPath();
    s.values.forEach((v, i) => {
      const x = (i / (s.values.length - 1)) * (w - 8) + 4;
      const y = h - 6 - (v / max) * (h - 16);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.setLineDash([]);
    if (s.fill) {
      ctx.lineTo(w - 4, h - 4); ctx.lineTo(4, h - 4); ctx.closePath();
      ctx.fillStyle = s.color + "1a";
      ctx.fill();
    }
    const lv = s.values[s.values.length - 1];
    const ly = h - 6 - (lv / max) * (h - 16);
    ctx.beginPath();
    ctx.arc(w - 4, ly, 2.6, 0, Math.PI * 2);
    ctx.fillStyle = s.color;
    ctx.fill();
  }
  // axis label with a backdrop: it sits over the filled area, and the
  // hex-alpha fill makes raw grey text hard to read on top of it
  ctx.font = "10px monospace";
  const label = unitFmt(max);
  const tw = ctx.measureText(label).width;
  ctx.fillStyle = "rgba(12, 12, 12, 0.88)";       // --sunken, near-opaque
  ctx.fillRect(3, 1, tw + 8, 14);
  ctx.fillStyle = "#7a7a7a";
  ctx.fillText(label, 7, 12);
}

const fmtRps = (v) => `${v >= 1000 ? (v / 1000).toFixed(1) + "k" : v.toFixed(0)}`;
const fmtBytes = (v) => v >= 1e6 ? `${(v / 1e6).toFixed(1)} MB/s`
                         : v >= 1e3 ? `${(v / 1e3).toFixed(0)} kB/s`
                         : `${v.toFixed(0)} B/s`;
const fmtMs = (v) => `${v.toFixed(1)} ms`;

function setVals(prefix, ch) {
  const set = (id, txt) => {
    const n = document.getElementById(id);
    if (n) n.textContent = txt;
  };
  if (ch && ch.rps.length) {
    const last = ch.rps.length - 1;
    set(`${prefix}val-rps`, `${fmtRps(ch.rps[last])} rps`);
    set(`${prefix}val-bytes`, fmtBytes(ch.bytes[last] || 0));
    set(`${prefix}val-lat`, fmtMs(ch.p95[last] || 0));
    if (prefix === "m") set("mval-p50", fmtMs(ch.p50[last] || 0));
  } else {
    set(`${prefix}val-rps`, "–");
    set(`${prefix}val-bytes`, "–");
    set(`${prefix}val-lat`, "–");
    if (prefix === "m") set("mval-p50", "–");
  }
}

function drawAllCharts() {
  const id = state.selectedAttack;
  const ch = id ? state.charts[id] : null;
  const rps = ch ? ch.rps : [];
  const bytes = ch ? ch.bytes : [];
  const p95 = ch ? ch.p95 : [];
  const p99 = ch ? ch.p99 : [];
  const p50 = ch ? ch.p50 : [];

  drawChart($("#chart-rps"), rps, "#ff6b2b", (v) => `${fmtRps(v)} rps`);
  drawChart($("#chart-bytes"), bytes, "#35c4dc", fmtBytes);
  drawChart($("#chart-lat"), p95, "#ffb020", fmtMs);
  setVals("", ch);

  drawChart($("#mchart-rps"), rps, "#ff6b2b", (v) => `${fmtRps(v)} rps`);
  drawChart($("#mchart-bytes"), bytes, "#35c4dc", fmtBytes);
  drawChart($("#mchart-lat"), p95, "#ffb020", fmtMs,
            { extra: { values: p99, color: "#ff4d4d", dash: "5 4", fill: false } });
  drawChart($("#mchart-p50"), p50, "#3fd06c", fmtMs);
  setVals("m", ch);
}

// --------------------------------------------------------------------------- //
// metrics page: 1-minute rollups
// --------------------------------------------------------------------------- //
async function loadRollups() {
  const tbody = $("#rollups-table tbody");
  const hint = $("#rollup-hint");
  if (!tbody) return;
  const id = state.selectedAttack;
  if (!id) {
    tbody.textContent = "";
    tbody.appendChild(el("tr", {},
      el("td", { colspan: 11, text: "(pick an attack)",
                 class: "empty-row" })));
    return;
  }
  if (hint) hint.textContent = `${id} · sqlite controller store`;
  let rows;
  try {
    rows = await fetchJSON(`/api/rollups?attack_id=${encodeURIComponent(id)}&limit=60`);
  } catch {
    return;
  }
  if (state.selectedAttack !== id) return;  // a newer selection won the race
  tbody.textContent = "";
  for (const r of rows) {
    const tr = el("tr");
    tr.appendChild(el("td", { class: "mono", text: fmtTs(r.bucket_ts) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.sent) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.ok) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.error) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.shed) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.bytes_in) }));
    tr.appendChild(el("td", { class: "num", text: fmtNum(r.bytes_out) }));
    tr.appendChild(el("td", { class: "num",
                              text: (r.rate_max || 0).toFixed(1) }));
    tr.appendChild(el("td", { class: "num", text: (r.p50 || 0).toFixed(1) }));
    tr.appendChild(el("td", { class: "num", text: (r.p95 || 0).toFixed(1) }));
    tr.appendChild(el("td", { class: "num", text: (r.p99 || 0).toFixed(1) }));
    tbody.appendChild(tr);
  }
  if (!rows.length) {
    tbody.appendChild(el("tr", {},
      el("td", { colspan: 11, text: "(no rollup buckets yet)",
                 class: "empty-row" })));
  }
}

// --------------------------------------------------------------------------- //
// logs: ring buffer, overview tail, filtered full journal
// --------------------------------------------------------------------------- //
function logLine(entry, query) {
  const level = (entry.level || "info").toLowerCase();
  const line = el("div", { class: "log-line" });
  line.appendChild(el("span", { class: "ts", text: fmtTs(entry.ts) }));
  line.appendChild(el("span", {
    class: `lv-badge lv-${level}`, text: level.toUpperCase(),
  }));
  const msg = el("span", { class: "msg" });
  const text = entry.msg || "";
  if (query) {
    const lower = text.toLowerCase();
    const q = query.toLowerCase();
    let i = 0;
    let at = lower.indexOf(q);
    while (at !== -1) {
      if (at > i) msg.appendChild(document.createTextNode(text.slice(i, at)));
      msg.appendChild(el("mark", { text: text.slice(at, at + q.length) }));
      i = at + q.length;
      at = lower.indexOf(q, i);
    }
    if (i < text.length) msg.appendChild(document.createTextNode(text.slice(i)));
  } else {
    msg.textContent = text;
  }
  line.appendChild(msg);
  return line;
}

function renderLogTail() {
  const box = $("#log");
  if (!box) return;
  box.textContent = "";
  const entries = state.logs.slice(-300);
  for (const e of entries) box.appendChild(logLine(e, ""));
  box.scrollTop = box.scrollHeight;
}

function renderLogsFull() {
  const box = $("#log-full");
  const count = $("#log-count");
  if (!box) return;
  box.textContent = "";
  const { level, q } = state.logFilter;
  let shown = 0;
  for (const e of state.logs) {
    const lv = (e.level || "info").toLowerCase();
    if (level !== "all" && lv !== level) continue;
    if (q && !(e.msg || "").toLowerCase().includes(q.toLowerCase())) continue;
    box.appendChild(logLine(e, q));
    shown++;
  }
  if (!shown) {
    box.appendChild(el("p", { class: "empty-row",
      text: "(nothing matches)" }));
  }
  if (count) count.textContent = `${shown}/${state.logs.length} lines`;
}

function appendLog(entry) {
  state.logs.push(entry);
  if (state.logs.length > LOG_RING) state.logs.shift();
  // append-only tail: keeps the reader's scroll position unless they are
  // already at the bottom, and avoids rebuilding 300 rows per log line
  const box = $("#log");
  if (box) {
    const nearBottom =
      box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    box.appendChild(logLine(entry, ""));
    while (box.childElementCount > 300) box.removeChild(box.firstChild);
    if (nearBottom) box.scrollTop = box.scrollHeight;
  }
  clearTimeout(appendLog._full);
  appendLog._full = setTimeout(renderLogsFull, 200);
}

// --------------------------------------------------------------------------- //
// masthead clock
// --------------------------------------------------------------------------- //
function initClock() {
  const n = $("#clock");
  if (!n) return;
  const tick = () => { n.textContent = new Date().toTimeString().slice(0, 8); };
  tick();
  setInterval(tick, 1000);
}

// --------------------------------------------------------------------------- //
// router
// --------------------------------------------------------------------------- //
function renderPage(page) {
  state.page = page;
  if (page === "overview" || page === "fleet") {
    renderTopology();
    renderClientsTables();
  }
  if (page === "fleet") renderNodeCards();
  if (page === "overview" || page === "attacks") {
    renderAttacksTables();
    renderCampaignsTables();
  }
  if (page === "campaigns") {
    renderCampaignsTables();
    renderRuns();
  }
  if (page === "overview" || page === "metrics") drawAllCharts();
  if (page === "metrics") loadRollups();
  if (page === "logs") renderLogsFull();
}

function route() {
  const name = (location.hash.replace(/^#\/?/, "").split("?")[0] || "overview");
  const page = PAGES.includes(name) ? name : "overview";
  for (const p of document.querySelectorAll(".page")) {
    p.classList.toggle("active", p.id === `page-${page}`);
  }
  for (const a of document.querySelectorAll(".side-nav a")) {
    const on = a.getAttribute("data-page") === page;
    a.classList.toggle("active", on);
    if (on) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  $("#page-title").textContent = page;

  renderPage(page);
}

// --------------------------------------------------------------------------- //
// initial state + SSE
// --------------------------------------------------------------------------- //
async function fetchJSON(url, opts) {
  const res = await fetch(apiUrl(url), opts);
  if (!res.ok) throw new Error(`${url} → ${res.status}`);
  return res.json();
}

async function loadInitial() {
  const [topo, attacks, campaigns, runs, logs] = await Promise.all([
    fetchJSON("/api/topology"),
    fetchJSON("/api/attacks"),
    fetchJSON("/api/campaigns"),
    fetchJSON("/api/runs?limit=60").catch(() => []),
    fetchJSON("/api/logs").catch(() => []),
  ]);
  applyState(topo, attacks, campaigns, runs, logs);
  // seed charts for running attacks
  const metrics = await fetchJSON("/api/metrics").catch(() => ({}));
  const keep = new Set(state.attacks.slice(0, 20).map((a) => a.attack_id));
  for (const [id, snap] of Object.entries(metrics || {})) {
    if (!keep.has(id)) continue;
    state.snaps[id] = snap;
    ensureChart(id);
    // single-shot seeding keeps the buffers honest enough
    const ch = state.charts[id];
    const lat = snap.latency || {};
    ch.t.push(Date.now() / 1000);
    ch.rps.push(snap.rate_rps || 0);
    ch.p95.push(lat.p95 || 0);
    ch.p99.push(lat.p99 || 0);
    ch.p50.push(lat.p50 || 0);
    ch.bytes.push(0);
  }
  const running = state.attacks.filter((a) => a.status === "running");
  if (running.length) selectAttack(running[0].attack_id);
  drawAllCharts();
  const conn = $("#stat-conn");
  conn.textContent = "live";
  conn.className = "conn up";
}

function applyState(topo, attacks, campaigns, runs, logs) {
  state.topology = topo;
  state.attacks = attacks;
  state.campaigns = campaigns;
  state.runs = runs;
  state.logs = logs || [];
  renderTopology();
  renderClientsTables();
  renderNodeCards();
  renderAttacksTables();
  renderCampaignsTables();
  renderRuns();
  renderLogTail();
  renderLogsFull();
}

// re-pull everything after an SSE reconnect: events missed while the stream
// was down never arrive (an attack can finish silently, log lines drop)
async function resync() {
  const [topo, attacks, campaigns, runs, logs] = await Promise.all([
    fetchJSON("/api/topology"),
    fetchJSON("/api/attacks"),
    fetchJSON("/api/campaigns"),
    fetchJSON("/api/runs?limit=60"),
    fetchJSON("/api/logs"),
  ]);
  applyState(topo, attacks, campaigns, runs, logs);
}

function exportLogs() {
  const lines = state.logs.map((l) =>
    `${fmtTs(l.ts)}  ${String(l.level || "").toUpperCase().padEnd(7)}${l.msg}`);
  const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url,
                      download: `squall-journal-${Date.now()}.log` });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function toast(msg, err) {
  let t = $("#toast");
  if (!t) {
    t = el("div", { id: "toast", role: "status", "aria-live": "polite" });
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.className = err ? "toast err" : "toast";
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.hidden = true; }, 3200);
}

function connectSSE() {
  const es = new EventSource(apiUrl("/events"));
  es.addEventListener("hello", () => {
    const conn = $("#stat-conn");
    conn.textContent = "live";
    conn.className = "conn up";
    resync().catch(() => {});
  });
  es.addEventListener("topology", (ev) => {
    state.topology = JSON.parse(ev.data);
    renderTopology();
    renderClientsTables();
    if (state.page === "fleet") renderNodeCards();
  });
  es.addEventListener("attacks", (ev) => {
    state.attacks = JSON.parse(ev.data);
    renderAttacksTables();
    if (state.page === "campaigns") refreshCampaignsRuns();
  });
  es.addEventListener("metrics", (ev) => {
    pushMetrics(JSON.parse(ev.data));
  });
  es.addEventListener("log", (ev) => {
    appendLog(JSON.parse(ev.data));
  });
  es.onerror = () => {
    const conn = $("#stat-conn");
    conn.textContent = "reconnecting…";
    conn.className = "conn down";
  };
}

// --------------------------------------------------------------------------- //
// wiring
// --------------------------------------------------------------------------- //
function core() {
  const methodSel = $("#f-method");
  const fillMethods = () => {
    methodSel.textContent = "";
    for (const m of METHODS) {
      methodSel.appendChild(el("option", { value: m, text: m }));
    }
  };
  fillMethods();
  // refresh with the live registry (plugins included) when it answers
  fetchJSON("/api/methods")
    .then((data) => {
      const ms = (data && data.methods) || [];
      if (ms.length) {
        METHODS = ms;
        fillMethods();
      }
    })
    .catch(() => { /* keep the built-in fallback list */ });
  initClock();
  route();
  window.addEventListener("hashchange", route);

  $("#attack-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("#form-msg");
    msg.className = "form-msg";
    msg.textContent = "starting…";
    try {
      const res = await fetch(apiUrl("/api/attacks/start"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: $("#f-client").value,
          method: $("#f-method").value,
          url: $("#f-url").value,
          duration: Number($("#f-duration").value),
          concurrency: Number($("#f-concurrency").value),
          rate: Number($("#f-rate").value),
        }),
      });
      const data = await res.json();
      if (data.error) { msg.className = "form-msg err"; msg.textContent = data.error; }
      else { msg.textContent = `started ${data.id}`; }
    } catch (err) {
      msg.className = "form-msg err";
      msg.textContent = String(err);
    }
  });

  $("#campaign-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("#campaign-msg");
    msg.className = "form-msg";
    msg.textContent = "creating…";
    try {
      const res = await fetch(apiUrl("/api/campaigns"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("#c-name").value,
          attacks: $("#c-attacks").value,
          schedule: $("#c-schedule").value,
        }),
      });
      const data = await res.json();
      if (data.error) { msg.className = "form-msg err"; msg.textContent = data.error; }
      else {
        msg.textContent = `campaign ${data.campaign.name} created`;
        $("#c-name").value = "";
        $("#c-attacks").value = "";
      }
      refreshCampaignsRuns();
    } catch (err) {
      msg.className = "form-msg err";
      msg.textContent = String(err);
    }
  });

  // delegated clicks: attack stop / row select / campaign run+stop
  document.addEventListener("click", async (ev) => {
    const t = ev.target;
    const stopId = t.getAttribute && t.getAttribute("data-stop");
    if (stopId) {
      t.disabled = true;
      try {
        const data = await fetch(apiUrl("/api/attacks/stop"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ attack_id: stopId }),
        }).then((r) => r.json());
        if (data.error) toast(data.error, true);
      } catch (err) {
        toast(String(err), true);
      } finally {
        t.disabled = false;
      }
      return;
    }
    // valueless attributes: getAttribute() yields "", so test presence
    if (t.hasAttribute && t.hasAttribute("data-stop-all")) {
      try {
        const data = await fetch(apiUrl("/api/attacks/stop-all"),
          { method: "POST" }).then((r) => r.json());
        if (data.error) toast(data.error, true);
        else toast(`${data.stopped} attack(s) stopped`);
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    // ledger clears: finished attacks in memory, run history in SQLite
    if (t.hasAttribute && t.hasAttribute("data-clear-attacks")) {
      try {
        const data = await fetch(apiUrl("/api/attacks/clear"),
          { method: "POST" }).then((r) => r.json());
        if (data.error) toast(data.error, true);
        else toast(`${data.cleared} attack(s) cleared`);
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    if (t.hasAttribute && t.hasAttribute("data-clear-runs")) {
      if (!window.confirm("clear the attack run history?")) return;
      try {
        const data = await fetch(apiUrl("/api/runs/clear"),
          { method: "POST" }).then((r) => r.json());
        if (data.error) toast(data.error, true);
        else {
          toast(`${data.cleared} run(s) cleared`);
          refreshCampaignsRuns();
        }
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    if (t.hasAttribute && t.hasAttribute("data-clear-logs")) {
      try {
        await fetch(apiUrl("/api/logs/clear"), { method: "POST" });
        state.logs = [];
        renderLogTail();
        renderLogsFull();
        toast("journal cleared");
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    if (t.hasAttribute && t.hasAttribute("data-export-logs")) {
      exportLogs();
      return;
    }
    const campToggle = t.getAttribute && t.getAttribute("data-camp-toggle");
    const campDel = t.getAttribute && t.getAttribute("data-camp-del");
    if (campToggle || campDel) {
      const name = campToggle || campDel;
      const rec = (state.campaigns || []).find((c) => c.name === name);
      const url = campToggle ? "/api/campaigns/toggle"
                             : "/api/campaigns/delete";
      const body = campToggle
        ? { name, enabled: !(rec && rec.enabled) } : { name };
      try {
        if (campDel && !window.confirm(`delete campaign "${name}"?`)) {
          return;
        }
        const data = await fetch(apiUrl(url), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }).then((r) => r.json());
        if (data.error) toast(data.error, true);
        else toast(campToggle
          ? `campaign ${name} ${body.enabled ? "enabled" : "disabled"}`
          : `campaign ${name} deleted`);
        refreshCampaignsRuns();
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    const campRun = t.getAttribute && t.getAttribute("data-camp-run");
    const campStop = t.getAttribute && t.getAttribute("data-camp-stop");
    if (campRun || campStop) {
      try {
        const data = await fetch(
          apiUrl(campRun ? "/api/campaigns/run" : "/api/campaigns/stop"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: campRun || campStop }),
        }).then((r) => r.json());
        if (data.error) toast(data.error, true);
        refreshCampaignsRuns();
      } catch (err) {
        toast(String(err), true);
      }
      return;
    }
    const tr = t.closest && t.closest("tr[data-aid]");
    if (tr) selectAttack(tr.getAttribute("data-aid"));
  });

  $("#attack-select").addEventListener("change", (ev) => selectAttack(ev.target.value));
  $("#attack-select-m").addEventListener("change", (ev) => selectAttack(ev.target.value));

  $("#log-filters").addEventListener("click", (ev) => {
    const lv = ev.target.getAttribute && ev.target.getAttribute("data-level");
    if (!lv) return;
    state.logFilter.level = lv;
    for (const b of $("#log-filters").querySelectorAll("button")) {
      b.classList.toggle("active", b.getAttribute("data-level") === lv);
    }
    renderLogsFull();
  });
  $("#log-q").addEventListener("input", (ev) => {
    state.logFilter.q = ev.target.value.trim();
    renderLogsFull();
  });

  // ledger rows are keyboard-selectable too
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest && ev.target.closest("tr[data-aid]");
    if (!tr || ev.target.tagName === "BUTTON") return;
    ev.preventDefault();
    selectAttack(tr.getAttribute("data-aid"));
  });

  // rAF-debounced: redraw charts AND the topology plots (their viewBoxes
  // follow the measured plot box), at most once per frame
  let resizeRaf = 0;
  window.addEventListener("resize", () => {
    cancelAnimationFrame(resizeRaf);
    resizeRaf = requestAnimationFrame(() => {
      drawAllCharts();
      for (const sel of ["#topo-ov", "#topo-fl"]) {
        const svg = $(sel);
        if (svg && svg.getBoundingClientRect().width > 0) {
          drawTopologyInto(svg, state.topology);
        }
      }
    });
  });
}

// --------------------------------------------------------------------------- //
// boot
// --------------------------------------------------------------------------- //
core();

function bootRetry(attempt = 0) {
  loadInitial()
    .then(connectSSE)
    .catch((err) => {
      const conn = $("#stat-conn");
      conn.textContent = `error: ${err}`;
      conn.className = "conn down";
      // keep backing off until the controller answers
      setTimeout(() => bootRetry(attempt + 1),
                 Math.min(10000, 3000 * (attempt + 1)));
    });
}
bootRetry();

// campaigns + runs change without an SSE event — poll them lightly
setInterval(refreshCampaignsRuns, 10000);
