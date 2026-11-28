/* CAMELEON: Flows, Alerts, Statistics, Reports and Settings pages.
   Loaded after app.js. It reuses app.js helpers ($, getJSON, esc, fmtB, clock,
   donut, area) and replaces show() so every sidebar entry opens a real page. */

const PG_TITLES = {
  dash: ["Dashboard", "Real-time network traffic overview"],
  explorer: ["Packet Explorer", "Search, filter and inspect captured packets"],
  flows: ["Flows & Connections", "Track communication pairs, state transitions and TCP handshake health"],
  alerts: ["Alerts", "Review suspicious traffic events with evidence and severity"],
  stats: ["Statistics", "Explore detailed protocol patterns and network behavior"],
  reports: ["Reports", "Build presentation-ready summaries from captured network activity"],
  settings: ["Settings", "Configure capture defaults, detection thresholds and storage"],
};
const PG_SECTIONS = Object.keys(PG_TITLES);
let pgCurrent = "dash", pgAlertFilter = "All", pgProtoMode = "app", pgSetTab = "capture";
const pgOpenAlerts = new Set();

/* ---------- small helpers ---------- */
const pgEmpty = () => `<div class="card empty">No capture loaded yet.<br>Start a capture or load a PCAP first.</div>`;
const pgKpis = list => `<div class="g4">` + list.map(([k, v]) =>
  `<div class="card kpi"><small>${esc(k)}</small><div>${esc(v)}</div></div>`).join("") + `</div>`;
const pgDur = s => s < 60 ? s.toFixed(1) + " s" : s < 3600
  ? Math.floor(s / 60) + "m " + Math.round(s % 60) + "s"
  : Math.floor(s / 3600) + "h " + Math.floor(s % 3600 / 60) + "m";
const pgWhen = ts => new Date(ts * 1000).toLocaleString([], {hour12: false});
const pgPost = (url, body) => fetch(url, {method: "POST", headers: {"Content-Type": "application/json"},
  body: JSON.stringify(body)}).then(async r => ({ok: r.ok, data: await r.json()}));

/* generic bar chart: entries = [[label, value], ...] */
function pgBars(entries) {
  if (!entries.length) return "<p class='sub'>No data.</p>";
  const W = Math.max(entries.length * 84, 320), m = Math.max(...entries.map(e => e[1]), 1);
  return `<svg viewBox="0 0 ${W} 200" width="100%">` + entries.map((e, k) => {
    const h = 140 * e[1] / m, cx = k * 84 + 42;
    return `<rect x="${cx - 24}" y="${160 - h}" width="48" height="${h}" rx="6" fill="${COL[k % 6]}"/>
      <text x="${cx}" y="${153 - h}" font-size="10" text-anchor="middle" fill="#7b7794">${e[1].toLocaleString()}</text>
      <text x="${cx}" y="180" font-size="10.5" text-anchor="middle">${esc(e[0])}</text>`;
  }).join("") + "</svg>";
}

/* ---------- page switching (replaces show() from app.js) ---------- */
document.querySelector("main").insertAdjacentHTML("beforeend",
  ["flows", "alerts", "stats", "reports", "settings"].map(id => `<section id="${id}" class="hide"></section>`).join(""));
document.querySelector('nav button[data-k="alerts"]').insertAdjacentHTML("beforeend", ' <span class="badge hide" id="abadge"></span>');

function show(k) {
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("on", b.dataset.k === k));
  PG_SECTIONS.forEach(x => $("#" + x).classList.toggle("hide", x !== k));
  $("#soon").classList.add("hide");
  $("#t").textContent = PG_TITLES[k][0];
  $("#st").textContent = PG_TITLES[k][1];
  pgCurrent = k;
  const render = {explorer: renderExplorer, flows: pgFlows, alerts: pgAlerts,
                  stats: pgStats, reports: pgReports, settings: pgSettings}[k];
  if (render) render();
}

/* ---------- Flows & Connections ---------- */
function pgGraph(g) {
  if (!g.nodes.length) return "<p class='sub'>No IP flows in this capture.</p>";
  const W = 640, H = 340, cx = W / 2, cy = H / 2, R = 125, n = g.nodes.length;
  const pos = {};
  g.nodes.forEach((node, i) => {
    const a = 2 * Math.PI * i / n - Math.PI / 2;
    pos[node.id] = [cx + R * Math.cos(a) * 1.35, cy + R * Math.sin(a)];
  });
  const mx = Math.max(...g.edges.map(e => e.bytes), 1);
  const lines = g.edges.map(e => `<line x1="${pos[e.a][0]}" y1="${pos[e.a][1]}" x2="${pos[e.b][0]}" y2="${pos[e.b][1]}" stroke="#a98cf0" stroke-opacity=".6" stroke-width="${(1 + 5 * e.bytes / mx).toFixed(1)}"><title>${esc(e.a)} - ${esc(e.b)}: ${fmtB(e.bytes)}</title></line>`).join("");
  const dots = g.nodes.map(node => {
    const [x, y] = pos[node.id], right = x >= cx;
    return `<circle cx="${x}" cy="${y}" r="9" fill="${node.internal ? "#7c5ce0" : "#8fb0e8"}"/>
      <text x="${x + (right ? 14 : -14)}" y="${y + 4}" font-size="11" text-anchor="${right ? "start" : "end"}" font-family="ui-monospace,monospace">${esc(node.id)}</text>`;
  }).join("");
  return `<svg viewBox="0 0 ${W} ${H}" width="100%">${lines}${dots}</svg>`;
}

async function pgFlows() {
  const d = await getJSON("/api/flows"), el = $("#flows");
  if (!d.loaded) { el.innerHTML = pgEmpty(); return; }
  const k = d.kpis;
  const rows = d.rows.map(f => `<tr class="pgflow" data-ip="${esc(f.src)}">
    <td class="mono">${esc(f.src)}:${f.sport}</td><td class="mono">${esc(f.dst)}:${f.dport}</td>
    <td><span class="state s-${esc(f.state)}">${esc(f.state)}</span></td><td><span class="tag">${esc(f.proto)}</span></td>
    <td>${fmtB(f.bytes)}</td><td>${f.packets.toLocaleString()}</td><td>${pgDur(f.duration)}</td></tr>`).join("");
  el.innerHTML = pgKpis([["Open connections", k.open.toLocaleString()],
      ["Completed handshakes", k.handshake_pct == null ? "n/a" : k.handshake_pct + "%"],
      ["Reset connections", k.resets.toLocaleString()], ["Average duration", pgDur(k.avg_duration)]])
    + `<div class="card" style="margin-bottom:16px"><h3>Connection map</h3>
       <div class="sub">Busiest host pairs. Line width shows data volume; purple hosts are on private networks.</div>${pgGraph(d.graph)}</div>
       <div class="card"><h3>Communication flows</h3>
       <div class="sub">${d.kpis.total.toLocaleString()} flows, largest ${d.rows.length} shown. Click a row to see its packets.</div>
       <div style="overflow-x:auto"><table><tr><th>INITIATOR</th><th>RESPONDER</th><th>STATE</th><th>PROTOCOL</th><th>DATA</th><th>PACKETS</th><th>DURATION</th></tr>${rows}</table></div></div>`;
}

/* ---------- Alerts ---------- */
function pgBadge(n) {
  const b = $("#abadge");
  b.textContent = n; b.classList.toggle("hide", !n);
}
async function pgBadgeRefresh() {
  try { pgBadge((await getJSON("/api/alerts")).counts.open || 0); } catch (e) { /* server busy */ }
}

async function pgAlerts() {
  const d = await getJSON("/api/alerts"), el = $("#alerts");
  if (!d.loaded) { el.innerHTML = pgEmpty(); pgBadge(0); return; }
  pgBadge(d.counts.open);
  const shown = d.alerts.filter(a => pgAlertFilter === "All" || a.severity === pgAlertFilter);
  const items = shown.map(a => {
    const open = pgOpenAlerts.has(a.id);
    const target = /^[0-9a-f:.]+$/i.test(a.src) ? a.src : a.dst;   // pseudo sources ("multiple sources") are not searchable
    const acts = ["investigating", "resolved", "open"].filter(s => s !== a.status).map(s =>
      `<button class="btn ghost" data-act="${s}" data-id="${a.id}">${{investigating: "Investigate", resolved: "Resolve", open: "Reopen"}[s]}</button>`).join("");
    return `<div class="alert ${a.status === "resolved" ? "done" : ""}${open ? " open" : ""}" data-id="${a.id}">
      <div class="arow"><span class="sev ${a.severity}">${a.severity}</span>
        <div class="amain"><b>${esc(a.title)}</b><div>${esc(a.summary)}</div>
          <small>${pgWhen(a.time)} · ${esc(a.rule)} · ${a.status}</small></div><span class="chev">›</span></div>
      <div class="adetail"><p>${esc(a.explanation)}</p>
        <table>${a.evidence.map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join("")}</table>
        ${a.reference ? `<p class="sub">${esc(a.reference)}</p>` : ""}
        <div class="tools">${acts}<button class="btn ghost" data-view="${esc(target)}">View packets</button></div></div></div>`;
  }).join("") || "<p class='sub'>No alerts match this filter.</p>";
  el.innerHTML = pgKpis([["Open alerts", d.counts.open], ["Critical / high", d.counts.high],
      ["Investigating", d.counts.investigating], ["Resolved", d.counts.resolved]])
    + `<div class="card"><div class="tools" style="justify-content:space-between;align-items:center">
       <div><h3>Alert timeline</h3><div class="sub">Prioritized by severity, newest first. Alerts are indicators to investigate, not verdicts.</div></div>
       <select id="sevf" style="width:auto">${["All", "High", "Medium", "Low"].map(s => `<option${s === pgAlertFilter ? " selected" : ""}>${s}</option>`).join("")}</select></div>${items}</div>`;
}

/* ---------- Statistics ---------- */
async function pgStats() {
  const d = await getJSON("/api/stats"), el = $("#stats");
  if (!d.loaded) { el.innerHTML = pgEmpty(); return; }
  const source = pgProtoMode === "app" ? d.protocols : d.transport;
  const top = Object.entries(source), head = top.slice(0, 5), rest = top.slice(5).reduce((a, p) => a + p[1], 0);
  el.innerHTML = pgKpis([["Average packet size", d.avg_size + " B"], ["Packets / second", d.pps],
      ["Peak throughput", d.peak_mbps + " Mbps"], ["Unique endpoints", d.endpoints.toLocaleString()]])
    + `<div class="g2"><div class="card"><h3>Traffic over time</h3><div class="sub">Bytes per ${d.series.bucket} s interval</div>${area(d.series.x, d.series.y)}</div>
       <div class="card"><div class="tools" style="justify-content:space-between"><div><h3>Protocol distribution</h3><div class="sub">Traffic composition by protocol</div></div>
       <div class="tabs" id="protomode"><button data-m="app" class="${pgProtoMode === "app" ? "on" : ""}">Application</button><button data-m="tr" class="${pgProtoMode === "tr" ? "on" : ""}">Transport</button></div></div>
       ${donut(rest ? [...head, ["Other", rest]] : head)}</div></div>
       <div class="g2e"><div class="card"><h3>TCP flags breakdown</h3><div class="sub">Packets carrying each flag</div>${pgBars(Object.entries(d.flags))}</div>
       <div class="card"><h3>Packet size distribution</h3><div class="sub">Packets per size range (bytes)</div>${pgBars(Object.entries(d.sizes))}</div></div>
       <div class="card"><h3>Most used destination ports</h3><div class="sub">Packets per port, with the registered service name</div>
       ${pgBars(d.ports.map(p => [p.port + (p.service ? " " + p.service : ""), p.packets]))}</div>`;
}

/* ---------- Reports ---------- */
const PG_TEMPLATES = [
  ["executive", "Executive summary", "High-level security posture and key findings"],
  ["traffic", "Traffic analysis", "Protocol, endpoint and volume breakdown"],
  ["incident", "Incident evidence", "Timeline and packet evidence for one alert"],
];

async function pgReports() {
  const [al, rep] = await Promise.all([getJSON("/api/alerts"), getJSON("/api/reports")]), el = $("#reports");
  const ready = al.loaded;
  const cards = PG_TEMPLATES.map(([kind, title, text]) => `<div class="card tpl"><h3>${title}</h3><div class="sub">${text}</div>
    ${kind === "incident" ? `<select id="repalert" ${ready && al.alerts.length ? "" : "disabled"}>${ready && al.alerts.length
      ? al.alerts.map(a => `<option value="${a.id}">${esc(a.severity)}: ${esc(a.title)} (${esc(a.src)})</option>`).join("")
      : "<option>No alerts available</option>"}</select><br><br>` : ""}
    <button class="btn" data-kind="${kind}" ${ready ? "" : "disabled"}>Generate report</button></div>`).join("");
  const list = rep.reports.map(r => `<tr><td><b>${esc(r.title)}</b></td><td>${pgWhen(r.created)}</td><td>${fmtB(r.size)}</td>
    <td><a href="/api/reports/${r.name}" target="_blank">Open</a> · <a href="/api/reports/${r.name}?download=1">Download</a></td></tr>`).join("");
  el.innerHTML = `<div class="card" style="margin-bottom:16px"><h3>Create a new report</h3>
    <div class="sub">${ready ? "Choose a template. Reports open in the browser; print to PDF with Ctrl+P." : "Load or capture traffic first."}</div>
    <div class="g3">${cards}</div><p class="sub" id="repmsg"></p></div>
    <div class="card"><h3>Recent reports</h3><div class="sub">Saved in the reports folder of the project</div>
    ${list ? `<table><tr><th>REPORT</th><th>CREATED</th><th>SIZE</th><th></th></tr>${list}</table>` : "<p class='sub'>No reports yet.</p>"}</div>`;
}

/* ---------- Settings ---------- */
const PG_RULES = [
  ["port_scan", "Port scan", "One source sends SYN packets to many different ports.",
    [["window_seconds", "Time window (seconds)"], ["min_ports", "Distinct ports to trigger"]]],
  ["syn_flood", "SYN flood", "Many SYN packets to one service that rarely complete the handshake.",
    [["window_seconds", "Time window (seconds)"], ["min_syn", "SYN packets to trigger"], ["max_completion", "Max handshake completion (0 to 1)"]]],
  ["icmp_sweep", "Ping sweep", "One source pings many different hosts.",
    [["window_seconds", "Time window (seconds)"], ["min_hosts", "Hosts to trigger"]]],
  ["arp_spoofing", "ARP spoofing", "One IP address announced by several MAC addresses.",
    [["min_macs", "MAC addresses to trigger"]]],
  ["spoofed_source", "Spoofed source indicators", "Invalid source addresses and inconsistent TTL values.",
    [["ttl_spread", "TTL spread to trigger"], ["min_packets", "Packets needed for the TTL check"]]],
  ["backscatter", "Backscatter", "SYN-ACK replies to connections the host never opened.",
    [["min_unsolicited", "Replies to trigger"]]],
];

async function pgSettings() {
  const [cfg, ifs, sum] = await Promise.all([getJSON("/api/settings"), getJSON("/api/interfaces"), getJSON("/api/summary")]);
  const tabs = [["capture", "Capture"], ["detection", "Detection"], ["data", "Data & storage"]];
  let body;
  if (pgSetTab === "capture") {
    body = `<h3>Capture settings</h3><div class="sub">Defaults used when you press Start capture</div>
      <label class="sub">Network interface</label>
      <select id="set-iface"><option value="">(choose each time)</option>${ifs.interfaces.map(n => `<option${n === cfg.capture.default_interface ? " selected" : ""}>${esc(n)}</option>`).join("")}</select>
      <label class="sub" style="display:block;margin-top:14px">Capture filter (BPF syntax)</label>
      <input type="text" id="set-filter" style="width:100%" value="${esc(cfg.capture.default_filter)}" placeholder="e.g. tcp or udp">`;
  } else if (pgSetTab === "detection") {
    body = `<h3>Detection rules</h3><div class="sub">Lower thresholds find more, but raise more false alarms. Saving recalculates the alerts.</div>`
      + PG_RULES.map(([key, title, text, fields]) => `<div class="rule" data-rule="${key}">
        <label class="rulehead"><input type="checkbox" data-k="enabled" ${cfg[key].enabled ? "checked" : ""}> <b>${title}</b></label>
        <div class="sub">${text}</div><div class="fields">${fields.map(([f, label]) =>
          `<div><small>${label}</small><input type="number" step="any" data-k="${f}" value="${cfg[key][f]}"></div>`).join("")}</div></div>`).join("");
  } else {
    body = `<h3>Data &amp; storage</h3><div class="sub">Where CAMELEON keeps things</div>
      <table><tr><td>Current source</td><td>${esc(sum.loaded ? sum.name : "nothing loaded")}</td></tr>
      <tr><td>Settings file</td><td class="mono">config/rules.yaml</td></tr>
      <tr><td>Reports folder</td><td class="mono">reports/</td></tr></table><br>
      <a class="btn" href="/api/pcap">Download current capture (.pcap)</a>`;
  }
  $("#settings").innerHTML = `<div class="setlayout"><div class="card setnav">${tabs.map(([k, t]) =>
    `<button data-tab="${k}" class="${k === pgSetTab ? "on" : ""}">${t}</button>`).join("")}</div>
    <div class="card">${body}<p id="setmsg" class="sub" style="margin-top:14px"></p>
    ${pgSetTab === "data" ? "" : `<div class="tools"><button class="btn" id="setsave">Save changes</button></div>`}</div></div>`;
}

async function pgSave() {
  let body = {};
  if (pgSetTab === "capture") {
    body = {capture: {default_interface: $("#set-iface").value, default_filter: $("#set-filter").value}};
  } else {
    document.querySelectorAll(".rule").forEach(r => {
      const section = {};
      r.querySelectorAll("input").forEach(i => { section[i.dataset.k] = i.type === "checkbox" ? i.checked : i.value; });
      body[r.dataset.rule] = section;
    });
  }
  const {ok, data} = await pgPost("/api/settings", body);
  $("#setmsg").textContent = ok ? "Saved." : data.error;
  $("#setmsg").style.color = ok ? "#1f8a63" : "#c0392b";
  if (ok) pgBadgeRefresh();
}

/* ---------- events (one delegated listener for all new pages) ---------- */
function pgToExplorer(text) {
  Object.assign(ex, {proto: "All", q: text, page: 1});
  $("#q").value = text;
  show("explorer");
}

document.addEventListener("click", async e => {
  const t = e.target;
  const flow = t.closest("tr.pgflow");
  if (flow) return pgToExplorer(flow.dataset.ip);

  const arow = t.closest(".arow");
  if (arow) {                                   // expand or collapse an alert
    const box = arow.parentElement;
    box.classList.toggle("open");
    box.classList.contains("open") ? pgOpenAlerts.add(box.dataset.id) : pgOpenAlerts.delete(box.dataset.id);
    return;
  }
  if (t.dataset.view) return pgToExplorer(t.dataset.view);
  if (t.dataset.act) {                          // Investigate / Resolve / Reopen
    await pgPost("/api/alerts/status", {id: t.dataset.id, status: t.dataset.act});
    return pgAlerts();
  }
  if (t.dataset.m) { pgProtoMode = t.dataset.m; return pgStats(); }
  if (t.dataset.tab) { pgSetTab = t.dataset.tab; return pgSettings(); }
  if (t.id === "setsave") return pgSave();

  if (t.dataset.kind) {                         // generate a report
    const body = {kind: t.dataset.kind};
    if (body.kind === "incident") body.alert_id = $("#repalert").value;
    t.disabled = true;
    const {ok, data} = await pgPost("/api/reports", body);
    t.disabled = false;
    $("#repmsg").innerHTML = ok ? `Report ready: <a href="/api/reports/${data.name}" target="_blank">open it</a>` : esc(data.error);
    if (ok) pgReports().then(() => { $("#repmsg").innerHTML = `Report ready: <a href="/api/reports/${data.name}" target="_blank">open it</a>`; });
  }
});
document.addEventListener("change", e => { if (e.target.id === "sevf") { pgAlertFilter = e.target.value; pgAlerts(); } });

/* ---------- live refresh, badge and capture defaults ---------- */
setInterval(() => {                             // keep the open page fresh while capturing
  if (capRunning && ["flows", "alerts", "stats"].includes(pgCurrent)) show(pgCurrent);
}, 4000);
setInterval(pgBadgeRefresh, 6000);
pgBadgeRefresh();

const pgCapOrig = $("#capbtn").onclick;         // pre-fill the Start dialog from the settings
$("#capbtn").onclick = async ev => {
  const wasRunning = capRunning;
  await pgCapOrig(ev);
  if (wasRunning) return;
  const c = (await getJSON("/api/settings")).capture;
  if (c.default_interface && [...$("#iface").options].some(o => o.value === c.default_interface)) $("#iface").value = c.default_interface;
  if (c.default_filter) $("#bpf").value = c.default_filter;
};
