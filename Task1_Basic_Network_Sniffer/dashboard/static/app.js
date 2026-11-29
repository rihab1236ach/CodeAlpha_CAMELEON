/* CAMELEON dashboard front-end: fetch JSON from the Python server and draw it. */
const $ = s => document.querySelector(s);
const getJSON = u => fetch(u).then(r => r.json());
const COL = ["#7c5ce0", "#8fb0e8", "#d58ac0", "#8fd3bf", "#c9bff0", "#f0b88a"];
const FLAGS = {S: "SYN", A: "ACK", F: "FIN", R: "RST", P: "PSH", U: "URG"};
const fmtB = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB"
  : n < 1073741824 ? (n / 1048576).toFixed(1) + " MB" : (n / 1073741824).toFixed(2) + " GB";
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const clock = ts => new Date(ts * 1000).toLocaleTimeString([], {hour12: false}) + "." +
  String(Math.floor(ts * 1000 % 1000)).padStart(3, "0");

/* ---------- chart helpers (inline SVG) ---------- */
function donut(items) {
  const T = items.reduce((a, i) => a + i[1], 0), C = 2 * Math.PI * 60;
  let off = 0;
  const arcs = items.map((i, k) => {
    const l = C * i[1] / T;
    const s = `<circle r="60" cx="80" cy="80" fill="none" stroke="${COL[k % 6]}" stroke-width="22" stroke-dasharray="${l} ${C - l}" stroke-dashoffset="${-off}" transform="rotate(-90 80 80)"/>`;
    off += l; return s;
  }).join("");
  const leg = items.map((i, k) => `<li><i style="background:${COL[k % 6]}"></i>${esc(i[0])}<b>${(100 * i[1] / T).toFixed(0)}%</b></li>`).join("");
  return `<div class="donutw"><svg viewBox="0 0 160 160" width="170">${arcs}<text x="80" y="84" text-anchor="middle" font-size="26" font-weight="700">${items.length}</text><text x="80" y="100" text-anchor="middle" font-size="10" fill="#7b7794">protocols</text></svg><ul>${leg}</ul></div>`;
}
function area(xs, ys) {
  const W = 620, H = 200, m = Math.max(...ys, 1), n = xs.length;
  const x = i => n < 2 ? W / 2 : i * W / (n - 1), y = v => H - 8 - (H - 24) * v / m;
  const pts = ys.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const t = s => new Date(s * 1000).toLocaleTimeString([], {hour12: false});
  return `<svg viewBox="0 0 ${W} ${H + 18}" width="100%"><polygon points="0,${H} ${pts} ${W},${H}" fill="#7c5ce0" opacity=".15"/><polyline points="${pts}" fill="none" stroke="#7c5ce0" stroke-width="2.5"/><text x="0" y="${H + 14}" font-size="10" fill="#7b7794">${t(xs[0])}</text><text x="${W}" y="${H + 14}" font-size="10" fill="#7b7794" text-anchor="end">${t(xs[n - 1])}</text><text x="${W}" y="12" font-size="10" fill="#7b7794" text-anchor="end">peak ${fmtB(m)}</text></svg>`;
}
function bars(d) {
  const e = Object.entries(d), m = Math.max(...e.map(a => a[1]), 1);
  return `<svg viewBox="0 0 ${e.length * 70} 190" width="100%">` + e.map((a, k) => {
    const h = 150 * a[1] / m, cx = k * 70 + 35;
    return `<rect x="${cx - 21}" y="${160 - h}" width="42" height="${h}" rx="6" fill="${COL[k % 6]}"/><text x="${cx}" y="${154 - h}" font-size="10" text-anchor="middle" fill="#7b7794">${a[1]}</text><text x="${cx}" y="180" font-size="11" text-anchor="middle">${FLAGS[a[0]]}</text>`;
  }).join("") + "</svg>";
}
function scatter(p) {
  const W = 620, H = 200, mx = Math.max(...p.map(a => a[0]), 1);
  const grid = [0, 2, 4, 6, 8].map(v => `<line x1="30" x2="${W}" y1="${H - v * 22}" y2="${H - v * 22}" stroke="#ece9f6"/><text x="0" y="${H - v * 22 + 3}" font-size="10" fill="#7b7794">${v}</text>`).join("");
  const dots = p.map(a => `<circle cx="${34 + (W - 44) * a[0] / mx}" cy="${H - a[1] * 22}" r="4.5" fill="${a[2] == 1 ? "#7c5ce0" : a[2] == 0 ? "#2e9e7a" : "#bbb"}" opacity=".75"/>`).join("");
  return `<svg viewBox="0 0 ${W} ${H + 16}" width="100%">${grid}${dots}<text x="${W}" y="${H + 14}" font-size="10" fill="#7b7794" text-anchor="end">payload size (bytes)</text></svg>`;
}

/* ---------- packet table ---------- */
const HEAD = "<tr>" + ["ID", "TIME", "SOURCE", "DESTINATION", "PROTO", "SRC PORT", "DST PORT", "FLAGS", "LENGTH", "ENTROPY", "PAYLOAD"]
  .map(h => `<th>${h}</th>`).join("") + "</tr>";
const rowsHTML = rows => rows.map(p => `<tr class="click" data-id="${p.packet_id}"><td class="mono">#${p.packet_id}</td><td>${clock(p.timestamp)}</td><td class="mono">${esc(p.src)}</td><td class="mono">${esc(p.dst)}</td><td><span class="tag">${esc(p.protocol)}</span></td><td>${esc(p.src_port)}</td><td>${esc(p.dst_port)}</td><td>${esc(p.tcp_flags)}</td><td>${p.original_length} B</td><td class="${p.payload_entropy > 7 ? "hi" : ""}">${esc(p.payload_entropy)}</td><td>${esc(p.payload_preview)}</td></tr>`).join("");

/* ---------- dashboard page ---------- */
const ex = {proto: "All", q: "", page: 1, size: 25, pages: 1, protos: []};

async function renderDashboard() {
  const s = await getJSON("/api/summary");
  $("#empty").classList.toggle("hide", s.loaded);
  $("#content").classList.toggle("hide", !s.loaded);
  if (!s.loaded) { $("#pill").innerHTML = ""; return; }
  $("#pill").innerHTML = [["Source", s.name], ["Duration", s.duration.toFixed(1) + " s"],
    ["Packets", s.packets.toLocaleString()], ["Transferred", fmtB(s.bytes)]]
    .map(([k, v]) => `<div><span>${k}</span><b>${esc(v)}</b></div>`).join("");
  $("#kpis").innerHTML = [["Total packets", s.packets.toLocaleString()], ["Total traffic", fmtB(s.bytes)],
    ["Unique hosts", s.hosts], ["Encrypted-looking payloads", s.encrypted_pct == null ? "n/a" : s.encrypted_pct + "%"]]
    .map(([k, v]) => `<div class="card kpi"><small>${k}</small><div>${v}</div></div>`).join("");

  const protos = Object.entries(s.protocols);
  ex.protos = protos.map(p => p[0]);
  const top = protos.slice(0, 5), rest = protos.slice(5).reduce((a, p) => a + p[1], 0);
  $("#c-proto").innerHTML = donut(rest ? [...top, ["Other", rest]] : top);
  $("#c-time").innerHTML = area(s.series.x, s.series.y);
  $("#c-flags").innerHTML = bars(s.flags);
  const mx = Math.max(...s.talkers.map(t => t.bytes), 1);
  $("#c-talk").innerHTML = s.talkers.map(t => `<div class="tk"><div class="r"><span>${esc(t.host)}</span><span>${t.packets} pkts · ${fmtB(t.bytes)}</span></div><div class="bar"><i style="width:${100 * t.bytes / mx}%"></i></div></div>`).join("");
  $("#c-ent").innerHTML = s.entropy.length ? scatter(s.entropy) : "<p class='sub'>No payloads in this capture.</p>";
  const d = await getJSON("/api/packets?size=6");
  $("#stream").innerHTML = HEAD + rowsHTML(d.rows);
}

/* ---------- explorer page ---------- */
async function renderExplorer() {
  const u = `/api/packets?proto=${encodeURIComponent(ex.proto)}&q=${encodeURIComponent(ex.q)}&page=${ex.page}&size=${ex.size}`;
  const d = await getJSON(u);
  ex.pages = Math.max(1, Math.ceil(d.total / ex.size));
  $("#xt").innerHTML = HEAD + rowsHTML(d.rows);
  $("#pg").textContent = `Page ${ex.page} of ${ex.pages} · ${d.total.toLocaleString()} packets`;
  $("#xtabs").innerHTML = ["All", ...ex.protos].map(p => `<button class="${p === ex.proto ? "on" : ""}" data-p="${esc(p)}">${esc(p)}</button>`).join("");
}

/* ---------- navigation ---------- */
const PAGES = {
  dash: ["Dashboard", "Real-time network traffic overview"],
  explorer: ["Packet Explorer", "Search, filter and inspect captured packets"],
  flows: ["Flows & Connections", "Arrives with the flow tracker"],
  alerts: ["Alerts", "Arrives with the detection engine"],
  stats: ["Statistics", "The statistics charts are on the Dashboard page"],
  reports: ["Reports", "Use Export CSV for now; PDF reports come later"],
  settings: ["Settings", "Capture settings come with the live dashboard"],
};
function show(k) {
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("on", b.dataset.k === k));
  ["dash", "explorer"].forEach(x => $("#" + x).classList.toggle("hide", x !== k));
  $("#soon").classList.toggle("hide", k === "dash" || k === "explorer");
  $("#t").textContent = PAGES[k][0]; $("#st").textContent = PAGES[k][1];
  if (k === "explorer") renderExplorer();
}

/* ---------- events ---------- */
document.querySelector("nav").onclick = e => e.target.dataset.k && show(e.target.dataset.k);
$("#loadbtn").onclick = () => $("#dlg").showModal();
$("#xtabs").onclick = e => { if (e.target.dataset.p) { ex.proto = e.target.dataset.p; ex.page = 1; renderExplorer(); } };
$("#q").oninput = e => { ex.q = e.target.value; ex.page = 1; renderExplorer(); };
$("#prev").onclick = () => { if (ex.page > 1) { ex.page--; renderExplorer(); } };
$("#next").onclick = () => { if (ex.page < ex.pages) { ex.page++; renderExplorer(); } };
$("#go").onclick = async () => {
  const fd = new FormData(), f = $("#file").files[0];
  if (f) fd.append("file", f);
  fd.append("path", $("#path").value);
  $("#err").textContent = "";
  const r = await fetch("/api/load", {method: "POST", body: fd}), d = await r.json();
  if (!r.ok) { $("#err").textContent = d.error; return; }
  $("#dlg").close();
  Object.assign(ex, {proto: "All", q: "", page: 1});
  await renderDashboard();
  show("dash");
};

renderDashboard();

/* ---------- packet inspection panel ---------- */
let showAscii = false, current = null;

const field = (k, v) => `<div><small>${esc(k)}</small><b>${esc(v)}</b></div>`;
const hexText = d => d.hex.map(r => `${r.off}  ${showAscii ? r.ascii : r.hex}`).join("\n");

function closePanel() {
  $("#inspect").classList.remove("open");
  $("#shade").classList.remove("open");
}

function panelHTML(d) {
  // One expandable card per layer; the transport layer starts open.
  const layers = d.layers.map(l => `
    <div class="lay${l.level === "Layer 4" ? " open" : ""}">
      <button class="lhead"><span class="lic">${esc(l.name[0])}</span>
        <span><b>${esc(l.name)}</b><small>${esc(l.level)}${l.size != null ? " · " + l.size + " bytes" : ""}</small></span>
        <span class="chev">›</span></button>
      <div class="lbody">${l.fields.map(f => field(f[0], f[1])).join("")}</div>
    </div>`).join("");
  const p = d.payload;
  const cut = d.total > d.shown ? ` (first ${d.shown} of ${d.total} bytes)` : "";
  return `
    <div class="ph"><div><small>PACKET INSPECTION</small><h2>Packet #${d.id}</h2>
      <small>${clock(d.timestamp)} · ${d.length} bytes</small></div>
      <button class="x" data-close>×</button></div>
    <div class="route"><div><b>${esc(d.src)}</b><small>Source</small></div><span class="arr">→</span>
      <div style="text-align:right"><b>${esc(d.dst)}</b><small>Destination</small></div></div>
    ${layers}
    <div class="pm"><h3>Payload metadata</h3><div class="lbody grid">
      ${field("Entropy", p.entropy == null ? "n/a" : p.entropy + " bits/byte")}${field("Analysis", p.analysis)}</div>
      <div class="note">Entropy is an indicator only and does not prove encryption.</div></div>
    <div class="raw"><div class="top"><h3>Raw bytes${cut}</h3><button id="asciibtn">ASCII</button></div>
      <pre class="hexv" id="hexv">${esc(hexText(d))}</pre></div>
    <div class="foot"><a class="btn ghost" href="/api/packet/${d.id}.pcap">Export packet</a>
      <button class="btn" data-close>Done</button></div>`;
}

async function openPacket(id) {
  const r = await fetch("/api/packet/" + id), d = await r.json();
  if (!r.ok) { alert(d.error); return; }
  current = d; showAscii = false;
  $("#inspect").innerHTML = panelHTML(d);
  $("#inspect").classList.add("open");
  $("#shade").classList.add("open");
}

document.addEventListener("click", e => {
  const row = e.target.closest("tr.click");
  if (row) return openPacket(row.dataset.id);
  const head = e.target.closest(".lhead");
  if (head) head.parentElement.classList.toggle("open");
  if (e.target.id === "asciibtn") {            // switch hex <-> ASCII view
    showAscii = !showAscii;
    e.target.textContent = showAscii ? "HEX" : "ASCII";
    $("#hexv").textContent = hexText(current);
  }
  if (e.target.id === "shade" || e.target.closest("[data-close]")) closePanel();
});
document.addEventListener("keydown", e => { if (e.key === "Escape") closePanel(); });

/* ---------- live capture: Start / Stop capture ---------- */
let lastCount = -1, capRunning = false;
const EMPTY_HTML = $("#empty").innerHTML;
const fmtDur = s => new Date(s * 1000).toISOString().substr(11, 8);

/* Update the sidebar button, the top-bar pill and the waiting message. */
function applyStatus(st) {
  capRunning = st.running;
  const b = $("#capbtn");
  b.textContent = st.running ? "Stop capture" : "Start capture";
  b.className = "qa " + (st.running ? "stop" : "start");

  const waiting = st.running && !st.count;
  $("#empty").innerHTML = waiting ? "Capturing... waiting for packets." : EMPTY_HTML;
  if (waiting) { $("#empty").classList.remove("hide"); $("#content").classList.add("hide"); }

  if (st.mode === "live" && (st.running || st.count)) {
    const cells = [["Interface", st.iface], ["Duration", fmtDur(st.duration)],
      ["Packets", st.count.toLocaleString()], ["Transferred", fmtB(st.bytes)]]
      .map(([k, v]) => `<div><span>${k}</span><b>${esc(v)}</b></div>`).join("");
    $("#pill").innerHTML = `<div><span>Status</span><b class="${st.running ? "on" : ""}">● ${st.running ? "Capturing" : "Stopped"}</b></div>` + cells;
  }
}

/* Every 2 s: refresh the screens only when new packets arrived. */
async function tick() {
  try {
    const st = await getJSON("/api/capture/status");
    if (st.mode === "live" && st.count !== lastCount) {
      lastCount = st.count;
      await renderDashboard();
      if (!$("#explorer").classList.contains("hide")) await renderExplorer();
    }
    applyStatus(st);
  } catch (e) { /* server restarting: try again on the next tick */ }
}

$("#capbtn").onclick = async () => {
  if (capRunning) {                       // currently capturing: stop
    await fetch("/api/capture/stop", {method: "POST"});
    lastCount = -1;                       // force one last refresh
    return tick();
  }
  const d = await getJSON("/api/interfaces");
  $("#iface").innerHTML = d.interfaces.map(n => `<option${n === d.default ? " selected" : ""}>${esc(n)}</option>`).join("");
  $("#caperr").textContent = d.root ? "" : "The server is not running as root: restart it with sudo to capture.";
  $("#dlgcap").showModal();
};

$("#capgo").onclick = async () => {
  $("#caperr").textContent = "";
  const r = await fetch("/api/capture/start", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({iface: $("#iface").value, filter: $("#bpf").value})});
  const d = await r.json();
  if (!r.ok) { $("#caperr").textContent = d.error; return; }
  $("#dlgcap").close();
  Object.assign(ex, {proto: "All", q: "", page: 1});
  lastCount = -1;
  show("dash");
  tick();
};

setInterval(tick, 2000);
tick();
