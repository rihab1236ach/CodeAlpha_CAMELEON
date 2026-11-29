"""HTML report generation (open in a browser; print to PDF with Ctrl+P)."""
import re
from datetime import datetime
from html import escape
from pathlib import Path

REPORT_DIR = Path(__file__).resolve().parents[2] / "reports"
NAME_PATTERN = re.compile(r"^cameleon_(executive|traffic|incident)_\d{8}_\d{6}\.html$")
KINDS = {"executive": "Executive summary", "traffic": "Traffic analysis",
         "incident": "Incident evidence"}

CSS = """
body{font:14px/1.5 system-ui,'Segoe UI',sans-serif;color:#1d1a2e;max-width:900px;margin:30px auto;padding:0 20px}
h1{font-size:26px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:2px solid #ece9f6;padding-bottom:4px}
.meta{color:#7b7794;margin:4px 0 20px}.kpis{display:flex;gap:12px;flex-wrap:wrap}
.kpi{flex:1;min-width:130px;border:1px solid #ece9f6;border-radius:12px;padding:10px 14px}
.kpi small{color:#7b7794;display:block}.kpi b{font-size:20px}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}
th{text-align:left;background:#f6f4fd;padding:6px 8px;font-size:11px;letter-spacing:.06em;text-transform:uppercase}
td{padding:6px 8px;border-bottom:1px solid #ece9f6}
.sev{display:inline-block;padding:1px 9px;border-radius:9px;font-size:12px;font-weight:600}
.High{background:#fde4e8;color:#b3263e}.Medium{background:#fff1d6;color:#9a6200}.Low{background:#e0ecff;color:#2457a5}
.box{background:#f6f4fd;border-radius:12px;padding:12px 16px;margin:10px 0}
footer{margin-top:30px;color:#7b7794;font-size:12px}
@media print{body{margin:0}}
"""


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _table(headers: list, rows: list) -> str:
    """HTML table; every cell is escaped."""
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>"
                   for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _kpis(pairs: list) -> str:
    return '<div class="kpis">' + "".join(
        f'<div class="kpi"><small>{escape(k)}</small><b>{escape(str(v))}</b></div>'
        for k, v in pairs) + "</div>"


def _page(title: str, ctx: dict, body: str) -> str:
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>CAMELEON: {escape(title)}</title><style>{CSS}</style></head><body>"
            f"<h1>{escape(title)}</h1><div class='meta'>CAMELEON report · generated "
            f"{clock(datetime.now().timestamp())} · source: {escape(ctx['source'])}</div>"
            f"{body}<footer>Detections are indicators to investigate, not verdicts. "
            f"Entropy and TTL checks are heuristics.</footer></body></html>")


def _overview(ctx: dict) -> str:
    s, k = ctx["stats"], ctx["flow_kpis"]
    return _kpis([("Packets", f"{s['packets']:,}"), ("Data", fmt_bytes(s["bytes"])),
                  ("Duration", f"{s['duration']:.1f} s"), ("Endpoints", s["endpoints"]),
                  ("Flows", k["total"]), ("Alerts", len(ctx["alerts"]))])


def _alert_table(alerts: list, limit: int = 15) -> str:
    if not alerts:
        return "<p>No alerts were raised for this capture.</p>"
    rows = "".join(
        f"<tr><td><span class='sev {a['severity']}'>{a['severity']}</span></td>"
        f"<td>{escape(a['title'])}</td><td>{escape(a['summary'])}</td>"
        f"<td>{clock(a['time'])}</td></tr>" for a in alerts[:limit])
    return ("<table><tr><th>Severity</th><th>Alert</th><th>Details</th><th>Time</th></tr>"
            + rows + "</table>")


def executive(ctx: dict) -> str:
    s, alerts = ctx["stats"], ctx["alerts"]
    by_sev = {sev: sum(a["severity"] == sev for a in alerts) for sev in ("High", "Medium", "Low")}
    top_proto, top_n = next(iter(s["protocols"].items()))
    notes = [f"{top_proto} is the most common protocol ({100 * top_n / s['packets']:.0f}% of packets)."]
    if s["talkers"]:
        notes.append(f"Busiest endpoint: {s['talkers'][0]['host']} "
                     f"({fmt_bytes(s['talkers'][0]['bytes'])}).")
    if s["encrypted_pct"] is not None:
        notes.append(f"{s['encrypted_pct']}% of payloads that could be judged look encrypted "
                     "or compressed (a heuristic).")
    k = ctx["flow_kpis"]
    if k["handshake_pct"] is not None:
        notes.append(f"{k['handshake_pct']}% of TCP connection attempts completed the "
                     f"handshake; {k['resets']} connection(s) were reset.")
    body = (f"<h2>Overview</h2>{_overview(ctx)}"
            f"<h2>Alerts</h2>{_kpis([(k_, v) for k_, v in by_sev.items()])}"
            f"{_alert_table(alerts, 8)}"
            f"<h2>Key observations</h2><ul>{''.join(f'<li>{escape(n)}</li>' for n in notes)}</ul>")
    if alerts:
        body += ("<h2>What to review first</h2><div class='box'>"
                 f"{escape(alerts[0]['title'])}: {escape(alerts[0]['explanation'])}</div>")
    return _page("Executive summary", ctx, body)


def traffic(ctx: dict) -> str:
    s = ctx["stats"]
    total = s["packets"]
    protos = [(p, f"{n:,}", f"{100 * n / total:.1f}%", fmt_bytes(s["protocol_bytes"].get(p, 0)))
              for p, n in list(s["protocols"].items())[:15]]
    flows = ctx["flows"].sort_values("bytes", ascending=False).head(15)
    flow_rows = [(f"{r.src}:{r.sport}", f"{r.dst}:{r.dport}", r.proto, r.state,
                  fmt_bytes(r.bytes)) for r in flows.itertuples()]
    body = (f"<h2>Overview</h2>{_overview(ctx)}"
            f"<h2>Protocols</h2>{_table(['Protocol', 'Packets', 'Share', 'Data'], protos)}"
            f"<h2>Top talkers</h2>"
            f"{_table(['Endpoint', 'Packets', 'Data'], [(t['host'], t['packets'], fmt_bytes(t['bytes'])) for t in s['talkers']])}"
            f"<h2>Most used destination ports</h2>"
            f"{_table(['Port', 'Transport', 'Service', 'Packets'], [(p['port'], p['transport'], p['service'] or '-', p['packets']) for p in s['ports']])}"
            f"<h2>TCP flags</h2>{_table(['Flag', 'Packets'], list(s['flags'].items()))}"
            f"<h2>Packet sizes (bytes)</h2>{_table(['Range', 'Packets'], list(s['sizes'].items()))}"
            f"<h2>Largest flows</h2>"
            f"{_table(['Initiator', 'Responder', 'Protocol', 'State', 'Data'], flow_rows)}")
    return _page("Traffic analysis", ctx, body)


def incident(ctx: dict) -> str:
    a, df = ctx["alert"], ctx["df"]
    hosts = {h for h in (a["src"], a["dst"]) if h in set(df["src"]) | set(df["dst"])}
    inside = (df["timestamp"] >= a["time"] - 1) & (df["timestamp"] <= a["end"] + 1)
    related = df[inside & (df["src"].isin(hosts) | df["dst"].isin(hosts))].head(60)
    rows = [(clock(r.timestamp), f"{r.src}:{int(r.src_port)}" if r.src_port == r.src_port else r.src,
             f"{r.dst}:{int(r.dst_port)}" if r.dst_port == r.dst_port else r.dst,
             r.protocol, r.tcp_flags if r.tcp_flags == r.tcp_flags else "", r.original_length)
            for r in related.itertuples()]
    body = (f"<h2>Alert</h2><p><span class='sev {a['severity']}'>{a['severity']}</span> "
            f"<b>{escape(a['title'])}</b><br>{escape(a['summary'])}</p>"
            f"{_kpis([('First seen', clock(a['time'])), ('Last seen', clock(a['end'])), ('Rule', a['rule'])])}"
            f"<h2>Why this was flagged</h2><div class='box'>{escape(a['explanation'])}</div>"
            + (f"<p>Reference: {escape(a['reference'])}</p>" if a["reference"] else "")
            + f"<h2>Evidence</h2>{_table(['Item', 'Value'], a['evidence'])}"
            f"<h2>Packets involved (first {len(rows)})</h2>"
            f"{_table(['Time', 'Source', 'Destination', 'Protocol', 'Flags', 'Length'], rows)}")
    return _page(f"Incident evidence: {a['title']}", ctx, body)


BUILDERS = {"executive": executive, "traffic": traffic, "incident": incident}


def save_report(kind: str, html: str) -> str:
    """Write the report to reports/ and return its file name."""
    REPORT_DIR.mkdir(exist_ok=True)
    name = f"cameleon_{kind}_{datetime.now():%Y%m%d_%H%M%S}.html"
    (REPORT_DIR / name).write_text(html, encoding="utf-8")
    return name


def list_reports() -> list:
    """Saved reports, newest first."""
    if not REPORT_DIR.exists():
        return []
    out = []
    for path in sorted(REPORT_DIR.iterdir(), reverse=True):
        if NAME_PATTERN.match(path.name):
            kind = path.name.split("_")[1]
            out.append({"name": path.name, "title": KINDS[kind], "kind": kind,
                        "created": path.stat().st_mtime, "size": path.stat().st_size})
    return out
