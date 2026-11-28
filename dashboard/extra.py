"""API routes for Flows, Alerts, Statistics, Reports and Settings.

Kept apart from server.py: it only needs the shared table (get_df), the
shared state dict and the live capture object.
"""
import os

import pandas as pd
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from cameleon.detection.config import load_config, merge_config, save_config
from cameleon.detection.engine import detect
from cameleon.flows.tracker import build_flows, flow_kpis, host_graph
from cameleon.reporting import export
from cameleon.reporting.stats import compute_stats

STATUSES = ("open", "investigating", "resolved")


def _records(frame: pd.DataFrame) -> list:
    """DataFrame -> JSON-safe list of dicts (NaN -> None, numpy -> Python)."""
    return frame.astype(object).where(frame.notna(), None).to_dict("records")


def build_routes(get_df, state, live) -> list:
    cache = {"key": None, "flows": None, "alerts": None}
    cfg = {"version": 0, "data": load_config()}
    status = {}  # alert id -> open / investigating / resolved

    def analysis():
        """(table, flows, alerts); recomputed only when the data or settings change."""
        df = get_df()
        if df is None or df.empty:
            return None, None, []
        key = (state.get("mode"), state.get("name"), len(df), cfg["version"])
        if cache["key"] != key:
            flows = build_flows(df)
            cache.update(key=key, flows=flows, alerts=detect(df, flows, cfg["data"]))
        return df, cache["flows"], cache["alerts"]

    def with_status(alerts: list) -> list:
        return [{**a, "status": status.get(a["id"], "open")} for a in alerts]

    async def api_flows(request):
        df, flows, _ = analysis()
        if df is None:
            return JSONResponse({"loaded": False})
        top = flows.sort_values("bytes", ascending=False).head(300)
        rows = _records(top[["id", "src", "sport", "dst", "dport", "proto", "state",
                             "packets", "bytes", "duration", "first_seen"]])
        return JSONResponse({"loaded": True, "kpis": flow_kpis(flows),
                             "graph": host_graph(flows), "rows": rows})

    async def api_alerts(request):
        df, _, alerts = analysis()
        if df is None:
            return JSONResponse({"loaded": False, "counts": {}, "alerts": []})
        items = with_status(alerts)
        unresolved = [a for a in items if a["status"] != "resolved"]
        counts = {"open": len(unresolved),
                  "high": sum(a["severity"] == "High" for a in unresolved),
                  "investigating": sum(a["status"] == "investigating" for a in items),
                  "resolved": sum(a["status"] == "resolved" for a in items)}
        return JSONResponse({"loaded": True, "counts": counts, "alerts": items})

    async def alert_status(request):
        body = await request.json()
        if body.get("status") not in STATUSES or not body.get("id"):
            return JSONResponse({"error": "invalid alert status"}, status_code=400)
        status[body["id"]] = body["status"]
        return JSONResponse({"ok": True})

    async def api_stats(request):
        df = get_df()
        if df is None or df.empty:
            return JSONResponse({"loaded": False})
        return JSONResponse({"loaded": True, **compute_stats(df)})

    async def get_settings(request):
        return JSONResponse(cfg["data"])

    async def post_settings(request):
        try:
            cfg["data"] = merge_config(cfg["data"], await request.json())
            save_config(cfg["data"])
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except OSError as exc:
            return JSONResponse({"error": f"could not save settings: {exc}"}, status_code=500)
        cfg["version"] += 1  # forces a fresh analysis with the new thresholds
        return JSONResponse(cfg["data"])

    async def list_reports(request):
        return JSONResponse({"reports": export.list_reports()})

    async def create_report(request):
        body = await request.json()
        kind = body.get("kind")
        if kind not in export.BUILDERS:
            return JSONResponse({"error": "unknown report type"}, status_code=400)
        df, flows, alerts = analysis()
        if df is None:
            return JSONResponse({"error": "Load or capture traffic first."}, status_code=400)
        ctx = {"df": df, "flows": flows, "flow_kpis": flow_kpis(flows), "alerts": alerts,
               "stats": compute_stats(df), "source": state.get("name") or "capture"}
        if kind == "incident":
            ctx["alert"] = next((a for a in alerts if a["id"] == body.get("alert_id")), None)
            if ctx["alert"] is None:
                return JSONResponse({"error": "Choose an alert first."}, status_code=400)
        name = export.save_report(kind, export.BUILDERS[kind](ctx))
        return JSONResponse({"name": name})

    async def get_report(request):
        name = request.path_params["name"]
        path = export.REPORT_DIR / name
        if not export.NAME_PATTERN.match(name) or not path.is_file():
            return JSONResponse({"error": "report not found"}, status_code=404)
        html = path.read_text(encoding="utf-8")
        if request.query_params.get("download"):
            return Response(html, media_type="text/html", headers={
                "Content-Disposition": f"attachment; filename={name}"})
        return HTMLResponse(html)

    async def download_pcap(request):
        path = state.get("path")
        if not path or not os.path.exists(path):
            return JSONResponse({"error": "no capture file"}, status_code=404)
        return FileResponse(path, media_type="application/vnd.tcpdump.pcap",
                            filename="cameleon_capture.pcap")

    return [
        Route("/api/flows", api_flows), Route("/api/alerts", api_alerts),
        Route("/api/alerts/status", alert_status, methods=["POST"]),
        Route("/api/stats", api_stats),
        Route("/api/settings", get_settings),
        Route("/api/settings", post_settings, methods=["POST"]),
        Route("/api/reports", list_reports),
        Route("/api/reports", create_report, methods=["POST"]),
        Route("/api/reports/{name}", get_report),
        Route("/api/pcap", download_pcap),
    ]
