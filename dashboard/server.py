"""CAMELEON dashboard server (Starlette). Run: python -m dashboard.server [file.pcap]"""
import os
import sys
import tempfile
from pathlib import Path

import pandas as pd
import uvicorn
from starlette.applications import Starlette
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from cameleon.capture.live import CaptureError
from dashboard.data import build_frame, load_packets
from dashboard.live import LIVE
from dashboard.detail import describe, nth_packet, to_pcap_bytes

STATIC = Path(__file__).parent / "static"
STATE = {"df": None, "name": "", "path": None, "mode": "file", "cache": (-1, None)}


def current_df():
    """The table every page reads: the live session while capturing, else the file."""
    if STATE["mode"] == "live":
        n = LIVE.status()["count"]
        if STATE["cache"][0] != n:  # rebuild only when new packets arrived
            STATE["cache"] = (n, build_frame(LIVE.snapshot()))
        return STATE["cache"][1]
    return STATE["df"]
COLS = ["packet_id", "timestamp", "src", "src_port", "dst", "dst_port", "protocol",
        "tcp_flags", "original_length", "payload_entropy", "payload_preview"]


def load_file(path: str, name: str) -> None:
    """Dissect a PCAP into the in-memory table and remember where it lives."""
    LIVE.stop()  # loading a file ends any running capture
    STATE["df"], STATE["name"], STATE["path"] = load_packets(path, 100_000), name, path
    STATE["mode"] = "file"


async def load(request):
    """POST /api/load: an uploaded file or a path on this machine."""
    form = await request.form()
    try:
        up = form.get("file")
        if up is not None and getattr(up, "filename", ""):
            # Keep the upload on disk: packet detail re-reads raw bytes from it.
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as t:
                t.write(await up.read())
            try:
                load_file(t.name, up.filename)
            except Exception:
                os.unlink(t.name)
                raise
            old, STATE["tmp"] = STATE.get("tmp"), t.name
            if old and old != t.name and os.path.exists(old):
                os.unlink(old)  # drop the previous upload
        else:
            path = (form.get("path") or "").strip()
            load_file(path, os.path.basename(path))
    except (CaptureError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True})


async def packet_detail(request):
    """GET /api/packet/{pid}: layer-by-layer breakdown of one packet."""
    pid = request.path_params["pid"]
    raw = nth_packet(STATE.get("path"), pid)
    if raw is None:
        return JSONResponse({"error": "packet not found"}, status_code=404)
    return JSONResponse(describe(raw, pid))


async def packet_pcap(request):
    """GET /api/packet/{pid}.pcap: download one packet as its own PCAP."""
    pid = request.path_params["pid"]
    raw = nth_packet(STATE.get("path"), pid)
    if raw is None:
        return JSONResponse({"error": "packet not found"}, status_code=404)
    return Response(to_pcap_bytes(raw), media_type="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": f"attachment; filename=packet_{pid}.pcap"})


async def summary(request):
    """GET /api/summary: every number and series the dashboard charts need."""
    df = current_df()
    if df is None or df.empty:
        return JSONResponse({"loaded": False})
    span = float(df.timestamp.max() - df.timestamp.min())
    bucket = 1 if span <= 300 else 10 if span <= 3600 else 60
    series = df.groupby((df.timestamp // bucket) * bucket).original_length.sum()
    both = pd.concat([df[["src", "original_length"]].set_axis(["h", "n"], axis=1),
                      df[["dst", "original_length"]].set_axis(["h", "n"], axis=1)])
    top = both.groupby("h").n.agg(["size", "sum"]).sort_values("sum", ascending=False).head(6)
    tcp = df.tcp_flags.dropna()
    ent = df.dropna(subset=["payload_entropy"])
    ent = ent.sample(min(400, len(ent)), random_state=1)
    judged = df.payload_looks_encrypted.dropna()
    return JSONResponse({
        "loaded": True, "name": STATE["name"], "packets": len(df),
        "bytes": int(df.original_length.sum()), "duration": span,
        "hosts": int(pd.concat([df.src, df.dst]).dropna().nunique()),
        "encrypted_pct": round(100 * float(judged.astype(bool).mean()), 1) if len(judged) else None,
        "protocols": df.protocol.value_counts().to_dict(),
        "series": {"x": series.index.tolist(), "y": series.tolist()},
        "flags": {k: int(tcp.str.contains(k, regex=False).sum()) for k in "SAFRPU"},
        "talkers": [{"host": h, "packets": int(r["size"]), "bytes": int(r["sum"])}
                    for h, r in top.iterrows()],
        "entropy": [[int(a), float(b), c] for a, b, c in zip(
            ent.payload_length, ent.payload_entropy,
            ent.payload_looks_encrypted.map({True: 1, False: 0}).fillna(-1).astype(int))],
    })


async def packets(request):
    """GET /api/packets: filtered, paginated rows, newest first."""
    q, v = request.query_params, current_df()
    if v is None or v.empty:
        return JSONResponse({"rows": [], "total": 0})
    if q.get("proto", "All") != "All":
        v = v[v.protocol == q["proto"]]
    s = q.get("q", "").strip()
    if s:
        hay = (v.src.astype(str) + " " + v.dst.astype(str) + " " + v.protocol.astype(str) + " "
               + v.src_port.astype(str) + " " + v.dst_port.astype(str) + " "
               + v.payload_preview.fillna(""))
        v = v[hay.str.contains(s, case=False, regex=False)]
    page, size = max(int(q.get("page", 1)), 1), int(q.get("size", 25))
    v = v.iloc[::-1]
    rows = (v.iloc[(page - 1) * size: page * size][COLS]
            .astype(object).where(lambda x: x.notna(), None).to_dict("records"))
    return JSONResponse({"rows": rows, "total": len(v)})


async def export(request):
    """GET /api/export.csv: download the loaded packets."""
    df = current_df()
    return Response("" if df is None or df.empty else df[COLS].to_csv(index=False), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=cameleon_packets.csv"})


async def capture_interfaces(request):
    """GET /api/interfaces: interfaces to capture on, plus a sensible default."""
    names = LIVE.interfaces()
    default = next((n for n in ("ens33", "eth0") if n in names), names[0] if names else "")
    return JSONResponse({"interfaces": names, "default": default, "root": os.geteuid() == 0})


async def capture_start(request):
    """POST /api/capture/start: begin a live capture {iface, filter}."""
    body = await request.json()
    try:
        LIVE.start(body.get("iface", ""), body.get("filter", ""))
    except (PermissionError, ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    STATE.update(mode="live", name=f"Live: {LIVE.iface}", path=LIVE.path, cache=(-1, None))
    return JSONResponse({"ok": True})


async def capture_stop(request):
    """POST /api/capture/stop: stop; the captured packets stay on screen."""
    LIVE.stop()
    return JSONResponse({"ok": True})


async def capture_status(request):
    """GET /api/capture/status: numbers for the top bar."""
    return JSONResponse({**LIVE.status(), "mode": STATE["mode"]})


async def index(request):
    return FileResponse(STATIC / "index.html")


app = Starlette(routes=[
    Route("/", index), Route("/api/load", load, methods=["POST"]),
    Route("/api/summary", summary), Route("/api/packets", packets),
    Route("/api/export.csv", export),
    Route("/api/interfaces", capture_interfaces),
    Route("/api/capture/start", capture_start, methods=["POST"]),
    Route("/api/capture/stop", capture_stop, methods=["POST"]),
    Route("/api/capture/status", capture_status),
    Route("/api/packet/{pid:int}.pcap", packet_pcap),
    Route("/api/packet/{pid:int}", packet_detail), Mount("/static", StaticFiles(directory=STATIC)),
])

from dashboard.extra import build_routes  # noqa: E402

app.router.routes.extend(build_routes(current_df, STATE, LIVE))


from dashboard.extra import build_routes  # noqa: E402

app.router.routes.extend(build_routes(current_df, STATE, LIVE))


if __name__ == "__main__":
    if len(sys.argv) > 1:  # optional: preload a capture from the command line
        load_file(sys.argv[1], os.path.basename(sys.argv[1]))
    uvicorn.run(app, host="127.0.0.1", port=8000)
