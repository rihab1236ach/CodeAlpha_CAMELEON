"""Flow tracking: group packets into bidirectional conversations.

A flow is every packet between the same two endpoints with the same
protocol, in either direction. For TCP the flags tell us how far the
connection got: SYN, SYN-ACK, final ACK, then FIN or RST.
"""
import hashlib
import ipaddress

import numpy as np
import pandas as pd

IDLE_SECONDS = 30.0  # non-TCP flows silent for longer than this are "Idle"
OPEN_STATES = ("Established", "Active", "Half-open")

FLOW_COLUMNS = ["id", "src", "sport", "dst", "dport", "proto", "transport", "state",
                "packets", "bytes", "first_seen", "last_seen", "duration",
                "syn", "handshake"]


def _has(flags: pd.Series, letter: str) -> pd.Series:
    """True where the TCP flag string contains this flag letter."""
    return flags.str.contains(letter, regex=False)


def empty_flows() -> pd.DataFrame:
    return pd.DataFrame(columns=FLOW_COLUMNS)


def build_flows(df: pd.DataFrame) -> pd.DataFrame:
    """One row per conversation. `src`/`dst` are the initiator and responder."""
    if df is None or df.empty or "network_protocol" not in df:
        return empty_flows()
    d = df[df["network_protocol"].isin(["IPv4", "IPv6"])].copy()
    if d.empty:
        return empty_flows()

    # Symmetric key: sort the two endpoints so both directions match.
    d["sport"] = d["src_port"].fillna(0).astype(int)
    d["dport"] = d["dst_port"].fillna(0).astype(int)
    d["transport"] = d["transport_protocol"].fillna(d["network_protocol"])
    a = d["src"] + "|" + d["sport"].astype(str)
    b = d["dst"] + "|" + d["dport"].astype(str)
    d["fkey"] = (a.where(a <= b, b) + "<>" + b.where(a <= b, a)
                 + "|" + d["transport"])

    # TCP handshake markers per packet.
    flags = d["tcp_flags"].fillna("")
    has_s, has_a = _has(flags, "S"), _has(flags, "A")
    d["is_syn"] = has_s & ~has_a
    d["is_synack"] = has_s & has_a
    d["is_ack"] = has_a & ~has_s
    d["is_fin"] = _has(flags, "F")
    d["is_rst"] = _has(flags, "R")
    d = d.sort_values("timestamp", kind="stable")

    grouped = d.groupby("fkey", sort=False)
    flows = grouped.agg(
        first_seen=("timestamp", "min"), last_seen=("timestamp", "max"),
        packets=("timestamp", "size"), bytes=("original_length", "sum"),
        syn=("is_syn", "any"), synack=("is_synack", "any"),
        fin=("is_fin", "any"), rst=("is_rst", "any"),
        transport=("transport", "first"), app=("application_protocol", "first"))

    # Initiator: the sender of the first SYN, else of the first packet seen.
    cols = ["src", "sport", "dst", "dport"]
    first_any = grouped[cols].first()
    first_syn = d[d["is_syn"]].groupby("fkey")[cols].first()
    init = first_syn.reindex(first_any.index).combine_first(first_any)
    flows = flows.join(init)
    flows[["sport", "dport"]] = flows[["sport", "dport"]].astype(int)

    # Handshake complete = SYN, then SYN-ACK, then an ACK after the SYN-ACK.
    first_synack = d[d["is_synack"]].groupby("fkey")["timestamp"].min()
    acked = (d["is_ack"] & (d["timestamp"] >= d["fkey"].map(first_synack)))
    ack_after = acked.groupby(d["fkey"]).any().reindex(flows.index).fillna(False)
    flows["handshake"] = flows["syn"] & flows["synack"] & ack_after
    unsolicited = flows["synack"] & ~flows["syn"] & ~ack_after

    # Connection state, first matching rule wins.
    capture_end = d["timestamp"].max()
    idle = (capture_end - flows["last_seen"]) > IDLE_SECONDS
    flows["state"] = np.select(
        [flows["rst"], flows["fin"], flows["handshake"],
         flows["syn"] & ~flows["synack"], unsolicited, flows["transport"] == "TCP"],
        ["Reset", "Closed", "Established", "Half-open", "Unsolicited", "Active"],
        default=np.where(idle, "Idle", "Active"))

    flows["proto"] = flows["app"].fillna(flows["transport"])
    flows["duration"] = flows["last_seen"] - flows["first_seen"]
    flows["id"] = [hashlib.md5(k.encode()).hexdigest()[:10] for k in flows.index]
    return flows.reset_index(drop=True)[FLOW_COLUMNS]


def flow_kpis(flows: pd.DataFrame) -> dict:
    """Headline numbers for the Flows & Connections page."""
    if flows.empty:
        return {"total": 0, "open": 0, "handshake_pct": None, "resets": 0,
                "avg_duration": 0.0}
    attempts = int(flows["syn"].sum())
    return {
        "total": int(len(flows)),
        "open": int(flows["state"].isin(OPEN_STATES).sum()),
        "handshake_pct": (round(100 * float(flows["handshake"].sum()) / attempts, 1)
                          if attempts else None),
        "resets": int((flows["state"] == "Reset").sum()),
        "avg_duration": round(float(flows["duration"].mean()), 2),
    }


def _is_internal(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_private
    except ValueError:
        return False


def host_graph(flows: pd.DataFrame, limit: int = 12) -> dict:
    """Busiest host pairs as nodes and edges for the connection map."""
    if flows.empty:
        return {"nodes": [], "edges": []}
    lo = flows["src"].where(flows["src"] <= flows["dst"], flows["dst"])
    hi = flows["dst"].where(flows["src"] <= flows["dst"], flows["src"])
    pairs = (flows.assign(a=lo, b=hi).groupby(["a", "b"])["bytes"].sum()
             .sort_values(ascending=False).head(limit))
    hosts = sorted({h for pair in pairs.index for h in pair})
    return {
        "nodes": [{"id": h, "internal": _is_internal(h)} for h in hosts],
        "edges": [{"a": a, "b": b, "bytes": int(n)} for (a, b), n in pairs.items()],
    }
