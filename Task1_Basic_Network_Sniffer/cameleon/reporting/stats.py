"""Traffic statistics shared by the Statistics page and the reports."""
import socket

import pandas as pd

SIZE_BINS = [0, 64, 128, 256, 512, 1024, 1500, float("inf")]
SIZE_LABELS = ["0-64", "65-128", "129-256", "257-512", "513-1024", "1025-1500", ">1500"]
FLAG_LETTERS = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}


def service_name(port: int, transport: str = "tcp") -> str:
    """Registered service name for a port, or '' when there is none."""
    try:
        return socket.getservbyport(int(port), transport.lower())
    except (OSError, OverflowError, ValueError):
        return ""


def bucket_seconds(span: float) -> int:
    """Chart interval that keeps the timeline readable for any capture length."""
    return 1 if span <= 300 else 10 if span <= 3600 else 60


def compute_stats(df: pd.DataFrame) -> dict:
    """Every number and series the Statistics page and the reports need."""
    span = float(df["timestamp"].max() - df["timestamp"].min())
    duration = max(span, 1.0)
    bucket = bucket_seconds(span)
    per_bucket = df.groupby((df["timestamp"] // bucket) * bucket)["original_length"].sum()
    per_second = df.groupby(df["timestamp"].astype(int))["original_length"].sum()

    both = pd.concat([df[["src", "original_length"]].set_axis(["host", "n"], axis=1),
                      df[["dst", "original_length"]].set_axis(["host", "n"], axis=1)])
    talkers = (both.dropna().groupby("host")["n"].agg(["size", "sum"])
               .sort_values("sum", ascending=False).head(8))

    transport = df["transport_protocol"].fillna(df["network_protocol"]).fillna("OTHER")
    flags = df["tcp_flags"].dropna()
    sizes = pd.cut(df["original_length"], SIZE_BINS, labels=SIZE_LABELS, include_lowest=True)
    tcp_udp = df[df["dst_port"].notna() & df["transport_protocol"].isin(["TCP", "UDP"])]
    ports = (tcp_udp.groupby(["dst_port", "transport_protocol"]).size()
             .sort_values(ascending=False).head(8))
    judged = df["payload_looks_encrypted"].dropna()

    return {
        "packets": int(len(df)), "bytes": int(df["original_length"].sum()),
        "duration": span, "avg_size": round(float(df["original_length"].mean()), 1),
        "pps": round(len(df) / duration, 1),
        "peak_mbps": round(float(per_second.max()) * 8 / 1e6, 3),
        "endpoints": int(pd.concat([df["src"], df["dst"]]).dropna().nunique()),
        "encrypted_pct": (round(100 * float(judged.astype(bool).mean()), 1)
                          if len(judged) else None),
        "series": {"x": per_bucket.index.tolist(), "y": per_bucket.tolist(),
                   "bucket": bucket},
        "protocols": df["protocol"].value_counts().to_dict(),
        "protocol_bytes": df.groupby("protocol")["original_length"].sum()
                            .sort_values(ascending=False).to_dict(),
        "transport": transport.value_counts().to_dict(),
        "flags": {name: int(flags.str.contains(k, regex=False).sum())
                  for k, name in FLAG_LETTERS.items()},
        "sizes": {label: int(n) for label, n in sizes.value_counts().sort_index().items()},
        "ports": [{"port": int(p), "transport": t, "packets": int(n),
                   "service": service_name(p, t)} for (p, t), n in ports.items()],
        "talkers": [{"host": h, "packets": int(r["size"]), "bytes": int(r["sum"])}
                    for h, r in talkers.iterrows()],
    }
