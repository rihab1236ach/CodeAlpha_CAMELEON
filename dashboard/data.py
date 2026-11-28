"""Turn dissected packets into a pandas DataFrame for the dashboard.

Used by both modes: loading a saved PCAP and the live capture session.
Reuses the same capture and dissector modules as the CLI, so the
dashboard and the command line always agree on what a packet is.
"""
from dataclasses import asdict

import pandas as pd

from cameleon.capture.pcap import read_pcap
from cameleon.dissect.dissector import dissect


def packet_row(p) -> dict:
    """Flatten one Packet into a plain dict a table can hold."""
    row = asdict(p)
    row["layers"] = "/".join(p.layers)
    row["priority"] = p.priority.name
    row.pop("info")
    row.pop("tls_cipher_suites")
    return row


def build_frame(rows: list) -> pd.DataFrame:
    """Build the dashboard table (with display columns) from packet rows."""
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["time"] = pd.to_datetime(df["timestamp"], unit="s")
    # One label per packet: application, else transport, else network layer.
    df["protocol"] = (df["application_protocol"]
                      .fillna(df["transport_protocol"])
                      .fillna(df["network_protocol"])
                      .fillna("OTHER"))
    # Display addresses: ARP has no IP header, so fall back to ARP fields, then MAC.
    df["src"] = df["src_ip"].fillna(df["arp_sender_ip"]).fillna(df["src_mac"])
    df["dst"] = df["dst_ip"].fillna(df["arp_target_ip"]).fillna(df["dst_mac"])
    return df


def load_packets(path: str, limit: int = 20_000) -> pd.DataFrame:
    """Dissect up to `limit` packets from a PCAP and return one row each."""
    rows = []
    for number, pkt in enumerate(read_pcap(path), start=1):
        if number > limit:
            break
        try:
            rows.append(packet_row(dissect(pkt, number)))
        except Exception:
            continue  # skip a malformed packet instead of failing the load
    return build_frame(rows)
