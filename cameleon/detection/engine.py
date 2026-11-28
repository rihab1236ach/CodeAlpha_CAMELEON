"""Rule-based detection engine.

Every rule reads the packet table (and the flow table) and returns alerts.
An alert always carries its evidence and a plain-language explanation:
these are indicators to investigate, never verdicts.
"""
import hashlib
import ipaddress
from collections import Counter

import pandas as pd

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def _alert(rule, severity, title, summary, src, dst, start, end,
           evidence, explanation, reference="") -> dict:
    """Build one alert. The id is stable, so its status survives re-analysis."""
    key = f"{rule}|{src}|{dst}|{round(float(start), 3)}"
    return {
        "id": hashlib.md5(key.encode()).hexdigest()[:12], "rule": rule,
        "severity": severity, "title": title, "summary": summary,
        "src": str(src), "dst": str(dst), "time": float(start), "end": float(end),
        "evidence": [[k, str(v)] for k, v in evidence],
        "explanation": explanation, "reference": reference,
    }


def _bursts(times: list, keys: list, window: float, threshold: int,
            distinct: bool) -> list:
    """Find stretches where `threshold` events (or distinct keys) fit in `window`.

    `times` must be sorted. Returns [first_index, last_index] pairs; triggers
    closer than one window apart are merged into a single burst.
    """
    bursts, counts, left = [], Counter(), 0
    for i, key in enumerate(keys):
        counts[key] += 1
        while times[i] - times[left] > window:  # slide the window forward
            counts[keys[left]] -= 1
            if counts[keys[left]] == 0:
                del counts[keys[left]]
            left += 1
        size = len(counts) if distinct else i - left + 1
        if size >= threshold:
            if bursts and times[i] - times[bursts[-1][1]] <= window:
                bursts[-1][1] = i
            else:
                bursts.append([left, i])
    return bursts


def _syn_only(df: pd.DataFrame) -> pd.DataFrame:
    """Packets that carry SYN without ACK: connection requests."""
    flags = df["tcp_flags"].fillna("")
    return df[flags.str.contains("S", regex=False)
              & ~flags.str.contains("A", regex=False)]


def _port_scan(df, flows, cfg) -> list:
    c, out = cfg["port_scan"], []
    for src, g in _syn_only(df).sort_values("timestamp").groupby("src"):
        for lo, hi in _bursts(g["timestamp"].tolist(), g["dst_port"].tolist(),
                              c["window_seconds"], c["min_ports"], True):
            part = g.iloc[lo:hi + 1]
            ports = sorted(int(p) for p in part["dst_port"].dropna().unique())
            hosts = part["dst"].nunique()
            top_host = part["dst"].value_counts().index[0]
            severity = "High" if len(ports) >= 3 * c["min_ports"] else "Medium"
            out.append(_alert(
                "port_scan", severity, "Potential port scan detected",
                f"{src} contacted {len(ports)} ports across {hosts} host(s)",
                src, top_host, part["timestamp"].min(), part["timestamp"].max(),
                [("Source", src), ("Distinct destination ports", len(ports)),
                 ("Distinct hosts", hosts), ("SYN packets", len(part)),
                 ("Sample ports", ", ".join(map(str, ports[:12]))
                  + (" ..." if len(ports) > 12 else "")),
                 ("Most targeted host", top_host)],
                "One source sent connection requests (SYN only) to many different "
                "ports in a short time, which is how scanners such as nmap look for "
                "open services. Closed ports usually answer with RST, open ones "
                "with SYN-ACK.",
                "MITRE ATT&CK T1046: Network Service Discovery"))
    return out


def _syn_flood(df, flows, cfg) -> list:
    c, out = cfg["syn_flood"], []
    syn = _syn_only(df).dropna(subset=["dst_port"])
    for (dst, dport), g in syn.sort_values("timestamp").groupby(["dst", "dst_port"]):
        times = g["timestamp"].tolist()
        for lo, hi in _bursts(times, [None] * len(times), c["window_seconds"],
                              c["min_syn"], False):
            part = g.iloc[lo:hi + 1]
            target = flows[(flows["dst"] == dst) & (flows["dport"] == int(dport))
                           & flows["syn"]]
            completion = float(target["handshake"].mean()) if len(target) else 0.0
            if completion > c["max_completion"]:
                continue  # most connections completed: a busy server, not a flood
            sources = part["src"].nunique()
            span = max(part["timestamp"].max() - part["timestamp"].min(), 1.0)
            out.append(_alert(
                "syn_flood", "High", "Possible SYN flood",
                f"{len(part)} SYN packets to {dst}:{int(dport)} from {sources} "
                f"source(s); {completion:.0%} completed the handshake",
                part["src"].iloc[0] if sources == 1 else "multiple sources", dst,
                part["timestamp"].min(), part["timestamp"].max(),
                [("Target", f"{dst}:{int(dport)}"), ("SYN packets", len(part)),
                 ("Rate", f"{len(part) / span:.0f} SYN/s"),
                 ("Distinct sources", sources),
                 ("Distinct source ports", part["src_port"].nunique()),
                 ("Handshakes completed", f"{completion:.0%}")],
                "Many connection requests hit one service while almost none finish "
                "the handshake. A flood keeps the server's half-open connection "
                "table full so real users cannot connect.",
                "MITRE ATT&CK T1498: Network Denial of Service"))
    return out


def _icmp_sweep(df, flows, cfg) -> list:
    c, out = cfg["icmp_sweep"], []
    pings = df[(df["transport_protocol"] == "ICMP") & (df["icmp_type"] == 8)]
    for src, g in pings.sort_values("timestamp").groupby("src"):
        for lo, hi in _bursts(g["timestamp"].tolist(), g["dst"].tolist(),
                              c["window_seconds"], c["min_hosts"], True):
            part = g.iloc[lo:hi + 1]
            hosts = part["dst"].nunique()
            out.append(_alert(
                "icmp_sweep", "Medium", "Ping sweep detected",
                f"{src} sent echo requests to {hosts} different hosts",
                src, part["dst"].iloc[0], part["timestamp"].min(),
                part["timestamp"].max(),
                [("Source", src), ("Distinct hosts pinged", hosts),
                 ("Echo requests", len(part))],
                "One source pinged many addresses in a short time, a common way to "
                "find which machines on a network are alive before a closer look.",
                "MITRE ATT&CK T1018: Remote System Discovery"))
    return out


def _arp_spoofing(df, flows, cfg) -> list:
    c, out = cfg["arp_spoofing"], []
    arp = df[(df["network_protocol"] == "ARP") & df["arp_sender_ip"].notna()
             & (df["arp_sender_ip"] != "0.0.0.0")]  # 0.0.0.0 = ARP probe
    for ip, g in arp.groupby("arp_sender_ip"):
        macs = g["src_mac"].dropna().value_counts()
        if len(macs) >= c["min_macs"]:
            out.append(_alert(
                "arp_spoofing", "High", "Possible ARP spoofing",
                f"{ip} was claimed by {len(macs)} different MAC addresses",
                ip, "local network", g["timestamp"].min(), g["timestamp"].max(),
                [("IP address", ip)] + [(f"MAC {m}", f"{n} ARP packet(s)")
                                        for m, n in macs.items()],
                "Two or more devices announced the same IP address. Attackers do "
                "this to put themselves between a victim and the gateway. It can "
                "also be harmless: failover pairs and some virtual machines share "
                "addresses.",
                "MITRE ATT&CK T1557.002: ARP Cache Poisoning"))
    return out


def _reserved_reason(address: str, dst: str) -> str:
    """Why this IPv4 source address cannot be valid on a real network, or ''."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if ip.version != 4:
        return ""
    if ip.is_multicast:
        return "multicast address used as a source"
    if ip.is_loopback:
        return "loopback address on a network interface"
    if ip.is_reserved:
        return "reserved range (240.0.0.0/4)"
    if ip.is_unspecified and dst != "255.255.255.255":  # DHCP discover is legit
        return "0.0.0.0 outside a DHCP request"
    return ""


def _spoofed_source(df, flows, cfg) -> list:
    c, out = cfg["spoofed_source"], []
    v4 = df[df["network_protocol"] == "IPv4"]
    if "interface" in v4:
        v4 = v4[v4["interface"] != "lo"]  # loopback traffic is legitimately 127.x

    # (a) source addresses that can never be valid
    for src, g in v4.groupby("src"):
        reason = _reserved_reason(src, g["dst"].iloc[0])
        if reason:
            out.append(_alert(
                "spoofed_source", "Medium", "Invalid source address",
                f"{len(g)} packet(s) from {src}: {reason}",
                src, g["dst"].iloc[0], g["timestamp"].min(), g["timestamp"].max(),
                [("Source", src), ("Reason", reason), ("Packets", len(g))],
                "Real hosts never send from this kind of address, so the packets "
                "were either forged or sent by a misconfigured device. This is an "
                "indicator of possible IP spoofing, not proof.", ""))

    # (b) one source arriving with very different TTL values
    ttl = v4[v4["transport_protocol"].isin(["TCP", "UDP"]) & v4["ttl"].notna()]
    for src, g in ttl.groupby("src"):
        spread = int(g["ttl"].max() - g["ttl"].min())
        if len(g) >= c["min_packets"] and spread >= c["ttl_spread"]:
            out.append(_alert(
                "spoofed_source", "Low", "Inconsistent TTL from one source",
                f"{src} sent packets with TTL from {int(g['ttl'].min())} to "
                f"{int(g['ttl'].max())}",
                src, g["dst"].iloc[0], g["timestamp"].min(), g["timestamp"].max(),
                [("Source", src), ("Lowest TTL", int(g["ttl"].min())),
                 ("Highest TTL", int(g["ttl"].max())), ("Packets", len(g))],
                "Packets from a genuine host travel one path, so their TTL stays "
                "almost constant. A wide spread can mean several machines are using "
                "this address. It can also be load balancing: an indicator only.",
                ""))
    return out


def _backscatter(df, flows, cfg) -> list:
    c, out = cfg["backscatter"], []
    stray = flows[flows["state"] == "Unsolicited"]
    for victim, g in stray.groupby("dst"):
        if len(g) >= c["min_unsolicited"]:
            out.append(_alert(
                "backscatter", "Medium", "Unsolicited SYN-ACK replies",
                f"{victim} received {len(g)} SYN-ACKs for connections it never opened",
                f"{g['src'].nunique()} server(s)", victim,
                g["first_seen"].min(), g["last_seen"].max(),
                [("Victim", victim), ("Unsolicited replies", len(g)),
                 ("Distinct responders", g["src"].nunique())],
                "These replies answer requests this host never sent. When an "
                "attacker forges this address in a SYN flood aimed elsewhere, the "
                "answers land here (backscatter). It also appears when a capture "
                "starts in the middle of connections, so check the timing.", ""))
    return out


RULES = {"port_scan": _port_scan, "syn_flood": _syn_flood,
         "icmp_sweep": _icmp_sweep, "arp_spoofing": _arp_spoofing,
         "spoofed_source": _spoofed_source, "backscatter": _backscatter}


def detect(df: pd.DataFrame, flows: pd.DataFrame, cfg: dict) -> list:
    """Run every enabled rule. Sorted by severity, then newest first."""
    if df is None or df.empty:
        return []
    alerts = []
    for name, rule in RULES.items():
        if cfg[name]["enabled"]:
            alerts.extend(rule(df, flows, cfg))
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], -a["time"]))
    return alerts
