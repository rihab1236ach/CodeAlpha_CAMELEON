"""Human-readable terminal output for Packet objects.

One packet becomes one line: time, source, destination, protocol,
flags, length, info. Formatting lives here so the CLI, tests and the
dashboard can all reuse it.
"""
from datetime import datetime

from cameleon.models import Packet

# Column widths (characters) for aligned output.
W_TIME, W_ADDR, W_PROTO, W_FLAGS, W_LEN = 12, 26, 8, 6, 5

# Human names for the most common ICMP / ICMPv6 message types.
ICMP_TYPES = {0: "echo reply", 3: "destination unreachable",
              8: "echo request", 11: "time exceeded"}
ICMPV6_TYPES = {128: "echo request", 129: "echo reply",
                133: "router solicitation", 134: "router advertisement",
                135: "neighbor solicitation", 136: "neighbor advertisement"}


def _endpoint(ip: str | None, port: int | None) -> str:
    """Format 'ip:port'; IPv6 addresses get brackets so the colons stay clear."""
    if ip is None:
        return "-"
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _info(p: Packet) -> str:
    """Build the free-text 'info' column from protocol-specific fields."""
    parts: list[str] = []

    if p.network_protocol == "ARP":
        if p.arp_op == "request":
            parts.append(f"who has {p.arp_target_ip}? tell {p.arp_sender_ip}")
        else:
            parts.append(f"{p.arp_sender_ip} is at {p.src_mac}")

    elif p.transport_protocol == "ICMP":
        parts.append(ICMP_TYPES.get(p.icmp_type, f"type {p.icmp_type}"))
    elif p.transport_protocol == "ICMPv6":
        parts.append(ICMPV6_TYPES.get(p.icmp_type, f"type {p.icmp_type}"))

    elif p.transport_protocol == "TCP" and p.sequence_number is not None:
        parts.append(f"seq={p.sequence_number} ack={p.acknowledgment_number} "
                     f"win={p.window_size}")

    if p.payload_length:
        parts.append(f"payload={p.payload_length}B")
        if p.payload_entropy is not None:
            parts.append(f"entropy={p.payload_entropy}")
        if p.payload_looks_encrypted:
            parts.append("(looks encrypted)")
        elif p.payload_preview:
            parts.append(f'"{p.payload_preview}"')

    return " ".join(parts)


def format_header() -> str:
    """Column titles plus a separator line."""
    line = (f"{'TIME':<{W_TIME}} {'SOURCE':<{W_ADDR}} {'DESTINATION':<{W_ADDR}} "
            f"{'PROTO':<{W_PROTO}} {'FLAGS':<{W_FLAGS}} {'LEN':>{W_LEN}}  INFO")
    return line + "\n" + "-" * len(line)


def format_line(p: Packet) -> str:
    """Format one packet as a single aligned line."""
    time_str = datetime.fromtimestamp(p.timestamp).strftime("%H:%M:%S.%f")[:-3]

    # ARP has no IP header: use its sender/target fields, else the MACs.
    src = _endpoint(p.src_ip or p.arp_sender_ip or p.src_mac, p.src_port)
    dst = _endpoint(p.dst_ip or p.arp_target_ip or p.dst_mac, p.dst_port)

    proto = (p.application_protocol or p.transport_protocol
             or p.network_protocol or "OTHER")

    return (f"{time_str:<{W_TIME}} {src:<{W_ADDR}} {dst:<{W_ADDR}} "
            f"{proto:<{W_PROTO}} {(p.tcp_flags or ''):<{W_FLAGS}} "
            f"{p.original_length:>{W_LEN}}  {_info(p)}")
