from cameleon.flows.seen import SeenConnections
from cameleon.models import Packet, Priority


def assign_priority(p: Packet, seen: SeenConnections) -> Priority:
    """Cheap classification: header fields only, no deep parsing."""
    if p.network_protocol == "ARP":
        return Priority.HIGH

    if p.transport_protocol in ("ICMP", "ICMPv6"):
        return Priority.HIGH

    if p.application_protocol == "DNS" or 53 in (p.src_port, p.dst_port):
        return Priority.HIGH

    if p.transport_protocol == "TCP":
        flags = p.tcp_flags or ""
        if "R" in flags or "F" in flags:
            seen.close(p)
            return Priority.HIGH
        if "S" in flags:
            seen.open(p)
            return Priority.HIGH
        if seen.is_known(p):
            seen.touch(p)
            return Priority.LOW
        return Priority.HIGH  # ACK for a connection we never saw start

    return Priority.LOW
