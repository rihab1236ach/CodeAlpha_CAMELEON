from cameleon.models import Packet


def flow_key(p: Packet) -> tuple:
    """Same key for both directions of a connection."""
    a = (p.src_ip or "", p.src_port or 0)
    b = (p.dst_ip or "", p.dst_port or 0)
    return tuple(sorted([a, b])) + (p.transport_protocol or "",)
