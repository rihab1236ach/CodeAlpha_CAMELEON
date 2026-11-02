"""Transport-layer dissection: TCP, UDP, ICMP/ICMPv6, payload and app label.

Reads a Scapy packet and fills the transport-related fields of a Packet.
A layer that is absent simply leaves its fields as None.
"""
import socket

from scapy.all import DNS, ICMP, Padding, TCP, UDP

from cameleon.dissect.payload import looks_encrypted, preview, shannon_entropy
from cameleon.models import Packet

# Ports from 49152 up are dynamic (client-side) ports; they never identify
# a service, so they are ignored when guessing the application protocol.
EPHEMERAL_PORT_START = 49152


def _extract_payload(layer) -> bytes:
    """Return the bytes after a transport header, without Ethernet padding.

    Short frames are padded to the Ethernet minimum size; those filler bytes
    are not real data and would distort length and entropy.
    """
    data = bytes(layer.payload)
    padding = layer.payload.getlayer(Padding)
    if padding is not None:
        data = data[: len(data) - len(bytes(padding))]
    return data


def _guess_application(p: Packet) -> str | None:
    """Guess the application protocol from well-known ports (a heuristic).

    Uses the system service table (/etc/services). Lower ports are tried
    first because the server side normally uses the lower, registered port.
    """
    proto = (p.transport_protocol or "").lower()
    ports = sorted(x for x in (p.src_port, p.dst_port) if x and x < EPHEMERAL_PORT_START)
    for port in ports:
        try:
            name = socket.getservbyport(port, proto)
        except OSError:
            continue  # no service registered on this port
        return "DNS" if name == "domain" else name.upper()
    return None


def fill_transport(pkt, p: Packet) -> None:
    """Fill transport, payload and application fields of `p` from `pkt`."""
    layer = None

    if pkt.haslayer(TCP):
        # TCP: ports plus the fields detection rules rely on later.
        layer = pkt[TCP]
        p.transport_protocol = "TCP"
        p.src_port, p.dst_port = layer.sport, layer.dport
        p.tcp_flags = str(layer.flags)       # e.g. "S", "SA", "PA", "FA"
        p.sequence_number = layer.seq
        p.acknowledgment_number = layer.ack
        p.window_size = layer.window

    elif pkt.haslayer(UDP):
        # UDP: ports only (no flags, no connection state).
        layer = pkt[UDP]
        p.transport_protocol = "UDP"
        p.src_port, p.dst_port = layer.sport, layer.dport

    elif pkt.haslayer(ICMP):
        # ICMP has no ports or flags: it uses a type and a code instead
        # (type 8 = echo request, type 0 = echo reply).
        layer = pkt[ICMP]
        p.transport_protocol = "ICMP"
        p.icmp_type = layer.type
        p.icmp_code = layer.code

    else:
        # ICMPv6 has many sub-classes in Scapy (ICMPv6EchoRequest, ...),
        # so match on the layer name instead of a single class.
        for cls in pkt.layers():
            if cls.__name__.startswith("ICMPv6"):
                inner = pkt.getlayer(cls)
                p.transport_protocol = "ICMPv6"
                p.icmp_type = getattr(inner, "type", None)
                p.icmp_code = getattr(inner, "code", None)
                break

    if layer is None:
        return  # no supported transport layer (e.g. ARP): nothing more to do

    # Payload metadata: describe the data without keeping all of it.
    data = _extract_payload(layer)
    p.payload_length = len(data)
    if data:
        p.payload_entropy = round(shannon_entropy(data), 3)
        p.payload_preview = preview(data)
        p.payload_looks_encrypted = looks_encrypted(data, p.payload_entropy)

    # Application protocol: trust the decoded DNS layer first, then ports.
    if pkt.haslayer(DNS):
        p.application_protocol = "DNS"
    elif p.transport_protocol in ("TCP", "UDP"):
        p.application_protocol = _guess_application(p)
