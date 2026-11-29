"""Main dissector: converts a raw Scapy packet into a CAMELEON Packet.

Parsing order follows the nesting of the protocols:
    Ethernet -> IP (v4/v6) or ARP -> transport -> payload
Each step first checks that the layer exists, so a missing layer leaves
its fields as None instead of raising an error.
"""
from scapy.all import ARP, Ether, IP, IPv6

from cameleon.dissect.protocols import identify
from cameleon.dissect.transport import fill_transport
from cameleon.models import Packet

# ARP operation codes defined by the standard.
ARP_OPERATIONS = {1: "request", 2: "reply"}


def dissect(pkt, packet_id: int, interface: str | None = None) -> Packet:
    """Turn a Scapy packet into a Packet. Never raises on a missing layer."""
    # --- Capture context -------------------------------------------------
    p = Packet(
        packet_id=packet_id,
        timestamp=float(pkt.time),
        interface=interface,
        capture_length=len(pkt),
        # `wirelen` exists on packets read from a PCAP; fall back to len().
        original_length=getattr(pkt, "wirelen", None) or len(pkt),
    )
    # Every layer Scapy found, in order (e.g. ["Ether", "IP", "TCP"]).
    p.layers = [layer.__name__ for layer in pkt.layers()]

    # --- Layer 2: Ethernet -----------------------------------------------
    if pkt.haslayer(Ether):
        p.link_type = "Ethernet"
        p.src_mac = pkt[Ether].src
        p.dst_mac = pkt[Ether].dst

    # --- Layer 3: IPv4, IPv6 or ARP --------------------------------------
    if pkt.haslayer(IP):
        ip = pkt[IP]
        p.network_protocol = "IPv4"
        p.ip_version = 4
        p.src_ip, p.dst_ip = ip.src, ip.dst
        p.ttl = ip.ttl
        p.ip_flags = str(ip.flags)
        p.fragment_offset = ip.frag
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        p.network_protocol = "IPv6"
        p.ip_version = 6
        p.src_ip, p.dst_ip = ip.src, ip.dst
        p.ttl = ip.hlim  # IPv6 calls TTL the "hop limit"
    elif pkt.haslayer(ARP):
        # ARP has no IP header: its addresses live in dedicated fields.
        arp = pkt[ARP]
        p.network_protocol = "ARP"
        p.arp_op = ARP_OPERATIONS.get(arp.op, str(arp.op))
        p.arp_sender_ip = arp.psrc
        p.arp_target_ip = arp.pdst

    # --- Layer 4 + payload: TCP, UDP, ICMP, application label ------------
    fill_transport(pkt, p)
    # Wireshark-style label: the deepest protocol we can recognize.
    p.application_protocol = identify(pkt, p)
    return p
