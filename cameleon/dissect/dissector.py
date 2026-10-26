from scapy.all import ARP, Ether, IP, IPv6

from cameleon.models import Packet


def dissect(pkt, packet_id: int, interface: str | None = None) -> Packet:
    """Turn a Scapy packet into a CAMELEON Packet. Missing layers stay None."""
    p = Packet(
        packet_id=packet_id,
        timestamp=float(pkt.time),
        interface=interface,
        capture_length=len(pkt),
        original_length=getattr(pkt, "wirelen", None) or len(pkt),
    )
    p.layers = [layer.__name__ for layer in pkt.layers()]

    if pkt.haslayer(Ether):
        p.link_type = "Ethernet"
        p.src_mac = pkt[Ether].src
        p.dst_mac = pkt[Ether].dst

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
        p.ttl = ip.hlim
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        p.network_protocol = "ARP"
        p.arp_op = {1: "request", 2: "reply"}.get(arp.op, str(arp.op))
        p.arp_sender_ip = arp.psrc
        p.arp_target_ip = arp.pdst

    return p
