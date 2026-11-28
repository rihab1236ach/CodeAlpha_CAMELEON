"""Wireshark-style protocol identification.

Names the deepest protocol we can recognize in a packet, trying in order:
  1. an application layer that Scapy already decoded (DNS, DHCP, NTP, ...)
  2. a signature in the payload (HTTP, TLS, SSH, QUIC, SSDP), on ANY port
  3. a well-known port, only for packets that carry data
  4. the IP protocol number (IGMP, OSPF, GRE, ...)
  5. the Ethernet type (LLDP, EAPOL, VLAN, ...)
Returns None when nothing more specific than TCP/UDP/ICMP/ARP applies; the
caller then falls back to the transport or network protocol, as Wireshark does.
"""
import socket
from typing import Optional

from scapy.all import Ether, IP, IPv6, TCP, UDP

from cameleon.models import Packet

# Ports from 49152 up are client-side; they never identify a service.
EPHEMERAL_PORT_START = 49152

# Scapy layer-class name prefix -> label. First match wins, deepest layer first,
# so keep specific prefixes (DHCP6) before general ones (DHCP).
LAYER_LABELS = (
    ("DHCP6", "DHCPv6"), ("DHCP", "DHCP"), ("BOOTP", "DHCP"),
    ("DNS", "DNS"), ("LLMNR", "LLMNR"), ("NBNS", "NBNS"), ("NBT", "NetBIOS"),
    ("NTP", "NTP"), ("SNMP", "SNMP"), ("TFTP", "TFTP"), ("Radius", "RADIUS"),
    ("RIP", "RIP"), ("HTTP", "HTTP"), ("TLS", "TLS"), ("SSLv2", "SSL"),
    ("ISAKMP", "IKE"), ("Kerberos", "Kerberos"), ("KRB", "Kerberos"),
    ("SMB", "SMB"), ("LDAP", "LDAP"), ("VXLAN", "VXLAN"), ("MPLS", "MPLS"),
    ("STP", "STP"), ("CDP", "CDP"), ("LLDP", "LLDP"), ("EAPOL", "EAPOL"),
    ("OSPF", "OSPF"), ("EIGRP", "EIGRP"), ("VRRP", "VRRP"), ("IGMP", "IGMP"),
    ("GRE", "GRE"),
)

# IP protocol numbers for packets that are neither TCP, UDP nor ICMP.
IP_PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IPv4", 47: "GRE",
    50: "ESP", 51: "AH", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM",
    112: "VRRP", 132: "SCTP",
}

# Ethernet types for frames that carry no IP or ARP.
ETHERTYPES = {
    0x0842: "Wake-on-LAN", 0x8035: "RARP", 0x8100: "VLAN", 0x88A8: "VLAN",
    0x8809: "LACP", 0x8847: "MPLS", 0x8863: "PPPoE", 0x8864: "PPPoE",
    0x888E: "EAPOL", 0x88CC: "LLDP", 0x88F7: "PTP", 0x9000: "Loopback",
}

HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
               b"PATCH ", b"CONNECT ", b"HTTP/")


def _from_layers(layers: list) -> Optional[str]:
    """Label from the deepest Scapy layer that we have a name for."""
    for name in reversed(layers):
        for prefix, label in LAYER_LABELS:
            if name.startswith(prefix):
                return label
    return None


def _payload_head(pkt, size: int = 16) -> bytes:
    """First bytes of the TCP or UDP payload (empty if there is none)."""
    for cls in (TCP, UDP):
        if pkt.haslayer(cls):
            return bytes(pkt[cls].payload)[:size]
    return b""


def _from_payload(data: bytes, proto: str, ports: set) -> Optional[str]:
    """Recognize a protocol from its first bytes, whatever port it uses."""
    if not data:
        return None
    if proto == "UDP":
        if 1900 in ports and data.startswith((b"M-SEARCH", b"NOTIFY", b"HTTP/")):
            return "SSDP"
        if 443 in ports and data[0] & 0x40:  # QUIC: the 'fixed bit' is always set
            return "QUIC"
        return None
    if data.startswith(HTTP_STARTS):
        return "HTTP"
    if data.startswith(b"SSH-"):
        return "SSH"
    # TLS record: type 20-23, major version 3, minor version 0-4
    if len(data) >= 5 and data[0] in (20, 21, 22, 23) and data[1] == 3 and data[2] <= 4:
        return "TLS"
    return None


def _from_port(proto: str, ports: set) -> Optional[str]:
    """Service name from the system port table (/etc/services)."""
    for port in sorted(x for x in ports if x < EPHEMERAL_PORT_START):
        try:
            name = socket.getservbyport(port, proto.lower())
        except OSError:
            continue
        return "DNS" if name == "domain" else name.upper()
    return None


def _from_ip_protocol(pkt, p: Packet) -> str:
    """Label for IP packets that carry something other than TCP/UDP/ICMP."""
    if p.fragment_offset:  # later fragments have no transport header to read
        return "IP fragment"
    number = pkt[IP].proto if pkt.haslayer(IP) else pkt[IPv6].nh
    return IP_PROTOCOLS.get(number, f"IP proto {number}")


def identify(pkt, p: Packet) -> Optional[str]:
    """Return the application-level protocol name, or None (see module doc)."""
    # ICMP error messages embed a copy of the packet that caused them;
    # those inner layers must not be mistaken for this packet's protocol.
    if p.transport_protocol in ("ICMP", "ICMPv6") or p.network_protocol == "ARP":
        return None

    ports = {x for x in (p.src_port, p.dst_port) if x}

    label = _from_layers(p.layers)
    if label:
        if label == "DNS" and 5353 in ports:
            return "mDNS"
        return label

    if p.transport_protocol in ("TCP", "UDP"):
        if not p.payload_length:
            return None  # handshake / ACK without data: plain TCP or UDP
        return (_from_payload(_payload_head(pkt), p.transport_protocol, ports)
                or _from_port(p.transport_protocol, ports))

    if p.network_protocol in ("IPv4", "IPv6"):
        return _from_ip_protocol(pkt, p)

    if pkt.haslayer(Ether):
        etype = pkt[Ether].type
        return ETHERTYPES.get(etype, f"Ethertype 0x{etype:04x}")
    return None
