"""Per-packet detail for the inspection panel: layers, payload metadata, raw bytes."""
import os
import tempfile
from itertools import islice
from typing import Optional

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, wrpcap
from scapy.utils import PcapReader

from cameleon.dissect.dissector import dissect

HEX_BYTES = 256  # the panel shows at most this many raw bytes

FLAG_NAMES = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
              "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR"}
ICMP_NAMES = {0: "Echo reply", 3: "Destination unreachable",
              8: "Echo request", 11: "Time exceeded"}


def nth_packet(path: Optional[str], n: int):
    """Return the n-th raw packet (1-based) of a PCAP, or None if missing."""
    if not path or n < 1:
        return None
    with PcapReader(path) as reader:
        return next(islice(reader, n - 1, None), None)


def to_pcap_bytes(raw) -> bytes:
    """Serialize one packet as a standalone PCAP file (for 'Export packet')."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        name = tmp.name
    try:
        wrpcap(name, [raw])
        with open(name, "rb") as fh:
            return fh.read()
    finally:
        os.unlink(name)


def _layer(name: str, level: str, size, fields: list) -> dict:
    """One expandable layer card: title, header size and label/value pairs."""
    return {"name": name, "level": level, "size": size,
            "fields": [[k, str(v)] for k, v in fields]}


def _flags(letters: str) -> str:
    """'PA' -> 'PSH, ACK' (Scapy prints flags as single letters)."""
    return ", ".join(FLAG_NAMES[c] for c in letters if c in FLAG_NAMES) or "none"


def _hex_lines(data: bytes) -> list:
    """Classic hex dump: offset, 16 bytes in hex, and the ASCII column."""
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        lines.append({
            "off": f"{i:04x}",
            "hex": " ".join(f"{b:02x}" for b in chunk),
            "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
        })
    return lines


def describe(raw, pid: int) -> dict:
    """Build the full inspection payload for one raw packet."""
    p = dissect(raw, pid)
    layers = []

    # Layer 2
    if raw.haslayer(Ether):
        e = raw[Ether]
        layers.append(_layer("Ethernet II", "Layer 2", 14, [
            ("Source MAC", e.src), ("Destination MAC", e.dst),
            ("EtherType", f"0x{e.type:04x}")]))

    # Layer 3: IPv4, IPv6 or ARP
    if raw.haslayer(IP):
        ip = raw[IP]
        size = (ip.ihl or 5) * 4
        layers.append(_layer("Internet Protocol v4", "Layer 3", size, [
            ("Source", ip.src), ("Destination", ip.dst), ("TTL", ip.ttl),
            ("Protocol number", ip.proto), ("Identification", ip.id),
            ("Flags", ip.flags), ("Fragment offset", ip.frag),
            ("Header length", f"{size} bytes")]))
    elif raw.haslayer(IPv6):
        ip = raw[IPv6]
        layers.append(_layer("Internet Protocol v6", "Layer 3", 40, [
            ("Source", ip.src), ("Destination", ip.dst), ("Hop limit", ip.hlim),
            ("Next header", ip.nh), ("Flow label", ip.fl)]))
    elif raw.haslayer(ARP):
        a = raw[ARP]
        layers.append(_layer("ARP", "Layer 3", 28, [
            ("Operation", p.arp_op), ("Sender MAC", a.hwsrc), ("Sender IP", a.psrc),
            ("Target MAC", a.hwdst), ("Target IP", a.pdst)]))

    # Layer 4
    if raw.haslayer(TCP):
        t = raw[TCP]
        size = (t.dataofs or 5) * 4
        layers.append(_layer("TCP Protocol", "Layer 4", size, [
            ("Source port", t.sport), ("Destination port", t.dport),
            ("Sequence number", t.seq), ("Acknowledgment", t.ack),
            ("Header length", f"{size} bytes"), ("Flags", _flags(str(t.flags))),
            ("Window size", t.window)]))
    elif raw.haslayer(UDP):
        u = raw[UDP]
        layers.append(_layer("UDP Protocol", "Layer 4", 8, [
            ("Source port", u.sport), ("Destination port", u.dport),
            ("Length", u.len), ("Checksum", f"0x{(u.chksum or 0):04x}")]))
    elif raw.haslayer(ICMP):
        c = raw[ICMP]
        layers.append(_layer("ICMP", "Layer 4", 8, [
            ("Type", f"{c.type} ({ICMP_NAMES.get(c.type, 'other')})"), ("Code", c.code)]))
    elif p.transport_protocol == "ICMPv6":
        layers.append(_layer("ICMPv6", "Layer 4", None, [
            ("Type", p.icmp_type), ("Code", p.icmp_code)]))

    # Application / payload
    if p.payload_length:
        app = p.application_protocol or "Application"
        layers.append(_layer(f"{app} application data", "Payload", p.payload_length,
                             [("Preview", p.payload_preview)]))

    if p.payload_looks_encrypted is True:
        analysis = "Likely compressed / encrypted"
    elif p.payload_looks_encrypted is False:
        analysis = "Readable / low randomness"
    else:
        analysis = "Too short to judge" if p.payload_length else "No payload"

    data = bytes(raw)
    return {
        "id": pid, "timestamp": p.timestamp, "length": p.original_length,
        "src": p.src_ip or p.arp_sender_ip or p.src_mac or "-",
        "dst": p.dst_ip or p.arp_target_ip or p.dst_mac or "-",
        "layers": layers,
        "payload": {"length": p.payload_length, "entropy": p.payload_entropy,
                    "analysis": analysis},
        "total": len(data), "shown": min(len(data), HEX_BYTES),
        "hex": _hex_lines(data[:HEX_BYTES]),
    }
