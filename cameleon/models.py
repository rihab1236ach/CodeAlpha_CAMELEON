from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


class Priority(IntEnum):
    HIGH = 0
    LOW = 1


@dataclass
class Packet:
    # Identity
    packet_id: int
    timestamp: float

    # Capture context
    interface: Optional[str] = None
    capture_length: int = 0
    original_length: int = 0

    # Layer information
    layers: list[str] = field(default_factory=list)
    link_type: Optional[str] = None

    # Network addresses
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None

    # Protocols
    network_protocol: Optional[str] = None
    transport_protocol: Optional[str] = None
    application_protocol: Optional[str] = None

    # Ports
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # IP metadata
    ip_version: Optional[int] = None
    ttl: Optional[int] = None
    ip_flags: Optional[str] = None
    fragment_offset: Optional[int] = None

    # TCP metadata
    tcp_flags: Optional[str] = None
    sequence_number: Optional[int] = None
    acknowledgment_number: Optional[int] = None
    window_size: Optional[int] = None

    # ICMP / ARP metadata
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    arp_op: Optional[str] = None
    arp_sender_ip: Optional[str] = None
    arp_target_ip: Optional[str] = None

    # Payload metadata
    payload_length: int = 0
    payload_entropy: Optional[float] = None
    payload_preview: str = ""
    payload_looks_encrypted: Optional[bool] = None

    # TLS metadata
    tls_version: Optional[str] = None
    tls_sni: Optional[str] = None
    tls_cipher_suites: list[str] = field(default_factory=list)
    tls_fingerprint: Optional[str] = None

    # Queue
    priority: Priority = Priority.LOW

    # Protocol-specific extras
    info: dict = field(default_factory=dict)
