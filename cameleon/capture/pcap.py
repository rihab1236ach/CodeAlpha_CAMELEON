"""Read packets from a saved PCAP file, one at a time."""
from typing import Iterator

from scapy.error import Scapy_Exception
from scapy.utils import PcapReader

from cameleon.capture.live import CaptureError


def read_pcap(path: str) -> Iterator:
    """Yield raw Scapy packets from a PCAP file.

    Uses PcapReader (streaming) instead of rdpcap, so a multi-gigabyte
    capture never has to fit in memory.
    """
    try:
        with PcapReader(path) as reader:
            yield from reader
    except FileNotFoundError as exc:
        raise CaptureError(f"PCAP file not found: {path}") from exc
    except Scapy_Exception as exc:
        raise CaptureError(f"Not a valid PCAP file: {path} ({exc})") from exc
