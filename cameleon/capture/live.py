"""Live packet capture from a network interface (Scapy + BPF).

This module only *captures*. It hands every packet to a callback and
optionally saves the raw packets to a PCAP file. It never analyzes them.
"""
from typing import Callable, Optional

from scapy.all import sniff
from scapy.utils import PcapWriter


class CaptureError(Exception):
    """Raised when capture cannot start (bad interface, missing permission)."""


def capture_live(
    interface: str,
    on_packet: Callable,
    bpf_filter: Optional[str] = None,
    count: int = 0,
    timeout: Optional[int] = None,
    save_path: Optional[str] = None,
) -> int:
    """Capture packets and call on_packet(pkt, packet_id) for each one.

    Args:
        interface:  network card to listen on (e.g. "ens33").
        on_packet:  callback receiving the raw Scapy packet and its number.
        bpf_filter: kernel-level filter (e.g. "tcp port 80"); unmatched
                    packets are dropped before reaching Python.
        count:      stop after this many packets (0 = no limit).
        timeout:    stop after this many seconds (None = no limit).
        save_path:  write every captured packet to this PCAP file.

    Returns:
        The number of packets captured. Ctrl+C stops cleanly.
    """
    counter = 0
    # sync=True flushes each packet to disk, so a crash loses nothing.
    writer = PcapWriter(save_path, append=False, sync=True) if save_path else None

    def handle(pkt) -> None:
        nonlocal counter
        counter += 1
        if writer is not None:
            writer.write(pkt)
        on_packet(pkt, counter)

    try:
        # store=False: do not keep packets in RAM, so memory stays flat
        # however long the capture runs.
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=handle,
            store=False,
            count=count,
            timeout=timeout,
        )
    except PermissionError as exc:
        raise CaptureError("Permission denied: run with sudo.") from exc
    except OSError as exc:
        raise CaptureError(f"Cannot capture on '{interface}': {exc}") from exc
    except KeyboardInterrupt:
        pass  # normal way to stop a capture: fall through to cleanup
    finally:
        if writer is not None:
            writer.close()  # always close, even after an error
    return counter
