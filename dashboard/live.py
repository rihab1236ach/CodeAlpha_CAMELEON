"""Live capture session for the dashboard (the 'Start capture' button).

Runs Scapy's AsyncSniffer in a background thread. Every packet is
  1. written to a PCAP file (so the inspection panel can re-read raw bytes),
  2. dissected into a row kept in memory for the charts and tables.
Needs root: start the dashboard with  sudo ./.venv/bin/python -m dashboard.server
"""
import os
import tempfile
import threading
import time
from typing import Optional

from scapy.all import AsyncSniffer, get_if_list
from scapy.utils import PcapWriter

from cameleon.dissect.dissector import dissect
from dashboard.data import packet_row

MAX_PACKETS = 100_000  # a capture stops by itself here, so memory stays bounded


class LiveCapture:
    """One capture session at a time, safe to poll from request handlers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sniffer: Optional[AsyncSniffer] = None
        self._writer: Optional[PcapWriter] = None
        self._rows: list = []
        self._count = self._errors = self._bytes = 0
        self._started = self._ended = 0.0
        self.iface = self.bpf = ""
        self.path: Optional[str] = None

    @property
    def running(self) -> bool:
        return self._sniffer is not None and bool(self._sniffer.running)

    @staticmethod
    def interfaces() -> list:
        return sorted(get_if_list())

    def start(self, iface: str, bpf: str = "") -> None:
        """Begin capturing. Raises PermissionError / ValueError / OSError."""
        if self.running:
            raise ValueError("A capture is already running.")
        if os.geteuid() != 0:
            raise PermissionError(
                "Live capture needs root. Restart the dashboard with: "
                "sudo ./.venv/bin/python -m dashboard.server")
        if iface not in get_if_list():
            raise ValueError(f"Unknown interface '{iface}'.")

        fd, self.path = tempfile.mkstemp(prefix="cameleon_live_", suffix=".pcap")
        os.close(fd)
        with self._lock:
            self._rows, self._count, self._errors, self._bytes = [], 0, 0, 0
            self.iface, self.bpf = iface, bpf.strip()
            self._writer = PcapWriter(self.path, append=False, sync=True)

        sniffer = AsyncSniffer(
            iface=iface, filter=self.bpf or None, prn=self._on_packet, store=False,
            stop_filter=lambda _p: self._count >= MAX_PACKETS)
        sniffer.start()
        time.sleep(0.4)  # let the capture thread open the socket
        err = getattr(sniffer, "exception", None)
        if err is not None or not sniffer.running:
            self._close_writer()
            raise OSError(f"Could not start capture: {err or 'check the filter syntax'}")
        self._sniffer, self._started, self._ended = sniffer, time.time(), 0.0

    def _on_packet(self, pkt) -> None:
        """Called by Scapy for every packet. Must never raise."""
        with self._lock:
            self._count += 1
            self._bytes += len(pkt)
            number = self._count
            if self._writer is not None:
                self._writer.write(pkt)  # same order as the numbering below
            try:
                self._rows.append(packet_row(dissect(pkt, number, self.iface)))
            except Exception:
                self._errors += 1  # skip one bad packet, keep capturing

    def _close_writer(self) -> None:
        with self._lock:
            if self._writer is not None:
                self._writer.close()
                self._writer = None

    def stop(self) -> None:
        """Stop capturing. The PCAP file and the rows are kept for analysis."""
        sniffer, self._sniffer = self._sniffer, None
        if sniffer is not None:
            try:
                if sniffer.running:
                    sniffer.stop()
            except Exception:
                pass  # already stopped by itself
            self._ended = time.time()
        self._close_writer()

    def snapshot(self) -> list:
        """A copy of the rows captured so far."""
        with self._lock:
            return list(self._rows)

    def status(self) -> dict:
        """Numbers for the top bar. Cheap enough to poll every second or two."""
        end = time.time() if self.running else self._ended
        with self._lock:
            return {
                "running": self.running, "iface": self.iface, "filter": self.bpf,
                "count": self._count, "bytes": self._bytes, "errors": self._errors,
                "duration": round(max(end - self._started, 0), 1) if self._started else 0,
            }


LIVE = LiveCapture()
