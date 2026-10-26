from cameleon.flows.keys import flow_key
from cameleon.models import Packet


class SeenConnections:
    """Remembers connections we saw start, so stray ACKs stand out."""

    def __init__(self, idle_timeout: float = 1800.0, close_grace: float = 30.0):
        self.idle_timeout = idle_timeout
        self.close_grace = close_grace
        self._last_seen: dict[tuple, float] = {}
        self._closing: dict[tuple, float] = {}

    def open(self, p: Packet) -> None:
        """Call on SYN or SYN-ACK."""
        self._last_seen[flow_key(p)] = p.timestamp

    def is_known(self, p: Packet) -> bool:
        return flow_key(p) in self._last_seen

    def touch(self, p: Packet) -> None:
        """Reset the idle timer for a known connection."""
        key = flow_key(p)
        if key in self._last_seen:
            self._last_seen[key] = p.timestamp

    def close(self, p: Packet) -> None:
        """Call on FIN or RST. Key is removed after the grace period."""
        key = flow_key(p)
        if key in self._last_seen:
            self._closing[key] = p.timestamp

    def cleanup(self, now: float) -> None:
        for key, ts in list(self._last_seen.items()):
            if now - ts > self.idle_timeout:
                del self._last_seen[key]
                self._closing.pop(key, None)
        for key, ts in list(self._closing.items()):
            if now - ts > self.close_grace:
                self._last_seen.pop(key, None)
                del self._closing[key]
