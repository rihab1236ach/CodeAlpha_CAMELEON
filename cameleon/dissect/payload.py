"""Payload analysis helpers: entropy, preview and an encryption heuristic.

These functions only *describe* a payload. Nothing here decrypts or
modifies the data.
"""
import math
from collections import Counter

# Payloads shorter than this are too small for entropy to mean anything.
MIN_BYTES_FOR_HEURISTIC = 64

# Normalized entropy at or above this value is treated as "looks random".
ENCRYPTED_THRESHOLD = 0.9


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 to 8.0).

    0.0 means every byte is identical; 8.0 means perfectly random bytes.
    Plain text usually scores 4-5, encrypted or compressed data close to 8.
    """
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def preview(data: bytes, size: int = 32) -> str:
    """Return the first `size` bytes as printable text ('.' if unprintable)."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:size])


def looks_encrypted(data: bytes, entropy: float) -> bool | None:
    """Heuristic guess: does this payload look encrypted or compressed?

    Returns None when the payload is too short to judge. Entropy is
    normalized against the maximum reachable for that length, because a
    64-byte sample can never reach 8 bits even when fully random.
    This is an estimate, never proof: compressed data also scores high.
    """
    if len(data) < MIN_BYTES_FOR_HEURISTIC:
        return None
    max_entropy = min(8.0, math.log2(len(data)))
    return (entropy / max_entropy) >= ENCRYPTED_THRESHOLD
