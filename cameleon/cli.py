"""Command-line interface for CAMELEON.

Commands:
    sniff  capture live traffic from an interface (needs root)
    read   display packets from a saved PCAP file
"""
import argparse
import sys
from collections import Counter

from cameleon.capture.live import CaptureError, capture_live
from cameleon.capture.pcap import read_pcap
from cameleon.dissect.dissector import dissect
from cameleon.output import format_header, format_line


class PacketPrinter:
    """Callback that dissects each packet, prints it and keeps statistics."""

    def __init__(self, interface: str | None = None) -> None:
        self.interface = interface
        self.protocols: Counter = Counter()  # packets per protocol label
        self.errors = 0                       # packets we could not dissect

    def __call__(self, pkt, packet_id: int) -> None:
        try:
            p = dissect(pkt, packet_id, self.interface)
        except Exception:
            # One malformed packet must never stop a long capture.
            self.errors += 1
            return
        self.protocols[p.application_protocol or p.transport_protocol
                       or p.network_protocol or "OTHER"] += 1
        print(format_line(p), flush=True)

    def summary(self) -> None:
        """Print per-protocol totals to stderr (keeps stdout pipe-friendly)."""
        total = sum(self.protocols.values())
        print(f"\n{total} packets dissected, {self.errors} errors.", file=sys.stderr)
        for proto, n in self.protocols.most_common():
            print(f"  {proto:<10} {n}", file=sys.stderr)


def cmd_sniff(args: argparse.Namespace) -> int:
    """Live capture: print each packet, optionally save a PCAP."""
    printer = PacketPrinter(args.interface)
    print(f"Listening on {args.interface} (Ctrl+C to stop)...", file=sys.stderr)
    print(format_header())
    capture_live(args.interface, printer, bpf_filter=args.filter,
                 count=args.count, timeout=args.timeout, save_path=args.save)
    printer.summary()
    return 0


def cmd_read(args: argparse.Namespace) -> int:
    """Offline mode: same output as sniff, but from a PCAP file."""
    printer = PacketPrinter()
    print(format_header())
    for number, pkt in enumerate(read_pcap(args.pcap), start=1):
        printer(pkt, number)
    printer.summary()
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Define the command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="cameleon", description="CAMELEON network traffic analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    sniff = sub.add_parser("sniff", help="capture live traffic (needs sudo)")
    sniff.add_argument("-i", "--interface", required=True,
                       help="network interface, e.g. ens33")
    sniff.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 80"')
    sniff.add_argument("-c", "--count", type=int, default=0,
                       help="stop after N packets (0 = unlimited)")
    sniff.add_argument("-t", "--timeout", type=int,
                       help="stop after N seconds")
    sniff.add_argument("-s", "--save", help="save raw packets to a PCAP file")
    sniff.set_defaults(func=cmd_sniff)

    read = sub.add_parser("read", help="display packets from a PCAP file")
    read.add_argument("pcap", help="path to the PCAP file")
    read.set_defaults(func=cmd_read)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0  # output piped into `head` and closed early: not an error


if __name__ == "__main__":
    raise SystemExit(main())
