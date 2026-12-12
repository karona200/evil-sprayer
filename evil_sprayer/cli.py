"""evil-sprayer command-line entry point.

Stage 1 is wired up (escalating nmap scan). Later stages (service-ID,
username harvesting, credential attack, report) plug in here as they land.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .scan.nmap_scan import NmapNotFound, escalating_scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="evil-sprayer",
        description="Recon + credential-spray orchestrator for OSCP-style boxes.",
    )
    p.add_argument("target", nargs="?", help="IP, hostname, or CIDR to scan")
    p.add_argument("--version", action="version",
                   version=f"evil-sprayer {__version__}")
    p.add_argument("-p", "--ports", default=None,
                   help="Restrict to these ports (nmap syntax, e.g. 22,80,443)")
    p.add_argument("--stealth", action="store_true",
                   help="Do not run discovered vuln scripts; only list them "
                        "with the exact nmap command to run.")
    return p


def cmd_scan(target: str, ports: str | None) -> int:
    extra: tuple[str, ...] = ()
    if ports:
        extra = ("-p", ports)
    print(f"[*] Scanning {target} (escalating nmap ladder)...", file=sys.stderr)
    try:
        hosts = escalating_scan(target, extra=extra)
    except NmapNotFound as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    for h in hosts:
        state = "up" if h.up else "down"
        name = f" ({h.hostname})" if h.hostname else ""
        print(f"\n{h.address}{name} — {state}  [scan stage: {h.scan_stage}]")
        if not h.open_ports:
            print("  no open ports found")
            continue
        for port in h.open_ports:
            print(f"  {port}")
            for cpe in port.service.cpes:
                print(f"      cpe: {cpe}")
            for s in port.scripts:
                first = s.output.strip().splitlines()[0] if s.output.strip() else ""
                print(f"      [{s.id}] {first}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.target:
        parser.print_help()
        return 1
    return cmd_scan(args.target, args.ports)


if __name__ == "__main__":
    raise SystemExit(main())
