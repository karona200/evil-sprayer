"""evil-sprayer command-line entry point.

Stages wired: 1) escalating nmap scan, 2) dynamic NSE discovery + searchsploit.
Later stages (service-ID, username harvesting, credential attack, report) plug
in here as they land.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .enrich import searchsploit
from .enrich.nse import discover_for_host, execute, load_script_db
from .harvest.users import harvest
from .model import HostResult
from .quickwins import quick_wins
from .scan.banner import identify_host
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
                   help="Do not run discovered vuln/intrusive scripts; only list "
                        "them with the exact nmap command.")
    p.add_argument("--thorough", action="store_true",
                   help="Also run the service-wide vuln/enum scripts, not just "
                        "the product-specific ones.")
    p.add_argument("--nse-brute", action="store_true",
                   help="Surface NSE *-brute scripts (listed only; they bypass "
                        "the anti-lockout engine).")
    p.add_argument("--run", action="store_true",
                   help="Actually execute the discovered 'run' NSE scripts "
                        "(off by default: discovery only).")
    p.add_argument("--no-sploit", action="store_true",
                   help="Skip the local searchsploit (Exploit-DB) lookup.")
    p.add_argument("--no-banner", action="store_true",
                   help="Skip raw-socket banner grabbing for unknown services.")
    p.add_argument("--no-harvest", action="store_true",
                   help="Skip username harvesting (SMB/RPC/LDAP) even if those "
                        "ports are open.")
    p.add_argument("--domain", default="",
                   help="AD domain (helps LDAP harvesting build the base DN).")
    p.add_argument("--no-quickwins", action="store_true",
                   help="Skip anonymous-access and default-credential checks.")
    return p


def _print_ports(h: HostResult) -> None:
    for port in h.open_ports:
        print(f"  {port}")
        for cpe in port.service.cpes:
            print(f"      cpe: {cpe}")
        for s in port.scripts:
            first = s.output.strip().splitlines()[0] if s.output.strip() else ""
            if first:
                print(f"      [{s.id}] {first}")


def _enrich(h: HostResult, args, db) -> None:
    actions = discover_for_host(
        h, db, stealth=args.stealth, include_brute=args.nse_brute,
        run_all_vuln=args.thorough,
    )
    run_actions = [a for a in actions if a.action == "run"]
    list_actions = [a for a in actions if a.action == "list"]

    if run_actions:
        verb = "Running" if args.run else "Would run"
        print(f"\n  NSE — {verb} {len(run_actions)} targeted script(s):")
        for a in run_actions:
            print(f"    [{a.port}] {a.script}  ({a.reason})")

    if list_actions:
        print(f"\n  NSE — {len(list_actions)} recommended (not run). Examples:")
        for a in list_actions[:12]:
            print(f"    {a.command}   # {a.reason}")
        if len(list_actions) > 12:
            print(f"    ... and {len(list_actions) - 12} more (use --thorough to run)")

    if args.run and run_actions:
        print("\n  NSE results:")
        for f in execute(run_actions):
            mark = "!!" if f.kind == "vuln" else "  "
            print(f"    {mark} [{f.port}/{f.source}] {f.detail}")

    if not args.no_sploit:
        findings = searchsploit.search_host(h)
        if findings:
            print(f"\n  searchsploit (Exploit-DB) — {len(findings)} hit(s):")
            for f in findings:
                edb = f.data.get("edb_id", "")
                print(f"    EDB-{edb}: {f.detail}")


_SMB_PORTS = {139, 445}
_LDAP_PORTS = {389, 636, 3268, 3269}


def _quickwins(h: HostResult) -> None:
    qw = quick_wins(h)
    if not qw.findings:
        return
    print("\n  Quick wins:")
    for f in qw.findings:
        if f.kind == "default-creds":
            print(f"    !! [{f.port}/{f.service}] {f.detail}")
        elif f.kind == "anonymous-access":
            print(f"    !! [{f.port}/{f.service}] {f.detail}")
        elif f.kind == "default-creds-todo":
            print(f"    -> [{f.port}/{f.service}] {f.detail}")


def _harvest(h: HostResult, args) -> None:
    open_nums = {p.port for p in h.open_ports}
    has_smb = bool(open_nums & _SMB_PORTS)
    has_ldap = bool(open_nums & _LDAP_PORTS)
    if not (has_smb or has_ldap):
        return
    print("\n  Harvesting usernames (anonymous SMB/RPC/LDAP)...")
    res = harvest(h.address, domain=args.domain,
                  try_rid=has_smb, try_rpc=has_smb, try_ldap=has_ldap)
    if not res.users:
        print("    no usernames recovered (null/anon access likely denied)")
        return
    dom = f" [domain: {res.domain}]" if res.domain else ""
    print(f"    {len(res.users)} user(s) via {', '.join(res.sources)}{dom}:")
    print("      " + ", ".join(res.users[:30])
          + (f" ... (+{len(res.users) - 30})" if len(res.users) > 30 else ""))


def cmd_scan(target: str, args) -> int:
    extra: tuple[str, ...] = ()
    if args.ports:
        extra = ("-p", args.ports)
    print(f"[*] Scanning {target} (escalating nmap ladder)...", file=sys.stderr)
    try:
        hosts = escalating_scan(target, extra=extra)
    except NmapNotFound as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    db = load_script_db()
    for h in hosts:
        if not args.no_banner and h.open_ports:
            h = identify_host(h)
        state = "up" if h.up else "down"
        name = f" ({h.hostname})" if h.hostname else ""
        print(f"\n{h.address}{name} — {state}  [scan stage: {h.scan_stage}]")
        if not h.open_ports:
            print("  no open ports found")
            continue
        _print_ports(h)
        if db:
            _enrich(h, args, db)
        if not args.no_quickwins:
            _quickwins(h)
        if not args.no_harvest:
            _harvest(h, args)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.target:
        parser.print_help()
        return 1
    return cmd_scan(args.target, args)


if __name__ == "__main__":
    raise SystemExit(main())
