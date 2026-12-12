"""Escalating nmap scan + XML parsing.

Strategy (user's requirement): don't give up on the first failed scan. Start
with a plain service scan; if the host looks down or no open ports come back,
retry with progressively more aggressive flags (-Pn to skip host discovery,
-n to skip DNS, slower timing, source-port / fragmentation tricks) until a
scan actually yields results.

The nmap invocation (`run_nmap`) and the XML parser (`parse_nmap_xml`) are kept
separate so the parser can be unit-tested with canned XML — no root, no nmap,
no network required.
"""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from ..model import HostResult, Port, Script, Service


@dataclass(frozen=True)
class ScanStage:
    """One attempt in the escalation ladder."""

    name: str
    flags: tuple[str, ...]


# Ordered from least to most aggressive. `-sV` (version) and `-sC` (default
# scripts) ride along on every stage so we get service + quick-win data as soon
# as any stage succeeds.
DEFAULT_LADDER: tuple[ScanStage, ...] = (
    ScanStage("plain",        ("-sV", "-sC")),
    ScanStage("no-ping",      ("-sV", "-sC", "-Pn")),
    ScanStage("no-ping-dns",  ("-sV", "-sC", "-Pn", "-n")),
    ScanStage("slow-careful", ("-sV", "-sC", "-Pn", "-n", "-T2", "--max-retries", "3")),
    ScanStage("evasive",      ("-sV", "-sC", "-Pn", "-n", "-T2", "-f", "--source-port", "53")),
)


class NmapNotFound(RuntimeError):
    pass


def _text(el: ET.Element | None, attr: str, default: str = "") -> str:
    if el is None:
        return default
    return el.get(attr, default)


def parse_nmap_xml(xml: str) -> list[HostResult]:
    """Parse nmap -oX output into HostResult objects."""
    results: list[HostResult] = []
    if not xml.strip():
        return results
    root = ET.fromstring(xml)
    for host in root.findall("host"):
        status = host.find("status")
        up = _text(status, "state") == "up"

        address = ""
        for addr in host.findall("address"):
            # Prefer IPv4; fall back to whatever address is present.
            if addr.get("addrtype") == "ipv4":
                address = addr.get("addr", "")
                break
            address = address or addr.get("addr", "")

        hostname = ""
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        ports: list[Port] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                state_el = p.find("state")
                state = _text(state_el, "state", "unknown")

                svc_el = p.find("service")
                cpes = tuple(c.text or "" for c in (svc_el.findall("cpe") if svc_el is not None else []))
                service = Service(
                    name=_text(svc_el, "name"),
                    product=_text(svc_el, "product"),
                    version=_text(svc_el, "version"),
                    extrainfo=_text(svc_el, "extrainfo"),
                    cpes=tuple(c for c in cpes if c),
                    tunnel=_text(svc_el, "tunnel"),
                )

                scripts = tuple(
                    Script(id=s.get("id", ""), output=s.get("output", ""))
                    for s in p.findall("script")
                )

                try:
                    portnum = int(p.get("portid", "0"))
                except ValueError:
                    portnum = 0

                ports.append(Port(
                    port=portnum,
                    protocol=p.get("protocol", "tcp"),
                    state=state,
                    service=service,
                    scripts=scripts,
                ))

        results.append(HostResult(
            address=address,
            up=up,
            hostname=hostname,
            ports=tuple(ports),
        ))
    return results


def run_nmap(target: str, flags: tuple[str, ...], *,
             extra: tuple[str, ...] = (), timeout: int = 900) -> str:
    """Run nmap and return its XML (-oX -) on stdout. Raises NmapNotFound if
    nmap is not installed, or subprocess errors otherwise."""
    if shutil.which("nmap") is None:
        raise NmapNotFound("nmap is not installed or not on PATH")
    cmd = ["nmap", *flags, *extra, "-oX", "-", target]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
    )
    # nmap writes the XML to stdout even on partial failures; return what we got.
    return proc.stdout


def _stage_succeeded(hosts: list[HostResult]) -> bool:
    """A stage is good enough to stop escalating once we see a host that is up
    with at least one open port."""
    return any(h.up and h.open_ports for h in hosts)


def escalating_scan(target: str, *,
                    ladder: tuple[ScanStage, ...] = DEFAULT_LADDER,
                    extra: tuple[str, ...] = (),
                    timeout: int = 900,
                    runner=run_nmap) -> list[HostResult]:
    """Run the escalation ladder against target until a stage yields open ports.

    `runner` is injectable so tests can feed canned XML without invoking nmap.
    Returns the best result set obtained; stamps each HostResult with the stage
    that produced it. If no stage finds open ports, returns the last result
    (host-up/down info is still useful for the report).
    """
    last: list[HostResult] = []
    for stage in ladder:
        xml = runner(target, stage.flags, extra=extra, timeout=timeout)
        hosts = parse_nmap_xml(xml)
        hosts = [HostResult(
            address=h.address, up=h.up, hostname=h.hostname,
            ports=h.ports, scan_stage=stage.name,
        ) for h in hosts]
        last = hosts
        if _stage_succeeded(hosts):
            return hosts
    return last
