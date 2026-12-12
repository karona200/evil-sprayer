"""Core data model shared across the pipeline.

Everything the recon stages discover is normalised into these frozen
dataclasses so later stages (service-ID, credential attack, report) consume a
stable shape regardless of which tool produced the data.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Service:
    """A service identified on an open port."""

    name: str = ""           # nmap service name, e.g. "http", "ssh"
    product: str = ""        # e.g. "Apache httpd"
    version: str = ""        # e.g. "2.4.49"
    extrainfo: str = ""      # e.g. "(Ubuntu)"
    cpes: tuple[str, ...] = ()  # e.g. ("cpe:/a:apache:http_server:2.4.49",)
    tunnel: str = ""         # "ssl" when the service is TLS-wrapped

    @property
    def banner(self) -> str:
        bits = [b for b in (self.product, self.version, self.extrainfo) if b]
        return " ".join(bits)


@dataclass(frozen=True)
class Script:
    """Output of a single NSE script run against a port (or host)."""

    id: str
    output: str


@dataclass(frozen=True)
class Port:
    """An open (or otherwise interesting) port on a host."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: Service = field(default_factory=Service)
    scripts: tuple[Script, ...] = ()

    def __str__(self) -> str:
        svc = self.service.name or "?"
        extra = f" {self.service.banner}" if self.service.banner else ""
        return f"{self.port}/{self.protocol} {self.state} {svc}{extra}".rstrip()


@dataclass(frozen=True)
class HostResult:
    """The outcome of scanning one host."""

    address: str
    up: bool = False
    hostname: str = ""
    ports: tuple[Port, ...] = ()
    # Which escalating nmap stage finally produced this result (for the report).
    scan_stage: str = ""

    @property
    def open_ports(self) -> tuple[Port, ...]:
        return tuple(p for p in self.ports if p.state == "open")


@dataclass(frozen=True)
class Finding:
    """A normalised, actionable observation surfaced to the operator.

    Sources: NSE scripts, searchsploit, our own service checks, cred results.
    """

    host: str
    port: int
    service: str
    source: str        # e.g. "nse:ftp-anon", "searchsploit", "check:smb-null"
    kind: str          # e.g. "anonymous-access", "default-creds", "vuln", "exploit"
    detail: str
    actionable: bool = True
    data: dict = field(default_factory=dict)  # extra facts (cve, cmd, creds...)
