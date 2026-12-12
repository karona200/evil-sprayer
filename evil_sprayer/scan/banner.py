"""Service identification via raw-socket banner grabbing.

When nmap can't name a service (empty name, "unknown", or "tcpwrapped"), we
connect to the port ourselves, read whatever banner it sends (nudging it with a
probe if it stays silent), and match the response against a signature table.

The signature matcher `identify_service()` is a pure function so it is fully
unit-tested without any sockets. The socket I/O (`grab_banner`) takes an
injectable `opener`, so the enrichment path is testable too.
"""
from __future__ import annotations

import re
import socket
from dataclasses import replace

from ..model import HostResult, Port, Service

# nmap service names we treat as "unknown" and worth probing ourselves.
UNKNOWN_NAMES = frozenset({"", "unknown", "tcpwrapped", "tcpmux"})

# Ordered (service, pattern) signatures matched against the raw banner bytes.
# re.I so product casing doesn't matter; order matters (first match wins).
_SIGS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("ssh",     re.compile(rb"^SSH-\d")),
    ("http",    re.compile(rb"^HTTP/\d\.\d")),
    ("ftp",     re.compile(rb"^220.*(ftp|filezilla|vsftpd|proftpd|pure-ftpd)", re.I | re.S)),
    ("smtp",    re.compile(rb"^220.*(smtp|esmtp|postfix|exim|sendmail)", re.I | re.S)),
    ("pop3",    re.compile(rb"^\+OK", re.I)),
    ("imap",    re.compile(rb"^\* OK.*imap", re.I | re.S)),
    ("vnc",     re.compile(rb"^RFB \d{3}\.\d{3}")),
    ("mysql",   re.compile(rb"mysql_native_password|mariadb|caching_sha2_password", re.I)),
    ("mysql",   re.compile(rb"^.{1,3}\x00\x00\x0a")),  # MySQL handshake: len + proto 10
    ("redis",   re.compile(rb"redis_version|^-ERR|^\+PONG|^-NOAUTH", re.I)),
    ("mongodb", re.compile(rb"It looks like you are trying to access MongoDB", re.I)),
    ("rdp",     re.compile(rb"^\x03\x00\x00")),          # TPKT header
    ("telnet",  re.compile(rb"^\xff[\xfb-\xfe]")),       # IAC negotiation
    ("irc",     re.compile(rb"^:.*(NOTICE|001)", re.I)),
    ("smtp",    re.compile(rb"^220 ")),                  # generic 220 fallback
    ("ftp",     re.compile(rb"^220-?\d")),               # bare numeric 220 => ftp-ish
)

# Ports where a silent service usually answers an HTTP request.
_HTTP_HINT_PORTS = frozenset({80, 81, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888})


def identify_service(data: bytes) -> str:
    """Return a service name for a raw banner, or '' if nothing matches."""
    if not data:
        return ""
    for name, pat in _SIGS:
        if pat.search(data):
            return name
    return ""


def _default_opener(host: str, port: int, timeout: float):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    return s


def grab_banner(host: str, port: int, *, timeout: float = 4.0,
                opener=_default_opener) -> bytes:
    """Connect and read a banner. If the service is silent, nudge it: a newline
    first, then an HTTP request on web-ish ports. Returns raw bytes (possibly
    empty). Never raises on network errors — returns what was collected."""
    data = b""
    try:
        sock = opener(host, port, timeout)
    except (OSError, socket.error):
        return data
    try:
        try:
            data = sock.recv(2048)
        except (OSError, socket.timeout):
            data = b""

        if not data:  # silent: nudge with a newline
            try:
                sock.sendall(b"\r\n")
                data = sock.recv(2048)
            except (OSError, socket.timeout):
                data = b""

        if not data and port in _HTTP_HINT_PORTS:  # try an HTTP request
            try:
                sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
                data = sock.recv(2048)
            except (OSError, socket.timeout):
                data = b""
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return data


def _is_unknown(service: Service) -> bool:
    return service.name.lower() in UNKNOWN_NAMES


def identify_host(host: HostResult, *, grabber=grab_banner,
                  timeout: float = 4.0) -> HostResult:
    """Fill in service names for open ports nmap left unknown, by banner grab.

    Returns a new HostResult; ports nmap already identified are left untouched.
    The grabbed banner (decoded, trimmed) is stored in the service extrainfo so
    the report and later stages can see it.
    """
    new_ports: list[Port] = []
    for port in host.ports:
        if port.state != "open" or not _is_unknown(port.service):
            new_ports.append(port)
            continue
        raw = grabber(host.address, port.port, timeout=timeout)
        name = identify_service(raw)
        banner_txt = raw.decode("latin-1", "replace").strip().replace("\r", " ").replace("\n", " ")
        banner_txt = re.sub(r"\s+", " ", banner_txt)[:120]
        svc = replace(
            port.service,
            name=name or port.service.name,
            extrainfo=port.service.extrainfo or (f"banner: {banner_txt}" if banner_txt else ""),
        )
        new_ports.append(replace(port, service=svc))
    return replace(host, ports=tuple(new_ports))
