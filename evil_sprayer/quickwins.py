"""Stage 5 — quick wins, tried BEFORE any heavy brute-force.

Two cheap, high-yield checks per service:
  1. anonymous / null access (anon FTP, SMB null-session share listing), and
  2. a small built-in default-credentials database (tomcat:tomcat, root:toor,
     sa:<blank>, ...).

Default creds are few per service and we stop on the first hit, so this stays
fast and low-risk (no lockout spray). DB/other protocols without a cheap
in-process checker are surfaced as "try these" leads for the Stage 6 engine.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field

from .attack.checkers import CHECKERS, check_ftp
from .model import Finding, HostResult

# Built-in default credentials by service name. (user, password)
DEFAULT_CREDS: dict[str, list[tuple[str, str]]] = {
    "ftp": [("anonymous", "anonymous@example.com"), ("ftp", "ftp"),
            ("admin", "admin")],
    "ssh": [("root", "root"), ("root", "toor"), ("admin", "admin"),
            ("pi", "raspberry"), ("user", "user")],
    "http": [("admin", "admin"), ("admin", "password"), ("admin", ""),
             ("tomcat", "tomcat"), ("root", "root"), ("manager", "manager")],
    "https": [("admin", "admin"), ("admin", "password"), ("tomcat", "tomcat")],
    "mysql": [("root", ""), ("root", "root"), ("root", "mysql")],
    "mssql": [("sa", ""), ("sa", "sa"), ("sa", "password")],
    "postgresql": [("postgres", "postgres"), ("postgres", ""), ("postgres", "admin")],
    "telnet": [("admin", "admin"), ("root", "root"), ("admin", "")],
    "vnc": [("", "password"), ("", "admin")],
}

_SHARE_PORTS = {139, 445}


@dataclass
class QuickWins:
    findings: list[Finding] = field(default_factory=list)
    creds: list[tuple[str, str, str, int]] = field(default_factory=list)  # (svc,user,pass,port) that worked


# --- anonymous / null access ----------------------------------------------

def _run(cmd: list[str], *, timeout: int = 40) -> str:
    if shutil.which(cmd[0]) is None:
        return ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout + p.stderr


# smbclient -N -L //host -g  =>  "Disk|share|comment" lines
_SMB_SHARE_RE = re.compile(r"^(Disk|IPC|Printer)\|([^|]+)\|", re.M)


def parse_smb_shares(text: str) -> list[str]:
    return [name.strip() for _type, name in _SMB_SHARE_RE.findall(text or "")]


def smb_null_shares(host: str, *, runner=_run) -> list[str]:
    out = runner(["smbclient", "-N", "-L", f"//{host}", "-g"], timeout=40)
    return parse_smb_shares(out)


# --- orchestration ---------------------------------------------------------

def _try_defaults(service: str, host: str, port: int, *,
                  checker_overrides=None) -> tuple[str, str] | None:
    """Try the default creds for `service`; return the first that works."""
    checkers = checker_overrides or CHECKERS
    checker = checkers.get(service)
    if checker is None:
        return None
    for user, pw in DEFAULT_CREDS.get(service, []):
        res = checker(host, user, pw, port=port)
        if res.valid:
            return user, pw
    return None


def quick_wins(host: HostResult, *, share_runner=_run,
               checker_overrides=None, try_defaults: bool = True) -> QuickWins:
    """Run anonymous + default-cred checks across a host's open ports."""
    qw = QuickWins()

    for port in host.open_ports:
        svc = port.service.name.lower()

        # 1) anonymous FTP
        if svc == "ftp":
            checker = (checker_overrides or CHECKERS).get("ftp", check_ftp)
            res = checker(host.address, "anonymous", "anonymous@example.com",
                          port=port.port)
            if res.valid:
                qw.creds.append(("ftp", "anonymous", "", port.port))
                qw.findings.append(Finding(
                    host=host.address, port=port.port, service="ftp",
                    source="quickwin", kind="anonymous-access",
                    detail="Anonymous FTP login allowed",
                    data={"username": "anonymous"}))
                continue  # already in; no need to try defaults

        # 2) SMB null-session share listing
        if port.port in _SHARE_PORTS and svc in ("smb", "microsoft-ds",
                                                  "netbios-ssn", ""):
            shares = smb_null_shares(host.address, runner=share_runner)
            if shares:
                qw.findings.append(Finding(
                    host=host.address, port=port.port, service="smb",
                    source="quickwin", kind="anonymous-access",
                    detail=f"SMB null session lists shares: {', '.join(shares)}",
                    data={"shares": shares}))
            continue

        # 3) default credentials (cheap in-process checkers only)
        if try_defaults and svc in CHECKERS:
            hit = _try_defaults(svc, host.address, port.port,
                                checker_overrides=checker_overrides)
            if hit:
                user, pw = hit
                qw.creds.append((svc, user, pw, port.port))
                qw.findings.append(Finding(
                    host=host.address, port=port.port, service=svc,
                    source="quickwin", kind="default-creds",
                    detail=f"Default credentials work: {user}:{pw or '<blank>'}",
                    data={"username": user, "password": pw}))
        elif svc in DEFAULT_CREDS:
            # No in-process checker (e.g. mysql/mssql) -> hand to the engine.
            pairs = ", ".join(f"{u}:{p or '<blank>'}" for u, p in DEFAULT_CREDS[svc])
            qw.findings.append(Finding(
                host=host.address, port=port.port, service=svc,
                source="quickwin", kind="default-creds-todo",
                detail=f"Try default creds for {svc}: {pairs}",
                actionable=True, data={"candidates": DEFAULT_CREDS[svc]}))

    return qw
