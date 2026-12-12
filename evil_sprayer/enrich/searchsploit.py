"""searchsploit (Exploit-DB) integration — offline exploit lookup.

For each identified product/version we ask the LOCAL Exploit-DB whether known
exploits exist. This runs offline, so it works during the exam, unlike online
CVE lookups.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass

from .nse import HostResult  # re-exported dataclass import kept local
from ..model import Finding


@dataclass(frozen=True)
class Exploit:
    title: str
    edb_id: str = ""
    path: str = ""
    date: str = ""


def _clean_terms(product: str, version: str) -> str:
    """Build a sane searchsploit query from product + version.

    We drop generic noise words and keep the first version number, because
    searchsploit does token AND matching and over-specifying returns nothing.
    """
    terms: list[str] = []
    for tok in re.split(r"[\s/_-]+", product or ""):
        tok = tok.strip()
        if tok and tok.lower() not in {"httpd", "server", "daemon", "service"}:
            terms.append(tok)
    if version:
        m = re.match(r"\d+(?:\.\d+)?", version)  # keep major.minor only
        if m:
            terms.append(m.group(0))
    return " ".join(terms).strip()


def parse_searchsploit_json(text: str) -> list[Exploit]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    rows = data.get("RESULTS_EXPLOIT", []) if isinstance(data, dict) else []
    out: list[Exploit] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        out.append(Exploit(
            title=r.get("Title", "").strip(),
            edb_id=str(r.get("EDB-ID", "")).strip(),
            path=r.get("Path", "").strip(),
            date=r.get("Date_Published", r.get("Date", "")).strip(),
        ))
    return out


def search(product: str, version: str = "", *, runner=None) -> list[Exploit]:
    """Query local Exploit-DB. Returns [] if searchsploit is absent or errors."""
    terms = _clean_terms(product, version)
    if not terms:
        return []
    if runner is not None:
        return parse_searchsploit_json(runner(terms))
    if shutil.which("searchsploit") is None:
        return []
    try:
        proc = subprocess.run(
            ["searchsploit", "--json", *terms.split()],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_searchsploit_json(proc.stdout)


def to_findings(host: str, port: int, service: str,
                exploits: list[Exploit], *, limit: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    for e in exploits[:limit]:
        findings.append(Finding(
            host=host, port=port, service=service,
            source="searchsploit", kind="exploit",
            detail=e.title,
            data={"edb_id": e.edb_id, "path": e.path, "date": e.date},
        ))
    return findings


def search_host(host: HostResult, *, runner=None, limit: int = 10) -> list[Finding]:
    """Run searchsploit for every open port that has a product banner."""
    findings: list[Finding] = []
    for port in host.open_ports:
        svc = port.service
        if not svc.product:
            continue
        exploits = search(svc.product, svc.version, runner=runner)
        findings.extend(
            to_findings(host.address, port.port, svc.name or "?", exploits, limit=limit)
        )
    return findings
