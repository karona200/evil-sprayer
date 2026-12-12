"""Username harvesting.

You cannot spray without a user list. This stage gathers usernames from the
anonymous/low-privilege surfaces a box usually exposes:

  * SMB RID-brute via netexec (`nxc smb <h> -u '' -p '' --rid-brute`)
  * RPC `enumdomusers` via rpcclient (null session)
  * LDAP anonymous bind via ldapsearch (`sAMAccountName`)

Each tool's output has a dedicated *pure* parser (unit-tested, no subprocess).
The orchestrator `harvest()` runs the methods with injectable runners, merges
the usernames (case-insensitive dedupe, machine accounts dropped) and returns a
HarvestResult plus Findings.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field

from ..model import Finding

# --- pure parsers ----------------------------------------------------------

# netexec --rid-brute line: "... 500: HTB\Administrator (SidTypeUser)"
_RID_RE = re.compile(r"\b(\d+):\s+([^\\\s]+)\\(.+?)\s+\(SidType(\w+)\)")
# rpcclient enumdomusers: "user:[Administrator] rid:[0x1f4]"
_RPC_RE = re.compile(r"user:\[([^\]]+)\]\s+rid:\[(0x[0-9a-fA-F]+)\]")
# ldapsearch attribute line
_SAM_RE = re.compile(r"^sAMAccountName:\s*(.+?)\s*$", re.M)


def _is_machine_account(name: str) -> bool:
    return name.endswith("$")


def parse_rid_brute(text: str) -> tuple[list[str], str]:
    """Return (usernames, domain) from netexec --rid-brute output."""
    users: list[str] = []
    domain = ""
    for rid, dom, name, sidtype in _RID_RE.findall(text or ""):
        if sidtype != "User":
            continue
        if _is_machine_account(name):
            continue
        domain = domain or dom
        users.append(name)
    return users, domain


def parse_rpc_enumdomusers(text: str) -> list[str]:
    return [n for n, _rid in _RPC_RE.findall(text or "") if not _is_machine_account(n)]


def parse_ldap_sam(text: str) -> list[str]:
    return [n for n in _SAM_RE.findall(text or "") if not _is_machine_account(n)]


# --- command runners (injectable) ------------------------------------------

def _run(cmd: list[str], *, timeout: int = 60) -> str:
    if shutil.which(cmd[0]) is None:
        return ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout + proc.stderr


def _domain_to_basedn(domain: str) -> str:
    domain = domain.strip().strip(".")
    if not domain:
        return ""
    return ",".join(f"dc={p}" for p in domain.split("."))


def nxc_rid_brute(host: str, *, user: str = "", password: str = "",
                  max_rid: int = 4000, runner=_run) -> str:
    return runner([
        "nxc", "smb", host, "-u", user, "-p", password,
        "--rid-brute", str(max_rid),
    ], timeout=180)


def rpc_enumdomusers(host: str, *, runner=_run) -> str:
    return runner(["rpcclient", "-U", "", "-N", host, "-c", "enumdomusers"],
                  timeout=60)


def ldap_anon_users(host: str, domain: str, *, runner=_run) -> str:
    basedn = _domain_to_basedn(domain)
    cmd = ["ldapsearch", "-x", "-H", f"ldap://{host}", "-s", "sub"]
    if basedn:
        cmd += ["-b", basedn]
    cmd += ["(objectClass=user)", "sAMAccountName"]
    return runner(cmd, timeout=60)


# --- orchestrator ----------------------------------------------------------

@dataclass
class HarvestResult:
    users: list[str] = field(default_factory=list)   # unique, original casing
    domain: str = ""
    sources: list[str] = field(default_factory=list)  # methods that produced data
    findings: list[Finding] = field(default_factory=list)


def _merge(dest: list[str], seen: set[str], names: list[str]) -> None:
    for n in names:
        key = n.lower()
        if key not in seen:
            seen.add(key)
            dest.append(n)


def harvest(host: str, *, domain: str = "",
            rid_runner=_run, rpc_runner=_run, ldap_runner=_run,
            try_rid: bool = True, try_rpc: bool = True,
            try_ldap: bool = True) -> HarvestResult:
    """Harvest usernames from host via all available anonymous methods."""
    result = HarvestResult(domain=domain)
    seen: set[str] = set()

    if try_rid:
        users, dom = parse_rid_brute(nxc_rid_brute(host, runner=rid_runner))
        if users:
            result.sources.append("smb-rid-brute")
            result.domain = result.domain or dom
            _merge(result.users, seen, users)

    if try_rpc:
        users = parse_rpc_enumdomusers(rpc_enumdomusers(host, runner=rpc_runner))
        if users:
            result.sources.append("rpc-enumdomusers")
            _merge(result.users, seen, users)

    if try_ldap:
        users = parse_ldap_sam(ldap_anon_users(host, result.domain, runner=ldap_runner))
        if users:
            result.sources.append("ldap-anon")
            _merge(result.users, seen, users)

    if result.users:
        result.findings.append(Finding(
            host=host, port=445, service="smb",
            source="harvest", kind="usernames",
            detail=f"Harvested {len(result.users)} usernames via "
                   f"{', '.join(result.sources)}"
                   + (f" (domain {result.domain})" if result.domain else ""),
            data={"users": list(result.users), "domain": result.domain,
                  "sources": list(result.sources)},
        ))
    return result
