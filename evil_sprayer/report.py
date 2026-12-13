"""Stage 10 — the final report.

Collects everything the run produced (open ports/services, NSE + searchsploit
findings, harvested users, quick-wins, and the valid credentials) and renders a
clean report in two forms: a concise terminal summary and a full Markdown
document (`-o`). It closes with "what worked where" and actionable next steps,
so the operator leaves with a plan, not a wall of output.

Pure functions over a Report dataclass — unit-tested, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .attack.checkers import CredResult
from .model import Finding, HostResult


@dataclass
class Report:
    hosts: list[HostResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    creds: list[CredResult] = field(default_factory=list)
    harvested_users: list[str] = field(default_factory=list)
    domain: str = ""

    def of_kind(self, *kinds: str) -> list[Finding]:
        return [f for f in self.findings if f.kind in kinds]


# --- next steps ------------------------------------------------------------

_CRED_HINT = {
    "ssh": "ssh {u}@{h}",
    "ftp": "ftp {h}  # or: wget -m ftp://{u}:{p}@{h}/",
    "smb": "nxc smb {h} -u '{u}' -p '{p}' --shares   # evil-winrm if WinRM",
    "winrm": "evil-winrm -i {h} -u '{u}' -p '{p}'",
    "rdp": "xfreerdp /v:{h} /u:'{u}' /p:'{p}' /cert:ignore",
    "http": "log in at http://{h} with {u}:{p}",
}


def next_steps(report: Report) -> list[str]:
    steps: list[str] = []

    for r in report.creds:
        tmpl = _CRED_HINT.get(r.service, "use {u}:{p} on {h}:{port}/{svc}")
        steps.append("Valid creds — " + tmpl.format(
            u=r.username, p=r.password or "", h=r.host, port=r.port, svc=r.service))

    for f in report.of_kind("anonymous-access"):
        if f.service == "smb":
            shares = ", ".join(f.data.get("shares", [])) or "shares"
            steps.append(f"SMB null session on {f.host}: browse {shares} "
                         f"(smbclient -N //{f.host}/<share>)")
        elif f.service == "ftp":
            steps.append(f"Anonymous FTP on {f.host}: ftp {f.host} (user anonymous)")

    for f in report.of_kind("exploit", "vuln"):
        edb = f.data.get("edb_id")
        tail = f" (searchsploit -m {edb})" if edb else ""
        steps.append(f"Investigate {f.host}:{f.port}/{f.service} — {f.detail}{tail}")

    if report.harvested_users and not report.creds:
        steps.append(f"{len(report.harvested_users)} users harvested but no creds "
                     f"yet — spray a wordlist: evil-sprayer <host> -u users.txt "
                     f"-P passwords.txt --auto-lockout")
    return steps


# --- rendering -------------------------------------------------------------

def render_summary(report: Report) -> str:
    """Short terminal summary printed at the end of a run."""
    up = sum(1 for h in report.hosts if h.up)
    open_ports = sum(len(h.open_ports) for h in report.hosts)
    lines = ["", "=" * 60, "  SUMMARY", "=" * 60,
             f"  hosts up: {up}   open ports: {open_ports}   "
             f"valid creds: {len(report.creds)}"]
    if report.creds:
        lines.append("  what worked:")
        for r in report.creds:
            lines.append(f"    {r.host}:{r.port}/{r.service}  "
                         f"{r.username}:{r.password or '<blank>'}")
    steps = next_steps(report)
    if steps:
        lines.append("  next steps:")
        for s in steps[:10]:
            lines.append(f"    - {s}")
    lines.append("=" * 60)
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    out: list[str] = ["# evil-sprayer report", ""]
    up = sum(1 for h in report.hosts if h.up)
    out.append(f"- Hosts up: **{up}**")
    out.append(f"- Open ports: **{sum(len(h.open_ports) for h in report.hosts)}**")
    out.append(f"- Valid credentials: **{len(report.creds)}**")
    if report.domain:
        out.append(f"- Domain: **{report.domain}**")
    out.append("")

    # Credentials first — the headline result.
    if report.creds:
        out += ["## Valid credentials", "", "| host:port | service | username | password |",
                "|---|---|---|---|"]
        for r in report.creds:
            out.append(f"| {r.host}:{r.port} | {r.service} | `{r.username}` | "
                       f"`{r.password or '<blank>'}` |")
        out.append("")

    # Hosts and services.
    out += ["## Hosts", ""]
    for h in report.hosts:
        if not h.open_ports:
            continue
        title = h.address + (f" ({h.hostname})" if h.hostname else "")
        out.append(f"### {title}")
        out.append("")
        out.append("| port | service | banner |")
        out.append("|---|---|---|")
        for p in h.open_ports:
            out.append(f"| {p.port}/{p.protocol} | {p.service.name or '?'} | "
                       f"{p.service.banner or ''} |")
        out.append("")

    # Findings grouped.
    groups = [
        ("Anonymous / null access", report.of_kind("anonymous-access")),
        ("Default credentials", report.of_kind("default-creds")),
        ("Vulnerabilities / exploits", report.of_kind("vuln", "exploit")),
    ]
    for title, items in groups:
        if not items:
            continue
        out += [f"## {title}", ""]
        for f in items:
            out.append(f"- **{f.host}:{f.port}/{f.service}** — {f.detail}")
        out.append("")

    if report.harvested_users:
        out += ["## Harvested usernames", "",
                "```", *report.harvested_users, "```", ""]

    steps = next_steps(report)
    if steps:
        out += ["## Next steps", ""]
        out += [f"{i}. {s}" for i, s in enumerate(steps, 1)]
        out.append("")

    return "\n".join(out)
