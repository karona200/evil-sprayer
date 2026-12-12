"""Dynamic NSE (nmap scripting engine) discovery.

Instead of a fixed "service -> scripts" table, we discover which of the ~600
local NSE scripts actually fit what nmap detected on a host, driven by:

  * the service NAME (nmap names scripts by service prefix: http-*, smb-*,
    mysql-*, ms-sql-*, rdp-*, ...), and
  * the product / CPE keyword (e.g. "apache", "vsftpd", "samba") grepped across
    the local script corpus, which surfaces targeted vuln scripts like
    `http-vuln-cve2021-41773` whose description names the product.

Category drives the run/list decision:
  * safe / default / discovery / version  -> run (cheap, non-destructive)
  * vuln / intrusive                       -> run by default, LIST ONLY under
                                              --stealth (with the exact command)
  * brute                                  -> never auto-run (bypasses our
                                              anti-lockout engine); opt-in only

Everything is offline (local script.db + script files) so it works in the exam.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field

from ..model import Finding, HostResult
from ..scan.nmap_scan import parse_nmap_xml, run_nmap

DEFAULT_SCRIPT_DB = "/usr/share/nmap/scripts/script.db"
DEFAULT_SCRIPTS_DIR = "/usr/share/nmap/scripts"

# nmap service name -> NSE script-name prefixes that target it.
SERVICE_PREFIXES: dict[str, tuple[str, ...]] = {
    "http": ("http",),
    "https": ("http", "ssl", "tls"),
    "ssl": ("ssl", "tls"),
    "ssh": ("ssh",),
    "ftp": ("ftp",),
    "smb": ("smb", "smb2"),
    "microsoft-ds": ("smb", "smb2"),
    "netbios-ssn": ("smb", "nbstat"),
    "ldap": ("ldap",),
    "mysql": ("mysql",),
    "ms-sql-s": ("ms-sql",),
    "mssql": ("ms-sql",),
    "oracle": ("oracle",),
    "postgresql": ("pgsql",),
    "rdp": ("rdp", "ms-wbt-server"),
    "ms-wbt-server": ("rdp",),
    "smtp": ("smtp",),
    "pop3": ("pop3",),
    "imap": ("imap",),
    "snmp": ("snmp",),
    "dns": ("dns",),
    "rpcbind": ("rpcinfo", "nfs"),
    "nfs": ("nfs",),
    "vnc": ("vnc", "realvnc"),
    "telnet": ("telnet",),
    "winrm": ("http",),  # winrm rides on http(s) NSE
}

# High-value enumeration scripts to AUTO-RUN beyond what `-sC` already did.
# Everything else that is merely discovery/intrusive is RECOMMENDED (listed),
# not run, so the default pass stays fast and focused.
HIGH_VALUE_ENUM: frozenset[str] = frozenset({
    # http
    "http-enum", "http-methods", "http-headers", "http-robots.txt",
    "http-webdav-scan", "http-git", "http-config-backup", "http-backup-finder",
    "http-shellshock", "http-cookie-flags", "http-internal-ip-disclosure",
    # smb
    "smb-enum-shares", "smb-enum-users", "smb-os-discovery", "smb-enum-domains",
    "smb2-security-mode", "smb-protocols", "smb-mbenum", "smb2-capabilities",
    # ftp
    "ftp-syst",
    # ssh
    "ssh2-enum-algos", "ssh-auth-methods", "ssh-hostkey",
    # ldap
    "ldap-rootdse", "ldap-search",
    # databases
    "mysql-info", "mysql-empty-password", "mysql-users", "mysql-databases",
    "ms-sql-info", "ms-sql-empty-password", "ms-sql-ntlm-info",
    "pgsql-brute",  # (brute stays opt-in; here for completeness of intent)
    # rdp
    "rdp-ntlm-info", "rdp-enum-encryption",
    # misc services
    "nfs-showmount", "nfs-ls", "rpcinfo",
    "dns-nsid", "dns-recursion",
    "snmp-info", "snmp-interfaces", "snmp-sysdescr",
    "smtp-enum-users", "smtp-commands", "smtp-open-relay",
    "vnc-info", "pop3-capabilities", "imap-capabilities",
})

_ENTRY_RE = re.compile(
    r'Entry\s*{\s*filename\s*=\s*"([^"]+)"\s*,\s*categories\s*=\s*{([^}]*)}',
)


@dataclass(frozen=True)
class ScriptInfo:
    filename: str                 # e.g. "http-vuln-cve2021-41773.nse"
    categories: tuple[str, ...] = ()

    @property
    def name(self) -> str:        # e.g. "http-vuln-cve2021-41773"
        return self.filename[:-4] if self.filename.endswith(".nse") else self.filename


@dataclass(frozen=True)
class NseAction:
    """A single discovered script, with the decision of whether to run it."""

    host: str
    port: int
    service: str
    script: str                   # script name (no .nse)
    categories: tuple[str, ...]
    action: str                   # "run" or "list"
    reason: str                   # why it matched / why list vs run
    command: str                  # exact nmap command to run it


def parse_script_db(text: str) -> list[ScriptInfo]:
    """Parse nmap's script.db (a tiny Lua table) into ScriptInfo records."""
    out: list[ScriptInfo] = []
    for fname, cats in _ENTRY_RE.findall(text):
        categories = tuple(
            c.strip().strip('"') for c in cats.split(",") if c.strip().strip('"')
        )
        out.append(ScriptInfo(filename=fname, categories=categories))
    return out


def load_script_db(path: str = DEFAULT_SCRIPT_DB) -> list[ScriptInfo]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return parse_script_db(fh.read())
    except OSError:
        return []


def product_keywords(product: str, cpes: tuple[str, ...]) -> list[str]:
    """Pull search keywords from a product string and/or CPE list."""
    kws: list[str] = []
    if product:
        # first alphabetic token, lowercased: "Apache httpd" -> "apache"
        for tok in re.split(r"[\s/_-]+", product):
            tok = tok.strip().lower()
            if len(tok) >= 3 and tok.isalpha():
                kws.append(tok)
                break
    for cpe in cpes:
        # cpe:/a:apache:http_server:2.4.49 -> "apache", "http_server"
        parts = cpe.split(":")
        for p in parts[2:4]:
            p = p.strip().lower()
            if len(p) >= 3 and p not in kws:
                kws.append(p)
    return kws


def grep_corpus(keyword: str, scripts_dir: str = DEFAULT_SCRIPTS_DIR) -> set[str]:
    """Return script names whose .nse file mentions `keyword` (case-insensitive).

    Used to find product-specific scripts. Injectable/replaceable in tests.
    """
    if not keyword or shutil.which("grep") is None:
        return set()
    try:
        proc = subprocess.run(
            ["grep", "-rilF", "--include=*.nse", keyword, scripts_dir],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    names = set()
    for line in proc.stdout.splitlines():
        base = line.rsplit("/", 1)[-1]
        if base.endswith(".nse"):
            names.add(base[:-4])
    return names


def _decision(categories: tuple[str, ...], *, stealth: bool, include_brute: bool,
              keyword_matched: bool, run_all_vuln: bool,
              high_value: bool) -> tuple[str, str] | None:
    """Decide run/list/skip for one script. Returns (action, reason) or None.

    Philosophy: stay TARGETED. nmap `-sC` already ran the default scripts, so we
    don't re-run plain safe/default ones. We auto-run only (1) product/CPE-
    specific vuln scripts ("scan exactly for that"), and (2) a curated set of
    high-value enumeration scripts. The broad "every vuln/enum for this service"
    set is RECOMMENDED (listed), executed only with --thorough.
    """
    cats = set(categories)

    # Never auto-run destructive classes.
    if cats & {"dos", "fuzzer"}:
        return "list", "destructive class (dos/fuzzer) — never auto-run"
    if "brute" in cats:
        if include_brute:
            return "list", "brute (opt-in; bypasses anti-lockout — review before running)"
        return None  # hidden unless asked

    def run_or_list(run_reason: str, stealthy: bool = True):
        if stealth and stealthy:
            return "list", f"{run_reason} (stealth: listed, not run)"
        return "run", run_reason

    if cats & {"vuln", "exploit", "malware", "backdoor"}:
        if stealth:
            return "list", "vuln (stealth: listed, not run)"
        if keyword_matched:
            return "run", "product-specific vuln"
        if run_all_vuln:
            return "run", "vuln (thorough)"
        return "list", "vuln (service-wide; run with --thorough or manually)"

    # Non-vuln enumeration.
    if keyword_matched:
        return run_or_list("product match")
    if high_value:
        return run_or_list("high-value enum")
    if cats <= {"safe", "default", "version"}:
        return None  # covered by -sC
    if run_all_vuln:
        return run_or_list("extra enum (thorough)")
    return "list", "extra enum (recommended; run with --thorough)"


def _command(host: str, port: int, script: str) -> str:
    return f"nmap -p{port} --script {script} {host}"


def discover_for_host(host: HostResult, db: list[ScriptInfo], *,
                      stealth: bool = False,
                      include_brute: bool = False,
                      run_all_vuln: bool = False,
                      keyword_matcher=grep_corpus) -> list[NseAction]:
    """Discover matching NSE scripts for every open port on a host."""
    by_name = {s.name: s for s in db}
    actions: list[NseAction] = []
    seen: set[tuple[int, str]] = set()

    for port in host.open_ports:
        svc = port.service.name.lower()
        prefixes = SERVICE_PREFIXES.get(svc, (svc,) if svc else ())

        # name -> (why, keyword_matched)
        matched: dict[str, tuple[str, bool]] = {}

        # 1) match by script-name prefix for this service
        if prefixes:
            for s in db:
                if any(s.name == p or s.name.startswith(p + "-") for p in prefixes):
                    matched[s.name] = ("matches service", False)

        # 2) match by product/CPE keyword across the corpus (targeted).
        # A generic vendor keyword ("apache") hits many unrelated products
        # (ajp, cassandra, ...), so only accept a keyword hit when the script is
        # a vuln script OR already belongs to this service's prefix family.
        for kw in product_keywords(port.service.product, port.service.cpes):
            for name in keyword_matcher(kw):
                info = by_name.get(name)
                if info is None:
                    continue
                is_vuln = bool(set(info.categories) & {"vuln", "exploit", "malware", "backdoor"})
                prefix_ok = any(name == p or name.startswith(p + "-") for p in prefixes)
                if is_vuln or prefix_ok:
                    matched[name] = (f"mentions '{kw}'", True)

        for name, (why, kw_matched) in sorted(matched.items()):
            if (port.port, name) in seen:
                continue
            seen.add((port.port, name))
            info = by_name.get(name)
            cats = info.categories if info else ()
            decided = _decision(cats, stealth=stealth, include_brute=include_brute,
                                 keyword_matched=kw_matched, run_all_vuln=run_all_vuln,
                                 high_value=name in HIGH_VALUE_ENUM)
            if decided is None:
                continue
            action, reason = decided
            actions.append(NseAction(
                host=host.address, port=port.port, service=svc or "?",
                script=name, categories=cats, action=action,
                reason=f"{why}; {reason}",
                command=_command(host.address, port.port, name),
            ))
    return actions


def execute(actions: list[NseAction], *, runner=run_nmap,
            timeout: int = 600) -> list[Finding]:
    """Run the 'run' actions and turn their NSE output into Findings.

    Scripts targeting the same (host, port) are batched into ONE nmap call
    (`nmap -p<port> --script a,b,c <host>`) so we don't spawn a process per
    script. 'list' actions are never executed here.
    """
    run_actions = [a for a in actions if a.action == "run"]
    # group: (host, port) -> [script names]
    groups: dict[tuple[str, int], list[str]] = {}
    svc_of: dict[tuple[str, int], str] = {}
    for a in run_actions:
        key = (a.host, a.port)
        groups.setdefault(key, []).append(a.script)
        svc_of[key] = a.service

    findings: list[Finding] = []
    for (host, port), scripts in groups.items():
        flags = (f"-p{port}", "--script", ",".join(sorted(set(scripts))), "-Pn")
        xml = runner(host, flags, timeout=timeout)
        for hr in parse_nmap_xml(xml):
            for p in hr.ports:
                for s in p.scripts:
                    out = s.output.strip()
                    if not out:
                        continue
                    kind = "vuln" if "vuln" in s.id or "VULNERABLE" in out.upper() else "nse"
                    findings.append(Finding(
                        host=host, port=port, service=svc_of.get((host, port), ""),
                        source=f"nse:{s.id}", kind=kind,
                        detail=out.splitlines()[0][:200],
                        data={"script": s.id, "full_output": out},
                    ))
    return findings
