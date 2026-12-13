"""Per-protocol credential checkers.

Each checker answers ONE question: do these credentials authenticate to this
service? It returns a CredResult (valid True/False, plus a note). Network
transports are injectable (`connector` / `session`) so every checker is unit-
tested without touching the network.

These are the primitives the Stage 6 spray engine drives; Stage 5 quick-wins
also uses them to try anonymous logins and default creds.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class CredResult:
    service: str
    host: str
    port: int
    username: str
    password: str
    valid: bool
    note: str = ""


# --- FTP (stdlib ftplib) ---------------------------------------------------

def check_ftp(host: str, username: str, password: str, *, port: int = 21,
              timeout: float = 6.0, connector=None) -> CredResult:
    import ftplib
    connector = connector or ftplib.FTP
    valid, note = False, ""
    try:
        ftp = connector()
        ftp.connect(host, port, timeout)
        ftp.login(username, password)
        valid, note = True, "login ok"
        try:
            ftp.quit()
        except Exception:
            pass
    except Exception as e:  # ftplib.error_perm on bad creds, OSError on net
        note = type(e).__name__
    return CredResult("ftp", host, port, username, password, valid, note)


# --- SSH (paramiko) --------------------------------------------------------

def check_ssh(host: str, username: str, password: str, *, port: int = 22,
              timeout: float = 6.0, connector=None) -> CredResult:
    valid, note = False, ""
    try:
        if connector is None:
            import paramiko
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(host, port=port, username=username,
                               password=password, timeout=timeout,
                               allow_agent=False, look_for_keys=False)
                valid, note = True, "auth ok"
            finally:
                client.close()
        else:
            valid, note = connector(host, port, username, password, timeout)
    except Exception as e:
        # paramiko.AuthenticationException -> invalid creds (expected path)
        note = type(e).__name__
    return CredResult("ssh", host, port, username, password, valid, note)


# --- HTTP basic auth (requests) --------------------------------------------

def check_http_basic(host: str, username: str, password: str, *, port: int = 80,
                     path: str = "/", scheme: str = "http", timeout: float = 6.0,
                     session=None) -> CredResult:
    url = f"{scheme}://{host}:{port}{path}"
    valid, note = False, ""
    try:
        if session is None:
            import requests
            session = requests
        resp = session.get(url, auth=(username, password), timeout=timeout,
                           verify=False, allow_redirects=False)
        code = getattr(resp, "status_code", 0)
        # 401/403 => rejected; anything else (200/30x) => accepted.
        valid = code not in (401, 403)
        note = f"HTTP {code}"
    except Exception as e:
        note = type(e).__name__
    return CredResult("http", host, port, username, password, valid, note)


# --- tool-delegating checkers (nxc for SMB/WinRM, xfreerdp for RDP) ---------

def _run_tool(cmd: list[str], *, timeout: int = 30) -> str:
    if shutil.which(cmd[0]) is None:
        return "__MISSING__"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout + p.stderr


def parse_nxc_auth(text: str) -> bool:
    """netexec marks valid creds with '[+]' (and '(Pwn3d!)' for admin)."""
    return "[+]" in (text or "")


def parse_xfreerdp_auth(text):
    """Conservative: only True on an explicit success marker; any auth-failure
    or logon-failure string is False."""
    t = (text or "").upper()
    if "AUTHENTICATION_FAILED" in t or "LOGON_FAILURE" in t or "ACCESS_DENIED" in t:
        return False
    return "EXIT STATUS 0" in t or "AUTHENTICATION ONLY, EXIT STATUS 0" in t


def check_smb(host, username, password, *, port=445, domain="",
              runner=_run_tool, service="smb"):
    cmd = ["nxc", "smb", host, "-u", username, "-p", password]
    if domain:
        cmd += ["-d", domain]
    out = runner(cmd, timeout=40)
    valid = out != "__MISSING__" and parse_nxc_auth(out)
    note = "nxc missing" if out == "__MISSING__" else ("[+]" if valid else "rejected")
    return CredResult(service, host, port, username, password, valid, note)


def check_winrm(host, username, password, *, port=5985, domain="", runner=_run_tool):
    cmd = ["nxc", "winrm", host, "-u", username, "-p", password]
    if domain:
        cmd += ["-d", domain]
    out = runner(cmd, timeout=40)
    valid = out != "__MISSING__" and parse_nxc_auth(out)
    return CredResult("winrm", host, port, username, password, valid,
                      "nxc missing" if out == "__MISSING__" else ("ok" if valid else "rejected"))


def check_rdp(host, username, password, *, port=3389, runner=_run_tool):
    # xfreerdp /auth-only validates credentials without opening a session.
    cmd = ["xfreerdp", f"/v:{host}:{port}", f"/u:{username}",
           f"/p:{password}", "/auth-only", "+auth-only", "/cert:ignore"]
    out = runner(cmd, timeout=30)
    valid = out != "__MISSING__" and parse_xfreerdp_auth(out)
    return CredResult("rdp", host, port, username, password, valid,
                      "xfreerdp missing" if out == "__MISSING__" else ("ok" if valid else "rejected"))


# Map a service name to its checker (for the quick-wins / engine dispatch).
CHECKERS = {
    "ftp": check_ftp,
    "ssh": check_ssh,
    "http": check_http_basic,
    "https": check_http_basic,
    "smb": check_smb,
    "microsoft-ds": check_smb,
    "netbios-ssn": check_smb,
    "winrm": check_winrm,
    "wsman": check_winrm,
    "rdp": check_rdp,
    "ms-wbt-server": check_rdp,
}
