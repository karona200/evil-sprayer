"""Per-protocol credential checkers.

Each checker answers ONE question: do these credentials authenticate to this
service? It returns a CredResult (valid True/False, plus a note). Network
transports are injectable (`connector` / `session`) so every checker is unit-
tested without touching the network.

These are the primitives the Stage 6 spray engine drives; Stage 5 quick-wins
also uses them to try anonymous logins and default creds.
"""
from __future__ import annotations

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


# Map a service name to its checker (for the quick-wins / engine dispatch).
CHECKERS = {
    "ftp": check_ftp,
    "ssh": check_ssh,
    "http": check_http_basic,
    "https": check_http_basic,
}
