"""Tests for Stage 5 quick-wins — anonymous access + default creds."""
from evil_sprayer.attack.checkers import CredResult
from evil_sprayer.model import HostResult, Port, Service
from evil_sprayer.quickwins import parse_smb_shares, quick_wins

SMBCLIENT_G = """\
Disk|ADMIN$|Remote Admin
Disk|C$|Default share
IPC|IPC$|Remote IPC
Disk|backups|
"""


def _host(*ports):
    return HostResult(address="10.0.0.1", up=True, ports=tuple(ports))


def test_parse_smb_shares():
    shares = parse_smb_shares(SMBCLIENT_G)
    assert shares == ["ADMIN$", "C$", "IPC$", "backups"]


def _checker_factory(valid_pairs):
    """Return a checker that is valid only for (user, pass) in valid_pairs."""
    def checker(host, user, pw, *, port=0, **kw):
        return CredResult("svc", host, port, user, pw, (user, pw) in valid_pairs)
    return checker


def test_anonymous_ftp_detected():
    host = _host(Port(port=21, service=Service(name="ftp")))
    overrides = {"ftp": _checker_factory({("anonymous", "anonymous@example.com")})}
    qw = quick_wins(host, checker_overrides=overrides)
    assert any(f.kind == "anonymous-access" and f.service == "ftp" for f in qw.findings)
    assert ("ftp", "anonymous", "", 21) in qw.creds


def test_default_creds_hit_on_ssh():
    host = _host(Port(port=22, service=Service(name="ssh")))
    overrides = {"ssh": _checker_factory({("root", "toor")})}
    qw = quick_wins(host, checker_overrides=overrides)
    assert any(f.kind == "default-creds" for f in qw.findings)
    assert ("ssh", "root", "toor", 22) in qw.creds


def test_default_creds_miss_produces_nothing():
    host = _host(Port(port=22, service=Service(name="ssh")))
    overrides = {"ssh": _checker_factory(set())}  # nothing valid
    qw = quick_wins(host, checker_overrides=overrides)
    assert qw.creds == []
    assert not any(f.kind == "default-creds" for f in qw.findings)


def test_smb_null_session_shares_listed():
    host = _host(Port(port=445, service=Service(name="microsoft-ds")))
    qw = quick_wins(host, share_runner=lambda cmd, timeout=40: SMBCLIENT_G)
    f = next(f for f in qw.findings if f.service == "smb")
    assert f.kind == "anonymous-access"
    assert "backups" in f.data["shares"]


def test_db_service_without_checker_is_todo_lead():
    host = _host(Port(port=3306, service=Service(name="mysql")))
    qw = quick_wins(host)  # no mysql checker in CHECKERS
    f = next(f for f in qw.findings if f.service == "mysql")
    assert f.kind == "default-creds-todo"
    assert ("root", "") in f.data["candidates"]
