"""Tests for per-protocol credential checkers — injected transports, no net."""
from evil_sprayer.attack.checkers import check_ftp, check_http_basic, check_ssh


class FakeFTP:
    """Accepts only bob:secret; raises on anything else (like ftplib)."""
    def connect(self, host, port, timeout): self.host = host
    def login(self, user, pw):
        if not (user == "bob" and pw == "secret"):
            raise PermissionError("530 Login incorrect")
    def quit(self): pass


def test_check_ftp_success_and_failure():
    ok = check_ftp("10.0.0.1", "bob", "secret", connector=FakeFTP)
    assert ok.valid is True and ok.service == "ftp"
    bad = check_ftp("10.0.0.1", "bob", "wrong", connector=FakeFTP)
    assert bad.valid is False


def test_check_ssh_with_injected_connector():
    def connector(host, port, user, pw, timeout):
        return (user == "root" and pw == "toor"), "auth"
    assert check_ssh("10.0.0.1", "root", "toor", connector=connector).valid is True
    assert check_ssh("10.0.0.1", "root", "nope", connector=connector).valid is False


def test_check_ssh_connector_raises_is_invalid():
    def connector(*a):
        raise RuntimeError("boom")
    r = check_ssh("10.0.0.1", "x", "y", connector=connector)
    assert r.valid is False
    assert r.note == "RuntimeError"


class FakeSession:
    def __init__(self, code): self.code = code; self.last = None
    def get(self, url, **kw):
        self.last = (url, kw)
        return type("R", (), {"status_code": self.code})()


def test_check_http_basic_401_is_invalid_200_is_valid():
    assert check_http_basic("h", "a", "b", session=FakeSession(401)).valid is False
    assert check_http_basic("h", "a", "b", session=FakeSession(403)).valid is False
    assert check_http_basic("h", "a", "b", session=FakeSession(200)).valid is True
    assert check_http_basic("h", "a", "b", session=FakeSession(302)).valid is True


def test_check_http_basic_builds_url_and_passes_auth():
    sess = FakeSession(200)
    check_http_basic("10.0.0.1", "admin", "pw", port=8080, path="/manager", session=sess)
    url, kw = sess.last
    assert url == "http://10.0.0.1:8080/manager"
    assert kw["auth"] == ("admin", "pw")


def test_parse_nxc_auth():
    from evil_sprayer.attack.checkers import parse_nxc_auth
    assert parse_nxc_auth("SMB 10.0.0.1 445 DC [+] CORP\\admin:Passw0rd (Pwn3d!)") is True
    assert parse_nxc_auth("SMB 10.0.0.1 445 DC [-] CORP\\admin:wrong STATUS_LOGON_FAILURE") is False
    assert parse_nxc_auth("") is False


def test_parse_xfreerdp_auth():
    from evil_sprayer.attack.checkers import parse_xfreerdp_auth
    assert parse_xfreerdp_auth("Authentication only, exit status 0") is True
    assert parse_xfreerdp_auth("[ERROR] ... ERRCONNECT_AUTHENTICATION_FAILED") is False
    assert parse_xfreerdp_auth("STATUS_LOGON_FAILURE") is False
    assert parse_xfreerdp_auth("random noise") is False  # conservative default


def test_check_smb_and_rdp_with_injected_runner():
    from evil_sprayer.attack.checkers import check_rdp, check_smb
    ok_smb = check_smb("h", "admin", "pw",
                       runner=lambda cmd, timeout=40: "[+] CORP\\admin:pw (Pwn3d!)")
    assert ok_smb.valid is True and ok_smb.service == "smb"
    bad_smb = check_smb("h", "admin", "pw",
                        runner=lambda cmd, timeout=40: "[-] rejected")
    assert bad_smb.valid is False
    missing = check_smb("h", "a", "b", runner=lambda cmd, timeout=40: "__MISSING__")
    assert missing.valid is False and "missing" in missing.note

    ok_rdp = check_rdp("h", "u", "p",
                       runner=lambda cmd, timeout=30: "Authentication only, exit status 0")
    assert ok_rdp.valid is True and ok_rdp.service == "rdp"
