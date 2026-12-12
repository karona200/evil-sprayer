"""Tests for raw-socket service identification — signatures + enrichment."""
from evil_sprayer.model import HostResult, Port, Service
from evil_sprayer.scan.banner import grab_banner, identify_host, identify_service


def test_identify_common_banners():
    assert identify_service(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu\r\n") == "ssh"
    assert identify_service(b"220 (vsFTPd 3.0.3)\r\n") == "ftp"
    assert identify_service(b"220 mail.corp.local ESMTP Postfix\r\n") == "smtp"
    assert identify_service(b"+OK POP3 ready\r\n") == "pop3"
    assert identify_service(b"* OK IMAP4rev1 Service Ready\r\n") == "imap"
    assert identify_service(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n") == "http"
    assert identify_service(b"RFB 003.008\n") == "vnc"


def test_identify_mysql_handshake():
    # Typical MySQL greeting: 3-byte length, seq, proto 10, version string.
    assert identify_service(b"\x4a\x00\x00\x00\x0a5.7.33\x00") == "mysql"
    assert identify_service(b"...mysql_native_password...") == "mysql"


def test_identify_empty_and_unknown():
    assert identify_service(b"") == ""
    assert identify_service(b"\x00\x01\x02 random noise") == ""


def test_grab_banner_reads_immediate_banner():
    class FakeSock:
        def __init__(self): self.sent = []
        def recv(self, n): return b"SSH-2.0-OpenSSH_8.2\r\n"
        def sendall(self, d): self.sent.append(d)
        def close(self): pass

    def opener(host, port, timeout): return FakeSock()
    data = grab_banner("10.0.0.1", 22, opener=opener)
    assert data.startswith(b"SSH-2.0")


def test_grab_banner_nudges_silent_service():
    class FakeSock:
        def __init__(self): self.calls = 0; self.sent = []
        def recv(self, n):
            self.calls += 1
            return b"" if self.calls == 1 else b"220 ProFTPD\r\n"
        def sendall(self, d): self.sent.append(d)
        def close(self): pass

    sock = FakeSock()
    data = grab_banner("10.0.0.1", 21, opener=lambda h, p, t: sock)
    assert b"ProFTPD" in data
    assert sock.sent == [b"\r\n"]  # nudged once with a newline


def test_grab_banner_http_probe_on_web_port():
    class FakeSock:
        def __init__(self): self.calls = 0; self.sent = []
        def recv(self, n):
            self.calls += 1
            # silent on connect and on newline nudge, answers the GET
            return b"HTTP/1.1 200 OK\r\n" if self.calls == 3 else b""
        def sendall(self, d): self.sent.append(d)
        def close(self): pass

    sock = FakeSock()
    data = grab_banner("10.0.0.1", 8080, opener=lambda h, p, t: sock)
    assert data.startswith(b"HTTP/1.1")
    assert any(b"GET /" in s for s in sock.sent)


def test_grab_banner_connection_error_is_safe():
    def opener(host, port, timeout): raise OSError("refused")
    assert grab_banner("10.0.0.1", 9999, opener=opener) == b""


def test_identify_host_only_fills_unknown_ports():
    host = HostResult(address="10.0.0.1", up=True, ports=(
        Port(port=22, service=Service(name="ssh")),          # known -> untouched
        Port(port=2222, service=Service(name="unknown")),    # unknown -> probe
        Port(port=4444, service=Service(name="tcpwrapped")), # unknown -> probe
    ))

    def grabber(addr, port, *, timeout=4.0):
        return {2222: b"SSH-2.0-OpenSSH_9.0\r\n", 4444: b"\x00noise"}.get(port, b"")

    out = identify_host(host, grabber=grabber)
    by_port = {p.port: p for p in out.ports}
    assert by_port[22].service.name == "ssh"       # unchanged
    assert by_port[2222].service.name == "ssh"     # identified from banner
    assert "banner:" in by_port[2222].service.extrainfo
    assert by_port[4444].service.name == "tcpwrapped"  # noise -> name kept, banner stored
    assert "banner:" in by_port[4444].service.extrainfo
