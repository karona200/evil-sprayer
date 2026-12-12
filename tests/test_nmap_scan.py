"""Tests for the escalating nmap scan — parser and ladder logic, no real nmap."""
from evil_sprayer.model import HostResult
from evil_sprayer.scan.nmap_scan import (
    DEFAULT_LADDER,
    ScanStage,
    escalating_scan,
    parse_nmap_xml,
)

# A minimal but realistic nmap -oX document: one host up, two open ports, with
# a service product/version/CPE and an NSE script result on port 80.
XML_OPEN = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.10.10.5" addrtype="ipv4"/>
    <hostnames><hostname name="web.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" extrainfo="Ubuntu"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49">
          <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
        </service>
        <script id="http-title" output="Index of /"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

XML_DOWN = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="down"/>
    <address addr="10.10.10.9" addrtype="ipv4"/>
  </host>
</nmaprun>"""


def test_parse_basic():
    hosts = parse_nmap_xml(XML_OPEN)
    assert len(hosts) == 1
    h = hosts[0]
    assert h.address == "10.10.10.5"
    assert h.up is True
    assert h.hostname == "web.corp.local"
    assert len(h.open_ports) == 2


def test_parse_service_and_cpe():
    h = parse_nmap_xml(XML_OPEN)[0]
    http = next(p for p in h.ports if p.port == 80)
    assert http.service.name == "http"
    assert http.service.product == "Apache httpd"
    assert http.service.version == "2.4.49"
    assert http.service.cpes == ("cpe:/a:apache:http_server:2.4.49",)
    assert http.service.banner == "Apache httpd 2.4.49"


def test_parse_scripts():
    h = parse_nmap_xml(XML_OPEN)[0]
    http = next(p for p in h.ports if p.port == 80)
    assert len(http.scripts) == 1
    assert http.scripts[0].id == "http-title"
    assert http.scripts[0].output == "Index of /"


def test_parse_empty_is_safe():
    assert parse_nmap_xml("") == []
    assert parse_nmap_xml("   ") == []


def test_port_str():
    h = parse_nmap_xml(XML_OPEN)[0]
    ssh = next(p for p in h.ports if p.port == 22)
    assert str(ssh) == "22/tcp open ssh OpenSSH 8.2p1 Ubuntu"


def test_escalation_stops_on_first_success():
    """First stage already returns open ports -> only one runner call."""
    calls = []

    def runner(target, flags, *, extra=(), timeout=900):
        calls.append(flags)
        return XML_OPEN

    hosts = escalating_scan("10.10.10.5", runner=runner)
    assert len(calls) == 1
    assert hosts[0].scan_stage == "plain"
    assert hosts[0].open_ports


def test_escalation_climbs_until_open_ports():
    """Host appears down until -Pn stage, then yields ports."""
    calls = []

    def runner(target, flags, *, extra=(), timeout=900):
        calls.append(flags)
        # Fail (host down) for the first two stages, succeed on the third call.
        return XML_OPEN if len(calls) >= 3 else XML_DOWN

    hosts = escalating_scan("10.10.10.9", runner=runner)
    assert len(calls) == 3
    assert hosts[0].scan_stage == "no-ping-dns"
    assert hosts[0].open_ports


def test_escalation_returns_last_when_nothing_found():
    def runner(target, flags, *, extra=(), timeout=900):
        return XML_DOWN

    hosts = escalating_scan("10.10.10.9", runner=runner)
    # Tried every stage, still returns the (down) host info for the report.
    assert hosts[0].up is False
    assert hosts[0].scan_stage == DEFAULT_LADDER[-1].name


def test_ladder_is_monotonically_more_flags():
    """Each stage should carry at least as many flags as the previous one."""
    counts = [len(s.flags) for s in DEFAULT_LADDER]
    assert counts == sorted(counts)
