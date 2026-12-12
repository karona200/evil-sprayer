"""Tests for dynamic NSE discovery — matching + run/list decisions, no nmap."""
from evil_sprayer.enrich.nse import (
    ScriptInfo,
    discover_for_host,
    parse_script_db,
    product_keywords,
)
from evil_sprayer.model import HostResult, Port, Service

SCRIPT_DB = """\
Entry { filename = "http-title.nse", categories = { "default", "discovery", "safe", } }
Entry { filename = "http-enum.nse", categories = { "discovery", "intrusive", } }
Entry { filename = "http-vuln-cve2021-41773.nse", categories = { "vuln", "intrusive", } }
Entry { filename = "http-form-brute.nse", categories = { "brute", "intrusive", } }
Entry { filename = "ssh-auth-methods.nse", categories = { "auth", "intrusive", } }
Entry { filename = "ftp-anon.nse", categories = { "default", "safe", } }
Entry { filename = "smb-enum-shares.nse", categories = { "discovery", "intrusive", } }
"""


def _host_with(port, service):
    return HostResult(address="10.0.0.1", up=True,
                      ports=(Port(port=port, service=service),))


def test_parse_script_db():
    db = parse_script_db(SCRIPT_DB)
    assert len(db) == 7
    http_title = next(s for s in db if s.name == "http-title")
    assert http_title.filename == "http-title.nse"
    assert "safe" in http_title.categories
    assert "default" in http_title.categories


def test_product_keywords_from_product_and_cpe():
    kws = product_keywords("Apache httpd", ("cpe:/a:apache:http_server:2.4.49",))
    assert "apache" in kws
    assert "http_server" in kws


def test_discover_matches_by_service_prefix():
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(80, Service(name="http"))
    actions = discover_for_host(host, db, keyword_matcher=lambda kw: set())
    names = {a.script for a in actions}
    # All http-* except the brute one (brute is hidden unless include_brute).
    assert "http-title" in names
    assert "http-enum" in names
    assert "http-vuln-cve2021-41773" in names
    assert "http-form-brute" not in names
    # ftp/ssh/smb scripts must NOT match an http port.
    assert "ftp-anon" not in names


def test_enum_runs_servicewide_vuln_is_only_recommended():
    """http-enum (discovery/intrusive) runs; a service-wide vuln script is only
    LISTED by default (not tied to the detected product)."""
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(80, Service(name="http"))
    actions = {a.script: a for a in discover_for_host(host, db, keyword_matcher=lambda kw: set())}
    assert actions["http-enum"].action == "run"
    assert actions["http-vuln-cve2021-41773"].action == "list"


def test_plain_default_safe_scripts_are_skipped():
    """ftp-anon (default,safe) is already covered by -sC, so don't re-list it."""
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(21, Service(name="ftp"))
    names = {a.script for a in discover_for_host(host, db, keyword_matcher=lambda kw: set())}
    assert "ftp-anon" not in names


def test_thorough_runs_servicewide_vuln():
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(80, Service(name="http"))
    actions = {a.script: a for a in
               discover_for_host(host, db, run_all_vuln=True, keyword_matcher=lambda kw: set())}
    assert actions["http-vuln-cve2021-41773"].action == "run"


def test_stealth_lists_vuln_and_intrusive():
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(80, Service(name="http"))
    actions = {a.script: a for a in
               discover_for_host(host, db, stealth=True, run_all_vuln=True,
                                 keyword_matcher=lambda kw: set())}
    assert actions["http-vuln-cve2021-41773"].action == "list"   # vuln listed
    assert actions["http-enum"].action == "list"                 # intrusive listed
    assert "nmap -p80 --script http-vuln-cve2021-41773" in actions["http-vuln-cve2021-41773"].command


def test_brute_hidden_unless_opted_in():
    db = parse_script_db(SCRIPT_DB)
    host = _host_with(80, Service(name="http"))
    off = {a.script for a in discover_for_host(host, db, keyword_matcher=lambda kw: set())}
    assert "http-form-brute" not in off
    on = {a.script: a for a in
          discover_for_host(host, db, include_brute=True, keyword_matcher=lambda kw: set())}
    assert on["http-form-brute"].action == "list"  # opt-in but still never auto-run


def test_keyword_matcher_surfaces_product_specific_script():
    """A vuln script that doesn't start with the service prefix is still found
    via the product keyword grep."""
    db = parse_script_db(SCRIPT_DB + 'Entry { filename = "apache-struts.nse", categories = { "vuln", } }\n')
    host = _host_with(80, Service(name="http", product="Apache httpd",
                                  cpes=("cpe:/a:apache:http_server:2.4.49",)))

    def fake_grep(kw):
        return {"apache-struts"} if kw == "apache" else set()

    actions = {a.script for a in discover_for_host(host, db, keyword_matcher=fake_grep)}
    assert "apache-struts" in actions


def test_rdp_service_maps_to_rdp_scripts():
    # Use a vuln rdp script (default+safe ones are skipped as -sC covers them).
    db = parse_script_db('Entry { filename = "rdp-vuln-ms12-020.nse", categories = { "intrusive", "vuln", } }\n')
    host = _host_with(3389, Service(name="ms-wbt-server"))
    actions = {a.script for a in discover_for_host(host, db, run_all_vuln=True,
                                                   keyword_matcher=lambda kw: set())}
    assert "rdp-vuln-ms12-020" in actions


def test_execute_batches_scripts_per_port_and_parses_findings():
    from evil_sprayer.enrich.nse import NseAction, execute

    actions = [
        NseAction("10.0.0.1", 80, "http", "http-enum", ("discovery",), "run", "x", "cmd"),
        NseAction("10.0.0.1", 80, "http", "http-methods", ("safe",), "run", "x", "cmd"),
        NseAction("10.0.0.1", 445, "smb", "smb-vuln-ms17-010", ("vuln",), "run", "x", "cmd"),
        NseAction("10.0.0.1", 445, "smb", "smb-enum-shares", ("discovery",), "list", "x", "cmd"),  # not run
    ]
    calls = []

    def runner(host, flags, *, extra=(), timeout=600):
        calls.append(flags)
        # Return XML echoing the port + a script result.
        portid = flags[0][2:]  # "-p80" -> "80"
        return f'''<?xml version="1.0"?><nmaprun><host>
          <status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="{portid}"><state state="open"/>
          <script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/>
          </port></ports></host></nmaprun>'''

    findings = execute(actions, runner=runner)
    # Two ports -> two batched nmap calls (the 'list' action is not executed).
    assert len(calls) == 2
    # The 80 batch combined both http scripts into one --script arg.
    http_call = next(f for f in calls if f[0] == "-p80")
    assert "http-enum" in http_call[2] and "http-methods" in http_call[2]
    # A vuln finding was parsed.
    assert any(f.kind == "vuln" and "MS17-010" in f.detail for f in findings)
