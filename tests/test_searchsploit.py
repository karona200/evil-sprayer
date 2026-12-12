"""Tests for the searchsploit wrapper — parsing + query building, no exploitdb."""
from evil_sprayer.enrich.searchsploit import (
    _clean_terms,
    parse_searchsploit_json,
    search,
    search_host,
)
from evil_sprayer.model import HostResult, Port, Service

SAMPLE = """{
  "SEARCH": "vsftpd 2.3",
  "RESULTS_EXPLOIT": [
    {"Title": "vsftpd 2.3.4 - Backdoor Command Execution", "EDB-ID": "17491",
     "Path": "/usr/share/exploitdb/exploits/unix/remote/17491.rb",
     "Date_Published": "2011-07-05"},
    {"Title": "vsftpd 2.0.5 - Remote Memory Consumption", "EDB-ID": "5814",
     "Path": "/x/5814.c", "Date_Published": "2008-06-13"}
  ]
}"""


def test_parse_json():
    ex = parse_searchsploit_json(SAMPLE)
    assert len(ex) == 2
    assert ex[0].title == "vsftpd 2.3.4 - Backdoor Command Execution"
    assert ex[0].edb_id == "17491"
    assert ex[0].date == "2011-07-05"


def test_parse_bad_json_is_safe():
    assert parse_searchsploit_json("not json") == []
    assert parse_searchsploit_json("") == []
    assert parse_searchsploit_json("{}") == []


def test_clean_terms_drops_noise_and_trims_version():
    assert _clean_terms("Apache httpd", "2.4.49") == "Apache 2.4"
    assert _clean_terms("vsftpd", "2.3.4") == "vsftpd 2.3"
    assert _clean_terms("", "") == ""


def test_search_uses_injected_runner():
    captured = {}

    def runner(terms):
        captured["terms"] = terms
        return SAMPLE

    ex = search("vsftpd", "2.3.4", runner=runner)
    assert captured["terms"] == "vsftpd 2.3"
    assert len(ex) == 2


def test_search_host_only_ports_with_product():
    host = HostResult(address="10.0.0.1", up=True, ports=(
        Port(port=21, service=Service(name="ftp", product="vsftpd", version="2.3.4")),
        Port(port=80, service=Service(name="http")),  # no product -> skipped
    ))
    findings = search_host(host, runner=lambda terms: SAMPLE)
    # Only the ftp port produced findings.
    assert findings
    assert all(f.port == 21 for f in findings)
    assert findings[0].source == "searchsploit"
    assert findings[0].kind == "exploit"
    assert findings[0].data["edb_id"] == "17491"
