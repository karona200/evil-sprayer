"""Tests for the final report — next steps + markdown/terminal rendering."""
from evil_sprayer.attack.checkers import CredResult
from evil_sprayer.model import Finding, HostResult, Port, Service
from evil_sprayer.report import Report, next_steps, render_markdown, render_summary


def _sample_report():
    host = HostResult(address="10.10.10.5", up=True, hostname="DC01", ports=(
        Port(port=22, service=Service(name="ssh", product="OpenSSH", version="8.2")),
        Port(port=445, service=Service(name="smb")),
    ))
    findings = [
        Finding("10.10.10.5", 21, "ftp", "quickwin", "anonymous-access",
                "Anonymous FTP login allowed"),
        Finding("10.10.10.5", 445, "smb", "quickwin", "anonymous-access",
                "SMB null session lists shares: backups", data={"shares": ["backups"]}),
        Finding("10.10.10.5", 80, "http", "searchsploit", "exploit",
                "Apache 2.4.49 - Path Traversal", data={"edb_id": "50383"}),
    ]
    creds = [CredResult("ssh", "10.10.10.5", 22, "root", "toor", True, "ok")]
    return Report(hosts=[host], findings=findings, creds=creds,
                  harvested_users=["Administrator", "jdoe"], domain="CORP")


def test_next_steps_covers_creds_anon_and_vuln():
    steps = next_steps(_sample_report())
    joined = "\n".join(steps)
    assert "ssh root@10.10.10.5" in joined
    assert "smbclient -N //10.10.10.5" in joined
    assert "searchsploit -m 50383" in joined


def test_next_steps_suggests_spray_when_users_but_no_creds():
    r = Report(harvested_users=["a", "b", "c"], creds=[])
    steps = next_steps(r)
    assert any("spray a wordlist" in s for s in steps)


def test_render_summary_has_headline_and_creds():
    s = render_summary(_sample_report())
    assert "SUMMARY" in s
    assert "valid creds: 1" in s
    assert "root:toor" in s


def test_render_markdown_sections():
    md = render_markdown(_sample_report())
    assert md.startswith("# evil-sprayer report")
    assert "## Valid credentials" in md
    assert "| 22/tcp | ssh | OpenSSH 8.2 |" in md
    assert "## Anonymous / null access" in md
    assert "## Vulnerabilities / exploits" in md
    assert "## Harvested usernames" in md
    assert "## Next steps" in md
    assert "CORP" in md


def test_render_markdown_minimal_report():
    md = render_markdown(Report(hosts=[HostResult(address="1.2.3.4", up=True)]))
    assert "Hosts up: **1**" in md
    assert "Valid credentials: **0**" in md
