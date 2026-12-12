"""Tests for username harvesting — parsers + orchestration, no subprocess."""
from evil_sprayer.harvest.users import (
    _domain_to_basedn,
    harvest,
    parse_ldap_sam,
    parse_rid_brute,
    parse_rpc_enumdomusers,
)

RID_OUTPUT = """\
SMB  10.10.10.161  445  FOREST  [*] Windows Server 2016 Standard
SMB  10.10.10.161  445  FOREST  498: HTB\\Enterprise Read-only DCs (SidTypeGroup)
SMB  10.10.10.161  445  FOREST  500: HTB\\Administrator (SidTypeUser)
SMB  10.10.10.161  445  FOREST  501: HTB\\Guest (SidTypeUser)
SMB  10.10.10.161  445  FOREST  1000: HTB\\FOREST$ (SidTypeUser)
SMB  10.10.10.161  445  FOREST  1103: HTB\\sebastien (SidTypeUser)
"""

RPC_OUTPUT = """\
user:[Administrator] rid:[0x1f4]
user:[Guest] rid:[0x1f5]
user:[krbtgt] rid:[0x1f6]
user:[DC01$] rid:[0x44f]
user:[jdoe] rid:[0x450]
"""

LDAP_OUTPUT = """\
# extended LDIF
dn: CN=Administrator,CN=Users,DC=corp,DC=local
sAMAccountName: Administrator

dn: CN=John Doe,CN=Users,DC=corp,DC=local
sAMAccountName: jdoe

dn: CN=DC01,OU=Domain Controllers,DC=corp,DC=local
sAMAccountName: DC01$
"""


def test_parse_rid_brute_users_only_and_domain():
    users, domain = parse_rid_brute(RID_OUTPUT)
    assert domain == "HTB"
    assert "Administrator" in users
    assert "sebastien" in users
    assert "Guest" in users
    # group and machine account excluded
    assert not any("Enterprise" in u for u in users)
    assert "FOREST$" not in users


def test_parse_rpc_drops_machine_accounts():
    users = parse_rpc_enumdomusers(RPC_OUTPUT)
    assert users == ["Administrator", "Guest", "krbtgt", "jdoe"]
    assert "DC01$" not in users


def test_parse_ldap_sam_drops_machine_accounts():
    users = parse_ldap_sam(LDAP_OUTPUT)
    assert users == ["Administrator", "jdoe"]


def test_domain_to_basedn():
    assert _domain_to_basedn("corp.local") == "dc=corp,dc=local"
    assert _domain_to_basedn("") == ""
    assert _domain_to_basedn("HTB.LOCAL.") == "dc=HTB,dc=LOCAL"


def test_harvest_merges_and_dedupes_case_insensitive():
    res = harvest(
        "10.10.10.161",
        rid_runner=lambda cmd, timeout=60: RID_OUTPUT,
        rpc_runner=lambda cmd, timeout=60: RPC_OUTPUT,
        ldap_runner=lambda cmd, timeout=60: LDAP_OUTPUT,
    )
    assert res.domain == "HTB"
    # "Administrator" appears in all three; must be counted once.
    assert sum(1 for u in res.users if u.lower() == "administrator") == 1
    assert "jdoe" in res.users
    assert "sebastien" in res.users
    assert set(res.sources) == {"smb-rid-brute", "rpc-enumdomusers", "ldap-anon"}
    assert res.findings and res.findings[0].kind == "usernames"
    assert res.findings[0].data["users"] == res.users


def test_harvest_empty_when_all_silent():
    blank = lambda cmd, timeout=60: ""
    res = harvest("10.0.0.1", rid_runner=blank, rpc_runner=blank, ldap_runner=blank)
    assert res.users == []
    assert res.sources == []
    assert res.findings == []


def test_harvest_can_skip_methods():
    res = harvest(
        "10.10.10.161", try_rpc=False, try_ldap=False,
        rid_runner=lambda cmd, timeout=60: RID_OUTPUT,
    )
    assert res.sources == ["smb-rid-brute"]
    assert "Administrator" in res.users
