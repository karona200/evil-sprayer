"""Tests for lockout-policy parsing and safe-tries derivation."""
from evil_sprayer.attack.lockout import (
    LockoutPolicy,
    describe,
    fetch_policy,
    parse_pass_pol,
    safe_max_tries,
)

PASS_POL = """\
SMB  10.10.10.5  445  DC01  [+] Dumping password info for domain: CORP
SMB  10.10.10.5  445  DC01  Minimum password length: 7
SMB  10.10.10.5  445  DC01  Password history length: 24
SMB  10.10.10.5  445  DC01  Account Lockout Threshold: 5
SMB  10.10.10.5  445  DC01  Account Lockout Duration (mins): 30
SMB  10.10.10.5  445  DC01  Reset Account Lockout Counter (mins): 30
"""

PASS_POL_NONE = """\
SMB  10.0.0.9  445  WS01  Minimum password length: 7
SMB  10.0.0.9  445  WS01  Account Lockout Threshold: None
"""


def test_parse_pass_pol_full():
    pol = parse_pass_pol(PASS_POL)
    assert pol is not None
    assert pol.threshold == 5
    assert pol.observation_window_min == 30
    assert pol.duration_min == 30
    assert pol.min_pwd_length == 7
    assert pol.has_lockout is True


def test_parse_pass_pol_none_threshold():
    pol = parse_pass_pol(PASS_POL_NONE)
    assert pol is not None
    assert pol.threshold == 0
    assert pol.has_lockout is False


def test_parse_pass_pol_empty_returns_none():
    assert parse_pass_pol("") is None
    assert parse_pass_pol("SMB  nothing useful here") is None


def test_safe_max_tries_stays_under_threshold():
    assert safe_max_tries(LockoutPolicy(threshold=5)) == 4
    assert safe_max_tries(LockoutPolicy(threshold=5), margin=2) == 3
    assert safe_max_tries(LockoutPolicy(threshold=1)) == 1  # never below 1
    assert safe_max_tries(LockoutPolicy(threshold=0)) is None  # no lockout


def test_describe_mentions_safe_plan():
    d = describe(LockoutPolicy(threshold=5, observation_window_min=30))
    assert "threshold=5" in d
    assert "4 attempts" in d
    assert "30 min" in d
    assert "unrestricted" in describe(LockoutPolicy(threshold=0))


def test_fetch_policy_uses_injected_runner():
    captured = {}

    def runner(cmd, timeout=60):
        captured["cmd"] = cmd
        return PASS_POL

    pol = fetch_policy("10.10.10.5", runner=runner)
    assert pol.threshold == 5
    assert "--pass-pol" in captured["cmd"]
