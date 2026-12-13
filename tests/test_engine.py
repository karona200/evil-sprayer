"""Tests for the spray engine — anti-lockout, dedup, reuse — no network/sleep."""
from evil_sprayer.attack.checkers import CredResult
from evil_sprayer.attack.engine import Policy, SprayEngine, Target


def make_checkers(valid, record):
    """A checker (shared across services) that records every attempt and is
    valid only for (user, password) pairs in `valid`."""
    def checker(host, user, pw, *, port=0, **kw):
        record.append((host, port, user, pw))
        return CredResult("svc", host, port, user, pw, (user, pw) in valid)
    return {"ssh": checker, "smb": checker, "ftp": checker}


def test_spray_is_password_outer():
    rec = []
    eng = SprayEngine(checkers=make_checkers(set(), rec))
    t = Target("h", 22, "ssh")
    eng.spray([t], ["alice", "bob"], ["pw1", "pw2"])
    # Password-outer: pw1 for all users, then pw2 for all users.
    assert [p for *_r, p in rec] == ["pw1", "pw1", "pw2", "pw2"]


def test_dedup_never_retries_same_pair():
    rec = []
    eng = SprayEngine(checkers=make_checkers(set(), rec))
    t = Target("h", 22, "ssh")
    eng.spray([t], ["alice"], ["pw1"])
    eng.spray([t], ["alice"], ["pw1"])  # exact same attempt again
    assert len(rec) == 1
    assert eng.stats.skipped_dedup == 1


def test_stop_on_success_skips_solved_user():
    rec = []
    eng = SprayEngine(checkers=make_checkers({("alice", "pw1")}, rec))
    t = Target("h", 22, "ssh")
    # alice solved on pw1 round; she must be skipped for pw2/pw3.
    eng.spray([t], ["alice", "bob"], ["pw1", "pw2", "pw3"])
    alice_attempts = [r for r in rec if r[2] == "alice"]
    assert alice_attempts == [("h", 22, "alice", "pw1")]
    assert eng.stats.valid == 1
    assert eng.stats.skipped_solved == 2  # pw2, pw3 rounds for alice


def test_max_tries_per_user_lockout_guard():
    rec = []
    eng = SprayEngine(checkers=make_checkers(set(), rec),
                      policy=Policy(max_tries_per_user=2))
    t = Target("h", 22, "ssh")
    eng.spray([t], ["alice"], ["p1", "p2", "p3", "p4"])
    # Only 2 real attempts; the rest blocked by the lockout guard.
    assert len([r for r in rec if r[2] == "alice"]) == 2
    assert eng.stats.skipped_lockout == 2


def test_lockout_guard_counts_username_across_targets():
    rec = []
    eng = SprayEngine(checkers=make_checkers(set(), rec),
                      policy=Policy(max_tries_per_user=2))
    t1 = Target("h", 22, "ssh")
    t2 = Target("h", 445, "smb")
    eng.spray([t1, t2], ["alice"], ["p1", "p2"])
    # 2 passwords x 2 targets = 4 potential, but username capped at 2 globally.
    assert eng.stats.attempts == 2
    assert eng.stats.skipped_lockout == 2


def test_delay_is_applied_per_attempt():
    rec, slept = [], []
    eng = SprayEngine(checkers=make_checkers(set(), rec),
                      policy=Policy(delay=0.5), sleeper=lambda s: slept.append(s))
    eng.spray([Target("h", 22, "ssh")], ["a", "b"], ["pw"])
    assert slept == [0.5, 0.5]


def test_credential_reuse_finds_lateral_access():
    rec = []
    # admin:S3cret works on BOTH the ssh host and the smb host.
    eng = SprayEngine(checkers=make_checkers({("admin", "S3cret")}, rec))
    ssh = Target("h1", 22, "ssh")
    smb = Target("h2", 445, "smb")
    eng.spray([ssh], ["admin"], ["S3cret"])          # found on ssh only
    assert len(eng.found) == 1
    new = eng.reuse([smb])                            # reuse across smb host
    assert len(new) == 1
    assert new[0].host == "h2" and new[0].valid


def test_brute_mode_is_user_outer_and_breaks_on_success():
    rec = []
    eng = SprayEngine(checkers=make_checkers({("alice", "p2")}, rec))
    t = Target("h", 22, "ssh")
    eng.spray([t], ["alice", "bob"], ["p1", "p2", "p3"], mode="brute")
    alice = [r for r in rec if r[2] == "alice"]
    # alice: p1 (fail), p2 (success) -> stop; p3 never tried.
    assert alice == [("h", 22, "alice", "p1"), ("h", 22, "alice", "p2")]
    # bob: all three (never succeeds).
    assert len([r for r in rec if r[2] == "bob"]) == 3


def test_unknown_service_is_skipped_safely():
    rec = []
    eng = SprayEngine(checkers=make_checkers(set(), rec))
    eng.spray([Target("h", 3389, "rdp")], ["a"], ["b"])  # no 'rdp' checker
    assert rec == []
    assert eng.stats.attempts == 0
