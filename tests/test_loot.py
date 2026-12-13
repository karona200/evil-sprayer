"""Tests for resume state persistence and loot output."""
import json

from evil_sprayer.attack.checkers import CredResult
from evil_sprayer.attack.engine import Policy, SprayEngine, Target
from evil_sprayer.loot import load_state, save_state, write_valid_creds


def _rec_checkers(valid, record):
    def checker(host, user, pw, *, port=0, **kw):
        record.append((host, port, user, pw))
        return CredResult("svc", host, port, user, pw, (user, pw) in valid)
    return {"ssh": checker}


def test_snapshot_restore_roundtrip_skips_tried_pairs():
    rec1 = []
    e1 = SprayEngine(checkers=_rec_checkers(set(), rec1))
    t = Target("h", 22, "ssh")
    e1.spray([t], ["alice", "bob"], ["pw1"])
    snap = e1.snapshot()

    # New engine restored from the snapshot; the same spray must do no work.
    rec2 = []
    e2 = SprayEngine(checkers=_rec_checkers(set(), rec2))
    e2.restore(snap)
    e2.spray([t], ["alice", "bob"], ["pw1"])
    assert rec2 == []                       # everything already tried
    assert e2.stats.skipped_dedup == 2


def test_restore_carries_found_and_solved():
    rec = []
    e1 = SprayEngine(checkers=_rec_checkers({("alice", "pw1")}, rec))
    t = Target("h", 22, "ssh")
    e1.spray([t], ["alice"], ["pw1"])
    snap = e1.snapshot()

    e2 = SprayEngine(checkers=_rec_checkers({("alice", "pw1")}, []))
    e2.restore(snap)
    assert len(e2.found) == 1
    assert e2.found[0].username == "alice"
    # alice already solved -> skipped on resume
    e2.spray([t], ["alice"], ["pw2"])
    assert e2.stats.skipped_solved == 1


def test_save_and_load_state_file(tmp_path):
    rec = []
    e1 = SprayEngine(checkers=_rec_checkers({("admin", "S3cret")}, rec))
    t = Target("h", 22, "ssh")
    e1.spray([t], ["admin"], ["S3cret"])
    p = str(tmp_path / "session.json")
    save_state(e1, p)

    e2 = SprayEngine(checkers=_rec_checkers(set(), []))
    assert load_state(e2, p) is True
    assert len(e2.found) == 1
    assert load_state(e2, str(tmp_path / "missing.json")) is False


def test_write_valid_creds(tmp_path):
    found = [
        CredResult("ssh", "10.0.0.1", 22, "root", "toor", True, "ok"),
        CredResult("smb", "10.0.0.2", 445, "admin", "", True, "ok"),
        CredResult("ftp", "10.0.0.3", 21, "x", "y", False, "no"),  # invalid -> skip
    ]
    p = str(tmp_path / "creds.txt")
    n = write_valid_creds(found, p)
    assert n == 2
    text = (tmp_path / "creds.txt").read_text()
    assert "ssh\t10.0.0.1:22\troot:toor" in text
    assert "admin:" in text
    assert "10.0.0.3" not in text  # invalid excluded
    data = json.loads((tmp_path / "creds.txt.json").read_text())
    assert len(data) == 2
    assert data[0]["username"] == "root"
