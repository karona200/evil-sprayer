"""Tests for the hashcat-compatible rule engine."""
from evil_sprayer.rules import apply_rule, apply_rules, load_rules


def r(word, rule):
    return apply_rule(word, rule)


def test_case_rules():
    assert r("Password", "l") == "password"
    assert r("Password", "u") == "PASSWORD"
    assert r("password", "c") == "Password"
    assert r("password", "C") == "pASSWORD"
    assert r("Pass", "t") == "pASS"
    assert r("password", "T0") == "Password"       # toggle pos 0


def test_structural_rules():
    assert r("abc", "r") == "cba"
    assert r("abc", "d") == "abcabc"
    assert r("abc", "f") == "abccba"
    assert r("abc", "{") == "bca"
    assert r("abc", "}") == "cab"
    assert r("abc", "[") == "bc"
    assert r("abc", "]") == "ab"
    assert r("abc", "p2") == "abcabcabc"           # word x3
    assert r("ab", "q") == "aabb"
    assert r("abcd", "k") == "bacd"                # swap first two
    assert r("abcd", "K") == "abdc"                # swap last two


def test_append_prepend_and_substitute():
    assert r("pass", "$1") == "pass1"
    assert r("pass", "$1 $2 $3") == "pass123"      # space-separated functions
    assert r("pass", "^!") == "!pass"
    assert r("password", "sa@") == "p@ssword"      # leet a->@
    assert r("aaa", "@a") == ""                    # purge all 'a'
    assert r("pass", "z2") == "pppass"             # prepend first char x2
    assert r("pass", "Z2") == "passss"             # append last char x2


def test_insert_overwrite_delete_extract():
    assert r("abc", "i1X") == "aXbc"               # insert X at pos 1
    assert r("abc", "o1X") == "aXc"                # overwrite pos 1
    assert r("abc", "D1") == "ac"                  # delete pos 1
    assert r("abcdef", "x13") == "bcd"             # extract from 1, len 3
    assert r("abcdef", "x15") == "bcdef"
    assert r("abc", "*12") == "acb"                # swap pos 1 and 2


def test_inc_dec_char():
    assert r("abc", "+0") == "bbc"                 # inc char at 0: a->b
    assert r("abc", "-2") == "abb"                 # dec char at 2: c->b


def test_rejection_rules_drop_candidate():
    assert r("short", ">6") is None               # len not > 6 -> rejected
    assert r("longpassword", ">6") == "longpassword"
    assert r("abcdef", "_6") == "abcdef"          # length == 6 keeps
    assert r("abc", "_6") is None
    assert r("hello", "!z") == "hello"            # no 'z' -> keep
    assert r("pizza", "!z") is None               # contains 'z' -> reject
    assert r("hello", "/e") == "hello"            # contains 'e' -> keep
    assert r("hello", "/z") is None               # no 'z' -> reject
    assert r("hello", "(h") == "hello"            # first is h
    assert r("hello", "(x") is None
    assert r("hello", ")o") == "hello"            # last is o
    assert r("hello", "=1e") == "hello"           # char at 1 is e
    assert r("hello", "=1z") is None


def test_out_of_range_is_dropped():
    assert r("ab", "x05") is None                 # extract beyond length
    assert r("", "+0") is None                    # inc on empty


def test_unknown_op_drops_candidate():
    assert r("abc", "Q") is None


def test_apply_rules_dedupes_and_preserves_order():
    out = apply_rules(["Pass", "word"], [":", "l", "$1"])
    # 'Pass'-> Pass, pass, Pass1 ; 'word'-> word, word(dup of l), word1
    assert out == ["Pass", "pass", "Pass1", "word", "word1"]


def test_load_rules_skips_comments_and_blanks(tmp_path):
    f = tmp_path / "test.rule"
    f.write_text("# comment\n\nc $1\n  \nu\n")
    assert load_rules(str(f)) == ["c $1", "u"]
