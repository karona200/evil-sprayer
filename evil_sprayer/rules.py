"""Hashcat-compatible password rule engine.

Parses real hashcat `.rule` files and applies them over a wordlist to expand
password candidates. Implemented as a faithful subset of hashcat's rule
functions — transformations (case, rotate, duplicate, insert/overwrite/delete,
substitute, append/prepend, ...) plus the rejection rules (`< > _ ! / ( ) = %`),
which drop a candidate when their condition is not met.

A rule line is a sequence of functions applied left-to-right to one word to
produce ONE candidate (or None if a function is out of range / a rejection
fires). Everything here is pure and unit-tested — no I/O beyond `load_rules`.
"""
from __future__ import annotations


class _Reject(Exception):
    """A rule function rejected this word (produce no candidate)."""


def _pos(c: str) -> int:
    """Decode a hashcat position char: 0-9 then A-Z (and a-z) = 10..35."""
    if c.isdigit():
        return int(c)
    o = ord(c)
    if 65 <= o <= 90:   # A-Z
        return 10 + o - 65
    if 97 <= o <= 122:  # a-z (lenient)
        return 10 + o - 97
    raise _Reject("bad position")


# function opcode -> number of argument characters that follow it
_ARGS: dict[str, int] = {}
for _op in ":luct rdf{}[]kKq":
    _ARGS[_op] = 0
for _op in "TDpzZ'yYLR+-.,$^@<>_!/()":
    _ARGS[_op] = 1
for _op in "sxoi*=%":
    _ARGS[_op] = 2


def _apply_fn(word: str, op: str, args: str) -> str:
    """Apply a single hashcat function. Raises _Reject to drop the candidate."""
    w = word
    if op == ":":
        return w
    if op == "l":
        return w.lower()
    if op == "u":
        return w.upper()
    if op == "c":
        return w[:1].upper() + w[1:].lower()
    if op == "C":
        return w[:1].lower() + w[1:].upper()
    if op == "t":
        return w.swapcase()
    if op == "r":
        return w[::-1]
    if op == "d":
        return w + w
    if op == "f":
        return w + w[::-1]
    if op == "{":
        return w[1:] + w[:1]
    if op == "}":
        return w[-1:] + w[:-1]
    if op == "[":
        return w[1:]
    if op == "]":
        return w[:-1]
    if op == "q":                       # duplicate every char
        return "".join(ch * 2 for ch in w)
    if op == "k":                       # swap first two
        return w[1] + w[0] + w[2:] if len(w) >= 2 else w
    if op == "K":                       # swap last two
        return w[:-2] + w[-1] + w[-2] if len(w) >= 2 else w

    if op == "$":
        return w + args
    if op == "^":
        return args + w
    if op == "@":                       # purge all of X
        return w.replace(args, "")
    if op == "T":                       # toggle case at N
        n = _pos(args)
        if n < len(w):
            return w[:n] + w[n].swapcase() + w[n + 1:]
        return w
    if op == "D":                       # delete char at N
        n = _pos(args)
        return w[:n] + w[n + 1:]
    if op == "p":                       # duplicate whole word N times
        n = _pos(args)
        return w * (n + 1)
    if op == "z":                       # prepend first char N times
        n = _pos(args)
        return (w[0] * n + w) if w else w
    if op == "Z":                       # append last char N times
        n = _pos(args)
        return (w + w[-1] * n) if w else w
    if op == "'":                       # truncate to length N
        return w[:_pos(args)]
    if op == "y":                       # duplicate first N chars
        n = _pos(args)
        return w[:n] + w
    if op == "Y":                       # duplicate last N chars
        n = _pos(args)
        return w + (w[-n:] if n else "")
    if op in "+-":                      # inc/dec char at N
        n = _pos(args)
        if n < len(w):
            delta = 1 if op == "+" else -1
            return w[:n] + chr((ord(w[n]) + delta) & 0xFF) + w[n + 1:]
        raise _Reject("pos out of range")
    if op in "LR":                      # bit shift char at N
        n = _pos(args)
        if n < len(w):
            v = (ord(w[n]) << 1) if op == "L" else (ord(w[n]) >> 1)
            return w[:n] + chr(v & 0xFF) + w[n + 1:]
        raise _Reject("pos out of range")
    if op == ".":                       # replace char N with char N+1
        n = _pos(args)
        if n + 1 < len(w):
            return w[:n] + w[n + 1] + w[n + 1:]
        raise _Reject("pos out of range")
    if op == ",":                       # replace char N with char N-1
        n = _pos(args)
        if 0 < n < len(w):
            return w[:n] + w[n - 1] + w[n + 1:]
        raise _Reject("pos out of range")

    if op == "s":                       # substitute X -> Y
        return w.replace(args[0], args[1])
    if op == "x":                       # extract substring at N length M
        n, m = _pos(args[0]), _pos(args[1])
        if n + m > len(w):
            raise _Reject("extract out of range")
        return w[n:n + m]
    if op == "o":                       # overwrite char at N with X
        n = _pos(args[0])
        if n < len(w):
            return w[:n] + args[1] + w[n + 1:]
        return w
    if op == "i":                       # insert X at position N
        n = _pos(args[0])
        return w[:n] + args[1] + w[n:]
    if op == "*":                       # swap chars at positions X and Y
        a, b = _pos(args[0]), _pos(args[1])
        if a < len(w) and b < len(w):
            lst = list(w)
            lst[a], lst[b] = lst[b], lst[a]
            return "".join(lst)
        raise _Reject("pos out of range")

    # --- rejection rules (drop the candidate when condition fails) ---
    if op == "<":
        if not len(w) < _pos(args):
            raise _Reject("len not <")
        return w
    if op == ">":
        if not len(w) > _pos(args):
            raise _Reject("len not >")
        return w
    if op == "_":
        if len(w) != _pos(args):
            raise _Reject("len !=")
        return w
    if op == "!":
        if args in w:
            raise _Reject("contains")
        return w
    if op == "/":
        if args not in w:
            raise _Reject("not contains")
        return w
    if op == "(":
        if not (w and w[0] == args):
            raise _Reject("first !=")
        return w
    if op == ")":
        if not (w and w[-1] == args):
            raise _Reject("last !=")
        return w
    if op == "=":
        n = _pos(args[0])
        if not (n < len(w) and w[n] == args[1]):
            raise _Reject("pos !=")
        return w
    if op == "%":
        if w.count(args[1]) < _pos(args[0]):
            raise _Reject("count <")
        return w

    raise _Reject(f"unknown op {op!r}")


def _tokenize(rule: str):
    """Yield (op, args) functions from a rule line. Spaces separate functions,
    but an op's argument chars are read literally right after the op."""
    i, n = 0, len(rule)
    while i < n:
        if rule[i] in " \t":
            i += 1
            continue
        op = rule[i]
        i += 1
        nargs = _ARGS.get(op)
        if nargs is None:
            yield op, ""        # unknown -> _apply_fn will reject
            continue
        args = rule[i:i + nargs]
        i += nargs
        yield op, args


def apply_rule(word: str, rule: str) -> str | None:
    """Apply one rule line to a word. Returns the candidate or None if dropped."""
    w = word
    try:
        for op, args in _tokenize(rule):
            w = _apply_fn(w, op, args)
    except (_Reject, IndexError):
        return None
    return w


def apply_rules(words, rules) -> list[str]:
    """Apply all rules to all words; return unique candidates, order preserved.
    Rules with no transform (e.g. ':') yield the original word."""
    out: list[str] = []
    seen: set[str] = set()
    for word in words:
        for rule in rules:
            cand = apply_rule(word, rule)
            if cand is not None and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def load_rules(path: str) -> list[str]:
    """Load a hashcat .rule file: skip blank lines and `#` comments."""
    rules: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n").rstrip("\r")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            rules.append(line)
    return rules
