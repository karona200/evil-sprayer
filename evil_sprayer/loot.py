"""Resume state + loot output.

- Session state (`save_state`/`load_state`): the spray engine's snapshot is
  persisted as JSON so a stopped run resumes without repeating work.
- Loot (`write_valid_creds`): the valid credentials are written in a plain,
  pipe-friendly form plus a JSON sidecar, ready to feed onward (e.g. into adpp,
  nxc, or your notes).
"""
from __future__ import annotations

import json
import os


def save_state(engine, path: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(engine.snapshot(), fh, indent=2)
    os.replace(tmp, path)  # atomic: a crash mid-write never corrupts the state


def load_state(engine, path: str) -> bool:
    """Restore prior state into engine. Returns True if a state file was loaded."""
    if not os.path.isfile(path):
        return False
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError, ValueError):
        return False
    engine.restore(data)
    return True


def _cred_lines(found) -> list[str]:
    lines = []
    for r in found:
        if r.valid:
            lines.append(f"{r.service}\t{r.host}:{r.port}\t{r.username}:{r.password}")
    return lines


def write_valid_creds(found, path: str) -> int:
    """Write valid creds to `path` (TSV: service<TAB>host:port<TAB>user:pass)
    and a JSON sidecar `path.json`. Returns the number of creds written."""
    lines = _cred_lines(found)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    with open(path + ".json", "w", encoding="utf-8") as fh:
        json.dump([{
            "service": r.service, "host": r.host, "port": r.port,
            "username": r.username, "password": r.password,
        } for r in found if r.valid], fh, indent=2)
    return len(lines)
