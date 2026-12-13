"""Lockout-policy-aware spraying.

Before spraying AD, read the domain's real password/lockout policy (via
netexec `--pass-pol`, which dumps SAMR domain info) and derive engine settings
that STAY UNDER the lockout threshold — so spraying is mathematically safe
rather than a fixed guess.

The parser is pure (unit-tested on canned `--pass-pol` output); the netexec
call is injectable.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class LockoutPolicy:
    threshold: int = 0            # bad-password attempts before lockout (0 = none)
    observation_window_min: int = 0   # minutes before the bad-pwd counter resets
    duration_min: int = 0         # minutes an account stays locked
    min_pwd_length: int = 0
    source: str = ""              # which method produced this

    @property
    def has_lockout(self) -> bool:
        return self.threshold > 0


_INT_OR_NONE = r"(\d+|none|unlimited)"


def _num(val: str) -> int:
    val = val.strip().lower()
    if val in ("none", "unlimited", ""):
        return 0
    try:
        return int(val)
    except ValueError:
        return 0


def parse_pass_pol(text: str) -> LockoutPolicy | None:
    """Parse netexec/CME `--pass-pol` output. Returns None if no policy found."""
    if not text:
        return None
    t = text

    def grab(pattern: str) -> int | None:
        m = re.search(pattern, t, re.I)
        return _num(m.group(1)) if m else None

    threshold = grab(r"Account Lockout Threshold\s*:?\s*" + _INT_OR_NONE)
    if threshold is None:
        threshold = grab(r"Lockout Threshold\s*[:=]?\s*" + _INT_OR_NONE)
    reset = grab(r"Reset Account Lockout Counter[^:]*:\s*(\d+)")
    if reset is None:
        reset = grab(r"Observation Window[^:]*:\s*(\d+)")
    duration = grab(r"(?:Account|Locked Account) Lockout Duration[^:]*:\s*(\d+)")
    minlen = grab(r"Minimum password length\s*:?\s*(\d+)")

    if threshold is None and reset is None and minlen is None:
        return None
    return LockoutPolicy(
        threshold=threshold or 0,
        observation_window_min=reset or 0,
        duration_min=duration or 0,
        min_pwd_length=minlen or 0,
        source="pass-pol",
    )


def _run(cmd: list[str], *, timeout: int = 60) -> str:
    if shutil.which(cmd[0]) is None:
        return ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout + p.stderr


def fetch_policy(host: str, *, username: str = "", password: str = "",
                 runner=_run) -> LockoutPolicy | None:
    """Query the domain password policy via netexec --pass-pol (null/anon by
    default, or with supplied creds)."""
    cmd = ["nxc", "smb", host, "-u", username, "-p", password, "--pass-pol"]
    return parse_pass_pol(runner(cmd, timeout=60))


def safe_max_tries(policy: LockoutPolicy, *, margin: int = 1) -> int | None:
    """Attempts per username to stay safely under the threshold within one
    observation window. None = no cap needed (no lockout)."""
    if not policy.has_lockout:
        return None
    return max(1, policy.threshold - margin)


def describe(policy: LockoutPolicy, *, margin: int = 1) -> str:
    """One-line human summary + the safe plan."""
    if not policy.has_lockout:
        return "no account lockout policy — spraying is unrestricted"
    cap = safe_max_tries(policy, margin=margin)
    win = (f", wait >{policy.observation_window_min} min between batches"
           if policy.observation_window_min else "")
    return (f"lockout threshold={policy.threshold} "
            f"(window={policy.observation_window_min or '?'} min, "
            f"duration={policy.duration_min or '?'} min) "
            f"-> safe max {cap} attempts/user per window{win}")
