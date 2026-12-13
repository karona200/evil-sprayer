# evil-sprayer

A recon + credential-spray/brute-force **orchestrator** for OSCP-style
engagements. It is not another hydra wrapper — it chains the whole flow:

> land on the network → scan → figure out what's actually running →
> harvest usernames → try the quick wins → spray/brute the rest **safely**
> (lockout-aware, dedup, no wasted attempts) → hand you a clean report and a
> ready-to-use `valid-creds` file.

## Why I built it

During OSCP-style work the slow, error-prone part isn't the exploit — it's the
orchestration: re-running nmap with the right flags until it works, remembering
which NSE script fits which service, not locking out AD accounts while spraying,
and not wasting time retrying credentials you already tried. evil-sprayer
automates that glue so you can focus on the interesting part.

## Pipeline

1. **Escalating nmap scan** — plain → `-Pn` → `-n` → slower/evasive, until a
   scan yields open ports. *(implemented)*
2. **Dynamic NSE discovery** — from the detected service + product + version +
   CPE, discover the matching NSE scripts (incl. `*-vuln`) and `searchsploit`
   entries from **local** databases (offline-first for the exam). Auto-runs only
   product-specific vulns + a curated high-value enum set; recommends the rest.
   `--stealth` lists them instead of running; `--thorough` runs everything.
   *(implemented)*
3. **Service-ID fallback** — raw-socket banner grab when nmap is unsure
   (empty / `unknown` / `tcpwrapped`), nudging silent services and matching a
   signature table (ssh/http/ftp/smtp/pop3/imap/mysql/vnc/rdp/...). *(implemented)*
4. **Username harvesting** — SMB RID-brute (netexec), RPC `enumdomusers`
   (rpcclient null session), LDAP anonymous bind (ldapsearch); merged &
   deduped, machine accounts dropped. *(implemented)*
5. **Quick wins** — anonymous access (anon FTP, SMB null-session shares) and a
   built-in default-credentials database (tomcat:tomcat, root:toor, sa:blank,
   ...), tried before any heavy brute; stops on first hit per service.
   *(implemented)*
6. **Credential attack** — hybrid engine: pure-Python checkers (FTP/SSH/HTTP)
   + delegation to netexec (SMB/WinRM) and xfreerdp (RDP). Lockout-safe
   password-outer spraying (or `--brute`), with anti-lockout (`--delay`,
   `--max-tries`), dedup (never the same pair / a solved user twice), and
   credential reuse across every target. *(implemented)*
7. **Lockout-policy-aware spraying** — `--auto-lockout` reads the real AD
   lockout policy (netexec `--pass-pol`) and auto-caps attempts/user safely
   under the threshold, so spraying can't lock accounts. *(implemented)*
8. **Hashcat `.rule` engine** — `--rules file.rule` applies real hashcat rule
   files (case/rotate/duplicate/insert/substitute/append + rejection rules)
   over the password list. Validated against best64/leetspeak/rockyou-30000.
   *(implemented)*
9. **Resume + loot output** — `--session` persists engine state (atomic JSON,
   saved even on Ctrl-C) so a stopped run resumes without repeating work;
   `--loot` writes valid creds (TSV + JSON sidecar) ready to feed onward.
   *(implemented)*
10. **Report** — a concise terminal summary always, plus a full Markdown report
    with `-o`: ports, services, findings, what worked where, and next steps.
    *(implemented)*

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
evil-sprayer 10.10.10.5                     # escalating scan + recon + quick wins
evil-sprayer 10.10.10.5 -p 22,80,445        # restrict ports
evil-sprayer 10.10.10.5 --stealth           # list vuln scripts, don't run them

# credential attack (Stage 6): spray a password list, lockout-safe
evil-sprayer 10.10.10.5 -u users.txt -P rockyou.txt --delay 2 --max-tries 3
evil-sprayer 10.10.10.5 -P 'Summer2024!,Welcome1'   # users default to harvested
evil-sprayer 10.10.10.5 -u admin -P pwlist.txt --brute

# expand passwords with a hashcat rule file, lockout-aware against AD
evil-sprayer 10.10.10.5 -P base.txt --rules /usr/share/hashcat/rules/best64.rule \
    --auto-lockout
```

## Development

```bash
python -m pytest -q
```

## Legal

For authorized testing, labs, and certification practice only. You are
responsible for having permission to test any target.

## License

MIT
