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

## Pipeline (planned)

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
6. **Credential attack** — hybrid engine (pure Python + netexec/kerbrute/hydra)
   with anti-lockout, dedup, and credential reuse across services.
7. **Lockout-policy-aware spraying** — read the real AD lockout policy and stay
   under the threshold automatically.
8. **Hashcat `.rule` engine** — real rule-file support over the wordlist.
9. **Resume + loot output** — stop/resume without repeating work.
10. **Report** — ports, services, what worked where, next steps.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
evil-sprayer 10.10.10.5                 # escalating scan
evil-sprayer 10.10.10.5 -p 22,80,445    # restrict ports
evil-sprayer 10.10.10.5 --stealth       # list vuln scripts, don't run them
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
