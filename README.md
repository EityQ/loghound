<div align="center">

# loghound

**Log forensics with attack-story reconstruction: correlate auth and web logs per source IP, score severity, and read what each actor did, in order.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-80%2F80%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

A single failed login means little. The same address scanning your
website for `/.env`, spraying SSH usernames, brute-forcing one
account, logging in, running `sudo /bin/bash`, and creating a new
user is a compromise — but that story is split across two log files,
hundreds of lines, and several subsystems. loghound parses an
authentication log and a web access log, correlates every event by
source IP, applies documented detection rules, and reconstructs a
chronological, plain-language narrative per actor with a severity
score whose methodology is stated in full below. Pure Python standard
library, nothing to install.

Analyze only logs from systems you own or administer.

## Overview

- **Inputs:** auth logs (classic syslog or ISO-8601/journalctl
  `short-iso` lines carrying sshd, sudo, useradd/adduser, and
  `authorized_keys` indicator lines) and Apache/Nginx access logs
  (combined or common format). Either input can be omitted; either
  can be read from stdin with `-`.
- **Detections:** path-scanning bursts (HTTP 404), sensitive-path
  probing (`/.env`, `/.git`, `/wp-admin`, traversal, …), SSH brute
  force, password spraying, successful login after repeated failures,
  privilege escalation via sudo to root, and persistence indicators
  (new account creation, `authorized_keys` activity).
- **Output:** one story per actor — reconnaissance, credential
  attacks, initial access, privilege escalation, persistence — with
  timestamps, evidence counts, attribution confidence, findings with
  their score weights, and a suggested next step. `--json` emits the
  same result plus the full methodology parameters for tooling.
  Known scanner/admin addresses can be suppressed with
  `--allowlist` (see Methodology).

## Methodology

loghound is a deterministic rule engine, not a machine-learning
model. Every number it prints can be traced to a rule below, and the
same parameters are embedded in `--json` output under `methodology`.

### Event normalization

Each recognized line becomes one typed event (`auth_failure`,
`invalid_user`, `auth_success`, `sudo`, `sudo_failure`,
`user_created`, `authorized_keys`, `web_request`). Unrecognized lines
are counted and reported as unparsed, never guessed at. Source
addresses are validated with Python's `ipaddress` module; a hostname
where an IP belongs is rejected rather than treated as an actor.
IPv4 and IPv6 sources are both supported.

`Invalid user` rejections are recorded separately from authentication
failures, because sshd normally logs both lines for one attempt;
counting both would inflate failure totals. They do contribute
usernames to password-spraying detection, since they show which
accounts were targeted.

### Actor correlation and attribution

Events carrying a source IP are grouped into an *actor* keyed by that
IP, across both log types: web reconnaissance and SSH attacks from
one address form one story. Local events carry no source IP, so they
are attributed by explicit rules, in order:

1. An event that names its own source IP goes to that actor
   (confidence: **high**).
2. An event naming a user (sudo, `authorized_keys` under
   `/home/<user>/`) goes to the actor whose most recent successful
   login as that user precedes it within the correlation window
   (confidence: **medium** — username match, not proof of identity).
3. Account creation logs no actor, so it goes to the actor with the
   most recent successful login of any user within the window
   (confidence: **low** — timing only).
4. Anything else is reported as *unattributed local activity*
   instead of being silently dropped or forced onto an actor.

### Correlation window and thresholds

Burst detections use a sliding correlation window (default 60
minutes, `--window-minutes`). A rule fires on the maximum count
inside any one window, boundaries inclusive — not on totals spread
over the whole log, so slow, low-rate activity does not trip burst
rules (see Limitations). Default thresholds, per window:

| Rule | Threshold |
| --- | --- |
| Path-scanning burst | ≥ 10 HTTP 404 responses |
| Sensitive-path probing | ≥ 3 requests for sensitive paths |
| SSH brute force | ≥ 10 failures against one username |
| Password spraying | failures/invalid-user rejections against ≥ 5 distinct usernames |
| Success after failures | ≥ 5 failures from the actor in the window before a successful login |

Sensitive paths are matched case-insensitively against the request
path with the query string removed, using a documented fragment list
(`/.env`, `/.git`, `/.aws`, `/.ssh`, `/.svn`, `/wp-admin`,
`/wp-login`, `/xmlrpc.php`, `/phpmyadmin`, `/admin`, `/config.php`,
`/backup`, `/actuator`, `/server-status`, `/etc/passwd`, `../`).

### Severity scoring

The actor score is the sum of finding weights, capped at 100:

| Finding | Weight |
| --- | --- |
| Path-scanning burst | 10 |
| Sensitive-path probing | 15 |
| SSH brute force (per targeted user) | 25 |
| Password spraying | 25 |
| Successful login after repeated failures | 30 |
| Privilege escalation (sudo to root) | 10, doubled to 20 after a success-after-failures login |
| Persistence: new account created | 25 |
| Persistence: `authorized_keys` activity | 20 |

Weights reflect evidentiary strength, not measured probability: a
successful login after a failure burst is the strongest single
compromise indicator in these logs, so it carries the highest weight;
reconnaissance alone is common internet background noise, so it
carries the lowest. The one contextual adjustment is sudo: `sudo` to
root is routine administration, so it scores 10 alone, but the same
command after a possible-compromise login is post-compromise
privilege escalation, so it scores 20. No other interactions are
modeled — the score is deliberately simple enough to audit by hand.

Severity bands: `info` 0, `low` 1–24, `medium` 25–49, `high` 50–74,
`critical` 75–100. An actor is reported when it has at least one
finding or a successful login; addresses with only sub-threshold
activity are counted in the summary (`actors seen`) but not listed.
`--min-severity` filters the report; `--fail-on` turns a severity
into exit code 1 for scripting.

### Allow-listing known scanners and admins

Legitimate vulnerability scanners and admin automation trip the same
rules as attackers. `--allowlist` takes comma-separated IPs/CIDRs
(repeatable) for those known addresses, IPv4 and IPv6:

```bash
python3 -m loghound analyze --web access.log \
    --allowlist 198.51.100.0/24,203.0.113.10
```

Exact behavior: allow-listed actors are still correlated and scored,
but suppressed from the report, from `highest_severity`, and from
`--fail-on`. Suppression is never silent — the summary always shows
the entries and how many actors were suppressed, and
`--show-allowlisted` includes them again, marked with the entry that
matched. Matching is exact network membership (host bits in a CIDR
are normalized, so `198.51.100.7/24` means `198.51.100.0/24`);
local events attributed to an allow-listed actor are suppressed with
it, while unattributed local activity is never suppressed. An
invalid entry is a usage error (exit 2), never quietly ignored — a
typo'd allow-list must fail loudly. Only allow-list addresses you
actually control or have contracted: an allow-listed address that
gets compromised becomes invisible by design, which is why the
suppressed count stays in every summary.

### Timestamp assumptions

Web-log timestamps carry a UTC offset and are converted to UTC.
Auth-log timestamps are taken as logged: classic syslog omits the
year (`--year` supplies it, defaulting to the current year) and the
offset. Correlation therefore assumes the auth log's clock is in UTC
or close enough that a 60-minute window absorbs the difference; if
your auth log is in local time far from UTC, cross-log ordering can
be skewed (see Limitations). Logs spanning a year boundary need
splitting or ISO-8601 timestamps.

## Quick start

```bash
git clone https://github.com/EityQ/loghound
cd loghound

# Correlate both logs
python3 -m loghound analyze --auth /var/log/auth.log \
    --web /var/log/nginx/access.log

# Auth log only, high severity and above, as JSON
python3 -m loghound analyze --auth auth.log --min-severity high --json

# Web log from stdin, tighter correlation window
cat access.log | python3 -m loghound analyze --web - --window-minutes 15

# Suppress your known scanner range from the report
python3 -m loghound analyze --web /var/log/nginx/access.log \
    --allowlist 198.51.100.0/24

# Try the bundled synthetic example
python3 -m loghound analyze --auth examples/auth.log \
    --web examples/access.log --year 2026
```

## Example output

Real captured output from the bundled synthetic example logs
(`examples/`, clearly labeled synthetic, RFC 5737 documentation IPs).
The example contains a full attack story plus a web-only scanner, a
brute-force-only actor, and a benign admin; the attacker is shown in
full, the other three actors follow in the real output:

```text
$ python3 -m loghound analyze --auth examples/auth.log --web examples/access.log --year 2026
loghound analysis
  auth log : examples/auth.log (70 events, 2 unparsed lines)
  web log  : examples/access.log (45 events, 0 unparsed lines)
  correlation window: 60 minutes
  actors seen: 5, reported: 4, highest severity: critical

Actor 203.0.113.45 - severity critical (score 100/100)
  first seen Dec 29 02:03:11, last seen Dec 29 02:36:10
  events: auth_failure=48, auth_success=1, authorized_keys=1, sudo=2, user_created=1, web_request=24
  story:
    - Dec 29 02:03:53-02:11:14 Reconnaissance: 19 of 24 web requests returned 404 inside one correlation window, consistent with path scanning.
    - Dec 29 02:03:53-02:09:29 Sensitive-path probing: 12 requests for paths such as /.aws/credentials, /.env, /.git/config, /.svn/entries.
    - Dec 29 02:12:05-02:20:03 Password spraying: failed logins against 9 different usernames (admin, deploy, git, oracle, pi, postgres, root, test, and 1 more) inside one window.
    - Dec 29 02:20:03-02:29:52 Brute force: 32 failed logins for user 'deploy' inside one window (32 in total).
    - Dec 29 02:31:07 Successful password login as 'deploy' after 48 failed attempts from this address in the preceding window (32 against the same user). Treat this account as possibly compromised.
    - Dec 29 02:33:41 Privilege escalation: sudo to root ran: /bin/bash; /usr/sbin/useradd -m backup. A root shell was obtained. In context of the login above, this is treated as post-compromise privilege escalation.
    - Dec 29 02:34:52 Persistence: new account 'backup' created via a sudo useradd/adduser command. Attribution confidence: medium.
    - Dec 29 02:36:10 Persistence indicator: authorized_keys activity for user(s) deploy appears in the log. Verify the keys on disk against known-good fingerprints.
  findings:
    - Path-scanning burst (HTTP 404) (+10, confidence high)
    - Sensitive-path probing (+15, confidence high)
    - Password spraying (+25, confidence high)
    - SSH brute force (+25, confidence high)
    - Successful login after repeated failures (+30, confidence high)
    - Privilege escalation via sudo (+20, confidence medium)
    - Persistence: new account created (+25, confidence medium)
    - Persistence: authorized_keys activity (+20, confidence medium)
  suggested next step: Isolate the host or snapshot it for forensics, rotate credentials and keys for affected accounts, review new accounts and authorized_keys, and check for further persistence before returning it to service.
```

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `loghound analyze` | Correlate logs and reconstruct per-actor stories (default command; bare flags also work) |
| `--auth FILE` | Auth log (sshd/sudo/useradd), or `-` for stdin |
| `--web FILE` | Web access log (combined/common format), or `-` for stdin |
| `--min-severity LEVEL` | Only report actors at/above `info\|low\|medium\|high\|critical` (default info) |
| `--window-minutes N` | Sliding correlation window, 5–10080 (default 60) |
| `--year YYYY` | Year assumed for classic syslog timestamps (default current year) |
| `--allowlist IPS` | Comma-separated IPs/CIDRs of known scanner/admin addresses to suppress (repeatable) |
| `--show-allowlisted` | Include allow-listed actors, marked with the matching entry |
| `--fail-on LEVEL` | Exit 1 if any reported actor is at/above this severity (suppressed allow-listed actors don't count) |
| `--json` | Full result including methodology parameters as JSON |
| `--version` | Print version |

Exit codes: `0` analysis completed, `1` runtime error (unreadable
input, no recognizable log lines) or `--fail-on` severity reached,
`2` usage error (including an invalid `--allowlist` entry).

## Honest limitations

- **An IP is not a person.** NAT, VPNs, Tor exit nodes, and shared
  hosting merge unrelated users into one actor; a rotating attacker
  splits into many. Attribution confidence is reported, but treat
  actor identity as a lead, not proof.
- **Attribution of local events is inferential.** Sudo is matched by
  username and timing; account creation by timing alone. Concurrent
  legitimate admin work can be attached to the wrong actor — the
  confidence labels exist so you check before acting.
- **Burst rules miss slow attacks.** Activity spread thinner than the
  thresholds inside one window (e.g. one password guess per hour)
  produces no finding. Widen `--window-minutes` for slow-and-low
  hunts, at the cost of more false positives.
- **Only what the logs contain.** No log line, no detection: if sshd
  logging is reduced, `authorized_keys` changes are not forwarded by
  audit/file-integrity tooling, or logs were tampered with after a
  root compromise, loghound cannot see it. Absence of findings is
  not evidence of absence.
- **Timestamp skew.** Auth timestamps are taken as logged (see
  Methodology); a host clock far from UTC skews cross-log ordering.
- **Fixed rule set.** Thresholds, weights, and the sensitive-path
  list are documented constants, not tuned to your environment.
  Legitimate vulnerability scanners and admin automation will score;
  `--allowlist` suppresses the addresses you name, but it is only as
  good as your list — an over-broad CIDR hides real attackers in
  that range, and a compromised allow-listed host is invisible
  unless you watch the suppressed count or run
  `--show-allowlisted`.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

80/80 tests passing. Tests run fully offline against synthetic log
lines and the bundled example logs; no test depends on the live
internet.

## Project layout

```text
loghound/
  events.py      normalized event model
  parsers.py     auth-log and web-log parsers, sensitive-path list
  correlate.py   actor correlation, detection rules, scoring, story
  allowlist.py   IP/CIDR allow-list parsing and matching
  report.py      text and JSON rendering
  cli.py         analyze command
examples/
  auth.log       synthetic example (labeled in-file)
  access.log     synthetic example (labeled in-file)
tests/
  test_parsers.py
  test_allowlist.py
  test_correlate.py
  test_cli.py
```

## Roadmap

- Rotated/compressed log support (`.gz`) and multi-file inputs
- Additional auth sources: PAM `authentication failure`, fail2ban bans
- Per-actor timeline export (CSV) for spreadsheet forensics

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`
