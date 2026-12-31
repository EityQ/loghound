"""Correlation, detection rules, severity scoring, and story building.

Methodology summary (the README documents this in full):

* Events are grouped into *actors* by source IP across both log types.
* Local events with no source IP (sudo, account creation,
  ``authorized_keys`` indicators) are attributed to an actor by
  username match against a preceding successful login, or - for
  account creation, which logs no actor - by timing against the most
  recent successful login.  Attribution confidence is reported per
  finding; events that cannot be attributed form their own
  "unattributed local activity" actor instead of being dropped.
* Burst detections use a sliding correlation window (default 60
  minutes): a rule fires on the maximum count inside any one window,
  not on totals spread over the whole log.
* Severity is an additive score over finding weights, capped at 100,
  with one documented contextual adjustment: sudo-to-root after a
  success-after-failures login counts double, because the same command
  means something different after a possible compromise than it does
  during routine administration.
"""

from collections import Counter, defaultdict
from datetime import timedelta

DEFAULT_WINDOW_MINUTES = 60

# Detection thresholds: minimum counts inside one correlation window.
THRESHOLDS = {
    "not_found_burst": 10,        # HTTP 404 responses
    "sensitive_path_probing": 3,  # sensitive-path requests
    "brute_force": 10,            # failures against one username
    "password_spraying": 5,       # distinct usernames with failures
    "success_after_failures": 5,  # failures before a success
}

# Severity weights per finding type; the actor score is their sum,
# capped at 100.
WEIGHTS = {
    "not_found_burst": 10,
    "sensitive_path_probing": 15,
    "brute_force": 25,
    "password_spraying": 25,
    "success_after_failures": 30,
    "privilege_escalation": 10,   # doubled after success-after-failures
    "persistence_new_user": 25,
    "persistence_authorized_keys": 20,
}

SEVERITY_BANDS = (
    (75, "critical"),
    (50, "high"),
    (25, "medium"),
    (1, "low"),
    (0, "info"),
)
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3,
                  "critical": 4}

FINDING_TITLES = {
    "not_found_burst": "Path-scanning burst (HTTP 404)",
    "sensitive_path_probing": "Sensitive-path probing",
    "brute_force": "SSH brute force",
    "password_spraying": "Password spraying",
    "success_after_failures": "Successful login after repeated failures",
    "privilege_escalation": "Privilege escalation via sudo",
    "persistence_new_user": "Persistence: new account created",
    "persistence_authorized_keys": "Persistence: authorized_keys activity",
}

_SHELL_COMMANDS = ("/bin/bash", "/bin/sh", "/bin/zsh", "/bin/dash",
                   "bash", "sh", "zsh")
_USERADD_COMMANDS = ("useradd", "adduser")


def severity_for_score(score):
    for floor, name in SEVERITY_BANDS:
        if score >= floor:
            return name
    return "info"


def _window_max(events, window):
    """Max events inside any sliding window; return (count, start, end).

    ``events`` must be sorted by timestamp.  The window is inclusive:
    events exactly ``window`` apart count as inside it.
    """
    best = (0, None, None)
    left = 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > window:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, events[left].timestamp, event.timestamp)
    return best


def _window_max_distinct_users(events, window):
    """Max distinct usernames with failures inside any window."""
    best = (0, None, None, [])
    counts = Counter()
    left = 0
    for right, event in enumerate(events):
        counts[event.user] += 1
        while event.timestamp - events[left].timestamp > window:
            counts[events[left].user] -= 1
            if counts[events[left].user] == 0:
                del counts[events[left].user]
            left += 1
        if len(counts) > best[0]:
            best = (len(counts), events[left].timestamp,
                    event.timestamp, sorted(counts))
    return best


class Finding:
    def __init__(self, kind, weight, confidence, evidence, first_seen):
        self.kind = kind
        self.title = FINDING_TITLES[kind]
        self.weight = weight
        self.confidence = confidence
        self.evidence = evidence
        self.first_seen = first_seen

    def to_dict(self):
        return {"type": self.kind, "title": self.title,
                "weight": self.weight, "confidence": self.confidence,
                "evidence": self.evidence}


class Actor:
    """All events attributed to one source IP (or unattributed local)."""

    def __init__(self, ip):
        self.ip = ip
        self.events = []
        self.local_events = []   # (event, attribution_confidence)
        self.findings = []
        self.score = 0
        self.severity = "info"
        self.story = []
        self.allowlisted = False
        self.allowlist_match = None

    @property
    def label(self):
        return self.ip if self.ip else "unattributed local activity"

    def all_events(self):
        merged = self.events + [event for event, _ in self.local_events]
        return sorted(merged, key=lambda event: event.timestamp)

    def of_kind(self, *kinds):
        return [e for e in self.all_events() if e.kind in kinds]

    def counts(self):
        counter = Counter(e.kind for e in self.all_events())
        return dict(sorted(counter.items()))


def _attribute_local_events(actors, local_events, window):
    """Attach sudo/useradd/authorized_keys events to actors.

    Rules, in order: (1) an event carrying its own source IP goes to
    that actor; (2) an event naming a user goes to the actor whose
    most recent successful login as that user precedes it within the
    window (confidence: medium); (3) an event naming no user (account
    creation) goes to the actor with the most recent successful login
    of any user within the window (confidence: low, timing only);
    (4) anything else is unattributed.
    """
    successes = []
    for actor in actors.values():
        for event in actor.events:
            if event.kind == "auth_success":
                successes.append((event.timestamp, event.user, actor))
    successes.sort(key=lambda item: item[0])

    for event in local_events:
        if event.ip:
            actors.setdefault(event.ip, Actor(event.ip)).local_events \
                .append((event, "high"))
            continue
        candidates = [item for item in successes
                      if item[0] <= event.timestamp
                      and event.timestamp - item[0] <= window]
        if event.user:
            named = [item for item in candidates if item[1] == event.user]
            if named:
                named[-1][2].local_events.append((event, "medium"))
                continue
        elif candidates:
            candidates[-1][2].local_events.append((event, "low"))
            continue
        actors.setdefault(None, Actor(None)).local_events \
            .append((event, "low"))


def _detect(actor, window):
    findings = []
    web = actor.of_kind("web_request")
    failures = actor.of_kind("auth_failure")
    invalid = actor.of_kind("invalid_user")
    successes = actor.of_kind("auth_success")

    not_found = [e for e in web if e.detail["status"] == 404]
    count, start, end = _window_max(not_found, window)
    if count >= THRESHOLDS["not_found_burst"]:
        findings.append(Finding(
            "not_found_burst", WEIGHTS["not_found_burst"], "high",
            {"count_in_window": count, "total_404": len(not_found),
             "total_requests": len(web),
             "window_start": start.isoformat(),
             "window_end": end.isoformat()}, start))

    sensitive = [e for e in web if e.detail["sensitive_path"]]
    count, start, end = _window_max(sensitive, window)
    if count >= THRESHOLDS["sensitive_path_probing"]:
        paths = sorted({e.detail["path"].split("?", 1)[0]
                        for e in sensitive})
        findings.append(Finding(
            "sensitive_path_probing",
            WEIGHTS["sensitive_path_probing"], "high",
            {"count_in_window": count, "total_sensitive": len(sensitive),
             "paths": paths[:10],
             "window_start": start.isoformat(),
             "window_end": end.isoformat()}, start))

    by_user = defaultdict(list)
    for event in failures:
        by_user[event.user].append(event)
    for user, user_failures in sorted(by_user.items()):
        count, start, end = _window_max(user_failures, window)
        if count >= THRESHOLDS["brute_force"]:
            findings.append(Finding(
                "brute_force", WEIGHTS["brute_force"], "high",
                {"user": user, "count_in_window": count,
                 "total_failures": len(user_failures),
                 "window_start": start.isoformat(),
                 "window_end": end.isoformat()}, start))

    # Spraying counts usernames from failures and invalid-user
    # rejections together: both show which accounts were targeted.
    # (Invalid-user lines are not counted as failures themselves,
    # because sshd usually logs a matching Failed line as well.)
    targeted = sorted(failures + invalid, key=lambda e: e.timestamp)
    distinct, start, end, users = _window_max_distinct_users(
        targeted, window)
    if distinct >= THRESHOLDS["password_spraying"]:
        findings.append(Finding(
            "password_spraying", WEIGHTS["password_spraying"], "high",
            {"distinct_users_in_window": distinct, "users": users,
             "total_failures": len(failures),
             "window_start": start.isoformat(),
             "window_end": end.isoformat()}, start))

    compromised = False
    for success in successes:
        prior = [e for e in failures
                 if success.timestamp - window <= e.timestamp
                 < success.timestamp]
        if len(prior) >= THRESHOLDS["success_after_failures"]:
            compromised = True
            findings.append(Finding(
                "success_after_failures",
                WEIGHTS["success_after_failures"], "high",
                {"user": success.user, "method": success.detail["method"],
                 "failures_before": len(prior),
                 "failures_same_user": sum(
                     1 for e in prior if e.user == success.user),
                 "login_time": success.timestamp.isoformat()},
                success.timestamp))
            break

    sudo_root = [(e, conf) for e, conf in actor.local_events
                 if e.kind == "sudo"
                 and e.detail.get("target_user") == "root"]
    if sudo_root:
        weight = WEIGHTS["privilege_escalation"] * (2 if compromised else 1)
        commands = [e.detail["command"] for e, _ in sudo_root]
        findings.append(Finding(
            "privilege_escalation", weight,
            "medium" if actor.ip else "low",
            {"commands": commands[:10],
             "shell_obtained": any(
                 cmd.split()[0] in _SHELL_COMMANDS
                 or cmd.split()[0].rsplit("/", 1)[-1] in _SHELL_COMMANDS
                 for cmd in commands if cmd.split()),
             "contextual_weight_doubled": compromised},
            sudo_root[0][0].timestamp))

    new_users = [(e, conf) for e, conf in actor.local_events
                 if e.kind == "user_created"]
    sudo_useradd = [(e, conf) for e, conf in actor.local_events
                    if e.kind == "sudo" and any(
                        token.rsplit("/", 1)[-1] in _USERADD_COMMANDS
                        for token in e.detail["command"].split()[:1])]
    if new_users or sudo_useradd:
        first = min([e for e, _ in new_users + sudo_useradd],
                    key=lambda e: e.timestamp)
        confidence = "low"
        if any(conf == "medium" for _, conf in new_users + sudo_useradd):
            confidence = "medium"
        findings.append(Finding(
            "persistence_new_user", WEIGHTS["persistence_new_user"],
            confidence,
            {"new_users": sorted({e.detail["new_user"]
                                  for e, _ in new_users}),
             "via_sudo_command": bool(sudo_useradd)}, first.timestamp))

    keys = [(e, conf) for e, conf in actor.local_events
            if e.kind == "authorized_keys"]
    if keys:
        confidence = "high" if any(c == "high" for _, c in keys) else \
            "medium" if any(c == "medium" for _, c in keys) else "low"
        findings.append(Finding(
            "persistence_authorized_keys",
            WEIGHTS["persistence_authorized_keys"], confidence,
            {"users": sorted({e.user for e, _ in keys if e.user}),
             "messages": [e.detail["message"] for e, _ in keys][:5]},
            keys[0][0].timestamp))

    findings.sort(key=lambda finding: finding.first_seen)
    return findings


def _fmt_time(stamp):
    return stamp.strftime("%b %d %H:%M:%S")


def _fmt_span(start_iso, end_iso):
    from datetime import datetime
    start = datetime.fromisoformat(start_iso)
    end = datetime.fromisoformat(end_iso)
    if start.date() == end.date():
        return "%s-%s" % (start.strftime("%b %d %H:%M:%S"),
                          end.strftime("%H:%M:%S"))
    return "%s to %s" % (_fmt_time(start), _fmt_time(end))


def _build_story(actor):
    """Plain-language chronological narrative from the evidence."""
    lines = []
    findings = {f.kind: f for f in actor.findings}
    # Brute force can fire per user; keep all of them.
    brute = [f for f in actor.findings if f.kind == "brute_force"]
    phases = []

    finding = findings.get("not_found_burst")
    if finding:
        ev = finding.evidence
        phases.append((finding.first_seen,
                       "%s Reconnaissance: %d of %d web requests "
                       "returned 404 inside one correlation window, "
                       "consistent with path scanning."
                       % (_fmt_span(ev["window_start"], ev["window_end"]),
                          ev["count_in_window"], ev["total_requests"])))
    finding = findings.get("sensitive_path_probing")
    if finding:
        ev = finding.evidence
        phases.append((finding.first_seen,
                       "%s Sensitive-path probing: %d requests for "
                       "paths such as %s."
                       % (_fmt_span(ev["window_start"], ev["window_end"]),
                          ev["total_sensitive"],
                          ", ".join(ev["paths"][:4]))))
    finding = findings.get("password_spraying")
    if finding:
        ev = finding.evidence
        phases.append((finding.first_seen,
                       "%s Password spraying: failed logins against %d "
                       "different usernames (%s) inside one window."
                       % (_fmt_span(ev["window_start"], ev["window_end"]),
                          ev["distinct_users_in_window"],
                          ", ".join(ev["users"][:8])
                          + (", and %d more" % (len(ev["users"]) - 8)
                             if len(ev["users"]) > 8 else ""))))
    for finding in brute:
        ev = finding.evidence
        phases.append((finding.first_seen,
                       "%s Brute force: %d failed logins for user '%s' "
                       "inside one window (%d in total)."
                       % (_fmt_span(ev["window_start"], ev["window_end"]),
                          ev["count_in_window"], ev["user"],
                          ev["total_failures"])))
    finding = findings.get("success_after_failures")
    successes = actor.of_kind("auth_success")
    if finding:
        ev = finding.evidence
        phases.append((finding.first_seen,
                       "%s Successful %s login as '%s' after %d failed "
                       "attempts from this address in the preceding "
                       "window (%d against the same user). Treat this "
                       "account as possibly compromised."
                       % (_fmt_time(finding.first_seen), ev["method"],
                          ev["user"], ev["failures_before"],
                          ev["failures_same_user"])))
    elif successes:
        first = successes[0]
        phases.append((first.timestamp,
                       "%s Successful %s login as '%s' with no burst "
                       "of preceding failures from this address."
                       % (_fmt_time(first.timestamp),
                          first.detail["method"], first.user)))
    finding = findings.get("privilege_escalation")
    if finding:
        ev = finding.evidence
        shell = " A root shell was obtained." if ev["shell_obtained"] \
            else ""
        context = (" In context of the login above, this is treated "
                   "as post-compromise privilege escalation."
                   if ev["contextual_weight_doubled"] else
                   " Sudo to root is also routine administration; "
                   "weight is low without other compromise indicators.")
        phases.append((finding.first_seen,
                       "%s Privilege escalation: sudo to root ran: %s.%s%s"
                       % (_fmt_time(finding.first_seen),
                          "; ".join(ev["commands"][:3]), shell, context)))
    finding = findings.get("persistence_new_user")
    if finding:
        ev = finding.evidence
        names = ", ".join("'%s'" % name for name in ev["new_users"]) \
            or "an account (name not in log line)"
        phases.append((finding.first_seen,
                       "%s Persistence: new account %s created%s. "
                       "Attribution confidence: %s."
                       % (_fmt_time(finding.first_seen), names,
                          " via a sudo useradd/adduser command"
                          if ev["via_sudo_command"] else "",
                          finding.confidence)))
    finding = findings.get("persistence_authorized_keys")
    if finding:
        ev = finding.evidence
        who = (" for user(s) %s" % ", ".join(ev["users"])) \
            if ev["users"] else ""
        phases.append((finding.first_seen,
                       "%s Persistence indicator: authorized_keys "
                       "activity%s appears in the log. Verify the keys "
                       "on disk against known-good fingerprints."
                       % (_fmt_time(finding.first_seen), who)))
    if not phases:
        events = actor.all_events()
        if events:
            phases.append((events[0].timestamp,
                           "%s Activity below every detection threshold."
                           % _fmt_time(events[0].timestamp)))
    phases.sort(key=lambda item: item[0])
    lines.extend(text for _, text in phases)
    return lines


_RECOMMENDATIONS = {
    "critical": "Isolate the host or snapshot it for forensics, rotate "
                "credentials and keys for affected accounts, review "
                "new accounts and authorized_keys, and check for "
                "further persistence before returning it to service.",
    "high": "Treat affected accounts as compromised until proven "
            "otherwise: rotate credentials, review sudo and account "
            "changes, and search other logs for this source address.",
    "medium": "Block or rate-limit the source if it is not expected, "
              "confirm no login succeeded, and consider fail2ban-style "
              "throttling and key-only SSH authentication.",
    "low": "Likely routine activity; confirm the source and commands "
           "are expected.",
    "info": "No action indicated by these logs alone.",
}


def analyze(auth_events, web_events, window_minutes=DEFAULT_WINDOW_MINUTES,
            allowlist=None, show_allowlisted=False):
    """Correlate parsed events into scored actors with stories.

    Returns (actors, summary).  An actor is reported when it has at
    least one finding or a successful login; addresses with only
    sub-threshold activity are counted in the summary, not listed.

    Allow-listed actors (source IP inside an operator-supplied
    IP/CIDR entry, e.g. a known vulnerability scanner or admin jump
    host) are still correlated and scored, but suppressed from the
    reported list - and from ``highest_severity`` - unless
    ``show_allowlisted`` is set, in which case they appear marked
    with the entry that matched.  Suppression is by source address
    only: local events attributed to an allow-listed actor are
    suppressed with it, and the unattributed-local-activity actor is
    never suppressed.  The summary always counts how many reported-
    worthy actors were suppressed, so suppression is never silent.
    """
    window = timedelta(minutes=window_minutes)
    actors = {}
    local_events = []
    for event in auth_events + web_events:
        if event.ip:
            actors.setdefault(event.ip, Actor(event.ip)).events \
                .append(event)
        else:
            local_events.append(event)
    for actor in actors.values():
        actor.events.sort(key=lambda e: e.timestamp)
    _attribute_local_events(actors, local_events, window)

    reported = []
    suppressed = 0
    for actor in actors.values():
        actor.findings = _detect(actor, window)
        actor.score = min(100, sum(f.weight for f in actor.findings))
        actor.severity = severity_for_score(actor.score)
        actor.story = _build_story(actor)
        if allowlist:
            actor.allowlist_match = allowlist.match(actor.ip)
            actor.allowlisted = actor.allowlist_match is not None
        if actor.findings or actor.of_kind("auth_success"):
            if actor.allowlisted and not show_allowlisted:
                suppressed += 1
            else:
                reported.append(actor)
    reported.sort(key=lambda a: (-a.score, a.label))

    summary = {
        "auth_events": len(auth_events),
        "web_events": len(web_events),
        "actors_seen": len([a for a in actors if a is not None]),
        "actors_reported": len(reported),
        "highest_severity": reported[0].severity if reported else "info",
        "allowlist": allowlist.entries if allowlist else [],
        "allowlisted_suppressed": suppressed,
        "show_allowlisted": bool(show_allowlisted),
    }
    return reported, summary


def methodology(window_minutes=DEFAULT_WINDOW_MINUTES):
    """The detection parameters, for JSON output and documentation."""
    return {
        "correlation_window_minutes": window_minutes,
        "thresholds": dict(THRESHOLDS),
        "weights": dict(WEIGHTS),
        "privilege_escalation_context": "weight doubled when a "
        "success-after-failures finding is present for the same actor",
        "score_cap": 100,
        "severity_bands": {"info": "0", "low": "1-24", "medium": "25-49",
                           "high": "50-74", "critical": "75-100"},
        "allowlist": "actors whose source IP falls inside an "
        "--allowlist IP/CIDR entry are scored but suppressed from "
        "the report and highest_severity unless --show-allowlisted; "
        "the suppressed count is always in the summary",
    }
