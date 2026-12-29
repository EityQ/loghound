"""Parsers for authentication logs and web access logs.

Auth logs: classic syslog (``Dec 29 02:14:01 host sshd[123]: ...``) and
ISO-8601 prefixed lines (journalctl ``short-iso`` style) carrying sshd,
sudo, useradd/adduser, and ``authorized_keys`` indicator lines.

Web logs: Apache/Nginx combined log format, and the common log format
subset (no referer/user-agent fields).

Parsing is strict: a line either matches a known shape and becomes an
:class:`~loghound.events.Event`, or it is counted as unparsed.  Source
addresses are validated with :mod:`ipaddress`, so hostnames in place of
an IP are rejected rather than treated as actors.
"""

import ipaddress
import re
from datetime import datetime, timezone

from .events import Event

_MONTHS = {name: index + 1 for index, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"\S+\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")

_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?:\S+\s+)?(?P<proc>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")

_FAILED_RE = re.compile(
    r"Failed (?P<method>password|publickey) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+")
_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+")
_SUDO_RE = re.compile(
    r"^(?P<user>\S+) : .*USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$")
_SUDO_FAILURE_RE = re.compile(
    r"^(?P<user>\S+) : .*incorrect password attempt")
_USER_CREATED_RES = [
    # useradd[123]: new user: name=backup, UID=1001, GID=1001, ...
    re.compile(r"new user: name=(?P<new>[^,\s]+)"),
    # adduser: Adding new user `backup' (1001) with group `backup' ...
    re.compile(r"Adding new user [`'](?P<new>[^'`]+)[`']"),
]
_HOME_USER_RE = re.compile(r"/home/(?P<user>[^/\s]+)/\.ssh/authorized_keys")
_FROM_IP_RE = re.compile(r"from (?P<ip>\S+?)(?:\s|$)")

_WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?\s*$')

# Path fragments that indicate probing for credentials, configuration,
# admin panels, or directory traversal.  Matched case-insensitively
# against the request path with the query string removed.
SENSITIVE_PATH_FRAGMENTS = (
    "/.env", "/.git", "/.aws", "/.ssh", "/.svn",
    "/wp-admin", "/wp-login", "/xmlrpc.php", "/phpmyadmin",
    "/admin", "/config.php", "/backup", "/actuator",
    "/server-status", "/etc/passwd", "../",
)


def is_sensitive_path(path):
    """True if a request path probes for something sensitive."""
    clean = path.split("?", 1)[0].lower()
    return any(fragment in clean for fragment in SENSITIVE_PATH_FRAGMENTS)


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _parse_iso_timestamp(text):
    cleaned = text.replace(" ", "T", 1)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    match = re.search(r"([+-]\d{2})(\d{2})$", cleaned)
    if match and ":" not in cleaned[match.start():]:
        cleaned = cleaned[:match.start()] + match.group(1) + ":" + \
            match.group(2)
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _split_auth_line(line, year):
    """Return (timestamp, process, message) or None."""
    match = _SYSLOG_RE.match(line)
    if match:
        month = _MONTHS.get(match.group("mon"))
        if month is None:
            return None
        try:
            stamp = datetime(
                year, month, int(match.group("day")),
                int(match.group("hour")), int(match.group("minute")),
                int(match.group("second")))
        except ValueError:
            return None
        return stamp, match.group("proc"), match.group("msg")
    match = _ISO_RE.match(line)
    if match:
        stamp = _parse_iso_timestamp(match.group("ts"))
        if stamp is None:
            return None
        return stamp, match.group("proc"), match.group("msg")
    return None


def parse_auth_line(line, year=None):
    """Parse one auth-log line into an Event, or None if unrecognized.

    ``year`` supplies the year classic syslog timestamps omit; it
    defaults to the current year.
    """
    if year is None:
        year = datetime.now().year
    split = _split_auth_line(line.strip(), year)
    if split is None:
        return None
    stamp, proc, msg = split
    proc = proc.rsplit("/", 1)[-1]

    match = _FAILED_RE.search(msg)
    if match and _valid_ip(match.group("ip")):
        return Event(stamp, "auth_failure", ip=_valid_ip(match.group("ip")),
                     user=match.group("user"),
                     detail={"method": match.group("method"),
                             "invalid_user": bool(match.group("invalid"))})
    match = _ACCEPTED_RE.search(msg)
    if match and _valid_ip(match.group("ip")):
        return Event(stamp, "auth_success", ip=_valid_ip(match.group("ip")),
                     user=match.group("user"),
                     detail={"method": match.group("method")})
    match = _INVALID_USER_RE.search(msg)
    if match and _valid_ip(match.group("ip")):
        return Event(stamp, "invalid_user", ip=_valid_ip(match.group("ip")),
                     user=match.group("user"), detail={})
    if proc == "sudo":
        # Failure lines also carry USER=/COMMAND= fields, so they must
        # be checked before the command-execution pattern.
        match = _SUDO_FAILURE_RE.match(msg)
        if match:
            return Event(stamp, "sudo_failure", user=match.group("user"),
                         detail={})
        match = _SUDO_RE.match(msg)
        if match:
            return Event(stamp, "sudo", user=match.group("user"),
                         detail={"target_user": match.group("target"),
                                 "command": match.group("command").strip()})
    if proc in ("useradd", "adduser"):
        for pattern in _USER_CREATED_RES:
            match = pattern.search(msg)
            if match:
                return Event(stamp, "user_created",
                             detail={"new_user": match.group("new")})
    if "authorized_keys" in msg:
        # Indicator only: some audit/file-integrity tooling forwards
        # authorized_keys changes into the auth log.  Extract what the
        # line actually states; do not infer the rest.
        home = _HOME_USER_RE.search(msg)
        from_ip = _FROM_IP_RE.search(msg)
        return Event(stamp, "authorized_keys",
                     ip=_valid_ip(from_ip.group("ip")) if from_ip else None,
                     user=home.group("user") if home else None,
                     detail={"message": msg.strip()})
    return None


def parse_web_line(line):
    """Parse one combined/common access-log line, or None."""
    match = _WEB_RE.match(line.strip())
    if not match:
        return None
    ip = _valid_ip(match.group("ip"))
    if ip is None:
        return None
    try:
        stamp = datetime.strptime(match.group("ts"),
                                  "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
    path = match.group("path")
    user = match.group("user")
    return Event(stamp, "web_request", ip=ip,
                 user=None if user == "-" else user,
                 detail={"method": match.group("method"), "path": path,
                         "status": int(match.group("status")),
                         "sensitive_path": is_sensitive_path(path)})


def parse_lines(lines, parser):
    """Run ``parser`` over lines; return (events, unparsed_count).

    Blank lines and ``#`` comment lines (used to label the synthetic
    example logs) are skipped, not counted as unparsed.
    """
    events, unparsed = [], 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        event = parser(line)
        if event is None:
            unparsed += 1
        else:
            events.append(event)
    events.sort(key=lambda event: event.timestamp)
    return events, unparsed


def parse_auth_log(lines, year=None):
    return parse_lines(lines, lambda line: parse_auth_line(line, year))


def parse_web_log(lines):
    return parse_lines(lines, parse_web_line)
