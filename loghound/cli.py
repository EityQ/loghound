"""loghound command line interface.

``loghound analyze --auth auth.log --web access.log`` correlates both
logs per source IP and prints a chronological attack story per actor.
Either input may be omitted, and either may be ``-`` for stdin (not
both).  Analyze only logs from systems you own or administer.
"""

import argparse
import json
import sys
from datetime import datetime

from . import __version__
from .allowlist import parse_allowlist
from .correlate import (DEFAULT_WINDOW_MINUTES, SEVERITY_ORDER, analyze)
from .parsers import parse_auth_log, parse_web_log
from .report import render_text, result_to_dict


def _bounded_int(low, high, name):
    def parse(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("%s must be an integer" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %d and %d" % (name, low, high))
        return number
    return parse


def build_parser():
    parser = argparse.ArgumentParser(
        prog="loghound",
        description="Log forensics with attack-story reconstruction: "
        "correlate auth and web access logs per source IP and "
        "reconstruct what each actor did, in order, with a documented "
        "severity score. Analyze only logs from systems you own or "
        "administer.",
        epilog="examples:\n"
        "  loghound analyze --auth /var/log/auth.log "
        "--web /var/log/nginx/access.log\n"
        "  loghound analyze --auth auth.log --min-severity high\n"
        "  cat access.log | loghound analyze --web - --json\n"
        "  loghound analyze --auth auth.log --window-minutes 15 "
        "--fail-on high\n"
        "  loghound analyze --web access.log "
        "--allowlist 198.51.100.0/24,203.0.113.10",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="loghound %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    analyze_parser = sub.add_parser(
        "analyze", help="correlate auth/web logs and reconstruct "
        "per-actor attack stories (default command)",
        description="Parse an auth log (sshd/sudo/useradd) and/or a "
        "web access log (Apache/Nginx combined format), correlate "
        "events per source IP, and print a chronological story and "
        "severity score per actor.")
    analyze_parser.add_argument(
        "--auth", metavar="FILE",
        help="auth log file (sshd/sudo/useradd), or - for stdin")
    analyze_parser.add_argument(
        "--web", metavar="FILE",
        help="web access log file (combined/common format), or - "
        "for stdin")
    analyze_parser.add_argument(
        "--min-severity", choices=list(SEVERITY_ORDER), default="info",
        help="only report actors at or above this severity "
        "(default: info)")
    analyze_parser.add_argument(
        "--window-minutes",
        type=_bounded_int(5, 10080, "window-minutes"),
        default=DEFAULT_WINDOW_MINUTES,
        help="sliding correlation window for burst detection and "
        "local-event attribution, 5-10080 (default: 60)")
    analyze_parser.add_argument(
        "--year", type=_bounded_int(1970, 2100, "year"),
        default=datetime.now().year,
        help="year assumed for classic syslog timestamps, which omit "
        "it (default: current year)")
    analyze_parser.add_argument(
        "--allowlist", metavar="IPS", action="append", default=None,
        help="comma-separated IPs/CIDRs of known scanner/admin "
        "addresses to suppress from the report (repeatable, e.g. "
        "--allowlist 198.51.100.0/24,203.0.113.10)")
    analyze_parser.add_argument(
        "--show-allowlisted", action="store_true",
        help="include allow-listed actors in the report, marked "
        "with the entry that matched (default: suppressed, count "
        "shown in the summary)")
    analyze_parser.add_argument(
        "--fail-on", choices=list(SEVERITY_ORDER), default=None,
        help="exit 1 if any reported actor is at or above this "
        "severity (suppressed allow-listed actors do not count; "
        "for scripting/alerting)")
    analyze_parser.add_argument(
        "--json", action="store_true",
        help="print the full result, including methodology, as JSON")
    return parser


def _read_input(path):
    """Return (text, error_message)."""
    if path == "-":
        return sys.stdin.read(), None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(), None
    except OSError as exc:
        return None, "error: cannot read %s: %s" % (path, exc.strerror
                                                    or exc)


def cmd_analyze(args):
    if not args.auth and not args.web:
        print("error: provide at least one of --auth or --web "
              "(use - for stdin)", file=sys.stderr)
        return 2
    if args.auth == "-" and args.web == "-":
        print("error: only one input can be stdin", file=sys.stderr)
        return 2
    try:
        allowlist = parse_allowlist(args.allowlist)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    inputs = {"auth": {"source": args.auth or "(not provided)",
                       "unparsed_lines": 0},
              "web": {"source": args.web or "(not provided)",
                      "unparsed_lines": 0}}
    auth_events, web_events = [], []
    if args.auth:
        text, error = _read_input(args.auth)
        if error:
            print(error, file=sys.stderr)
            return 1
        auth_events, inputs["auth"]["unparsed_lines"] = parse_auth_log(
            text.splitlines(), year=args.year)
    if args.web:
        text, error = _read_input(args.web)
        if error:
            print(error, file=sys.stderr)
            return 1
        web_events, inputs["web"]["unparsed_lines"] = parse_web_log(
            text.splitlines())

    if not auth_events and not web_events:
        print("error: no recognizable log lines in the provided "
              "input(s); check the file format", file=sys.stderr)
        return 1

    actors, summary = analyze(auth_events, web_events,
                              window_minutes=args.window_minutes,
                              allowlist=allowlist,
                              show_allowlisted=args.show_allowlisted)
    floor = SEVERITY_ORDER[args.min_severity]
    shown = [actor for actor in actors
             if SEVERITY_ORDER[actor.severity] >= floor]
    summary["actors_reported"] = len(shown)
    summary["min_severity"] = args.min_severity

    if args.json:
        print(json.dumps(result_to_dict(shown, summary, inputs,
                                        args.window_minutes), indent=2))
    else:
        print(render_text(shown, summary, inputs, args.window_minutes))

    if args.fail_on and any(
            SEVERITY_ORDER[actor.severity]
            >= SEVERITY_ORDER[args.fail_on] for actor in actors):
        return 1
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Bare `loghound --auth ...` means the analyze flow.
    if argv and argv[0].startswith("-") \
            and argv[0] not in ("-h", "--help", "--version"):
        argv = ["analyze"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return cmd_analyze(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
