"""Text and JSON rendering of an analysis result."""

from . import __version__
from .correlate import _RECOMMENDATIONS, methodology


def actor_to_dict(actor):
    events = actor.all_events()
    return {
        "ip": actor.ip,
        "label": actor.label,
        "severity": actor.severity,
        "score": actor.score,
        "first_seen": events[0].timestamp.isoformat() if events else None,
        "last_seen": events[-1].timestamp.isoformat() if events else None,
        "event_counts": actor.counts(),
        "allowlisted": actor.allowlisted,
        "allowlist_match": actor.allowlist_match,
        "findings": [finding.to_dict() for finding in actor.findings],
        "story": actor.story,
        "recommendation": _RECOMMENDATIONS[actor.severity],
    }


def result_to_dict(actors, summary, inputs, window_minutes):
    return {
        "tool": "loghound",
        "version": __version__,
        "inputs": inputs,
        "methodology": methodology(window_minutes),
        "summary": summary,
        "actors": [actor_to_dict(actor) for actor in actors],
    }


def render_text(actors, summary, inputs, window_minutes):
    lines = []
    lines.append("loghound analysis")
    lines.append("  auth log : %s (%d events, %d unparsed lines)"
                 % (inputs["auth"]["source"], summary["auth_events"],
                    inputs["auth"]["unparsed_lines"]))
    lines.append("  web log  : %s (%d events, %d unparsed lines)"
                 % (inputs["web"]["source"], summary["web_events"],
                    inputs["web"]["unparsed_lines"]))
    lines.append("  correlation window: %d minutes" % window_minutes)
    lines.append("  actors seen: %d, reported: %d, highest severity: %s"
                 % (summary["actors_seen"], summary["actors_reported"],
                    summary["highest_severity"]))
    if summary.get("allowlist"):
        lines.append("  allowlist: %s (%d actor(s) suppressed%s)"
                     % (", ".join(summary["allowlist"]),
                        summary["allowlisted_suppressed"],
                        ", shown below" if summary["show_allowlisted"]
                        else "; --show-allowlisted to include"))
    if not actors:
        lines.append("")
        lines.append("No actor met the reporting criteria (a finding or "
                     "a successful login).")
        return "\n".join(lines)
    for actor in actors:
        events = actor.all_events()
        lines.append("")
        lines.append("Actor %s - severity %s (score %d/100)%s"
                     % (actor.label, actor.severity, actor.score,
                        " [allowlisted: %s]" % actor.allowlist_match
                        if actor.allowlisted else ""))
        if events:
            lines.append("  first seen %s, last seen %s"
                         % (events[0].timestamp.strftime("%b %d %H:%M:%S"),
                            events[-1].timestamp.strftime("%b %d %H:%M:%S")))
        counts = ", ".join("%s=%d" % item
                           for item in actor.counts().items())
        lines.append("  events: %s" % counts)
        lines.append("  story:")
        for line in actor.story:
            lines.append("    - %s" % line)
        if actor.findings:
            lines.append("  findings:")
            for finding in actor.findings:
                lines.append("    - %s (+%d, confidence %s)"
                             % (finding.title, finding.weight,
                                finding.confidence))
        lines.append("  suggested next step: %s"
                     % _RECOMMENDATIONS[actor.severity])
    return "\n".join(lines)
