#!/usr/bin/env python3
"""
alert_summary.py -- Post-submission addition (see CHANGELOG.md).

Turns the alerts.json written by ids_rules_v2.py into a per-source triage
summary a first-line analyst can read: one block per source IP, ranked by
severity, with the ATT&CK techniques seen, the time window, and a flag when
the same source shows brute-force followed by post-login commands (the
pattern that suggests a guessed password actually worked).

Offline only: reads one file, prints text or JSON. Standard library only.

Usage: python3 alert_summary.py alerts.json [more.json ...] [--format text|json]
           [--min-severity LOW|MEDIUM|HIGH|CRITICAL] [--fail-on-compromise]

--min-severity drops individual alerts below the level before grouping.
--fail-on-compromise exits 2 if any source is flagged, so a cron job or CI
step can react to it (exit 0 otherwise). Exit 1 means an input file was
missing, unreadable or not a JSON list (reported on stderr, no traceback), so a
broken input is never mistaken for "no compromise".

Several files may be given (e.g. one per run). Repeated alerts for the same
underlying event are collapsed first, so re-running the IDS over the same log
does not inflate counts. Brute-force alerts are compared on their evidence
(source, first/last seen, count), not on the wall-clock "timestamp" field,
which ids_rules_v2.py sets to the time the rule ran.
"""
import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
TECHNIQUE = {"BRUTE_FORCE": "T1110", "SUSPICIOUS_COMMAND": "T1059"}


def _parse_ts(ts):
    """Return an aware UTC datetime, or None if the value is missing/unparseable."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _event_time(alert):
    """Best time of the underlying activity: brute-force uses first_seen."""
    return _parse_ts(alert.get("first_seen")) or _parse_ts(alert.get("timestamp"))


def _sev(alert):
    s = str(alert.get("severity", "MEDIUM")).upper()
    return s if s in SEVERITY_RANK else "MEDIUM"


def summarise(alerts):
    """Group alerts by source IP and return a list of dicts, most urgent first."""
    groups = defaultdict(list)
    for a in alerts:
        groups[str(a.get("src_ip", "unknown"))].append(a)

    out = []
    for ip, items in groups.items():
        kinds = sorted({a.get("alert_type", "UNKNOWN") for a in items})
        times = [t for t in (_event_time(a) for a in items) if t]
        brute = [a for a in items if a.get("alert_type") == "BRUTE_FORCE"]
        cmds = [a for a in items if a.get("alert_type") == "SUSPICIOUS_COMMAND"]

        # Brute force then commands from the same source: possible successful login.
        escalation = False
        if brute and cmds:
            b_end = [t for t in (_parse_ts(a.get("last_seen")) or _parse_ts(a.get("timestamp"))
                                 for a in brute) if t]
            c_times = [t for t in (_parse_ts(a.get("timestamp")) for a in cmds) if t]
            if b_end and c_times:
                escalation = max(c_times) >= min(b_end)
            else:
                escalation = True  # cannot order them; err on the side of flagging

        patterns = sorted({p for a in cmds for p in a.get("matched_patterns", [])})
        out.append({
            "src_ip": ip,
            "alert_count": len(items),
            "max_severity": max((_sev(a) for a in items), key=SEVERITY_RANK.get),
            "alert_types": kinds,
            "techniques": sorted({TECHNIQUE[k] for k in kinds if k in TECHNIQUE}),
            "failed_logins": sum(int(a.get("count") or 0) for a in brute),
            "commands": [a.get("command", "") for a in cmds],
            "matched_patterns": patterns,
            "first_activity": min(times).isoformat().replace("+00:00", "Z") if times else None,
            "last_activity": max(times).isoformat().replace("+00:00", "Z") if times else None,
            "possible_compromise": escalation,
        })
    out.sort(key=lambda g: (not g["possible_compromise"],
                            -SEVERITY_RANK[g["max_severity"]],
                            -g["alert_count"], g["src_ip"]))
    return out


def _dedupe_key(alert):
    if alert.get("alert_type") == "BRUTE_FORCE":
        return ("BRUTE_FORCE", str(alert.get("src_ip")), str(alert.get("first_seen")),
                str(alert.get("last_seen")), str(alert.get("count")))
    return (str(alert.get("alert_type")), str(alert.get("src_ip")),
            str(alert.get("timestamp")), str(alert.get("command")))


def dedupe_alerts(alerts):
    """Drop repeats of the same underlying event, keeping the first occurrence."""
    seen, kept = set(), []
    for a in alerts:
        k = _dedupe_key(a)
        if k not in seen:
            seen.add(k)
            kept.append(a)
    return kept


def filter_min_severity(alerts, minimum):
    """Keep alerts whose (normalised) severity is at or above `minimum`."""
    floor = SEVERITY_RANK[minimum.upper()]
    return [a for a in alerts if SEVERITY_RANK[_sev(a)] >= floor]


def render_text(groups):
    if not groups:
        return "No alerts to summarise."
    lines = [f"{len(groups)} source(s) with alerts", ""]
    for g in groups:
        flag = "  ** POSSIBLE COMPROMISE: brute force then commands **" \
            if g["possible_compromise"] else ""
        lines.append(f"{g['src_ip']}  [{g['max_severity']}]  "
                     f"{g['alert_count']} alert(s){flag}")
        lines.append(f"  ATT&CK     : {', '.join(g['techniques']) or 'n/a'}")
        lines.append(f"  Window     : {g['first_activity'] or '?'} -> {g['last_activity'] or '?'}")
        if g["failed_logins"]:
            lines.append(f"  Failed SSH : {g['failed_logins']} attempts in alerts")
        for c in g["commands"]:
            lines.append(f"  Command    : {c}")
        if g["possible_compromise"]:
            lines.append("  Next step  : treat the honeypot session as compromised; "
                         "preserve logs, block source")
        lines.append("")
    return "\n".join(lines).rstrip()


def load_alerts(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("alerts file must contain a JSON list")
    return [a for a in data if isinstance(a, dict)]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("alerts_json", nargs="+", help="one or more alerts.json files")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--min-severity", type=str.upper, choices=tuple(SEVERITY_RANK),
                   default="LOW", help="ignore alerts below this severity")
    p.add_argument("--fail-on-compromise", action="store_true",
                   help="exit with status 2 if any source shows brute force then commands")
    args = p.parse_args(argv)
    alerts = []
    for path in args.alerts_json:
        try:
            alerts.extend(load_alerts(path))
        except (OSError, ValueError) as exc:  # ValueError covers JSONDecodeError
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 1
    alerts = filter_min_severity(dedupe_alerts(alerts), args.min_severity)
    groups = summarise(alerts)
    print(json.dumps(groups, indent=2) if args.format == "json" else render_text(groups))
    if args.fail_on_compromise and any(g["possible_compromise"] for g in groups):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
