#!/usr/bin/env python3
"""
alert_export.py -- Post-submission addition (see CHANGELOG.md).

Converts the alerts.json written by ids_rules_v2.py into SIEM-friendly files:
  * ECS-style NDJSON (one JSON object per line, for Elastic/Wazuh/Splunk ingest)
  * ArcSight CEF lines (for syslog-based collectors)

Offline only: it reads one file and writes files. It opens no sockets, so
"shipping" the output to a SIEM is left to a file shipper you control.
Standard library only.

Usage: python3 alert_export.py alerts.json --ndjson out.ndjson --cef out.cef
"""
import argparse
import json
import sys
from datetime import datetime, timezone

SEVERITY_CEF = {"LOW": 3, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}
SEVERITY_ECS = {"LOW": 25, "MEDIUM": 47, "HIGH": 73, "CRITICAL": 99}
TECHNIQUES = {
    "BRUTE_FORCE": ("T1110", "Brute Force", "Credential Access", "TA0006"),
    "SUSPICIOUS_COMMAND": ("T1059", "Command and Scripting Interpreter",
                           "Execution", "TA0002"),
}


def _utc_iso(ts):
    """Normalise a timestamp string to UTC ISO-8601; fall back to the raw text."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return str(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def to_ecs(alert):
    kind = alert.get("alert_type", "UNKNOWN")
    sev = str(alert.get("severity", "MEDIUM")).upper()
    doc = {
        "@timestamp": _utc_iso(alert.get("timestamp")),
        "event": {"kind": "alert", "category": ["intrusion_detection"],
                  "severity": SEVERITY_ECS.get(sev, 47), "action": kind.lower()},
        "source": {"ip": alert.get("src_ip", "unknown")},
        "rule": {"name": kind, "ruleset": "lightweight-explainable-ids"},
        "labels": {},
    }
    if kind in TECHNIQUES:
        tid, tname, tac, tacid = TECHNIQUES[kind]
        doc["threat"] = {
            "framework": "MITRE ATT&CK",
            "technique": {"id": [tid], "name": [tname]},
            "tactic": {"id": [tacid], "name": [tac]},
        }
    if kind == "BRUTE_FORCE":
        doc["event"]["start"] = _utc_iso(alert.get("first_seen"))
        doc["event"]["end"] = _utc_iso(alert.get("last_seen"))
        doc["labels"] = {"attempts": alert.get("count"),
                         "threshold": alert.get("threshold")}
    elif kind == "SUSPICIOUS_COMMAND":
        doc["process"] = {"command_line": alert.get("command", "")}
        doc["labels"] = {"matched_patterns": ",".join(alert.get("matched_patterns", []))}
    return doc


def _cef_header_escape(s):
    return str(s).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext_escape(s):
    # Extension values: escape backslash, '=' and newlines.
    return (str(s).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", " ").replace("\n", " "))


def to_cef(alert):
    kind = alert.get("alert_type", "UNKNOWN")
    sev = str(alert.get("severity", "MEDIUM")).upper()
    tech = TECHNIQUES.get(kind, ("", "", "", ""))[0]
    ext = {"src": alert.get("src_ip", "unknown"),
           "rt": _utc_iso(alert.get("timestamp")) or ""}
    if tech:
        ext["cs1Label"] = "attackTechnique"
        ext["cs1"] = tech
    if kind == "BRUTE_FORCE":
        ext["cnt"] = alert.get("count", "")
        ext["start"] = _utc_iso(alert.get("first_seen")) or ""
        ext["end"] = _utc_iso(alert.get("last_seen")) or ""
    elif kind == "SUSPICIOUS_COMMAND":
        ext["cs2Label"] = "command"
        ext["cs2"] = alert.get("command", "")
    body = " ".join(f"{k}={_cef_ext_escape(v)}" for k, v in ext.items())
    return "CEF:0|lightweight-explainable-ids|ids_rules_v2|1.0|%s|%s|%d|%s" % (
        _cef_header_escape(kind), _cef_header_escape(kind.replace("_", " ").title()),
        SEVERITY_CEF.get(sev, 5), body)


def load_alerts(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("alerts file must contain a JSON list")
    return [a for a in data if isinstance(a, dict)]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("alerts_json")
    p.add_argument("--ndjson")
    p.add_argument("--cef")
    args = p.parse_args(argv)
    if not (args.ndjson or args.cef):
        p.error("give at least one of --ndjson / --cef")
    alerts = load_alerts(args.alerts_json)
    if args.ndjson:
        with open(args.ndjson, "w", encoding="utf-8") as f:
            for a in alerts:
                f.write(json.dumps(to_ecs(a), sort_keys=True) + "\n")
    if args.cef:
        with open(args.cef, "w", encoding="utf-8") as f:
            for a in alerts:
                f.write(to_cef(a) + "\n")
    print(f"Exported {len(alerts)} alert(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
