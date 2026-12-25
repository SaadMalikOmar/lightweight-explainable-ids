# Changelog

## Post-submission changes

These are additive changes made after the graded submission (tag `dissertation-submission`).
The submitted report, results, figures, logs and the original scripts are untouched.

- Roadmap item "ship alerts to a SIEM": added `scripts/alert_export.py`, an offline
  converter from the `alerts.json` written by `ids_rules_v2.py` to ECS-style NDJSON and CEF files,
  with `tests/test_alert_export.py` and `samples/alerts_example.json` (documentation-range IPs).
  It does not send anything over the network; delivery needs a file shipper you run yourself.
- Triage summary: added `scripts/alert_summary.py`, an offline per-source summary of `alerts.json`
  (ranked by severity, ATT&CK IDs, time window, and a flag when brute force is followed by
  suspicious commands from the same source), with `tests/test_alert_summary.py`. It reads one
  file and prints text or JSON; no network access.
- `scripts/alert_summary.py`: added `--min-severity` (drop alerts below a level before grouping)
  and `--fail-on-compromise` (exit status 2 when a source shows brute force then commands), so the
  summary can gate a cron job or CI step. Two new tests in `tests/test_alert_summary.py`.
- `scripts/alert_summary.py`: accepts several alert files and collapses repeats of the same
  event before grouping (brute-force alerts are matched on source/first/last/count, because their
  `timestamp` is the time the rule ran), so re-running the IDS over one log no longer inflates
  counts. Three new tests in `tests/test_alert_summary.py`.
- `scripts/alert_summary.py`: a missing, unreadable, malformed or non-list input file now prints
  `error: cannot read <path>: ...` on stderr and exits 1 instead of a traceback, so a broken input
  is distinguishable from "no compromise" (0) and "compromise" (2) in a cron or CI step. One new test.
