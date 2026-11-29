# Changelog

## Post-submission changes

These are additive changes made after the graded submission (tag `dissertation-submission`).
The submitted report, results, figures, logs and the original scripts are untouched.

- Roadmap item "ship alerts to a SIEM": added `scripts/alert_export.py`, an offline
  converter from the `alerts.json` written by `ids_rules_v2.py` to ECS-style NDJSON and CEF files,
  with `tests/test_alert_export.py` and `samples/alerts_example.json` (documentation-range IPs).
  It does not send anything over the network; delivery needs a file shipper you run yourself.
