import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import alert_summary as s  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "alerts_example.json")


def brute(ip, first="2025-01-10T10:00:01Z", last="2025-01-10T10:00:09Z", count=6):
    return {"alert_type": "BRUTE_FORCE", "src_ip": ip, "count": count,
            "first_seen": first, "last_seen": last, "severity": "HIGH",
            "timestamp": "2025-01-10T10:05:00"}


def cmd(ip, ts, c="wget http://example.com/x", sev="HIGH"):
    return {"alert_type": "SUSPICIOUS_COMMAND", "src_ip": ip, "command": c,
            "matched_patterns": ["wget"], "severity": sev, "timestamp": ts}


class SummaryTests(unittest.TestCase):
    def test_sample_flags_escalation(self):
        g = s.summarise(s.load_alerts(SAMPLE))
        self.assertEqual(len(g), 1)
        self.assertTrue(g[0]["possible_compromise"])
        self.assertEqual(g[0]["techniques"], ["T1059", "T1110"])
        self.assertEqual(g[0]["failed_logins"], 6)

    def test_brute_only_not_flagged(self):
        g = s.summarise([brute("192.0.2.1")])
        self.assertFalse(g[0]["possible_compromise"])

    def test_command_before_brute_force_not_flagged(self):
        g = s.summarise([brute("192.0.2.1", last="2025-01-10T12:00:00Z"),
                         cmd("192.0.2.1", "2025-01-10T09:00:00Z")])
        self.assertFalse(g[0]["possible_compromise"])

    def test_ranking_compromise_first_then_severity(self):
        alerts = [cmd("192.0.2.9", "2025-01-10T10:00:00Z", sev="CRITICAL"),
                  brute("192.0.2.5"), cmd("192.0.2.5", "2025-01-10T10:06:00Z", sev="LOW")]
        self.assertEqual([g["src_ip"] for g in s.summarise(alerts)],
                         ["192.0.2.5", "192.0.2.9"])

    def test_bad_input_tolerated(self):
        g = s.summarise([{"alert_type": "BRUTE_FORCE", "severity": "bogus"},
                         {"src_ip": "192.0.2.2", "timestamp": "garbage"}])
        self.assertEqual({x["src_ip"] for x in g}, {"unknown", "192.0.2.2"})
        self.assertTrue(all(x["max_severity"] == "MEDIUM" for x in g))

    def test_empty_and_render(self):
        self.assertEqual(s.render_text([]), "No alerts to summarise.")
        self.assertIn("POSSIBLE COMPROMISE", s.render_text(s.summarise(s.load_alerts(SAMPLE))))

    def test_min_severity_filters_alerts(self):
        alerts = [brute("192.0.2.1"), cmd("192.0.2.1", "2025-01-10T10:06:00Z", sev="LOW")]
        kept = s.filter_min_severity(alerts, "high")
        self.assertEqual([a["alert_type"] for a in kept], ["BRUTE_FORCE"])
        self.assertEqual(len(s.filter_min_severity(alerts, "LOW")), 2)

    def test_fail_on_compromise_exit_code(self):
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(s.main([SAMPLE, "--fail-on-compromise"]), 2)
            self.assertEqual(s.main([SAMPLE]), 0)
            # filtering out the HIGH alerts removes the evidence of compromise
            self.assertEqual(s.main([SAMPLE, "--fail-on-compromise",
                                     "--min-severity", "CRITICAL"]), 0)

    def test_dedupe_ignores_rerun_timestamp_on_brute_force(self):
        a, b = brute("192.0.2.1"), brute("192.0.2.1")
        b["timestamp"] = "2025-02-01T00:00:00"
        self.assertEqual(len(s.dedupe_alerts([a, b])), 1)
        g = s.summarise(s.dedupe_alerts([a, b]))
        self.assertEqual(g[0]["failed_logins"], 6)

    def test_dedupe_keeps_distinct_commands(self):
        alerts = [cmd("192.0.2.1", "2025-01-10T10:06:00Z"),
                  cmd("192.0.2.1", "2025-01-10T10:06:00Z"),
                  cmd("192.0.2.1", "2025-01-10T10:06:00Z", c="curl http://example.com/y")]
        self.assertEqual(len(s.dedupe_alerts(alerts)), 2)

    def test_multiple_files_merge(self):
        self.assertEqual(s.main([SAMPLE, SAMPLE, "--fail-on-compromise"]), 2)

    def test_bad_input_files_exit_1_without_traceback(self):
        import contextlib, io, tempfile
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as f:
                f.write("{not json")
            obj = os.path.join(d, "obj.json")
            with open(obj, "w") as f:
                f.write("{}")
            for path in (bad, obj, os.path.join(d, "missing.json")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = s.main([path, "--fail-on-compromise"])
                self.assertEqual(rc, 1)
                self.assertIn("cannot read", err.getvalue())


if __name__ == "__main__":
    unittest.main()
