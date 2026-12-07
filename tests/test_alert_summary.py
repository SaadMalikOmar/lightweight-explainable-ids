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


if __name__ == "__main__":
    unittest.main()
