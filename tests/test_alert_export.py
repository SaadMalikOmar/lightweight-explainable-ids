import json, os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import alert_export as ae

SAMPLE = os.path.join(HERE, "..", "samples", "alerts_example.json")


class TestExport(unittest.TestCase):
    def setUp(self):
        self.alerts = ae.load_alerts(SAMPLE)

    def test_ecs_brute_force(self):
        d = ae.to_ecs(self.alerts[0])
        self.assertEqual(d["source"]["ip"], "192.0.2.30")
        self.assertEqual(d["threat"]["technique"]["id"], ["T1110"])
        self.assertEqual(d["labels"]["attempts"], 6)
        self.assertEqual(d["event"]["severity"], 73)

    def test_naive_timestamp_treated_as_utc(self):
        self.assertEqual(ae.to_ecs(self.alerts[0])["@timestamp"], "2025-01-10T10:05:00Z")

    def test_ecs_command(self):
        d = ae.to_ecs(self.alerts[1])
        self.assertIn("chmod +x", d["process"]["command_line"])
        self.assertEqual(d["threat"]["technique"]["id"], ["T1059"])

    def test_cef_escaping(self):
        a = dict(self.alerts[1], command="a=b|c\\d\nx")
        line = ae.to_cef(a)
        self.assertTrue(line.startswith("CEF:0|"))
        self.assertIn("cs2=a\\=b|c\\\\d x", line)
        self.assertNotIn("\n", line)

    def test_unknown_type_does_not_crash(self):
        a = {"alert_type": "NEW_THING", "severity": "weird"}
        self.assertEqual(ae.to_ecs(a)["source"]["ip"], "unknown")
        self.assertIn("|5|", ae.to_cef(a))

    def test_cli_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            n, c = os.path.join(t, "o.ndjson"), os.path.join(t, "o.cef")
            self.assertEqual(ae.main([SAMPLE, "--ndjson", n, "--cef", c]), 0)
            lines = open(n).read().splitlines()
            self.assertEqual(len(lines), 2)
            json.loads(lines[0])
            self.assertEqual(len(open(c).read().splitlines()), 2)

    def test_rejects_non_list(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{}")
        try:
            with self.assertRaises(ValueError):
                ae.load_alerts(f.name)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
