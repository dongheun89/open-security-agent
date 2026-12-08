"""Semgrep's `--json` export: rule, path and start line, never the matched source."""
import json
import tempfile
import unittest
from pathlib import Path

from open_security_agent import finding
from open_security_agent.assess import assess

EXPORTS = Path(__file__).resolve().parents[1] / "examples/scanner-exports"


def report(**changes):
    raw = json.loads((EXPORTS / "semgrep.json").read_text(encoding="utf-8"))
    return json.dumps({**raw, **changes}).encode()


class SemgrepTest(unittest.TestCase):
    def test_duplicate_matches_collapse_and_source_is_not_copied(self):
        raw = (EXPORTS / "semgrep.json").read_bytes()
        report = finding.scan("semgrep", raw)
        self.assertEqual(report["tool"], "semgrep")
        rules = sorted(row["rule"] for row in report["findings"])
        self.assertEqual(rules, [
            "javascript.express.security.injection.raw-html-escape.raw-html-escape",
            "python.lang.security.audit.eval-detected.eval-detected",
            "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
        ])
        duplicate = next(row for row in report["findings"] if row["rule"].endswith("formatted-sql-query"))
        self.assertEqual([item["pointer"] for item in duplicate["evidence"]], ["/results/0", "/results/1"])
        self.assertEqual((duplicate["path"], duplicate["line"]), ("app/views.py", 42))
        self.assertIn("1.101.0", (EXPORTS / "semgrep.json").read_text(encoding="utf-8"))
        self.assertNotIn("fixture-value-never-export", json.dumps(report))

    def test_finding_identity_survives_reordering(self):
        raw = (EXPORTS / "semgrep.json").read_bytes()
        data = json.loads(raw)
        shuffled = json.dumps({**data, "results": data["results"][::-1]}).encode()
        before = {row["id"]: row["rule"] for row in finding.scan("semgrep", raw)["findings"]}
        after = {row["id"]: row["rule"] for row in finding.scan("semgrep", shuffled)["findings"]}
        self.assertEqual(before, after)

    def test_verify_and_sarif(self):
        raw = (EXPORTS / "semgrep.json").read_bytes()
        report = finding.scan("semgrep", raw)
        self.assertTrue(finding.verify(report, raw)["input_verified"])
        self.assertFalse(finding.verify(report, raw + b"\n")["input_verified"])
        results = finding.sarif(report)["runs"][0]["results"]
        self.assertEqual(sorted(result["ruleId"] for result in results), sorted(
            row["rule"] for row in report["findings"]))
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
                         next(row for row in report["findings"] if row["rule"] == results[0]["ruleId"])["line"])

    def test_unsupported_locations_are_not_echoed(self):
        data = json.loads(report())
        data["results"][2]["path"] = "../outside/app.py"
        data["results"][3]["path"] = 42
        data["results"][3]["start"]["line"] = True
        rows = {row["rule"]: row for row in finding.scan("semgrep", json.dumps(data).encode())["findings"]}
        eval_row = rows["python.lang.security.audit.eval-detected.eval-detected"]
        self.assertIsNone(eval_row["path"])
        self.assertEqual(eval_row["evidence"][0]["pointer"], "/results/2")
        express_row = rows["javascript.express.security.injection.raw-html-escape.raw-html-escape"]
        self.assertIsNone(express_row["path"])
        self.assertIsNone(express_row["line"])

    def test_invalid_reports_are_refused(self):
        base = json.loads(report())["results"][0]
        cases = [
            {},
            {"results": {}},
            {"results": [{"path": "app/views.py", "start": {"line": 42}}]},
            {"results": [{**base, "check_id": "not a rule id"}]},
            {"results": [{**base, "start": []}]},
        ]
        for data in cases:
            with self.subTest(data=data), self.assertRaises(ValueError):
                finding.scan("semgrep", json.dumps(data).encode())


    def test_assess_imports_a_semgrep_export_as_unrated_candidates(self):
        raw = (EXPORTS / "semgrep.json").read_bytes()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("print('inert fixture')\n", encoding="utf-8")
            result = assess(root, scanner_exports=[("semgrep", raw)])
        analyzer = next(item for item in result["analyzers"] if item["analyzer"] == "scan:semgrep")
        self.assertTrue(analyzer["complete"])
        self.assertEqual(analyzer["input_sha256"], finding.scan("semgrep", raw)["input_sha256"])
        imported = [item for item in result["findings"] if item["analyzer"] == "scan:semgrep"]
        self.assertEqual(len(imported), 3)
        self.assertEqual({item["severity"] for item in imported}, {"unrated"})
        self.assertEqual({item["category"] for item in imported}, {"scanner-semgrep"})


if __name__ == "__main__":
    unittest.main()
