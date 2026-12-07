"""Bandit's JSON export: test id, CWE, path, line, severity and confidence, never the source line."""
import json
import unittest

from open_security_agent.bandit import triage_bandit

REPORT = {
    "errors": [],
    "results": [
        {
            "test_id": "B105",
            "test_name": "hardcoded_password_string",
            "issue_severity": "LOW",
            "issue_confidence": "MEDIUM",
            "issue_cwe": {"id": 259, "link": "https://cwe.mitre.org/data/definitions/259.html"},
            "filename": "app/settings.py",
            "line_number": 12,
            "code": "password = 's3cr3t-value'",
            "issue_text": "Possible hardcoded password: 's3cr3t-value'",
        },
        {
            "test_id": "B101",
            "test_name": "assert_used",
            "issue_severity": "low",
            "issue_confidence": "high",
            "filename": "./tests/test_app.py",
            "line_number": 4,
            "code": "assert response.status_code == 200",
            "issue_text": "Use of assert detected.",
        },
    ],
}


def report(**changes):
    return json.dumps({**REPORT, **changes}).encode()


class BanditTest(unittest.TestCase):
    def test_one_candidate_per_result(self):
        candidates = triage_bandit(report())["candidates"]
        self.assertEqual(len(candidates), 2)
        first = candidates[0]
        self.assertEqual((first["test_id"], first["test_name"], first["cwe"]), ("B105", "hardcoded_password_string", 259))
        self.assertEqual((first["path"], first["line"]), ("app/settings.py", 12))
        self.assertEqual((first["severity"], first["confidence"]), ("LOW", "MEDIUM"))
        self.assertEqual(first["review_state"], "needs-review")

    def test_source_code_and_issue_text_are_not_copied(self):
        body = json.dumps(triage_bandit(report()))
        self.assertNotIn("s3cr3t-value", body)
        self.assertNotIn("password =", body)
        self.assertNotIn("assert response", body)

    def test_absent_cwe_is_none(self):
        self.assertIsNone(triage_bandit(report())["candidates"][1]["cwe"])

    def test_relative_location_prefix_and_bad_paths(self):
        candidate = triage_bandit(report())["candidates"][1]
        self.assertEqual(candidate["path"], "tests/test_app.py")
        results = json.loads(report())["results"]
        results[1]["filename"] = "../outside/app.py"
        self.assertIsNone(triage_bandit(json.dumps({"results": results}).encode())["candidates"][1]["path"])

    def test_invalid_reports_are_refused(self):
        base = json.loads(report())["results"]
        cases = [
            {},
            {"results": {}},
            {"results": [{**base[0], "test_id": "X105"}]},
            {"results": [{**base[0], "issue_severity": "CRITICAL"}]},
            {"results": [{**base[0], "issue_confidence": None}]},
            {"results": [{**base[0], "issue_cwe": {"id": "259"}}]},
            {"results": [{**base[0], "issue_cwe": {"id": 259, "link": "https://example.invalid/cwe"}}]},
        ]
        for data in cases:
            with self.subTest(data=data), self.assertRaises(ValueError):
                triage_bandit(json.dumps(data).encode())
