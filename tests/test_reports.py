"""assess, compare and the two HTML reports."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import assess, html_reports

ROOT = Path(__file__).resolve().parents[1]

VULNERABLE = {
    "app.py": (
        "import sqlite3, hashlib\nfrom flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "API_TOKEN = 'sk_live_do_not_print_me'\n"
        "@app.route('/s')\ndef s():\n"
        "    q = \"SELECT * FROM t WHERE a = '\" + request.args['q'] + \"'\"\n"
        "    return sqlite3.connect('x').execute(q)\n"
        "def etag(b):\n    return hashlib.md5(b).hexdigest()\n"
    ),
    "routes.js": (
        "const app = require('express')();\nconst security = require('./security');\n"
        "app.get('/api/users/:id', security.isAuthorized(), getUser);\n"
        "app.put('/api/users/:id', updateUser);\n"
    ),
}


def tree(files):
    temp = tempfile.TemporaryDirectory()
    for rel, body in files.items():
        path = Path(temp.name) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return temp


class AssessTest(unittest.TestCase):
    def test_assessment_normalizes_every_analyzer(self):
        with tree(VULNERABLE) as temp:
            report = assess.assess(temp, name="demo", revision="r1")
        categories = {f["category"] for f in report["findings"]}
        self.assertTrue({"sql-injection", "missing-auth-guard", "weak-algorithm"} <= categories, categories)
        self.assertEqual(report["schema"], assess.SCHEMA)
        self.assertEqual(report["target"]["name"], "demo")
        self.assertTrue(report["complete"])
        self.assertEqual(report["summary"]["total"], len(report["findings"]))
        self.assertEqual(sum(report["summary"]["by_severity"].values()), len(report["findings"]))
        self.assertIn("app.py", report["files"])
        self.assertNotIn("sk_live_do_not_print_me", json.dumps(report))

    def test_ids_do_not_depend_on_line_numbers(self):
        shifted = dict(VULNERABLE, **{"app.py": "# a new header comment\n# and another\n" + VULNERABLE["app.py"],
                                      "routes.js": "// moved\n" + VULNERABLE["routes.js"]})
        with tree(VULNERABLE) as a, tree(shifted) as b:
            before, after = assess.assess(a, name="demo"), assess.assess(b, name="demo")
        self.assertEqual({f["id"] for f in before["findings"]}, {f["id"] for f in after["findings"]})
        comparison = assess.compare(before, after)
        self.assertEqual(comparison["counts"], {"fixed": 0, "fixed_unverified": 0,
                                                "still_open": len(before["findings"]),
                                                "still_open_actionable": before["summary"]["actionable"],
                                                "new": 0, "new_actionable": 0})


class CompareTest(unittest.TestCase):
    def test_fixed_requires_a_code_change(self):
        fixed_code = dict(VULNERABLE, **{"app.py": VULNERABLE["app.py"].replace(
            "    q = \"SELECT * FROM t WHERE a = '\" + request.args['q'] + \"'\"\n"
            "    return sqlite3.connect('x').execute(q)\n",
            "    return sqlite3.connect('x').execute('SELECT * FROM t WHERE a = ?', (request.args['q'],))\n")})
        with tree(VULNERABLE) as a, tree(fixed_code) as b:
            before, after = assess.assess(a, name="demo"), assess.assess(b, name="demo")
        comparison = assess.compare(before, after)
        self.assertEqual([f["category"] for f in comparison["fixed"]], ["sql-injection"])
        self.assertEqual(comparison["fixed"][0]["fix_evidence"], "code-changed")
        self.assertEqual(comparison["counts"]["new"], 0)
        self.assertGreater(comparison["fix_rate"], 0)

    def test_disappearing_without_a_change_is_not_counted_as_fixed(self):
        with tree(VULNERABLE) as a:
            before = assess.assess(a, name="demo")
        after = dict(before, findings=[f for f in before["findings"] if f["category"] != "sql-injection"])
        comparison = assess.compare(before, after)
        self.assertEqual(comparison["counts"]["fixed"], 0)
        self.assertEqual(comparison["counts"]["fixed_unverified"], 1)
        self.assertEqual(comparison["fixed_unverified"][0]["fix_evidence"], "file-unchanged")

    def test_new_findings_and_warnings(self):
        with tree({"ok.py": "x = 1\n"}) as a, tree(VULNERABLE) as b:
            before, after = assess.assess(a, name="demo"), assess.assess(b, name="other")
        comparison = assess.compare(before, after)
        self.assertEqual(comparison["counts"]["new"], len(after["findings"]))
        self.assertIn("target-name-differs", comparison["warnings"])
        self.assertIsNone(comparison["fix_rate"])


class HtmlTest(unittest.TestCase):
    def report(self, lang="en"):
        with tree(VULNERABLE) as temp:
            data = assess.assess(temp, name="<script>alert(1)</script>")
        return data, html_reports.findings_report(data, lang)

    def test_self_contained_and_escaped(self):
        data, page = self.report()
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotRegex(page, r"(?i)<script|<link|<img|src=\"https?:|@import|url\(")
        self.assertNotIn("sk_live_do_not_print_me", page)
        self.assertNotIn("SELECT * FROM", page)

    def test_numbers_match_the_assessment(self):
        data, page = self.report()
        self.assertIn(f'<div class="n">{data["summary"]["actionable"]}</div>', page)
        for category in data["summary"]["by_category"]:
            name = html_reports._entry(category, "en")[0]
            self.assertIn(name, page)

    def test_portuguese_and_fixes_report(self):
        with tree(VULNERABLE) as a:
            before = assess.assess(a, name="demo")
        comparison = assess.compare(before, before)
        page = html_reports.fixes_report(comparison, "pt")
        self.assertIn("Correções aplicadas", page)
        self.assertIn('lang="pt-BR"', page)
        self.assertNotRegex(page, r"(?i)<script")
        _, findings_pt = self.report("pt")
        self.assertIn("Achados de segurança", findings_pt)

    def test_every_category_has_plain_language_text(self):
        for category, (en, pt) in html_reports.CATALOG.items():
            for entry in (en, pt):
                self.assertEqual(len(entry), 3, category)
                self.assertTrue(all(part.strip() for part in entry), category)


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "open_security_agent", *args], cwd=ROOT,
                              capture_output=True, text=True, encoding="utf-8")

    def test_assess_and_fixes_report_end_to_end(self):
        with tree(VULNERABLE) as scope, tempfile.TemporaryDirectory() as out:
            result = self.run_cli("assess", "--scope", scope, "--out", out, "--name", "demo", "--lang", "pt")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(out) / "findings-report.html").is_file())
            data = json.loads(result.stdout)
            self.assertGreater(data["summary"]["actionable"], 0)
            assessment = str(Path(out) / "assessment.json")
            report = Path(out) / "fixes.html"
            result = self.run_cli("fixes-report", "--before", assessment, "--after", assessment, "--out", str(report))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["counts"]["fixed"], 0)
            self.assertTrue(report.is_file())

    def test_output_inside_scope_is_refused(self):
        with tree(VULNERABLE) as scope:
            result = self.run_cli("assess", "--scope", scope, "--out", str(Path(scope) / "reports"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside --scope", result.stderr)


if __name__ == "__main__":
    unittest.main()
