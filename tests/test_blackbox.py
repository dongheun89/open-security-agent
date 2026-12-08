import json
import tempfile
import unittest
from pathlib import Path

from open_security_agent import blackbox
from open_security_agent.inputs import read_scoped


class BlackboxFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.scope = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, text):
        path = self.scope / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return name

    def build(self, *names):
        return blackbox.build(self.scope, list(names))


class NucleiTest(BlackboxFixture):
    def test_parses_jsonl_and_marks_high_severity(self):
        name = self.write("nuclei.jsonl", "\n".join([
            json.dumps({"template-id": "cve-2021-41773", "info": {"name": "Apache Path Traversal", "severity": "high"},
                        "matched-at": "https://example.com/cgi-bin/.%2e/", "host": "example.com"}),
            json.dumps({"template-id": "x-frame", "info": {"name": "Missing XFO", "severity": "info"},
                        "matched-at": "https://example.com/"}),
        ]) + "\n")
        ledger = self.build(name)
        self.assertEqual(len(ledger["surfaces"]), 2)
        first, second = ledger["surfaces"]
        self.assertEqual(first["asset"], "https://example.com/cgi-bin/.%2e/")
        self.assertEqual(first["source"], "nuclei:cve-2021-41773")
        self.assertEqual(first["priority"], "high")
        self.assertEqual(second["priority"], "normal")
        self.assertEqual(ledger["sources"][0]["format"], "nuclei")
        self.assertEqual(ledger["sources"][0]["rows"], 2)

    def test_skips_lines_without_template_id(self):
        name = self.write("mixed.jsonl", '{"template-id": "t1", "matched-at": "https://a/"}\n'
                                          '{"not": "nuclei"}\nnot json at all\n')
        ledger = self.build(name)
        self.assertEqual(len(ledger["surfaces"]), 1)
        self.assertEqual(ledger["surfaces"][0]["source"], "nuclei:t1")


class SarifTest(BlackboxFixture):
    def _sarif(self, **overrides):
        document = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"rules": [{"id": "B101", "shortDescription": {"text": "assert used"}}]}},
                "results": [{
                    "ruleId": "B101",
                    "message": {"text": "assert used"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}}}],
                    "level": "note",
                }],
            }],
        }
        document.update(overrides)
        return document

    def test_parses_sarif_saved_as_json(self):
        # The extension is deliberately misleading: detection must read `runs`.
        name = self.write("report.json", json.dumps(self._sarif()))
        ledger = self.build(name)
        self.assertEqual(ledger["sources"][0]["format"], "sarif")
        self.assertEqual(len(ledger["surfaces"]), 1)
        row = ledger["surfaces"][0]
        self.assertEqual(row["asset"], "app.py")
        self.assertEqual(row["observation"], "sarif:B101")
        self.assertIn("assert used", row["hypothesis"])

    def test_sarif_without_results_is_reported_not_dropped(self):
        name = self.write("empty.sarif", json.dumps({"version": "2.1.0", "runs": [{"tool": {}, "results": []}]}))
        ledger = self.build(name)
        self.assertEqual(ledger["surfaces"], [])
        source = ledger["sources"][0]
        self.assertEqual(source["format"], "sarif")
        self.assertEqual(source["rows"], 0)
        self.assertIn("no results", source["reason"])


class FfufTest(BlackboxFixture):
    def test_parses_ffuf_results(self):
        name = self.write("ffuf.json", json.dumps({"results": [
            {"url": "https://example.com/admin", "status": 403, "length": 123},
            {"url": "https://example.com/login", "status": 200, "length": 456},
        ]}))
        ledger = self.build(name)
        self.assertEqual(ledger["sources"][0]["format"], "ffuf")
        self.assertEqual(len(ledger["surfaces"]), 2)
        self.assertEqual(ledger["surfaces"][0]["observation"], "ffuf:403 len=123")


class IngestorTest(BlackboxFixture):
    def test_unrecognised_shape_is_reported_with_reason(self):
        name = self.write("unknown.json", json.dumps({"something": "else"}))
        ledger = self.build(name)
        self.assertEqual(ledger["surfaces"], [])
        source = ledger["sources"][0]
        self.assertEqual(source["format"], "json")
        self.assertEqual(source["rows"], 0)
        self.assertIn("neither SARIF", source["reason"])

    def test_non_json_input_is_reported_with_reason(self):
        name = self.write("notes.txt", "this is not an export\n")
        ledger = self.build(name)
        self.assertEqual(ledger["surfaces"], [])
        self.assertEqual(ledger["sources"][0]["format"], "jsonl")
        self.assertIn("template-id", ledger["sources"][0]["reason"])

    def test_sources_record_hash_and_rows(self):
        name = self.write("nuclei.jsonl", '{"template-id": "t1", "matched-at": "https://a/"}\n')
        ledger = self.build(name)
        source = ledger["sources"][0]
        self.assertEqual(len(source["sha256"]), 64)
        self.assertEqual(source["rows"], 1)
        self.assertEqual(source["reason"], "")


class DedupAndIdTest(BlackboxFixture):
    def test_duplicate_hits_collapse_to_one_surface(self):
        line = json.dumps({"template-id": "t1", "info": {"severity": "low"}, "matched-at": "https://a/x"})
        name = self.write("nuclei.jsonl", line + "\n" + line + "\n")
        ledger = self.build(name)
        self.assertEqual(len(ledger["surfaces"]), 1)
        # sources.rows is the number of rows extracted before dedupe.
        self.assertEqual(ledger["sources"][0]["rows"], 2)

    def test_same_asset_different_source_is_not_duplicated(self):
        nuclei = self.write("nuclei.jsonl", '{"template-id": "t1", "matched-at": "https://a/x"}\n')
        ffuf = self.write("ffuf.json", json.dumps({"results": [{"url": "https://a/x", "status": 200, "length": 1}]}))
        ledger = self.build(nuclei, ffuf)
        self.assertEqual(len(ledger["surfaces"]), 2)

    def test_surface_id_format_and_determinism(self):
        name = self.write("nuclei.jsonl", '{"template-id": "t1", "matched-at": "https://a/x"}\n')
        first = self.build(name)["surfaces"][0]["surface_id"]
        second = self.build(name)["surfaces"][0]["surface_id"]
        self.assertRegex(first, r"^SURF-\d{4}-[0-9a-f]{10}$")
        self.assertEqual(first, second)

    def test_surface_ids_are_unique(self):
        name = self.write("nuclei.jsonl", "\n".join(
            json.dumps({"template-id": f"t{i}", "matched-at": f"https://a/{i}"}) for i in range(5)) + "\n")
        ids = [row["surface_id"] for row in self.build(name)["surfaces"]]
        self.assertEqual(len(ids), len(set(ids)))


class ExecuteTest(BlackboxFixture):
    def test_end_to_end_ledger_shape(self):
        nuclei = self.write("nuclei.jsonl", '{"template-id": "t1", "info": {"severity": "high"}, "matched-at": "https://a/x"}\n')
        ffuf = self.write("ffuf.json", json.dumps({"results": [{"url": "https://a/y", "status": 200, "length": 2}]}))
        ledger = self.build(nuclei, ffuf)
        self.assertEqual(ledger["version"], blackbox.LEDGER_VERSION)
        self.assertEqual(len(ledger["sources"]), 2)
        self.assertEqual(len(ledger["surfaces"]), 2)
        row = ledger["surfaces"][0]
        for field in ("surface_id", "asset", "observation", "source", "hypothesis", "priority",
                      "verdict", "oracle", "evidence", "owner", "gap_reason"):
            self.assertIn(field, row)
        self.assertEqual(row["verdict"], "pending")

    def test_markdown_lists_every_surface_and_closure_rule(self):
        name = self.write("nuclei.jsonl", '{"template-id": "t1", "matched-at": "https://a/x"}\n')
        text = blackbox.markdown(self.build(name))
        self.assertIn("| Surface | Asset |", text)
        self.assertIn("pending", text)
        self.assertIn("confirmed", text)
        self.assertIn("refuted", text)
        self.assertIn("unresolved", text)

    def test_dropped_returns_sources_without_rows(self):
        good = self.write("nuclei.jsonl", '{"template-id": "t1", "matched-at": "https://a/x"}\n')
        bad = self.write("bad.json", json.dumps({"nothing": True}))
        ledger = self.build(good, bad)
        self.assertEqual([s["path"] for s in blackbox.dropped(ledger["sources"])], [bad])


if __name__ == "__main__":
    unittest.main()
