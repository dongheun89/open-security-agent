"""Measure normalization coverage and data minimization on labeled synthetic exports."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from open_security_agent.finding import scan, verify


def evaluate():
    expected = {
        "checkov": (3, 2, {"CKV_AWS_18", "CKV_AWS_19"}),
        "gitleaks": (1, 1, {"generic-api-key"}),
        "osv": (1, 1, {"OSV-EXAMPLE-001"}),
        "semgrep": (4, 3, {
            "javascript.express.security.injection.raw-html-escape.raw-html-escape",
            "python.lang.security.audit.eval-detected.eval-detected",
            "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
        }),
    }
    totals = {"raw_rows": 0, "unique_candidates": 0, "expected_rules": 0, "matched_rules": 0}
    for tool, (raw_count, unique_count, expected_rules) in expected.items():
        raw = (ROOT / "examples/scanner-exports" / f"{tool}.json").read_bytes()
        report = scan(tool, raw)
        rows = report["findings"]
        assert len(rows) == unique_count and {r["rule"] for r in rows} == expected_rules, tool
        assert sum(len(r["evidence"]) for r in rows) == raw_count, tool
        assert all(r["state"] == "unresolved" for r in rows), tool
        assert verify(report, raw)["input_verified"], tool
        assert "fixture-value-never-export" not in json.dumps(report), tool
        totals["raw_rows"] += raw_count
        totals["unique_candidates"] += len(rows)
        totals["expected_rules"] += len(expected_rules)
        totals["matched_rules"] += len({r["rule"] for r in rows} & expected_rules)
    return {"dataset": "synthetic normalization fixtures", **totals,
            "duplicates_collapsed": totals["raw_rows"] - totals["unique_candidates"]}


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
