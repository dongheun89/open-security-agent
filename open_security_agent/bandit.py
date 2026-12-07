"""Triage an existing `bandit -f json` export.

Bandit's ``code`` field holds the source line it matched, so it is never copied
into a candidate: the ledger names the test, the CWE and the location instead.
"""
import hashlib
import re

from . import finding
from .review import mapping

SOURCE = "https://bandit.readthedocs.io/en/latest/formatters/json.html"
TEST_ID = re.compile(r"B[0-9]{3}\Z")
SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH"})
CONFIDENCES = frozenset({"LOW", "MEDIUM", "HIGH"})
CWE_LINK = re.compile(r"https://cwe\.mitre\.org/data/definitions/[0-9]{1,4}\.html\Z")


def _text(value, allowed, field, index):
    if not isinstance(value, str) or value.upper() not in allowed:
        raise ValueError(f"Invalid {field} at /results/{index}")
    return value.upper()


def _cwe(value, index):
    """The numeric CWE a result names, or None: Bandit omits it for some tests."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"Invalid CWE at /results/{index}")
    identifier = value.get("id")
    if type(identifier) is not int or not 1 <= identifier <= 9999:
        raise ValueError(f"Invalid CWE id at /results/{index}")
    link = value.get("link")
    if link is not None and (not isinstance(link, str) or not CWE_LINK.fullmatch(link)):
        raise ValueError(f"Invalid CWE link at /results/{index}")
    return identifier


def triage_bandit(raw):
    data = mapping(finding.parse(raw))
    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("Expected a results array from `bandit -f json`")
    if len(results) > finding.MAX_FINDINGS:
        raise ValueError("Too many results for one report")
    rows = []
    for index, entry in enumerate(results):
        row = mapping(entry)
        test_id = row.get("test_id")
        if not isinstance(test_id, str) or not TEST_ID.fullmatch(test_id):
            raise ValueError(f"Invalid test id at /results/{index}")
        path = finding.relative_location(row.get("filename"))
        rows.append({
            "at": f"/results/{index}",
            "test_id": test_id,
            "test_name": finding.token(row["test_name"]) if row.get("test_name") else None,
            "cwe": _cwe(row.get("issue_cwe"), index),
            "path": path,
            "line": finding.line_number(row.get("line_number")),
            "severity": _text(row.get("issue_severity"), SEVERITIES, "severity", index),
            "confidence": _text(row.get("issue_confidence"), CONFIDENCES, "confidence", index),
            "review_state": "needs-review",
        })
    return {"format": "open_security_agent.bandit/1", "source": SOURCE,
            "input_sha256": hashlib.sha256(raw).hexdigest(), "candidates": rows}
