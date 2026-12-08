"""Black-box surface ledger.

Turns scanner exports (nuclei JSONL, SARIF 2.1.0, ffuf JSON) into one ledger
row per surface + hypothesis, deduplicated, with the source hashes. The ledger
is the coverage artifact: every row must end confirmed, refuted or unresolved
with an oracle and evidence. This module only transforms files the operator
already collected; it performs no network access.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from .inputs import read_scoped

LEDGER_VERSION = 1
MAX_EXPORT_BYTES = 8 * 1024 * 1024


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _row(asset: str, observation: str, source: str, hypothesis: str) -> dict[str, Any]:
    return {
        "surface_id": "",
        "asset": asset,
        "observation": observation,
        "source": source,
        "hypothesis": hypothesis,
        "priority": "normal",
        "verdict": "pending",
        "oracle": "",
        "evidence": "",
        "owner": "",
        "gap_reason": "",
    }


def _nuclei(text: str) -> Iterable[dict[str, Any]]:
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {}) or {}
        asset = item.get("matched-at") or item.get("host") or ""
        template = item.get("template-id") or ""
        name = info.get("name") or template
        severity = (info.get("severity") or "info").lower()
        row = _row(asset, f"nuclei:{template} ({severity})", f"nuclei:{template}",
                   f"Confirm {name} ({severity}) with an oracle before reporting")
        row["priority"] = "high" if severity in ("critical", "high") else "normal"
        yield row


def _sarif(text: str) -> Iterable[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    for run in data.get("runs", []) or []:
        rules = {r.get("id") or "": r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for result in run.get("results", []) or []:
            rule_id = result.get("ruleId") or ""
            rule = rules.get(rule_id, {})
            message = (result.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text", "")
            locations = result.get("locations") or [{}]
            uri = ((locations[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri", "")
            level = (result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning").lower()
            row = _row(uri, f"sarif:{rule_id}", f"sarif:{rule_id}", f"Confirm: {message[:160]}")
            row["priority"] = "high" if level in ("error", "critical", "high") else "normal"
            yield row


def _ffuf(text: str) -> Iterable[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    for result in data.get("results", []) or []:
        yield _row(result.get("url") or "", f"ffuf:{result.get('status')} len={result.get('length')}", "ffuf",
                   "Decide whether the discovered path exposes a distinct behaviour versus the default")


def build(scope, exports: list[str]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    sources: list[dict[str, str]] = []
    for name in exports:
        raw = read_scoped(scope, name, limit=MAX_EXPORT_BYTES)
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        sources.append({"path": name, "sha256": _sha256(text)})
        lowered = text.lstrip()[:1]
        if name.endswith(".jsonl"):
            produced = _nuclei(text)
        elif name.endswith(".sarif") or (name.endswith(".json") and '"runs"' in text[:2000]):
            produced = _sarif(text)
        elif name.endswith(".json"):
            produced = _ffuf(text)
        else:
            produced = ()
        rows.extend(produced)

    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for row in rows:
        key = (row["asset"], row["observation"], row["source"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(row)

    for index, row in enumerate(deduped, start=1):
        digest = hashlib.sha256(f"{row['asset']}|{row['observation']}".encode()).hexdigest()[:10]
        row["surface_id"] = f"SURF-{index:04d}-{digest}"

    return {"version": LEDGER_VERSION, "sources": sources, "surfaces": deduped}


def markdown(ledger: dict[str, Any]) -> str:
    lines = [
        "# Surface ledger",
        "",
        f"Candidates: {len(ledger['surfaces'])} · sources: {len(ledger['sources'])}",
        "",
        "| Surface | Asset | Observation | Source | Verdict |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in ledger["surfaces"]:
        asset = row["asset"].replace("|", "\\|")
        observation = row["observation"].replace("|", "\\|")
        lines.append(f"| {row['surface_id']} | {asset} | {observation} | {row['source']} | {row['verdict']} |")
    lines += ["", "Every `pending` row must end `confirmed`, `refuted` or `unresolved` with an oracle and evidence.", ""]
    return "\n".join(lines)
