#!/usr/bin/env python3
"""Build a black-box surface ledger from scanner exports.

Reads nuclei JSONL, SARIF 2.1.0 and ffuf JSON, normalizes candidates into one
row per surface + hypothesis, deduplicates, and writes a JSON ledger plus a
Markdown summary. No network access, no target interaction: this tool only
transforms files the operator already collected.

Usage:
    python3 tools/scanner_surface_ledger.py --out ledger.json \
        nuclei.jsonl report.sarif ffuf.json --md ledger.md

Every row starts with verdict "pending"; the operator (or the agent) fills
verdict/oracle/evidence after running the verification oracle.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Iterable

LEDGER_VERSION = 1


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def _nuclei(path: Path) -> Iterable[dict[str, Any]]:
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        asset = item.get("matched-at") or item.get("host") or ""
        template = item.get("template-id") or ""
        name = info.get("name") or template
        sev = (info.get("severity") or "info").lower()
        row = _row(
            asset,
            f"nuclei:{template} ({sev})",
            f"nuclei:{template}",
            f"Confirm {name} ({sev}) by oracle before reporting",
        )
        row["priority"] = "high" if sev in ("critical", "high") else "normal"
        yield row


def _sarif(path: Path) -> Iterable[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    for run in data.get("runs", []) or []:
        rules = {(r.get("id") or ""): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for result in run.get("results", []) or []:
            rule_id = result.get("ruleId") or ""
            rule = rules.get(rule_id, {})
            msg = (result.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text", "")
            locs = result.get("locations") or [{}]
            uri = ((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri", "")
            level = (result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning").lower()
            row = _row(uri, f"sarif:{rule_id}", f"sarif:{rule_id}", f"Confirm: {msg[:160]}")
            row["priority"] = "high" if level in ("error", "critical", "high") else "normal"
            yield row


def _ffuf(path: Path) -> Iterable[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    for r in data.get("results", []) or []:
        url = r.get("url") or ""
        status = r.get("status")
        length = r.get("length")
        row = _row(
            url,
            f"ffuf:{status} len={length}",
            "ffuf",
            "Decide whether the discovered path exposes a distinct behaviour (differential vs the default)",
        )
        yield row


def build(paths: list[Path]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    sources = []
    for path in paths:
        if not path.is_file():
            print(f"skip (missing): {path}", file=sys.stderr)
            continue
        sources.append({"path": str(path), "sha256": _sha256(path)})
        suffix = path.suffix.lower()
        if suffix == ".jsonl":
            rows.extend(_nuclei(path))
        elif suffix == ".sarif" or (suffix == ".json" and _looks_sarif(path)):
            rows.extend(_sarif(path))
        elif suffix == ".json":
            rows.extend(_ffuf(path))
        else:
            print(f"skip (unknown format): {path}", file=sys.stderr)

    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for row in rows:
        key = (row["asset"], row["observation"], row["source"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(row)

    for i, row in enumerate(deduped, start=1):
        digest = hashlib.sha256(f"{row['asset']}|{row['observation']}".encode()).hexdigest()[:10]
        row["surface_id"] = f"SURF-{i:04d}-{digest}"

    return {"version": LEDGER_VERSION, "sources": sources, "surfaces": deduped}


def _looks_sarif(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return False
    return isinstance(data, dict) and "runs" in data and isinstance(data["runs"], list)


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
        obs = row["observation"].replace("|", "\\|")
        lines.append(f"| {row['surface_id']} | {asset} | {obs} | {row['source']} | {row['verdict']} |")
    lines += [
        "",
        "Every `pending` row must end `confirmed`, `refuted` or `unresolved` with an oracle and evidence.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a black-box surface ledger from scanner exports.")
    parser.add_argument("inputs", nargs="+", type=Path, help="nuclei JSONL, SARIF or ffuf JSON files")
    parser.add_argument("--out", type=Path, required=True, help="ledger JSON output path")
    parser.add_argument("--md", type=Path, help="optional Markdown summary output path")
    args = parser.parse_args()

    ledger = build(list(args.inputs))
    args.out.write_text(json.dumps(ledger, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out} ({len(ledger['surfaces'])} surfaces)")
    if args.md:
        args.md.write_text(markdown(ledger), encoding="utf-8")
        print(f"wrote {args.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
