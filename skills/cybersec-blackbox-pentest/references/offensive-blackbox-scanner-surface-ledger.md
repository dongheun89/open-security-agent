---
id: "offensive-blackbox-scanner-surface-ledger"
domain: "offensive"
title: "From scanner exports to a surface ledger"
source_url: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html"
source_version: "SARIF 2.1.0 / Nuclei JSON / Nmap XML / OWASP WSTG 4.2"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1059", "CWE-200"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1046"]
related_ids: ["offensive-blackbox-candidate-verification-oracles", "offensive-active-enumeration-service-discovery", "offensive-tool-orchestration-matrix"]
---
# From scanner exports to a surface ledger

## Control objective

Scanners produce noise: duplicated hits, template matches on version strings, and findings that belong to a different asset. The engagement needs a single **surface ledger** — one row per externally visible surface — that survives from recon to report and proves that nothing was skipped.

## The ledger row

Each row is one surface and one hypothesis. Keep it machine-readable and private.

| Field | Meaning |
| --- | --- |
| `surface_id` | Opaque id (never the hostname alone; hosts change). |
| `asset` | Scheme, host, port, path, and the vhost/SNI used to reach it. |
| `observation` | What the scanner or the crawl saw (status, length, header, body fragment). |
| `source` | Tool and template/job id, or manual test name. |
| `hypothesis` | The condition to test, in falsifiable form. |
| `priority` | `critical`, `high`, `normal` — set by exposure and reachability, not by scanner severity. |
| `verdict` | `pending`, `confirmed`, `refuted`, `unresolved`. |
| `oracle` | Which oracle decided it (see the verification note) and the evidence reference. |
| `owner` | Who closes it. |
| `gap_reason` | Required when the verdict is not `confirmed`/`refuted`. |

## Normalization rules

1. **One tool, one question.** Nmap answers reachability and version; httpx answers HTTP liveness and headers; ffuf answers path discovery; nuclei answers signature checks. Do not let one tool's output justify another's verdict.
2. **Deduplicate by asset + observation**, not by tool. Two scanners reporting the same redirect are one surface.
3. **Version-only matches stay `pending`** until the condition is reachable and observed. A version string is a hypothesis, not a finding (see the active enumeration note).
4. **Exclude out-of-scope assets explicitly**, with the scope reference. An exclusion is a row, not a deletion.
5. **Record the export hash** (SHA-256) of every scanner artifact next to the run, so the report can be reproduced.

## Priority by exposure, not by scanner severity

Rank a row by: internet reachable > partner segment > authenticated user > internal. Then by authority of the exposed operation (read PII, write state, change identity, execute code). Scanner severity is a starting hint; the ledger's priority is the engagement's.

## Coverage accounting

The ledger is the coverage proof. At any moment, the answer to "what is left?" is a query over the verdicts:

- Every in-scope asset has at least one row.
- Every row ends `confirmed`, `refuted` or `unresolved` with a reason.
- Every `confirmed` row has an oracle and evidence.
- Every `unresolved` row states the evidence that would settle it.

A report that claims full coverage without a closed ledger is not credible, and the gap is the finding.

## Harness and safety

- **Scope fail-closed**: the target allowlist is checked before each request; a host outside the list is a hard stop, logged.
- **Rate and window**: the engagement's rate and window are enforced by the harness, not by the model's judgement. Slow down on fragile targets; record the rate.
- **One variable per test**: the ledger row and the request differ by one field; the control is recorded beside it.
- **Recording**: every request and response that decided a verdict is stored with timestamp and hash; secrets are redacted at capture time.

## Defensive pattern

The ledger is also the detector's checklist: for each confirmed row, the detection that should have fired is named; for each refuted row that should have fired anyway (the scanner was right about the surface), the missing detection is noted.

## Verification

Audit the ledger against the raw exports: every scanner hit appears in a row; every row's verdict is reproducible from its evidence. Run the same query a second time and compare — a row that changes verdict without new evidence is a process defect.

## Primary references

- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)
- [Nuclei templates and JSON output](https://docs.projectdiscovery.io/tools/nuclei/overview)
- [Nmap XML output](https://nmap.org/book/output-formats-xml-output.html)
- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)

## Related reading (community practice)

The scanner-to-agent handoff and the "candidate needs agent confirmation" pattern appear in open projects such as redamon and the pentest-ai agent maps. They inform the design; the standards above remain normative.
