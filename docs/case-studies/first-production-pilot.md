# First production pilot: a monorepo and its server

The first run of the toolkit on software in production, by its owner, on 2026-12-07 with version 0.13.0. The target was a private TypeScript monorepo (five applications and shared packages, 3,669 files in the first manifest) with its agent harness and the VPS that serves it. The target is private, so this page keeps only aggregate numbers: no names, paths, findings or configuration from it. Every number comes from the scanner's JSON, the auditors' records or the session history; estimates are marked.

The run combined `assess` with five auditor agents (identity, injection, business logic and privacy, infrastructure and supply chain, AI and harness) and four builder agents that applied the fixes, then a manual inspection of the production host. Wall-clock time was 6 h 49 min, including the waits for the owner.

## Precision: how far to trust a finding

All 28 actionable findings of the first scan were triaged one by one.

| Group | Findings | Real | False or right only out of context | Precision |
| --- | --- | --- | --- | --- |
| Agent permissions | 8 | 8 | 0 | 100% |
| Agent skill supply chain | 11 | 11 (one over-rated: an OS metadata file) | 0 | 100% |
| Agent hooks | 5 | 4 | 1 (a short inline hook that fails closed on purpose) | 80% |
| Weak algorithm | 3 | 0 | 3 (`!MD5`/`!3DES` exclusions in an nginx cipher list; SHA-1 required by the Have I Been Pwned range API) | 0% |
| Command injection | 1 | 0 | 1 (`RegExp.prototype.exec` read as `child_process.exec`) | 0% |
| **Total** | **28** | **23** | **5** | **82%** |
| Agent harness only | 24 | 23 | 1 | 96% |
| Application code only | 4 | 0 | 4 | 0% |

## Coverage: how much of what was real it found

| Source | Confirmed problems | Found by the scanner | Coverage |
| --- | --- | --- | --- |
| Five auditor agents | 50 | about 3, all in the agent harness | about 6% (estimate, matched by hand) |
| Production host | 5 | 0 | 0% (outside static analysis) |
| Scanner only | about 20 harness hygiene items no auditor listed | | its own contribution |

What the scanner did not see, all later confirmed with a test: an OAuth login that skipped two-factor authentication, an object reference that kept access through a document version (IDOR), a ReDoS, spreadsheet formula injection in a CSV export, an image decompression bomb, account-existence oracles, a socket that stayed open after logout, an incomplete data-deletion path, prompt injection into a chatbot through a profile field, an open metrics endpoint and a rate-limit bypass at the proxy. On the host: a data-retention job that had been failing for seven months, SSH accepting passwords (root included) and unencrypted database dumps.

The scanner's value in this run was the agent harness and the process (accepted risks with an expiry, the coverage ledger, the final report with hash-checked evidence), and speed: about 12 s per part.

## The "0 fixed" report

The first fixes report said 0 fixed and showed no rate, although 25 of the 28 actionable findings were gone. Three limits made the first scan incomplete: `discover` listed more than 500 entry points, `review-manifests` stopped after 2,000 JSON and YAML files (none of them Kubernetes), and one 820 KB file in a skill was above the 512 KB read limit. None of the three analyzers had a finding, but an incomplete run withheld every closure. Measured again part by part, from clean git copies (14 scans, all complete, about 2 min 44 s), every part with findings reached a 100% static closure rate.

## Before and after for the project

| Indicator | Before | After |
| --- | --- | --- |
| Actionable scanner findings | 28 | 0 |
| Auditor findings fixed | 0 of 50 | 45 of 50 (90%) |
| Production problems fixed | 0 of 5 | 2 of 5 (retention, SSH) |
| Final-report areas with verified evidence | 71% | 86% |
| Complete analyzer runs | 57% | 100% |
| High-severity production advisories (`pnpm audit`) | 4 | 3 |
| Automated tests | 2,649 | 2,651, all passing |

The nine sub-agents used 2.17 million tokens and 987 tool calls. The auditors ran in parallel for 9 to 12 minutes each and discarded 18% of their own candidates after trying to refute them.

## What changed in the toolkit because of this run

| Problem | Change |
| --- | --- |
| An incomplete analyzer with no finding hid every fix | Completeness is judged per analyzer (and per part); only that analyzer's findings become not verifiable |
| "0 fixed" with an empty rate | The headline says *Not verifiable: the scan was incomplete* with the analyzer and limit; `verification` in the JSON says which findings were checkable |
| Fixed, invisible limits | Each analyzer records `limits_reached`; `--max-manifest-files` and `--max-skill-file-kb` raise them |
| 2,000 non-Kubernetes files made `review-manifests` incomplete | Only files with a `kind` or `apiVersion` key count toward its budget |
| A large skill file made the scan incomplete | It is an `unaudited-large-file` finding to split or pin; OS metadata files are low severity |
| `discover` was incomplete when its sample list was full | Counts are complete; only an unread file makes it incomplete |
| `RegExp.exec` reported as command injection | A member `exec` call counts only on a `child_process` or `shelljs` binding |
| Cipher-list exclusions and HIBP SHA-1 reported as weak algorithms | Exclusions in cipher lists are ignored, SHA-1 next to the HIBP range API is protocol-required, ignore files are skipped |
| Finding IDs changed with the scope, so exceptions stopped matching | `--path-prefix` keeps repository-root paths; `--split` scans parts and merges them |
| Fourteen manual per-part runs | `assess --split 'apps/*,packages'` |
| Production was out of reach | `host-evidence` parses `sshd -T`, `ufw status verbose` and `ss -tlnH` output into findings |
| No plan before changes | `remediation-plan.md` lists every finding, what the scan does not cover and the delivery targets, and asks for approval |

Still open from this run: a hook that fails closed is still reported at its full severity, and the final report caps evidence at eight files.

## What to do differently next time

Scan by part from the first run and check `complete: true` before quoting any number. Collect host evidence in the first phase: three of the five most serious problems were on the server. Pair the scanner with reviewers for business logic, object-level authorization and data protection, which it does not cover.
