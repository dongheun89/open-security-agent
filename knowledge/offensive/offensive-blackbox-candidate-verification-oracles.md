---
id: "offensive-blackbox-candidate-verification-oracles"
domain: "offensive"
title: "Black-box candidate verification: non-LLM oracles and verdicts"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG v4.2 / OWASP ASVS 5.0 / NIST SP 800-115 / FIRST CVSS v4.0"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-200", "CWE-697", "CWE-1164"]
owasp_ids: ["A02:2025", "A04:2025"]
asvs_chapters: ["V16", "V8", "V7"]
attack_ids: ["T1595", "T1190", "T1078"]
related_ids: ["offensive-active-enumeration-service-discovery", "offensive-web-application-assessment", "offensive-reporting-severity-retest", "offensive-blackbox-scanner-surface-ledger", "detection-detection-contract"]
---
# Black-box candidate verification: non-LLM oracles and verdicts

## Control objective

In a black-box engagement the target is observed only through its external behaviour. A scanner reports a *candidate*: a version match, a reflected parameter, a directory, an endpoint that answered differently. A candidate is not a finding. This note defines the step that turns candidates into findings with **independent, non-LLM oracles**: a deterministic signal that the model did not produce and cannot talk its way past.

The objective: every in-scope candidate ends with a **verdict backed by an oracle** — `confirmed`, `refuted`, or `unresolved` with the missing environment — and never with prose that merely repeats the scanner.

## Architecture and review signals

- Scanner output treated as findings. Version-to-CVE matches, "possible" flags and template hits are hypotheses until the condition is reachable and observable in this configuration.
- A model-only verdict: the agent "believes" the exploit works because the response looked like the reference. Without an oracle, confidence is not evidence.
- Candidate sets that silently shrink. A surface disappears between recon and report with no verdict and no reason.
- Control-free testing: a positive result is recorded without a negative control that should *not* show the weakness.
- Non-reproducible evidence: no request/response pair, no timestamp, no hash, no environment note.

## Oracle classes

Pick the cheapest oracle that can decide the hypothesis. Prefer oracles that cannot be confused by the model's wording.

| Oracle | Decides | How to build it (safe) | Failure modes |
| --- | --- | --- | --- |
| **Differential** | Does the response differ between two conditions that must be equal (or unequal)? | Send the same request twice changing one variable (role, object id, header, parameter encoding) and compare status, length, normalized body, headers and timing. | Cache and CDN variation; A/B features; personalization; unnormalized whitespace. Disable cache where the scope permits and normalize before comparing. |
| **Control-comparison** | Is the observed behaviour caused by the weakness? | A negative control: the same operation in a context that must not show the weakness (public resource, own account, fixed input). | The control uses a different code path or different rate-limit bucket. |
| **Out-of-band (OOB)** | Did the target actually process the payload (DNS/HTTP callback)? | A unique hostname/token per test through an OOB collector you control; one callback proves processing, its absence does not by itself prove safety. | Egress blocked; callbacks delayed; shared collector poisoning. Correlate by unique token and time. |
| **State/canary** | Did the state change (record created, value updated, permission changed)? | Compare read-before and read-after through the same interface; use a dedicated test object. | Caching; eventual consistency; another test mutating the same object. Serialize state tests. |
| **Timing** | Does execution time depend on the injected condition? | Multiple samples per condition, statistical comparison, same network path, same payload size. | Jitter, retries, shared load. Timing alone is weak evidence; corroborate with differential. |
| **Reproduction signature** | Is the documented signature present and stable? | Re-run the minimal proof N times; record the stability. | Flaky target; rate limiting; state from a previous run. |

A verdict may combine oracles: a differential plus a state canary is stronger than either alone.

## Verdict model

Each candidate reaches exactly one state, recorded in the coverage ledger:

- `confirmed` — an oracle reproduced the condition; the evidence holds the oracle class, the exact requests, the responses it judged and the environment.
- `refuted` — the oracle repeatedly showed the condition absent (or a control proved the observation benign). Record why the scanner flagged it.
- `unresolved` — the environment prevented a decision (auth unavailable, egress blocked, rate limit, out-of-window). Record **what evidence would settle it** and keep it visible in the report. Unresolved is a first-class outcome, not a failure to hide.

No fourth state. "Potential", "likely" and "informational-only" do not close a candidate.

## Operating sequence

1. **Normalize the candidate**: source (scanner, template, test), target surface, parameter/object, expected observable.
2. **Form the hypothesis** and the falsifiable prediction: "if the condition holds, the oracle will show X and the control will not".
3. **Choose the cheapest oracle** that can decide it.
4. **Run the test and the control**, capture both, normalize.
5. **Assign the verdict**, attach evidence, and either close or promote to a chain step.
6. **Promote**: a confirmed candidate is a new capability; ask what it unlocks (data read, identity change, file write, callback) and queue the adjacent tests. This is how chains begin.

## False-positive gates

Before `confirmed`, require all of:

1. **Baseline equal**: the test and the control differ only by the variable under test.
2. **Reproduction**: the oracle result repeats under the same conditions (or the state change is directly observed).
3. **Minimal proof**: the proof is the smallest request/response that demonstrates the condition, and it does not itself damage the target.
4. **Environment note**: time, target revision where known, path, rate, and any precondition (session, role, data) needed to reproduce.
5. **Severity honesty**: score the confirmed condition, not the scanner's generic template. Reachability, effective authority and environmental mitigations go into the vector and the notes.

## Defensive pattern

Make the oracle visible to defenders: each confirmed finding names the detection that should have fired (WAF rule, application log, SIEM correlation, EDR). A finding without its detection is half a deliverable. Where no detection exists, that absence is itself a finding for the Blue team.

## Verification and retest

The retest re-runs the exact oracle and the exact control after the fix. `refuted` must flip to `confirmed` (the control now shows the weakness gone) and the evidence must be new. Keep the original oracle and the new one side by side; a fix proven by the model's opinion is not a retest.

## Primary references

- [OWASP WSTG — Testing for vulnerabilities](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST SP 800-115 — Technical guide to information security testing](https://csrc.nist.gov/pubs/sp/800/115/final)
- [FIRST CVSS v4.0](https://www.first.org/cvss/v4-0/specification-document)
- [MITRE ATT&CK — Exploit public-facing application (T1190)](https://attack.mitre.org/techniques/T1190/)

## Related reading (community practice, not normative)

The oracle-first pattern is visible in open autonomous pentest projects such as Pentest-Swarm-AI (non-LLM verification oracles, OOB/differential/timing) and pentest-ai (independent oracle deciding the verified verdict). They are cited as design references; the normative sources remain the standards above.
