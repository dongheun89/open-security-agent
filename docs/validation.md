# Validation

## What is measured

| Surface | Reproduction |
| --- | --- |
| English knowledge | `python tools/verify_release.py` verifies links, 151 document hashes, and 103 labeled keyword queries. Tests check first results and CWE mappings across OWASP ASVS 5.0 and CWE Top 25 domains. |
| Test suite | `python -m unittest discover -s tests` runs 182 tests on Linux (Python 3.11 and 3.12) and Windows in CI on every push, alongside CodeQL. |
| Assessment and reports | `assess`, `findings-report` and `fixes-report` are tested end to end through the CLI: findings from every analyzer, line-independent identifiers, a real fix counted only when the file changed, HTML escaping, no external requests, and no source or secret in the output. Live examples: [findings](https://opensec.bernardoiannini.com/reports/juice-shop-findings.html), [fixes](https://opensec.bernardoiannini.com/reports/dvpwa-fixes.html). |
| Access control and taint | `route-audit` and `taint-slice` are measured on five public applications at pinned commits, every finding classified by hand ([results](case-studies/static-access-control-and-taint.md)), and `python evaluation/vuln_benchmark.py --check evaluation/vuln-results.json` checks labeled static and loopback differential cases ([baseline](../evaluation/vuln-results.json)). |
| Assessment planner | CLI and MCP use the same implementation. Tests cover all area mappings, mode restrictions, missing inputs, and stale catalog detection. |
| Assessment evidence | The CLI and MCP check exact document digests and JSON pointers. Tests cover valid references, missing documents, missing pointers, duplicate keys in artifacts, and omission of private values. |
| Cited retrieval | Fifteen English cases verify exact and partial results, citation locators, domain restrictions, and abstention on irrelevant or underspecified input. A tampered source cannot be returned. |
| SOC telemetry | Tests cover both source formats, the digest and line trail, timestamp conversion, non-alert counts, field minimization, and scoped file access. |
| MCP stdio | CI runs the same resource and tool round-trip against SDK 1.29.0 and SDK 2.3.0. |
| Manifest retest | `python -m open_security_agent retest-manifests before/pod.json after/pod.json --scope examples` applies the 16-rule Linux policy profile to both inputs. The tests verify before/after hashes, matched observations, namespace or identity mismatches, scoped file reads, and data minimization. Before/after hashes and `input_sha256` cover the bytes of the file the operator named, including a YAML manifest that is normalized for the checks. |
| Gitleaks | CI runs the actual 8.30.0 binary on an inert fixture with a synthetic secret and on its clean counterpart. The test checks the redacted, normalized output and the evidence hash. |
| Report normalization | `python evaluation/evidence_benchmark.py` covers duplicate handling and source traceability on synthetic scanner outputs. |
| Retrieval latency | `python evaluation/benchmark.py` repeats the labeled queries against warm local SQLite. [Results](../evaluation/results.json) |
| Packaging | The [release workflow](../.github/workflows/publish-pypi.yml) checks the wheel and source distribution and runs the installed CLI outside the checkout. |

## Kubernetes policy benchmark

The [upstream Pod Security Admission suite](https://github.com/kubernetes/pod-security-admission/tree/10e6c1c6e18a2981bab6b401583650caf6b10164/test/testdata/restricted/v1.35) supplies pass/fail labels. A Pod is flagged when at least one rule returns `review`. The runner reads the pinned Git objects, normalizes fixture names, and skips the Windows-only case. It reads manifests without applying them to a cluster. The evaluation uses 98 supported fixtures and one unsupported fixture.

| Profile | True positives | False positives | True negatives | False negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy | 11 | 0 | 22 | 65 | 100% | 14.47% |
| Linux policy | 76 | 0 | 22 | 0 | 100% | 100% |

The Linux policy profile implements the Restricted checks that apply to Linux Pods, including AppArmor profiles and annotations, SELinux options, the safe sysctl set, and probe and lifecycle host overrides. Earlier releases missed those four checks and flagged one multi-source volume; the per-rule history is in Git. The same code also classifies every supported fixture in the upstream Restricted v1.31, v1.32 and v1.34 suites correctly; run the benchmark with `--suite` to reproduce. A perfect score on a public suite is a regression floor, not a claim of complete coverage. The corpus measures policy labels on Kubernetes upstream test fixtures. Results do not measure production vulnerability detection, exploitability, or performance against other products. See the [per-fixture results](../evaluation/kubernetes-results.json).

```bash
git clone --depth 1 --branch v0.35.0 https://github.com/kubernetes/pod-security-admission.git /tmp/osa-kubernetes-fixtures
python -m pip install PyYAML==6.0.3
python evaluation/kubernetes_benchmark.py /tmp/osa-kubernetes-fixtures --check evaluation/kubernetes-results.json
```

## Evidence limits

A `corrected-declaration` transition means the same built-in rule observed a policy issue before and a passing declaration after. Workload behavior, effective deployment policy, reachability, and third-party scanner findings require their own evidence. Run authorized functional regressions in the owning application's test environment and attach results through the evidence workflow.

Canonical article IDs, catalog domains, filenames, skill names, and help text use English. Historical domain filters and MCP resource identifiers are accepted as aliases. The local installer writes the new English skill directories. Upgrades can leave older skill directories in place for manual review. The catalog checks language metadata, links, and digest parity. Editorial review can continue as domain guidance evolves.

## Independent Java cryptography cases

The offline cryptographic inventory is scored against all 482 Java cases in the crypto (CWE-327) and hash (CWE-328) categories of OWASP BenchmarkJava 1.2. Each case is one source file. Comments are excluded. A positive prediction requires a weak algorithm or mode signal for that category. Ground truth comes from the author's expected-results CSV at the pinned revision. [Labeled corpus](https://github.com/OWASP-Benchmark/BenchmarkJava/tree/cf1a3e951c25e07dee587d5d6f5474f22f81928c) · [Counts and disagreement IDs](../evaluation/owasp-crypto-results.json)

| Category | True positives | False positives | True negatives | False negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cipher and mode | 130 | 27 | 89 | 0 | 82.80% | 100% |
| Hash | 89 | 0 | 107 | 40 | 100% | 68.99% |

In case 00059 a property supplies the cipher transformation and the fallback mentions ECB. Case 00074 obtains a digest from a property whose fallback names SHA512. Scanning these literals alone cannot determine which value reaches the provider. For an actual Java review, resolve the configuration source, active overlay and precedence before deciding. When the property is unavailable, request the configuration revision and record the decision as unresolved. Preserve both the source and effective configuration hashes for retesting.

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git /tmp/osa-benchmark-java
python evaluation/owasp_crypto_benchmark.py /tmp/osa-benchmark-java --check evaluation/owasp-crypto-results.json
```

The script reads immutable blobs by commit, so working-tree edits cannot affect scores. It neither builds nor runs the Java application. The counts characterize candidate selection for two categories of one historical Java corpus. They do not measure post-quantum resilience, production vulnerability prevalence or competing agents. A fair product comparison still needs the same inputs, scope, resource budget, model and independent labels for each participant.

## Secret scanner benchmark

The secret-scan path is measured against Gitleaks' own test fixtures, pinned to
upstream commit `6eaad039603a4de39fddd1cf5f727391efe9974e` (v8.30.0), matching the
scanner version required by `open_security_agent/secret_scan.py`.

Run it with:

    git clone https://github.com/gitleaks/gitleaks.git /tmp/gitleaks
    git -C /tmp/gitleaks checkout 6eaad039603a4de39fddd1cf5f727391efe9974e
    python evaluation/secrets_benchmark.py /tmp/gitleaks

The committed baseline is evaluation/baselines/secrets.json. To check against the baseline, run:

  python evaluation/secrets_benchmark.py /tmp/gitleaks --gitleaks <path-to-gitleaks> --check evaluation/baselines/secrets.json

### Methodology and limits

- 214 fixtures are scanned. Each file is passed through `secret_scan.scan()`, which
  invokes the pinned Gitleaks 8.30.0 binary and returns only rule IDs, paths and counts.
  **No secret values are printed or stored.**
- 13 fixtures yield at least one finding; 139 are text files with zero findings.
- 62 fixtures are reported as unsupported with the message
  `"Gitleaks accepts one text file of at most 256 KiB"`. These are binary, archive
  (`.tar`, `.zip`, `.gz`, `.xz`, `.zst`, `.7z`) or otherwise non-text fixtures that the
  scanner rejects by design. They count as *unsupported*, not as misses.
- Symlinked fixtures are skipped by the scanner (`O_NOFOLLOW`).
- The 139 zero-finding text fixtures are **not yet compared** against Gitleaks'
  expected results, so this baseline measures *stability and reproducibility*, not
  recall. A follow-up should derive expected positives from Gitleaks' own assertions
  to distinguish clean files from misses.
- `--check` exits non-zero if any fixture's findings change, catching regressions.
