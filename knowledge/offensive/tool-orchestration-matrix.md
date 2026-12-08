---
id: "offensive-tool-orchestration-matrix"
domain: "offensive"
title: "Tool orchestration matrix for black-box engagements"
source_url: "https://www.kali.org/tools/"
source_version: "Kali Linux rolling (2026) / NIST SP 800-115 / OWASP WSTG 4.2"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1059"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1046", "T1190"]
related_ids: ["offensive-blackbox-scanner-surface-ledger", "offensive-blackbox-candidate-verification-oracles", "offensive-active-enumeration-service-discovery"]
---
# Tool orchestration matrix for black-box engagements

## Control objective

One tool per question. The matrix maps each black-box question to the tool that answers it, the evidence it produces, the safe default and the oracle that validates its output. Tools are instruments of the ledger, not the verdict.

## Matrix

### Reachability and services

| Question | Tool | Evidence | Safe default |
| --- | --- | --- | --- |
| Which hosts/ports answer? | `nmap` (`-sV -sC`), `masscan`, `rustscan` | XML export, per-host service table | Rate limited; `-T3` unless the window allows more |
| Which HTTP services are live? | `httpx`, `naabu` | Status, title, tech, TLS, headers | Follow one redirect level; record the final URL |
| Which vhosts answer on an IP? | `ffuf` (Host: wordlist), `httpx` (`-http2`) | Response diff against the default vhost | One IP at a time; record the Host used |
| TLS/certificate posture | `testssl.sh`, `sslyze`, `openssl s_client` | Protocol list, cipher list, certificate chain/dates | Read-only; no downgrade tests on production |

### Name space and content

| Question | Tool | Evidence | Safe default |
| --- | --- | --- | --- |
| Which subdomains exist? | `subfinder`, `amass`, `crt.sh` | Resolved names + CNAME + IP | Passive first; brute only inside the scope |
| Which paths/dirs exist? | `ffuf`, `feroxbuster`, `gobuster` | Status/length per path | Wordlist matched to stack; rate limited |
| Which parameters exist? | `arjun`, `katana` (crawl), manual | Parameter list per endpoint | One request per candidate |
| Which JS bundles leak? | `katana`, manual `*.js.map` | Source-map hash, endpoint list | Never execute target JS in your browser session |

### Signature checks (candidates, not findings)

| Question | Tool | Evidence | Oracle |
| --- | --- | --- | --- |
| Known CVE/template signature? | `nuclei` | Template id, matched request/response | Differential or state oracle before `confirmed` |
| Web server misconfig? | `nikto` | Finding line + request | Manual confirmation |
| WordPress surface? | `wpscan` | Users, plugins, versions | Version-only stays `pending` |
| Default credentials? | product docs + one login | Response of the single attempt | Never spray; one attribute |
| Injection? | `sqlmap` (safe flags), `dalfox`, `commix` | Boolean/time diff, payload/response | Baseline + control per payload |

### Access control

| Question | Tool | Evidence | Oracle |
| --- | --- | --- | --- |
| Object-level authorisation | Manual replay, `authz-replay` | Two sessions, same object id | Differential (own vs other) |
| Route vs role matrix | Route extraction + requests per role | Status per role per route | Control: role that must be denied |
| Forced browsing | `ffuf` on the authenticated cookie jar | Status of admin routes with a regular session | Control: admin session |

### Infrastructure and cloud

| Question | Tool | Evidence | Oracle |
| --- | --- | --- | --- |
| Container/K8s posture | `kubescape`, `kube-bench`, `trivy` | Report + resource | Manual confirmation of the reachable condition |
| Cloud posture | `prowler`, `scoutsuite` | Finding + ARN | Read-only API call to confirm |
| Secrets in artifacts | `gitleaks`, `trufflehog` | Match + location | Confirm the secret is live only if the scope permits |
| Dependencies | `trivy`, `osv-scanner`, `grype` | CVE + package + version | Reachability review |

### Out-of-band and evidence

| Question | Tool | Evidence | Safe default |
| --- | --- | --- | --- |
| Did the target process the payload? | `interactsh-client`, your collector | Unique token callback + timestamp | Unique token per test |
| What exactly went over the wire? | `mitmproxy`, `curl -v`, browser devtools | Request/response pair | Redact secrets at capture |
| Reproducible diff | `diffoscope`, normalized JSON compare | Before/after | Normalize whitespace/headers |

## Rules

1. **One tool, one question.** Do not let `nuclei` decide a finding that needs a differential.
2. **Evidence at capture.** Every command's output is stored with the command line, time, target and hash.
3. **Safe defaults.** Rate limits, one redirect, no destructive verbs, no spray. The engagement's window and rate override the defaults only in writing.
4. **Tool output normalizes into the ledger.** The tool's finding line becomes a ledger row with a hypothesis and a verdict.
5. **Detection pairing.** Each tool run is also a detection test: record whether the target's monitoring saw it.

## Defensive pattern

The matrix doubles as a detection checklist: a defender should expect these tools' traffic shapes on the monitored segment. Rate-limited, authenticated scans and alert coverage are the controls.

## Verification

Re-run the exact tool invocation from the evidence and compare the normalized output. A tool result that cannot be reproduced is a candidate, not evidence.

## Primary references

- [Kali Linux tools](https://www.kali.org/tools/)
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [ProjectDiscovery — nuclei](https://docs.projectdiscovery.io/tools/nuclei/overview)

## Related reading (community practice)

The category → agent → tool matrix pattern is used by pentest-ai-agents; the safe-verification and chain libraries by Pentest-Swarm-AI; the receipt/audit approach by clawdstrike and Argus. Design references only.
