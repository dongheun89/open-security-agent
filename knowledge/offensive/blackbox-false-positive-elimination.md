---
id: "offensive-blackbox-false-positive-elimination"
domain: "offensive"
title: "False-positive elimination by finding class"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / FIRST CVSS v4.0"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1059", "CWE-697"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1190"]
related_ids: ["offensive-blackbox-candidate-verification-oracles", "offensive-blackbox-test-matrix", "offensive-reporting-severity-retest"]
---
# False-positive elimination by finding class

## Control objective

Most scanner noise is not random: it clusters into a few classes, each with a known disproof. This note gives the disproof for each class so a candidate can be refuted with evidence instead of quietly dropped. A refuted candidate with the disproof is a coverage result; a dropped candidate is a gap.

## Classes and disproofs

### Version-match (CVE/exploit signature)
- **FP**: the banner or readme shows a version associated with a CVE, but the build is back-ported or the vulnerable module is disabled.
- **Disproof**: confirm the specific condition (module loaded, endpoint reachable, feature enabled), not the version. Attempt the safe proof once; if the condition is absent, refute with the evidence of the absence.

### Template/signature hit (nuclei and friends)
- **FP**: the HTTP signature matches a generic pattern (title, header, error page) without the vulnerability.
- **Disproof**: re-run the template request and compare with a control; a signature that only echoes the payload proves reflection, not execution. Mark `refuted` with the control result.

### Reflection
- **FP**: the payload appears in the response but encoded or inert.
- **Disproof**: show the context (HTML/JS/attribute/URL), the encoding applied, and that no script context executes; use the inert marker test.

### Redirect
- **FP**: a 301/302 with the payload in the `Location` does not imply open redirect unless the target host is actually used.
- **Disproof**: follow the redirect from a browser/HTTP client, show the final host; a redirect to the same site or to a trusted allowlist is not a finding.

### Timing-only injection
- **FP**: one slow response from jitter, load or a retried request.
- **Disproof**: multiple samples per condition, same payload size, statistical comparison; a timing finding needs a corroborating differential or boolean proof.

### Error-based
- **FP**: a generic 500 from the framework, not from the injected syntax.
- **Disproof**: compare the error with a control (e.g., the same request with a benign value); a 500 that appears for all values is a stability issue, not injection.

### Access-control difference
- **FP**: a different response (status, content) because the object does not exist or belongs to a different flow, not because of missing authorization.
- **Disproof**: create the object under two owners; compare own vs foreign with the same session. A 404 for the foreign object where 403 is expected is still a denial; document which.

### Authentication difference
- **FP**: the login page returns the same 200 for wrong and right credentials because the response is asynchronous (JS-driven login).
- **Disproof**: test the login API directly; compare response bodies/status of the API, not the HTML shell.

### Rate-limit absence
- **FP**: the WAF/edge rate-limits but the origin does not, or vice versa.
- **Disproof**: test through the same path the attacker would use; a limit at the CDN does not protect the origin if the origin is reachable.

### Cookie/session flags
- **FP**: the flag is set on a different cookie or on a different host.
- **Disproof**: record the exact `Set-Cookie` per host and per cookie name.

### Subdomain takeover
- **FP**: the CNAME points to a provider that does not allow claiming, or the provider verifies ownership by DNS TXT.
- **Disproof**: attempt the claim in a provider account (trial) and record the verification step; if TXT is required, it is an orphan configuration (still a finding for cleanup, not a takeover).

### SSRF
- **FP**: the app fetches only allowlisted internal services, or the callback came from your own client.
- **Disproof**: unique OOB token per request, callback source IP and timestamp; absence of callback does not prove safety if egress is filtered (mark `unresolved`).

### Upload
- **FP**: the file is stored but never served or executed.
- **Disproof**: fetch the stored file and show its content type and execution context; storage alone is a lower-severity finding.

### Business logic
- **FP**: the "race" was sequential because of client-side concurrency.
- **Disproof**: server-side timing evidence (two accepted transitions with overlapping timestamps) or a canary object count.

### Cloud/IAM
- **FP**: the permission exists in policy but a service control denies it.
- **Disproof**: the API call result once, with the exact error; a policy-only finding is a review result, not a confirmed exploit.

## Rules

1. **Refute with evidence, never with a feeling.** The disproof is a request/response pair, a control result or a state observation.
2. **Unresolved is not refuted.** If the environment prevents the disproof, record what would settle it.
3. **Keep the scanner's original claim** in the row, so the refutation can be audited later.
4. **Recurring classes are tool bugs.** If a scanner repeatedly produces the same false class, record it and tune the template.

## Primary references

- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [FIRST CVSS v4.0](https://www.first.org/cvss/v4-0/specification-document)
- [CWE-1059: Incomplete Documentation](https://cwe.mitre.org/data/definitions/1059.html)

## Related reading (community practice)

The disproof patterns are collected from WSTG, PortSwigger Academy labs and widely used scanners' "false positive" guidance. The normative criterion remains the oracle verdict.
