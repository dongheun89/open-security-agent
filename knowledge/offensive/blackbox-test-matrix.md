---
id: "offensive-blackbox-test-matrix"
domain: "offensive"
title: "Black-box test matrix: every test, its oracle and its closure"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / OWASP ASVS 5.0 / OWASP API Security Top 10:2023 / MITRE ATT&CK v20.1"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-200", "CWE-284", "CWE-697"]
owasp_ids: ["A01:2025", "A02:2025", "A03:2025", "A04:2025", "A07:2025"]
asvs_chapters: ["V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10", "V11", "V12", "V13", "V14", "V16"]
attack_ids: ["T1190", "T1595", "T1046", "T1110", "T1552", "T1078", "T1557"]
related_ids: ["offensive-blackbox-candidate-verification-oracles", "offensive-blackbox-exploit-chain-catalog", "offensive-blackbox-scanner-surface-ledger", "offensive-blackbox-false-positive-elimination", "offensive-tool-orchestration-matrix"]
---
# Black-box test matrix: every test, its oracle and its closure

## Control objective

The matrix is the "nothing skipped" checklist for a black-box engagement. For every surface class it lists the concrete tests, the oracle that decides each one, the evidence to keep and the closure rule. A test is not done when it "looks fine"; it is done when an oracle assigned its verdict.

Legend: **O** = oracle class (D differential, C control-comparison, O≤ out-of-band, S state/canary, T timing, R reproduction). **Closure** = the only acceptable end state.

## 1. HTTP and transport

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Method matrix (GET/POST/PUT/PATCH/DELETE/OPTIONS/TRACE) | D | status per method, `Allow` header | D equal across methods that must behave the same |
| Host-header routing / vhost | D | response per `Host` value | D isolates the vhost-specific behaviour |
| Path normalization (`//`, `./`, `%2e`, `;`, `%00`) | D | status/length per encoding | D equal where the server must normalize |
| HTTP/1.1 vs HTTP/2 desync (CL.TE, TE.CL) | T | two responses vs one, timing | T stable, or R shows desync |
| Content-type confusion | D | body parsed vs rejected | D equal for the same payload |
| Range/partial responses | D | 206 vs 200, content | D equal |
| TLS protocols/ciphers | R | handshake evidence | R reproducible |

## 2. Authentication

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Login: SQLi/NoSQLi in user/pass | D+T | baseline vs payload response | D equal to baseline → refuted |
| Login: username enumeration | D | status/length/timing per known/unknown | D proves indistinguishable |
| Login: rate limit / lockout | R | repeated attempts, window | R shows the lockout exists |
| Password reset: token entropy/reuse | S | token before/after use | S shows invalidation |
| Password reset: user enumeration | D | response per existing/missing | D proves uniform |
| Password change requires current password | S | change with wrong current | S shows rejection |
| MFA: bypass via response manipulation | D | status with/without factor | D proves enforcement |
| OAuth/OIDC: redirect_uri, state, PKCE | D | token/code at the attacker redirect | D proves the allowlist |
| SAML: assertion signature | D | modified assertion accepted? | D proves rejection |
| Default credentials (documented) | R | one attempt on a lab instance | one attempt, never spray |

## 3. Session and cookies

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Session id rotation at login | S | id before/after login | S shows rotation |
| Cookie flags (HttpOnly/Secure/SameSite/scope) | R | set-cookie header | R reproducible |
| Session fixation (planted id authenticates) | S | planted id + login → same id works | S shows the fixation |
| Logout invalidates the session | S | old cookie after logout | S shows rejection |
| Cross-subdomain cookie sharing | D | cookie sent on sibling host | D proves the boundary |
| Token in URL/Referer | R | observed request | R reproducible |

## 4. Access control

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| IDOR: object id of another owner | D | own vs foreign object with own session | D proves the boundary |
| BFLA: privileged function with user role | D | route status per role | D proves the denial |
| Forced browsing of admin routes | D | status with a regular session | D proves the denial |
| Route × role matrix | D | status table | D consistent where policy requires |
| Cross-tenant read/write | D | two tenants, same local id | D proves isolation |
| Method override / verb tampering | D | status per method | D equal |

## 5. Injection

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| SQLi: boolean, time, union, stacked | D+T | response/timing vs baseline; control payload | D equal and T stable → refuted |
| NoSQLi (`$where`, `$ne`, operators) | D | response diff | D proves |
| Command injection | O≤ | callback token from the target | O≤ callback or no processing |
| SSTI | D | rendered vs literal payload | D proves evaluation |
| LDAP/XPath injection | D | bind/response diff | D proves |
| Header/CRLF/log injection | D | response header/body change | D proves reflection |
| Deserialization | O≤ | callback/sleep marker | O≤ only; no command |

## 6. Cross-site scripting

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Reflected XSS | D+R | payload rendered inert marker | D shows encoding |
| Stored XSS | S | write then read the same value | S shows storage |
| DOM XSS (source/sink) | R | browser console marker | R reproducible |
| CSP effectiveness | R | blocked inline/script | R shows the policy |
| Sanitizer bypass (context/encoding) | D | mutation accepted | D proves |

## 7. Server-side request forgery

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| SSRF to your OOB collector | O≤ | unique token callback | callback or no processing |
| Metadata endpoint (scope permitting) | D | response content | D proves reachability |
| Redirects / protocol handlers | O≤ | callback from the redirect | O≤ |
| DNS rebinding / allowlist bypass | O≤ | callback with the rebinding host | O≤ |

## 8. File handling

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Upload: extension/MIME mismatch | S | file stored, then fetched | S shows storage and serving |
| Polyglot (valid header + script) | S | fetched response type | S proves |
| Path traversal in filename/download | D | file outside the base fetched | D proves |
| Download IDOR | D | another owner's file | D proves |
| Archive extraction (zip-slip) | S | file written outside | S proves |

## 9. Business logic

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Race: concurrent state transition | S | count of accepted transitions | S proves non-atomicity |
| Price/quantity manipulation | D | server-computed total | D proves recomputation |
| Coupon/credit reuse | S | reuse after consumption | S shows rejection |
| Sequence/state machine bypass | S | step skipped | S proves |
| Negative/zero values | D | accepted | D proves validation |

## 10. API surface

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| GraphQL introspection / batching / depth | D | schema, batched response | D proves the control |
| gRPC method enumeration | D | method exists/denied | D |
| WebSocket authorization | S | message effect per role | S |
| Mass assignment | S | extra field effect on own profile | S |
| Rate limit per principal | R | window per user | R shows enforcement |

## 11. Client-side and browser

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| CORS with credentials | D | `Access-Control-Allow-Origin` + credentials | D proves the policy |
| Clickjacking (XFO/CSP frame-ancestors) | R | headers + rendered frame | R reproducible |
| postMessage origin check | R | message accepted from foreign origin | R |
| DOM clobbering / prototype pollution | R | behaviour in a lab page | R |
| Source-map / bundle disclosure | R | `.map` fetched, endpoints listed | R |

## 12. Infrastructure and cloud

| Test | O | Evidence | Closure |
| --- | --- | --- | --- |
| Exposed services (banners, versions) | R | banner + one safe request | R |
| Anonymous enumeration (LDAP/SMB/SNMP) | C | one query returning data | one query |
| Version → CVE confirmation | D | the condition reachable | D |
| Cloud metadata access | D | token endpoint once (read-only) | D |
| Bucket/object listing | D | listing enabled | D |
| K8s API anonymous | D | resources listed | D |

## Closure rule

Every row ends `confirmed` (with oracle + evidence), `refuted` (with the oracle that disproved it) or `unresolved` (with the missing evidence named). The matrix is not a menu to skip: a row with no verdict is a coverage gap reported as such.

## Primary references

- [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)

## Related reading (community practice)

Exhaustive per-class checklists are assembled by WSTG, the PortSwigger Academy and community handbooks (e.g., Awesome-Cybersecurity-Handbooks, PayloadsAllTheThings). They are checklists, not oracles: every row still needs the oracle verdict defined by the verification note.
