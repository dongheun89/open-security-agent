"""Opt-in loopback differential authorization replay and offline capture evaluation.

Compares HTTP status, content type, and body digests across an owner principal, an
unauthenticated request, and peer principals on a local or explicitly authorized host.
Credentials are read from named environment variables at runtime; request headers and
response bodies are never written to the output.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
from urllib.parse import urlsplit

from . import finding

SPEC_SCHEMA = "open-security-agent/authz-spec@1"
CAPTURE_SCHEMA = "open-security-agent/authz-capture@1"
OUT_SCHEMA = "open-security-agent/authz-replay@1"
METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}\Z")
ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{1,127}\Z")
PATH_RE = re.compile(r"^/[^\s\r\n]{0,512}\Z")
MAX_CASES = 50
MAX_BODY_IN = 4096
MAX_BODY_READ = 65536
TIMEOUT = 5


def _kind_of_content_type(raw_ct):
    low = (raw_ct or "").split(";", 1)[0].strip().lower()
    if "json" in low:
        return "json"
    if "html" in low:
        return "html"
    if low.startswith("text/"):
        return "text"
    return "other" if low else "none"


def _obs_record(status, content_type, body_bytes, body_sha256):
    if type(status) is not int or not (100 <= status <= 599):
        raise ValueError("Invalid HTTP status code")
    if type(body_bytes) is not int or body_bytes < 0:
        raise ValueError("Invalid body byte count")
    if not isinstance(body_sha256, str) or not finding.DIGEST.fullmatch(body_sha256):
        raise ValueError("Invalid body SHA-256 digest")
    kind = content_type if content_type in ("json", "html", "text", "other", "none") else _kind_of_content_type(str(content_type))
    return {
        "status": status,
        "content_kind": kind,
        "body_bytes": body_bytes,
        "body_sha256": body_sha256,
    }


def classify_case(case_id, method, path, owner_name, owner_obs, trials):
    """Compare owner observation against denied-principal trials without inspecting body text."""
    cid = finding.token(case_id)
    if method not in METHODS:
        raise ValueError(f"Case {cid}: unsupported HTTP method")
    if not isinstance(path, str) or not PATH_RE.fullmatch(path):
        raise ValueError(f"Case {cid}: path must start with '/' and contain no whitespace")

    owner_2xx = 200 <= owner_obs["status"] < 300
    comparisons = []
    unauth_hit = False
    cross_hit = False
    html_fallback = False

    for principal, obs in trials:
        pname = finding.token(principal)
        same_body = obs["body_sha256"] == owner_obs["body_sha256"] and obs["body_bytes"] > 0
        if not owner_2xx:
            state = "inconclusive"
        elif 200 <= obs["status"] < 300:
            if owner_obs["content_kind"] == "json" and obs["content_kind"] == "html":
                state = "html-fallback"
                html_fallback = True
            elif pname == "anonymous":
                state = "unauthenticated-2xx"
                unauth_hit = True
            else:
                state = "cross-principal-2xx"
                cross_hit = True
        elif obs["status"] in (401, 403, 404):
            state = "denied"
        elif 300 <= obs["status"] < 400:
            state = "redirected"
        else:
            state = "error-status"
        comparisons.append({
            "principal": pname,
            "status": obs["status"],
            "content_kind": obs["content_kind"],
            "body_bytes": obs["body_bytes"],
            "same_body_as_owner": same_body,
            "state": state,
        })

    if not owner_2xx:
        verdict, cwe, severity = "inconclusive-owner-not-2xx", None, "unrated"
    elif unauth_hit:
        verdict, cwe, severity = "unauthenticated-access", "CWE-862", "high"
    elif cross_hit:
        verdict, cwe, severity = "cross-principal-access", "CWE-639", "high"
    elif html_fallback:
        verdict, cwe, severity = "review-html-fallback", None, "low"
    else:
        verdict, cwe, severity = "enforced", None, "info"

    return {
        "id": cid,
        "method": method,
        "path": path,
        "owner": finding.token(owner_name),
        "owner_status": owner_obs["status"],
        "owner_content_kind": owner_obs["content_kind"],
        "verdict": verdict,
        "cwe": cwe,
        "severity": severity,
        "trials": comparisons,
    }


def _summarize(cases, mode, source_sha256, requests_sent):
    counts = {}
    findings = []
    for row in cases:
        v = row["verdict"]
        counts[v] = counts.get(v, 0) + 1
        if v in ("unauthenticated-access", "cross-principal-access"):
            findings.append({
                "id": row["id"],
                "verdict": v,
                "cwe": row["cwe"],
                "severity": row["severity"],
                "method": row["method"],
                "path": row["path"],
            })
    return {
        "schema": OUT_SCHEMA,
        "mode": mode,
        "source_sha256": source_sha256,
        "requests_sent": requests_sent,
        "case_count": len(cases),
        "finding_count": len(findings),
        "counts": dict(sorted(counts.items())),
        "findings": findings,
        "cases": cases,
        "basis": "Differential HTTP status, content-type, and body-digest comparison across synthetic principals. "
                 "Response bodies and credential headers are omitted. A 2xx response on a public or shared resource "
                 "still requires owner review of intended visibility.",
    }


def evaluate_capture(raw):
    """Evaluate a pre-recorded authz-capture@1 JSON artifact offline."""
    data = finding.object_at(finding.parse(raw))
    if data.get("schema") != CAPTURE_SCHEMA:
        raise ValueError(f"Expected {CAPTURE_SCHEMA}")
    raw_cases = finding.array_at(data.get("cases"))
    if not (1 <= len(raw_cases) <= MAX_CASES):
        raise ValueError(f"Capture must contain 1 to {MAX_CASES} cases")
    evaluated = []
    for item in raw_cases:
        obj = finding.object_at(item)
        owner = finding.object_at(obj.get("owner_response"))
        owner_obs = _obs_record(owner.get("status"), owner.get("content_type"),
                                owner.get("body_bytes"), owner.get("body_sha256"))
        trials = []
        for tr in finding.array_at(obj.get("denied_responses")):
            trobj = finding.object_at(tr)
            obs = _obs_record(trobj.get("status"), trobj.get("content_type"),
                              trobj.get("body_bytes"), trobj.get("body_sha256"))
            trials.append((trobj.get("principal"), obs))
        evaluated.append(classify_case(obj.get("id"), obj.get("method"), obj.get("path"),
                                       obj.get("owner", "owner"), owner_obs, trials))
    return _summarize(evaluated, "offline-capture", hashlib.sha256(raw).hexdigest(), 0)


def _resolve_target(base_url, allow_host=None):
    if not isinstance(base_url, str) or len(base_url) > 256:
        raise ValueError("Expected a bounded base_url")
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url must use http or https with an explicit host")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or (parsed.path not in ("", "/")):
        raise ValueError("base_url must not contain credentials, path, query, or fragment")
    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    authorized = allow_host.strip().lower() if isinstance(allow_host, str) and allow_host.strip() else None
    if authorized is not None and host != authorized:
        raise ValueError("Target host does not match --authorized-host")

    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("Could not resolve target host")
    for _, _, _, _, sockaddr in addresses:
        ip = ipaddress.ip_address(sockaddr[0])
        if (ip.is_multicast or ip.is_unspecified or ip.is_link_local
                or getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None) or getattr(ip, "teredo", None)):
            raise ValueError("Refusing link-local, metadata, multicast, or tunnelled address")
        if not ip.is_loopback and authorized is None:
            raise ValueError("authz-replay permits only loopback targets unless --authorized-host names the exact host")
    return parsed.scheme, host, port, addresses[0][4][0]


def _load_principals(raw_map, env):
    mapping = finding.object_at(raw_map)
    headers = {"anonymous": {}}
    for name, spec in mapping.items():
        pname = finding.token(name)
        if pname == "anonymous":
            raise ValueError("'anonymous' is reserved for unauthenticated requests")
        cfg = finding.object_at(spec)
        if set(cfg) != {"header", "env"}:
            raise ValueError(f"Principal {pname} must declare only 'header' and 'env' (never inline secrets)")
        hname, ename = cfg["header"], cfg["env"]
        if not isinstance(hname, str) or not HEADER_NAME.fullmatch(hname):
            raise ValueError(f"Principal {pname}: invalid HTTP header name")
        if not isinstance(ename, str) or not ENV_NAME.fullmatch(ename):
            raise ValueError(f"Principal {pname}: invalid environment variable name")
        secret = env.get(ename)
        if not secret or "\r" in secret or "\n" in secret:
            raise ValueError(f"Environment variable {ename} for principal {pname} is unset or invalid")
        headers[pname] = {hname: secret}
    return headers


def _send_pinned(scheme, host, port, pinned_ip, method, path, extra_headers, body_bytes):
    host_hdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    connect_host = pinned_ip
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(connect_host, port, timeout=TIMEOUT, context=ctx)
        # Validate TLS SNI against the logical hostname when connecting by resolved IP.
        raw_sock = socket.create_connection((connect_host, port), timeout=TIMEOUT)
        conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    else:
        conn = http.client.HTTPConnection(connect_host, port, timeout=TIMEOUT)
    try:
        hdrs = {"Host": host_hdr, "Connection": "close", "Accept": "application/json, text/plain, */*"}
        if body_bytes is not None:
            hdrs["Content-Type"] = "application/json"
        hdrs.update(extra_headers)
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        chunk = resp.read(MAX_BODY_READ + 1)
        if len(chunk) > MAX_BODY_READ:
            chunk = chunk[:MAX_BODY_READ]
        return _obs_record(resp.status, resp.getheader("Content-Type", ""), len(chunk),
                           hashlib.sha256(chunk).hexdigest())
    finally:
        conn.close()


def run_spec(raw, *, allow_host=None, environ=None):
    """Execute a bounded differential authorization spec against a loopback or explicitly authorized host."""
    env = os.environ if environ is None else environ
    data = finding.object_at(finding.parse(raw))
    if data.get("schema") != SPEC_SCHEMA:
        raise ValueError(f"Expected {SPEC_SCHEMA}")
    scheme, host, port, pinned_ip = _resolve_target(data.get("base_url"), allow_host=allow_host)
    principals = _load_principals(data.get("principals") or {}, env)
    raw_cases = finding.array_at(data.get("cases"))
    if not (1 <= len(raw_cases) <= MAX_CASES):
        raise ValueError(f"Spec must contain 1 to {MAX_CASES} cases")

    evaluated = []
    requests_sent = 0
    for item in raw_cases:
        obj = finding.object_at(item)
        cid = finding.token(obj.get("id"))
        method = str(obj.get("method", "GET")).upper()
        if method not in METHODS:
            raise ValueError(f"Case {cid}: unsupported HTTP method")
        path = obj.get("path")
        if not isinstance(path, str) or not PATH_RE.fullmatch(path):
            raise ValueError(f"Case {cid}: invalid path")
        owner_name = finding.token(obj.get("owner"))
        if owner_name not in principals or owner_name == "anonymous":
            raise ValueError(f"Case {cid}: owner must reference a configured non-anonymous principal")
        denied_names = [finding.token(p) for p in finding.array_at(obj.get("denied", ["anonymous"]))]
        if not denied_names or any(p not in principals or p == owner_name for p in denied_names):
            raise ValueError(f"Case {cid}: denied principals must be configured and distinct from owner")

        body_bytes = None
        if "body" in obj and obj["body"] is not None:
            body_bytes = json.dumps(obj["body"], separators=(",", ":")).encode("utf-8")
            if len(body_bytes) > MAX_BODY_IN:
                raise ValueError(f"Case {cid}: request body exceeds {MAX_BODY_IN} bytes")

        owner_obs = _send_pinned(scheme, host, port, pinned_ip, method, path, principals[owner_name], body_bytes)
        requests_sent += 1
        trials = []
        for dname in denied_names:
            obs = _send_pinned(scheme, host, port, pinned_ip, method, path, principals[dname], body_bytes)
            requests_sent += 1
            trials.append((dname, obs))
        evaluated.append(classify_case(cid, method, path, owner_name, owner_obs, trials))

    return _summarize(evaluated, "live-replay", hashlib.sha256(raw).hexdigest(), requests_sent)
