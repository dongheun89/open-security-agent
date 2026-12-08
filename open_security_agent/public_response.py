"""Review a supplied HTTP response or observe the root of one authorized HTTPS host."""
import hashlib
import http.client
import io
import json
import sys
import time
import ipaddress
import re
import socket
import ssl
from urllib.parse import urljoin, urlsplit

from . import finding

HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def review(status, headers):
    if type(status) is not int or not 100 <= status <= 599 or not isinstance(headers, list) or len(headers) > 100:
        raise ValueError("Invalid HTTP status or header list")
    values = {}
    for pair in headers:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not all(isinstance(s, str) for s in pair):
            raise ValueError("Expected a list of header name/value pairs")
        key, value = pair
        values.setdefault(key.lower(), []).append(value.strip())
    policies = values.get("content-security-policy", [])
    directives = [part.split() for policy in policies for part in policy.split(";")]
    ancestors = [d[1:] for d in directives if d and d[0].lower() == "frame-ancestors"]
    xfo = [v.upper() for v in values.get("x-frame-options", [])]
    if ancestors:
        framing = "restricted" if len(policies) == len(ancestors) == 1 and ancestors[0] in (["'none'"], ["'self'"]) else "review-policy"
    elif xfo in (["DENY"], ["SAMEORIGIN"]):
        framing = "restricted"
    else:
        framing = "review-policy" if xfo else "not-observed"
    cookies = []
    for cookie in values.get("set-cookie", []):
        attrs = {p.strip().lower() for p in cookie.split(";")[1:]}
        cookies.append({"secure": "secure" in attrs, "http_only": "httponly" in attrs,
                        "same_site_declared": bool(attrs & {"samesite=strict", "samesite=lax", "samesite=none"})})
    return {"schema": "open-security-agent/public-response@1", "phase": "black-box", "status": status,
            "framing": framing, "cookie_attributes": cookies, "hsts_header_observed": "strict-transport-security" in values,
            "cors_header_observed": "access-control-allow-origin" in values,
            "limits": "One response. Review framing on HTML documents and cookie purpose with the owner. Header presence alone does not establish policy effectiveness."}


def offline(raw):
    obj = finding.object_at(finding.parse(raw))
    if set(obj) != {"status", "headers"}:
        raise ValueError("Expected status and headers")
    return dict(review(obj["status"], obj["headers"]), artifact_sha256=hashlib.sha256(raw).hexdigest(), requests=0)


def observe(host):
    if not HOST.fullmatch(host):
        raise ValueError("Specify the authorized lowercase DNS hostname only")
    target = "https://" + host + "/"
    print(json.dumps({"operation": "public-response", "method": "HEAD", "target": target,
                      "request_budget": 1}), file=sys.stderr)
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for _, _, _, _, addr in addresses:
        ip = ipaddress.ip_address(addr[0])
        if not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None) or getattr(ip, "teredo", None):
            raise ValueError("Only publicly routed destinations are supported")
    family, kind, proto, _, address = addresses[0]
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.socket(family, kind, proto) as sock:
        sock.settimeout(5)
        sock.connect(address)
        with context.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            deadline = time.monotonic() + 5
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or len(raw) >= 65536:
                    raise ValueError("Response header budget exceeded")
                tls.settimeout(remaining)
                chunk = tls.recv(min(4096, 65536 - len(raw)))
                if not chunk:
                    raise ValueError("Incomplete HTTP response")
                raw.extend(chunk)
            first, fields = bytes(raw).split(b"\r\n", 1)
            match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", first)
            if not match:
                raise ValueError("Invalid HTTP response")
            status = int(match[1])
            try:
                headers = http.client.parse_headers(io.BytesIO(fields.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"))
            except http.client.HTTPException as exc:
                raise ValueError("Invalid HTTP headers") from exc
            if headers.defects or status < 200:
                raise ValueError("Incomplete or malformed final response")
            result = review(status, headers.items())
            redirect = "none"
            location = headers.get("Location")
            if 300 <= status < 400 and location:
                dest = urlsplit(urljoin(target, location))
                redirect = "same-origin" if (dest.scheme, dest.hostname, dest.port or 443) == ("https", host, 443) else "outside-scope"
            return dict(result, requests=1, method="HEAD", target=target, tls=tls.version(),
                        redirect=redirect, followed_redirect=False)
