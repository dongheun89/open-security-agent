"""Read-only host evidence: turn the output of standard inspection commands into findings.

The commands run on the server by the owner, never by this tool:

    sshd -T                         > sshd.txt
    ufw status verbose              > ufw.txt
    ss -tlnH                        > listening.txt

This module only parses those text files. It opens no connection and executes nothing. Each finding names
the setting and the file line it came from, so it can be confirmed on the host and goes into the same
ledger as the static findings.
"""
import hashlib
import re

SCHEMA = "open-security-agent/host-evidence@1"
MAX_BYTES = 512 * 1024
SOURCES = ("sshd", "ufw", "listening")

# Ports of data stores and admin services that should not listen on every interface.
EXPOSED_SERVICES = {
    "5432": "PostgreSQL", "3306": "MySQL/MariaDB", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch",
    "5672": "RabbitMQ", "11211": "Memcached", "2375": "Docker API (no TLS)", "9090": "Prometheus",
    "9100": "node_exporter", "8500": "Consul", "2379": "etcd",
}
WILDCARD = ("0.0.0.0", "*", "[::]", "::")

SSHD_RULES = (
    ("passwordauthentication", lambda v: v == "yes", "high", "CWE-307", "ssh-password-login",
     "Password login is enabled. Set PasswordAuthentication no and use keys."),
    ("permitrootlogin", lambda v: v == "yes", "high", "CWE-250", "ssh-root-password-login",
     "Root can log in with a password. Set PermitRootLogin no (or prohibit-password)."),
    ("kbdinteractiveauthentication", lambda v: v == "yes", "medium", "CWE-307", "ssh-keyboard-interactive",
     "Keyboard-interactive login is enabled and can fall back to a password. Set KbdInteractiveAuthentication no."),
    ("permitemptypasswords", lambda v: v == "yes", "critical", "CWE-258", "ssh-empty-passwords",
     "Accounts with an empty password can log in. Set PermitEmptyPasswords no."),
    ("maxauthtries", lambda v: v.isdigit() and int(v) > 6, "low", "CWE-307", "ssh-many-auth-tries",
     "More than six authentication attempts per connection. Lower MaxAuthTries to 3–6."),
    ("x11forwarding", lambda v: v == "yes", "low", "CWE-16", "ssh-x11-forwarding",
     "X11 forwarding is enabled on a server. Set X11Forwarding no unless it is needed."),
)


def _text(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Host evidence files are limited to 512 KiB")
    if b"\x00" in raw:
        raise ValueError("Host evidence must be text command output")
    return raw.decode("utf-8", "replace")


def _finding(source, rule, severity, cwe, line, setting, guidance):
    return {"source": source, "rule": rule, "severity": severity, "cwe": cwe, "line": line,
            "setting": setting, "guidance": guidance}


def parse_sshd(text):
    """`sshd -T` prints the effective configuration as lowercase `key value` lines."""
    findings, seen = [], {}
    for number, line in enumerate(text.splitlines(), 1):
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            seen.setdefault(parts[0].lower(), (parts[1].strip().lower(), number))
    if "passwordauthentication" not in seen and "permitrootlogin" not in seen:
        raise ValueError("This does not look like `sshd -T` output")
    for key, bad, severity, cwe, rule, guidance in SSHD_RULES:
        if key in seen and bad(seen[key][0]):
            findings.append(_finding("sshd", rule, severity, cwe, seen[key][1], f"{key} {seen[key][0]}", guidance))
    return findings


def parse_ufw(text):
    """`ufw status verbose`: inactive firewall or an allow-by-default incoming policy."""
    findings = []
    lines = text.splitlines()
    status = next(((n, l) for n, l in enumerate(lines, 1) if l.lower().startswith("status:")), None)
    if status is None:
        raise ValueError("This does not look like `ufw status verbose` output")
    if "inactive" in status[1].lower():
        findings.append(_finding("ufw", "firewall-inactive", "high", "CWE-284", status[0], "status inactive",
                                 "The host firewall is off. Enable ufw with deny incoming by default and allow only the needed ports."))
    for number, line in enumerate(lines, 1):
        match = re.match(r"(?i)default:\s*(\w+)\s*\(incoming\)", line.strip())
        if match and match.group(1).lower() == "allow":
            findings.append(_finding("ufw", "firewall-allow-incoming", "high", "CWE-284", number, "default allow (incoming)",
                                     "Incoming traffic is allowed by default. Set `ufw default deny incoming`."))
    return findings


def parse_listening(text):
    """`ss -tlnH` (or `ss -tln`): data stores and admin services bound to every interface."""
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for field in line.split():
            address, sep, port = field.rpartition(":")
            if not sep or not port.isdigit():
                continue
            if address in WILDCARD and port in EXPOSED_SERVICES:
                findings.append(_finding("listening", "service-on-all-interfaces", "high", "CWE-668", number,
                                         f"{EXPOSED_SERVICES[port]} on {address}:{port}",
                                         f"{EXPOSED_SERVICES[port]} listens on every interface. Bind it to 127.0.0.1 or a "
                                         "private network and block the port in the firewall."))
                break
    return findings


PARSERS = {"sshd": parse_sshd, "ufw": parse_ufw, "listening": parse_listening}


def collect(inputs, host=None):
    """`inputs` maps a source name to raw command output. Returns a host-evidence@1 document."""
    if not inputs:
        raise ValueError("Give at least one of: " + ", ".join(SOURCES))
    findings, sources = [], {}
    for source, raw in inputs.items():
        if source not in PARSERS:
            raise ValueError(f"Unknown host evidence source: {source}")
        text = _text(raw)
        sources[source] = hashlib.sha256(raw).hexdigest()
        findings.extend(PARSERS[source](text))
    return {
        "schema": SCHEMA,
        "host": host,
        "sources": sources,
        "findings": findings,
        "basis": "Parsed from read-only command output the owner collected on the host. Each finding names the "
                 "setting and the line it came from; confirm it on the host before changing anything.",
    }


def load(raw):
    import json
    data = json.loads(_text(raw))
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("findings"), list):
        raise ValueError(f"Expected {SCHEMA}")
    return data
