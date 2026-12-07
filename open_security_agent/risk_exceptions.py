"""Accepted-risk exceptions with an owner, a reason and an expiry date.

An exception names one finding by its stable ID, or one category in one file. Blanket
exceptions for a whole category are refused: they hide every future finding of that kind.
An exception lasts at most a year. When it expires the finding counts as open again, and an
exception whose finding no longer exists is reported as stale so the file can be cleaned up.
"""
import re
from datetime import date, datetime, timedelta, timezone

from . import finding

SCHEMA = "open-security-agent/exceptions@1"
MAX_EXCEPTIONS = 500
MAX_DAYS = 366
FINDING_ID = re.compile(r"[0-9a-f]{20}\Z")
CATEGORY = re.compile(r"[a-z0-9][a-z0-9:-]{1,80}\Z")
TEXT_FIELDS = {"owner": 120, "ticket": 120, "reason": 600, "evidence": 300}


def _today(as_of):
    if as_of is None:
        return datetime.now(timezone.utc).date()
    if isinstance(as_of, date):
        return as_of
    try:
        return date.fromisoformat(str(as_of)[:10])
    except ValueError as exc:
        raise ValueError("as_of must be an ISO date (YYYY-MM-DD)") from exc


def _text(entry, field, index, required):
    value = entry.get(field)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > TEXT_FIELDS[field]:
        raise ValueError(f"exceptions[{index}].{field} must be non-empty text of at most {TEXT_FIELDS[field]} characters")
    return value.strip()


def load(data, *, as_of=None):
    """Validate an exceptions document. Every entry needs an owner, a reason and an expiry within a year."""
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"Expected {SCHEMA}")
    entries = data.get("exceptions")
    if not isinstance(entries, list) or len(entries) > MAX_EXCEPTIONS:
        raise ValueError(f"exceptions must be a list of at most {MAX_EXCEPTIONS} entries")
    today = _today(as_of)
    result = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"exceptions[{index}] must be an object")
        target = entry.get("finding")
        category, path = entry.get("category"), entry.get("path")
        if target is not None:
            if not isinstance(target, str) or not FINDING_ID.fullmatch(target):
                raise ValueError(f"exceptions[{index}].finding must be a 20-character finding ID")
            match = {"finding": target}
        elif category is not None:
            if not isinstance(category, str) or not CATEGORY.fullmatch(category):
                raise ValueError(f"exceptions[{index}].category is not a finding category")
            location = finding.relative_location(path) if isinstance(path, str) else None
            if location is None:
                raise ValueError(f"exceptions[{index}] excepts a whole category; name one file with `path` or one `finding`")
            match = {"category": category, "path": location}
        else:
            raise ValueError(f"exceptions[{index}] needs `finding`, or `category` with `path`")
        try:
            expires = date.fromisoformat(str(entry.get("expires")))
        except ValueError as exc:
            raise ValueError(f"exceptions[{index}].expires must be a date (YYYY-MM-DD)") from exc
        if expires > today + timedelta(days=MAX_DAYS):
            raise ValueError(f"exceptions[{index}].expires is more than a year away; review accepted risk at least yearly")
        result.append({
            **match,
            "owner": _text(entry, "owner", index, True),
            "reason": _text(entry, "reason", index, True),
            "ticket": _text(entry, "ticket", index, False),
            "evidence": _text(entry, "evidence", index, False),
            "expires": expires.isoformat(),
            "state": "active" if expires >= today else "expired",
        })
    return result


def apply(findings, entries, *, as_of=None):
    """Annotate matching findings with their exception and summarize which exceptions were used."""
    used = [0] * len(entries)
    for item in findings:
        for index, entry in enumerate(entries):
            if ("finding" in entry and entry["finding"] == item["id"]) or (
                    "category" in entry and entry["category"] == item["category"] and entry["path"] == item.get("path")):
                item["exception"] = {k: entry[k] for k in ("state", "owner", "reason", "ticket", "expires") if entry.get(k)}
                used[index] += 1
                break
    stale = [{k: v for k, v in entry.items() if k in ("finding", "category", "path", "owner", "expires")}
             for entry, count in zip(entries, used) if not count]
    return {
        "schema": SCHEMA,
        "as_of": _today(as_of).isoformat(),
        "entries": len(entries),
        "active": sum(1 for f in findings if f.get("exception", {}).get("state") == "active"),
        "expired": sum(1 for f in findings if f.get("exception", {}).get("state") == "expired"),
        "stale": stale,
        "basis": "An active exception moves its finding out of the actionable count; it stays listed. "
                 "An expired exception no longer does, and a stale one matches no current finding.",
    }


def accepted(item):
    return item.get("exception", {}).get("state") == "active"
