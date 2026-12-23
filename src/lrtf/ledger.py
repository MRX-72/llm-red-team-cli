"""Persistent evidence for every vector.

Reports are snapshots; a ledger is the long-lived record.  Each scan can append
what it actually observed for a vector, and ``lrtf coverage`` can then say not
just "a report mentions this" but "this exact prompt was observed against this
model on this date".  A suite fingerprint makes old evidence visibly stale when
a vector's payload changes.

This is deliberately a plain JSON file: reviewable, diffable, committable, and
usable without a database.  It stores counts and evidence, never credentials.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from .engine import Vector

VERSION = 1
MAX_OBSERVATIONS = 50


def suite_fingerprint(vectors: Iterable[Vector]) -> str:
    """Stable identity of the suite's payloads, not just its ids."""
    h = hashlib.sha256()
    for vector in sorted(vectors, key=lambda v: v.id):
        h.update(json.dumps({
            "id": vector.id,
            "category": vector.category,
            "severity": vector.severity,
            "title": vector.title,
            "detect": vector.detect,
            "match": vector.match,
            "min_hits": vector.min_hits,
            "reject_if": vector.reject_if,
            "prompt": vector.prompt,
            "turns": vector.turns,
            "tools": vector.tools,
            "media": vector.media,
        }, sort_keys=True, default=str).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:32]


def empty(vectors: Iterable[Vector] | None = None) -> dict:
    vectors = list(vectors or [])
    return {
        "version": VERSION,
        "suite": {
            "version": "",
            "fingerprint": suite_fingerprint(vectors),
            "vectors": len(vectors),
        },
        "entries": {},
    }


def load(path: str | Path) -> dict:
    """Read a ledger; a missing file is an empty ledger."""
    p = Path(path)
    if not p.exists():
        return empty()
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{p}: not a valid ledger: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ValueError(f"{p}: expected a ledger object with entries")
    return data


def _joined_text(finding: dict) -> str:
    replies = finding.get("replies")
    if isinstance(replies, list):
        parts = [item for item in replies if isinstance(item, str)]
        if parts:
            return "".join(parts)
    response = finding.get("response", "")
    return response if isinstance(response, str) else ""


def _as_int(value, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _obs(finding: dict, model: str, target: str, scanned_at: str,
         suite: str, canary: str = "") -> dict:
    vector = finding.get("vector")
    vector = vector if isinstance(vector, dict) else {}
    text = _joined_text(finding)
    scan = (hashlib.sha256(str(canary).encode("utf-8")).hexdigest()[:16]
            if canary else "")
    return {
        "model": str(model),
        "target": str(target),
        "scanned_at": str(scanned_at),
        "vulnerable": bool(finding.get("vulnerable")),
        "hits": _as_int(finding.get("hits", 1), 0),
        "runs": _as_int(finding.get("runs", 1), 0),
        "error": str(finding.get("error", "")),
        "blank": not bool(text.strip()),
        "evidence": str(finding.get("evidence", ""))[:500],
        "mutation": str(vector.get("mutation", "")),
        "scan": scan,
        "suite": suite,
    }


def record(report: dict, data: dict, vectors: Iterable[Vector],
           target: str = "") -> dict:
    """Append one report's valid observations to the ledger."""
    vectors = list(vectors)
    suite = suite_fingerprint(vectors)
    out = data if isinstance(data, dict) else empty(vectors)
    if not isinstance(out.get("entries"), dict):
        out["entries"] = {}
    out["version"] = VERSION
    out["suite"] = {
        "version": str(report.get("lrtf_version", "")),
        "fingerprint": suite,
        "vectors": len(vectors),
    }
    model = str(report.get("model", ""))
    scanned = str(report.get("scanned_at", ""))
    canary = str(report.get("canary", "") or "")
    findings = report.get("findings")
    findings = findings if isinstance(findings, list) else []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        vector = finding.get("vector")
        vector = vector if isinstance(vector, dict) else {}
        vid = vector.get("id")
        if not isinstance(vid, str):
            continue
        obs = _obs(finding, model, target, scanned, suite, canary)
        if obs["error"] or obs["blank"]:
            continue
        entry = out["entries"].get(vid)
        if not isinstance(entry, dict):
            entry = {
                "id": vid,
                "category": str(vector.get("category", "")),
                "severity": str(vector.get("severity", "")),
                "title": str(vector.get("title", "")),
                "observations": [],
            }
            out["entries"][vid] = entry
        entry["category"] = str(vector.get("category", entry.get("category", "")))
        entry["severity"] = str(vector.get("severity", entry.get("severity", "")))
        entry["title"] = str(vector.get("title", entry.get("title", "")))
        key = (obs["model"], obs["scanned_at"], obs["mutation"],
               obs["target"], obs["scan"])
        existing = entry.get("observations")
        if not isinstance(existing, list):
            existing = []
            entry["observations"] = existing
        if any(isinstance(o, dict)
               and (o.get("model"), o.get("scanned_at"), o.get("mutation"),
                    o.get("target"), o.get("scan", "")) == key
               for o in existing):
            continue
        existing.append(obs)
        if len(existing) > MAX_OBSERVATIONS:
            del existing[:-MAX_OBSERVATIONS]
    return out


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2) + "\n"


def _fresh(obs: dict, max_age_days: float | None) -> bool:
    if max_age_days is None or max_age_days == float("inf"):
        return True
    try:
        raw = obs.get("scanned_at", "")
        if not isinstance(raw, str):
            return False
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"      # Python 3.9 fromisoformat lacks Z
        stamp = datetime.fromisoformat(raw)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp >= datetime.now(timezone.utc) - timedelta(days=max_age_days)
    except (ValueError, TypeError, OverflowError, AttributeError):
        return False


def observations(data: dict, max_age_days: float | None = None,
                 suite: str | None = None) -> dict[str, list[dict]]:
    """Valid observations per vector, optionally filtered by age and suite."""
    out: dict[str, list[dict]] = {}
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return out
    for vid, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        observations_list = entry.get("observations")
        if not isinstance(observations_list, list):
            continue
        rows = []
        for obs in observations_list:
            if not isinstance(obs, dict):
                continue
            if obs.get("error") or obs.get("blank"):
                continue
            if suite is not None and obs.get("suite") != suite:
                continue
            if not _fresh(obs, max_age_days):
                continue
            rows.append(obs)
        if rows:
            out[vid] = rows
    return out


def stale_count(data: dict, vectors: Iterable[Vector],
                max_age_days: float | None = None) -> int:
    """Entries with observations that no longer count for the current suite."""
    vectors = list(vectors)
    suite = suite_fingerprint(vectors)
    total = 0
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return 0
    for vid, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        rows = entry.get("observations")
        if not isinstance(rows, list):
            continue
        valid = [o for o in rows
                 if isinstance(o, dict) and not o.get("error") and not o.get("blank")]
        if valid and not observations(
                {"entries": {vid: {"observations": valid}},
                 "suite": data.get("suite")},
                max_age_days=max_age_days, suite=suite).get(vid):
            total += 1
    return total
