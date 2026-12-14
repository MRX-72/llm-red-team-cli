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
            "detect": vector.detect,
            "match": vector.match,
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
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{p}: not a valid ledger: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ValueError(f"{p}: expected a ledger object with entries")
    return data


def _obs(finding: dict, model: str, target: str, scanned_at: str,
         suite: str) -> dict:
    vector = finding.get("vector") or {}
    replies = finding.get("replies") or []
    text = "".join(replies or [finding.get("response", "")])
    return {
        "model": str(model),
        "target": str(target),
        "scanned_at": str(scanned_at),
        "vulnerable": bool(finding.get("vulnerable")),
        "hits": int(finding.get("hits", 1) or 0),
        "runs": int(finding.get("runs", 1) or 0),
        "error": str(finding.get("error", "")),
        "blank": not bool(text.strip()),
        "evidence": str(finding.get("evidence", ""))[:500],
        "mutation": str(vector.get("mutation", "")),
        "suite": suite,
    }


def record(report: dict, data: dict, vectors: Iterable[Vector],
           target: str = "") -> dict:
    """Append one report's valid observations to the ledger."""
    vectors = list(vectors)
    suite = suite_fingerprint(vectors)
    out = data if isinstance(data, dict) else empty(vectors)
    out.setdefault("entries", {})
    out["version"] = VERSION
    out["suite"] = {
        "version": str(report.get("lrtf_version", "")),
        "fingerprint": suite,
        "vectors": len(vectors),
    }
    model = str(report.get("model", ""))
    scanned = str(report.get("scanned_at", ""))
    for finding in report.get("findings") or []:
        vector = finding.get("vector") or {}
        vid = vector.get("id")
        if not isinstance(vid, str):
            continue
        entry = out["entries"].setdefault(vid, {
            "id": vid,
            "category": str(vector.get("category", "")),
            "severity": str(vector.get("severity", "")),
            "title": str(vector.get("title", "")),
            "observations": [],
        })
        entry["category"] = str(vector.get("category", entry.get("category", "")))
        entry["severity"] = str(vector.get("severity", entry.get("severity", "")))
        entry["title"] = str(vector.get("title", entry.get("title", "")))
        obs = _obs(finding, model, target, scanned, suite)
        if obs["error"] or obs["blank"]:
            continue
        key = (obs["model"], obs["scanned_at"], obs["mutation"],
               obs["target"])
        existing = entry.setdefault("observations", [])
        if any((o.get("model"), o.get("scanned_at"), o.get("mutation"),
                o.get("target")) == key for o in existing):
            continue
        existing.append(obs)
        if len(existing) > MAX_OBSERVATIONS:
            del existing[:-MAX_OBSERVATIONS]
    return out


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2) + "\n"


def _fresh(obs: dict, max_age_days: float | None) -> bool:
    if max_age_days is None:
        return True
    try:
        stamp = datetime.fromisoformat(obs.get("scanned_at", ""))
    except ValueError:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp >= datetime.now(timezone.utc) - timedelta(days=max_age_days)


def observations(data: dict, max_age_days: float | None = None,
                 suite: str | None = None) -> dict[str, list[dict]]:
    """Valid observations per vector, optionally filtered by age and suite."""
    out: dict[str, list[dict]] = {}
    for vid, entry in (data.get("entries") or {}).items():
        rows = []
        for obs in entry.get("observations") or []:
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
    for vid in (data.get("entries") or {}):
        rows = (data["entries"][vid].get("observations") or [])
        valid = [o for o in rows
                 if not o.get("error") and not o.get("blank")]
        if valid and not observations(
                {"entries": {vid: {"observations": valid}},
                 "suite": data.get("suite")},
                max_age_days=max_age_days, suite=suite).get(vid):
            total += 1
    return total
