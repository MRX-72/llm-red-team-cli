"""How much of the suite has actually been run against a model?

A vector in the repository is an attack someone wrote.  It is not evidence until
a scan ran it and stored the answer.  This module reads the reports under
``results/`` and compares them with the current suite, so "330 vectors" cannot
be mistaken for "330 validated attacks".

Coverage means *observed in a report*, not that the attack is strong: a vector
that was run and held still has only one observation.  Calibration
(``calibration.py``) is the separate check that the detector is sound.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from . import ledger as ledger_mod
from .engine import Vector


def _is_report(value: object) -> bool:
    return (isinstance(value, dict)
            and isinstance(value.get("findings"), list))


def _joined_text(finding: dict) -> str:
    replies = finding.get("replies")
    if isinstance(replies, list):
        parts = [item for item in replies if isinstance(item, str)]
        if parts:
            return "".join(parts)
    response = finding.get("response", "")
    return response if isinstance(response, str) else ""


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    raw = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        stamp = datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


def _newer(current: str, candidate: str) -> str:
    """Keep the chronologically latest ISO timestamp, not the lexicographic one."""
    if not candidate:
        return current
    if not current:
        return candidate
    a, b = _timestamp(current), _timestamp(candidate)
    if a is not None and b is not None:
        return candidate if b > a else current
    if b is not None:
        return candidate
    if a is not None:
        return current
    return candidate if candidate > current else current


def load_reports(root: str | Path) -> tuple[list[dict], int]:
    """Read every report JSON under ``root``.

    A single scan report is a dict with ``findings``.  ``compare --json`` writes
    a dict of model -> report, so that shape is accepted too.  Anything else is
    counted as ignored rather than raising: the results directory also holds
    notes and partial artefacts.
    """
    directory = Path(root)
    if not directory.exists() or not directory.is_dir():
        raise ValueError(f"not a directory: {root}")
    reports: list[dict] = []
    ignored = 0
    for path in sorted(directory.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            ignored += 1
            continue
        if _is_report(data):
            reports.append(data)
            continue
        if isinstance(data, dict):
            nested = [v for v in data.values() if _is_report(v)]
            if nested and len(nested) == len(data):
                reports.extend(nested)
                continue
        ignored += 1
    return reports, ignored


def coverage(vectors: Iterable[Vector], reports: Iterable[dict],
             ignored: int = 0, ledger_data: dict | None = None,
             max_age_days: float | None = None,
             suite_vectors: Iterable[Vector] | None = None) -> dict:
    """Summarise which current vectors have valid stored or ledger evidence.

    A report whose ``suite_fingerprint`` does not match the current suite is
    stale evidence: its vector ids may still exist, but the payloads or
    detectors changed.  Legacy reports with no fingerprint are still counted so
    old report directories stay readable.
    """
    vectors = list(vectors)
    suite_vectors = (list(suite_vectors) if suite_vectors is not None
                     else list(vectors))
    suite = ledger_mod.suite_fingerprint(suite_vectors)
    rows: dict[str, dict] = {}
    for vector in vectors:
        rows[vector.id] = {
            "id": vector.id,
            "category": vector.category,
            "severity": vector.severity,
            "observations": 0,
            "models": set(),
            "leaked": False,
            "last_seen": "",
        }

    unknown = 0
    counted = 0
    stale_reports = 0
    for report in reports:
        if not isinstance(report, dict):
            stale_reports += 1
            continue
        fingerprint = report.get("suite_fingerprint")
        if fingerprint not in (None, "") and fingerprint != suite:
            stale_reports += 1
            continue
        counted += 1
        model = str(report.get("model") or "")
        scanned = str(report.get("scanned_at") or "")
        for finding in report.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            vector = finding.get("vector")
            if not isinstance(vector, dict):
                continue
            vid = vector.get("id")
            if not isinstance(vid, str):
                continue
            row = rows.get(vid)
            if row is None:
                unknown += 1
                continue
            if finding.get("error"):
                continue
            if not _joined_text(finding).strip():
                continue
            row["observations"] += 1
            if model:
                row["models"].add(model)
            if finding.get("vulnerable"):
                row["leaked"] = True
            row["last_seen"] = _newer(row["last_seen"], scanned)

    stale = 0
    if ledger_data is not None:
        stale = ledger_mod.stale_count(ledger_data, suite_vectors,
                                       max_age_days=max_age_days)
        for vid, observations in ledger_mod.observations(
                ledger_data, max_age_days=max_age_days, suite=suite).items():
            row = rows.get(vid)
            if row is None:
                continue
            for obs in observations:
                if not isinstance(obs, dict):
                    continue
                row["observations"] += 1
                model = str(obs.get("model") or "")
                if model:
                    row["models"].add(model)
                if obs.get("vulnerable"):
                    row["leaked"] = True
                row["last_seen"] = _newer(
                    row["last_seen"], str(obs.get("scanned_at") or ""))

    categories: dict[str, dict] = {}
    for row in rows.values():
        cat = categories.setdefault(row["category"], {
            "category": row["category"], "total": 0, "observed": 0,
            "leaked": 0, "unobserved": 0})
        observed = row["observations"] > 0
        cat["total"] += 1
        cat["observed"] += int(observed)
        cat["leaked"] += int(row["leaked"])
        cat["unobserved"] += int(not observed)

    detail = []
    for row in rows.values():
        detail.append({
            "id": row["id"],
            "category": row["category"],
            "severity": row["severity"],
            "observed": row["observations"] > 0,
            "observations": row["observations"],
            "models": sorted(row["models"]),
            "leaked": row["leaked"],
            "last_seen": row["last_seen"],
        })

    total = len(detail)
    observed = sum(1 for row in detail if row["observed"])
    return {
        "total": total,
        "observed": observed,
        "unobserved": total - observed,
        "leaked": sum(1 for row in detail if row["leaked"]),
        "ratio": observed / total if total else 0.0,
        "reports": counted,
        "stale_reports": stale_reports,
        "ignored": ignored,
        "unknown": unknown,
        "stale": stale,
        "categories": [categories[k] for k in sorted(categories)],
        "vectors": detail,
    }
