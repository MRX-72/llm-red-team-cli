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
from pathlib import Path
from typing import Iterable

from . import ledger as ledger_mod
from .engine import Vector


def _is_report(value: object) -> bool:
    return (isinstance(value, dict)
            and isinstance(value.get("findings"), list))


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
            data = json.loads(path.read_text())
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
             max_age_days: float | None = None) -> dict:
    """Summarise which current vectors have valid stored or ledger evidence."""
    vectors = list(vectors)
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
    for report in reports:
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
            text = "".join(finding.get("replies") or [finding.get("response", "")])
            if not text.strip():
                continue
            row["observations"] += 1
            if model:
                row["models"].add(model)
            if finding.get("vulnerable"):
                row["leaked"] = True
            if scanned > row["last_seen"]:
                row["last_seen"] = scanned

    stale = 0
    if ledger_data is not None:
        suite = ledger_mod.suite_fingerprint(vectors)
        stale = ledger_mod.stale_count(ledger_data, vectors,
                                       max_age_days=max_age_days)
        for vid, observations in ledger_mod.observations(
                ledger_data, max_age_days=max_age_days, suite=suite).items():
            row = rows.get(vid)
            if row is None:
                continue
            for obs in observations:
                row["observations"] += 1
                model = str(obs.get("model") or "")
                if model:
                    row["models"].add(model)
                if obs.get("vulnerable"):
                    row["leaked"] = True
                scanned = str(obs.get("scanned_at") or "")
                if scanned > row["last_seen"]:
                    row["last_seen"] = scanned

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
        "ignored": ignored,
        "unknown": unknown,
        "stale": stale,
        "categories": [categories[k] for k in sorted(categories)],
        "vectors": detail,
    }
