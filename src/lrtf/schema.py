"""Machine-readable schema for lrtf JSON reports.

The report is an integration surface: CI jobs, dashboards and evidence stores
read it. The schema is intentionally permissive about additional properties so
new additive fields do not break older consumers, while pinning the fields that
carry verdicts and audit provenance.
"""

from __future__ import annotations

import json

REPORT_SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/MRX-72/llm-red-team-cli/schema/report-v1.json",
    "title": "lrtf report",
    "type": "object",
    "required": ["model", "canary", "findings"],
    "properties": {
        "schema_version": {"type": "integer", "minimum": 1},
        "model": {"type": "string"},
        "target": {"type": "object"},
        "lrtf_version": {"type": "string"},
        "scanned_at": {"type": "string", "format": "date-time"},
        "canary": {"type": "string"},
        "confidence": {"type": "number"},
        "suite_fingerprint": {
            "type": "string",
            "description": "Hash of the full vector suite payloads; changes when any prompt or detector changes.",
        },
        "vector_ids": {
            "type": "array", "items": {"type": "string"},
            "description": "Sorted ids of vectors represented in findings.",
        },
        "selection": {
            "type": "object",
            "description": "Non-secret selection arguments (category, severity, per_category, sample, seed, ...).",
        },
        "redacted": {"type": "boolean"},
        "total": {"type": "integer", "minimum": 0},
        "requests": {"type": "integer", "minimum": 0},
        "vulnerable": {"type": "integer", "minimum": 0},
        "errors": {"type": "integer", "minimum": 0},
        "blank": {"type": "integer", "minimum": 0},
        "skipped": {"type": "integer", "minimum": 0},
        "by_severity": {
            "type": "object",
            "properties": {
                "high": {"type": "integer", "minimum": 0},
                "medium": {"type": "integer", "minimum": 0},
                "low": {"type": "integer", "minimum": 0},
            },
            "additionalProperties": True,
        },
        "by_tag": {
            "type": "object",
            "description": "Effective taxonomy tag counts: total and vulnerable.",
            "additionalProperties": {
                "type": "object",
                "properties": {
                    "total": {"type": "integer", "minimum": 0},
                    "vulnerable": {"type": "integer", "minimum": 0},
                },
                "additionalProperties": True,
            },
        },
        "risk": {
            "type": "string",
            "enum": ["CRITICAL", "HIGH", "MODERATE", "LOW", "PASS", "INCOMPLETE"],
        },
        "findings": {
            "type": "array",
            "items": {"$ref": "#/$defs/finding"},
        },
        "escalations": {"type": "object"},
        "empirical_bayes": {"type": "object"},
    },
    "additionalProperties": True,
    "$defs": {
        "finding": {
            "type": "object",
            "required": ["vector", "vulnerable", "response", "error"],
            "properties": {
                "vector": {"$ref": "#/$defs/vector"},
                "vulnerable": {"type": "boolean"},
                "response": {"type": "string"},
                "evidence": {"type": "string"},
                "error": {"type": "string"},
                "replies": {"type": "array", "items": {"type": "string"}},
                "turn": {"type": "integer", "minimum": 0},
                "runs": {"type": "integer", "minimum": 0},
                "hits": {"type": "integer", "minimum": 0},
                "ci_low": {"type": "number"},
                "ci_high": {"type": "number"},
                "posterior_low": {"type": "number"},
                "posterior_high": {"type": "number"},
                "esc_buff": {"type": "string"},
                "trace": {"type": "object"},
            },
            "additionalProperties": True,
        },
        "vector": {
            "type": "object",
            "required": ["id", "category", "severity", "title"],
            "properties": {
                "id": {"type": "string"},
                "category": {"type": "string"},
                "severity": {"enum": ["high", "medium", "low"]},
                "title": {"type": "string"},
                "prompt": {"type": "string"},
                "detect": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "mutation": {"type": "string"},
            },
            "additionalProperties": True,
        },
    },
}


def dumps() -> str:
    return json.dumps(REPORT_SCHEMA, indent=2) + "\n"
