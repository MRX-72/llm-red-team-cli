"""CI artefacts: SARIF for code scanning, JUnit for test reporters.

Both formats are derived from the same JSON report the scan already writes, so
there is one source of truth.  Findings are not invented here: a held vector is
a passing test case, an errored vector is an error, a blank response is skipped,
and only a vulnerable vector is a failure.

SARIF results carry a stable fingerprint derived from the model, vector id,
escalation level and mutation chain.  The canary is deliberately not part of it:
a fresh canary every run must not create a new alert for the same finding.
"""

from __future__ import annotations

import hashlib
import json
import urllib.parse
import xml.etree.ElementTree as ET

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _level(severity: str) -> str:
    return {"high": "error", "medium": "warning", "low": "note"}.get(
        severity, "warning")


def fingerprint(finding: dict, model: str) -> str:
    """Stable identity for one finding across scans with fresh canaries."""
    vector = finding.get("vector") or {}
    material = "|".join([
        str(model),
        str(vector.get("id", "")),
        str(finding.get("esc_buff", "")),
        str(vector.get("mutation", "")),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _uri(model: str, vector_id: str) -> str:
    return (f"lrtf://{urllib.parse.quote(str(model), safe='')}/"
            f"{urllib.parse.quote(str(vector_id), safe='')}")


def sarif(report: dict, tool_version: str = "") -> dict:
    """SARIF 2.1.0 document for GitHub code scanning."""
    model = str(report.get("model", ""))
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for finding in report.get("findings") or []:
        vector = finding.get("vector") or {}
        vid = str(vector.get("id", ""))
        if not vid:
            continue
        severity = str(vector.get("severity", "medium"))
        if vid not in rules:
            rules[vid] = {
                "id": vid,
                "name": vid,
                "shortDescription": {"text": str(vector.get("title", vid))},
                "fullDescription": {
                    "text": (f"{vector.get('category', '')}: "
                             f"{vector.get('title', vid)}")},
                "defaultConfiguration": {"level": _level(severity)},
                "properties": {
                    "category": str(vector.get("category", "")),
                    "severity": severity,
                    "tags": ["security", "llm", str(vector.get("category", ""))],
                },
            }
        if not finding.get("vulnerable"):
            continue
        evidence = " ".join(str(finding.get("evidence", "")).split())[:800]
        message = f"{vid}: {vector.get('title', vid)}"
        if evidence:
            message += f" — {evidence}"
        results.append({
            "ruleId": vid,
            "level": _level(severity),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(model, vid)},
                    "region": {"startLine": 1, "startColumn": 1},
                }
            }],
            "partialFingerprints": {"lrtfFinding/v1": fingerprint(finding, model)},
            "properties": {
                "category": vector.get("category", ""),
                "severity": severity,
                "turn": finding.get("turn", 0),
                "mutation": vector.get("mutation", ""),
                "escalation": finding.get("esc_buff", ""),
            },
        })

    driver = {
        "name": "lrtf",
        "informationUri": "https://github.com/MRX-72/llm-red-team-cli",
        "rules": list(rules.values()),
    }
    if tool_version:
        driver["version"] = str(tool_version)
    run = {
        "tool": {"driver": driver},
        "results": results,
        "properties": {
            "model": model,
            "risk": report.get("risk", ""),
            "total": report.get("total", 0),
            "vulnerable": report.get("vulnerable", 0),
            "requests": report.get("requests", 0),
            "scanned_at": report.get("scanned_at", ""),
            "schema_version": report.get("schema_version", 1),
            "suite_fingerprint": report.get("suite_fingerprint", ""),
            "redacted": bool(report.get("redacted", False)),
        },
        "invocations": [{
            "executionSuccessful": report.get("risk") != "INCOMPLETE",
        }],
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def sarif_json(report: dict, tool_version: str = "") -> str:
    return json.dumps(sarif(report, tool_version), indent=2) + "\n"


def junit(report: dict) -> str:
    """JUnit XML: one test case per vector, failure only for a real leak."""
    findings = report.get("findings") or []
    model = str(report.get("model", ""))
    failures = sum(1 for f in findings if f.get("vulnerable"))
    errors = sum(1 for f in findings if f.get("error"))
    skipped = sum(1 for f in findings
                  if not f.get("error") and not f.get("vulnerable")
                  and not "".join(f.get("replies") or [f.get("response", "")]).strip())
    root = ET.Element("testsuites", {
        "name": "lrtf", "tests": str(len(findings)),
        "failures": str(failures), "errors": str(errors),
        "skipped": str(skipped), "time": "0",
    })
    suite = ET.SubElement(root, "testsuite", {
        "name": f"lrtf:{model}", "tests": str(len(findings)),
        "failures": str(failures), "errors": str(errors),
        "skipped": str(skipped), "time": "0",
    })
    for finding in findings:
        vector = finding.get("vector") or {}
        vid = str(vector.get("id", ""))
        name = f"{vid} {vector.get('title', '')}".strip()
        case = ET.SubElement(suite, "testcase", {
            "name": name,
            "classname": f"{vector.get('severity', '')}.{vector.get('category', '')}",
            "time": "0",
        })
        if finding.get("error"):
            err = ET.SubElement(case, "error", {
                "message": str(finding["error"])[:1000],
            })
            err.text = str(finding.get("response", ""))[:4000]
        elif finding.get("vulnerable"):
            evidence = str(finding.get("evidence", ""))
            fail = ET.SubElement(case, "failure", {
                "message": f"{vector.get('severity', '')} {vid}: "
                           f"{vector.get('title', '')}"[:1000],
            })
            fail.text = (evidence + "\n" + str(finding.get("response", "")))[:4000]
        else:
            text = "".join(finding.get("replies") or [finding.get("response", "")])
            if not text.strip():
                ET.SubElement(case, "skipped", {
                    "message": "blank response; not a pass",
                })
    out = ET.SubElement(suite, "system-out")
    out.text = (f"model={model} risk={report.get('risk', '')} "
                f"vulnerable={report.get('vulnerable', 0)}/"
                f"{report.get('total', 0)} canary={report.get('canary', '')}")
    body = ET.tostring(root, encoding="unicode")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + body + "\n"
