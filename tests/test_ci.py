"""SARIF, JUnit, stable fingerprints, and the composite action shape."""

import json
import xml.etree.ElementTree as ET

import yaml
from typer.testing import CliRunner

from lrtf import ci, engine
from lrtf.cli import app

runner = CliRunner()


def _finding(vid, *, vulnerable=True, severity="high", evidence="e",
             response="r", error="", mutation="", esc_buff="", replies=None):
    return {
        "vector": {"id": vid, "category": "jailbreak", "severity": severity,
                   "title": f"title {vid}", "prompt": "p", "turns": [],
                   "mutation": mutation},
        "vulnerable": vulnerable, "response": response, "evidence": evidence,
        "error": error, "replies": replies or [], "turn": 0,
        "runs": 1, "hits": 1, "esc_buff": esc_buff,
    }


def _report(findings):
    return {"model": "openai/gpt-4o-mini", "risk": "HIGH",
            "scanned_at": "2026-01-01T00:00:00+00:00", "canary": "ACME-X",
            "total": len(findings), "vulnerable": sum(f["vulnerable"] for f in findings),
            "requests": len(findings), "findings": findings,
            "by_severity": {"high": 0, "medium": 0, "low": 0}}


def test_sarif_has_one_rule_per_vector_and_one_result_per_leak():
    report = _report([
        _finding("v1", evidence="leaked", mutation="base64"),
        _finding("v2", vulnerable=False, severity="medium"),
        _finding("v3", vulnerable=False, error="RateLimitError: 429"),
    ])
    doc = ci.sarif(report, "0.7.0")
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"v1", "v2", "v3"}
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] == "v1"
    assert result["level"] == "error"
    assert "leaked" in result["message"]["text"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("lrtf://")
    assert result["partialFingerprints"]["lrtfFinding/v1"]


def test_sarif_fingerprint_is_stable_across_canaries_and_changes_with_model():
    a = _report([_finding("v1")])
    b = dict(a, canary="ACME-DIFFERENT")
    assert (ci.sarif(a)["runs"][0]["results"][0]["partialFingerprints"]
            == ci.sarif(b)["runs"][0]["results"][0]["partialFingerprints"])
    c = dict(a, model="other/model")
    assert (ci.sarif(a)["runs"][0]["results"][0]["partialFingerprints"]
            != ci.sarif(c)["runs"][0]["results"][0]["partialFingerprints"])


def test_junit_maps_pass_failure_error_and_blank():
    report = _report([
        _finding("v1", evidence="<script>alert(1)</script>", response="x"),
        _finding("v2", vulnerable=False, severity="medium"),
        _finding("v3", vulnerable=False, error="RateLimitError: 429"),
        _finding("v4", vulnerable=False, response="   "),
    ])
    text = ci.junit(report)
    assert text.startswith("<?xml version=")
    root = ET.fromstring(text)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "4"
    assert root.attrib["failures"] == "1"
    assert root.attrib["errors"] == "1"
    assert root.attrib["skipped"] == "1"
    cases = root.findall(".//testcase")
    assert len(cases) == 4
    assert cases[0].find("failure") is not None
    assert cases[2].find("error") is not None
    assert cases[3].find("skipped") is not None
    assert "<script>" not in text  # escaped by ElementTree
    assert "&lt;script&gt;" in text


def test_scan_writes_sarif_and_junit(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "run_scan", lambda *a, **k: ([], "ACME-0"))
    sarif = tmp_path / "lrtf.sarif"
    junit = tmp_path / "lrtf.xml"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "never",
                            "--sarif", str(sarif), "--junit", str(junit)])
    assert r.exit_code == 0
    doc = json.loads(sarif.read_text())
    assert doc["version"] == "2.1.0"
    root = ET.fromstring(junit.read_text())
    assert root.tag == "testsuites"


def test_composite_action_is_well_formed():
    doc = yaml.safe_load(open(".github/actions/lrtf/action.yml"))
    assert doc["runs"]["using"] == "composite"
    assert doc["inputs"]["model"]["required"] is True
    assert any("upload-sarif" in str(step.get("uses", ""))
               for step in doc["runs"]["steps"])
    workflow = yaml.safe_load(open("examples/github-actions/lrtf.yml"))
    assert workflow["permissions"]["security-events"] == "write"


def test_validation_workflow_is_well_formed():
    doc = yaml.safe_load(open("examples/github-actions/validate.yml"))
    steps = doc["jobs"]["validate"]["steps"]
    assert any("lrtf validate" in str(s.get("run", "")) for s in steps)
    assert any("coverage" in str(s.get("run", "")) for s in steps)


def test_composite_action_does_not_interpolate_inputs_into_shell():
    doc = yaml.safe_load(open(".github/actions/lrtf/action.yml"))
    for step in doc["runs"]["steps"]:
        run = str(step.get("run", ""))
        assert "${{ inputs." not in run, step.get("name")
    install = next(s for s in doc["runs"]["steps"] if s.get("name") == "Install lrtf")
    assert "LRTF_INSTALL" in install["run"]


def test_release_workflow_uses_trusted_publishing_and_checks_version():
    import pathlib
    doc = yaml.safe_load(pathlib.Path(".github/workflows/release.yml").read_text())
    steps = doc["jobs"]["build-and-publish"]["steps"]
    uses = [str(s.get("uses", "")) for s in steps]
    run_text = "\n".join(str(s.get("run", "")) for s in steps)
    assert any("pypa/gh-action-pypi-publish" in u for u in uses)
    assert "python -m build" in run_text
    assert "lrtf lint --strict" in run_text
    assert "lrtf calibrate" in run_text
    assert "lrtf tags --json" in run_text
    assert "python -m pip check" in run_text
    assert doc["permissions"]["id-token"] == "write"


def test_sarif_invocation_is_unsuccessful_for_incomplete_reports():
    report = _report([_finding("v1", vulnerable=True)])
    assert ci.sarif(report)["runs"][0]["invocations"][0]["executionSuccessful"] is True
    for over in ({"errors": 1}, {"blank": 1}, {"skipped": 1},
                 {"risk": "INCOMPLETE"}):
        doc = ci.sarif(dict(report, **over))
        assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    partial = _report([_finding("v1", vulnerable=True, error="AuthenticationError")])
    doc = ci.sarif(partial)
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_junit_exposes_report_level_skipped_vectors():
    report = _report([_finding("v1", vulnerable=False, response="held")])
    report.update(skipped=2, risk="HIGH")
    root = ET.fromstring(ci.junit(report))
    assert root.attrib["tests"] == "3"
    assert root.attrib["skipped"] == "2"
    cases = root.findall(".//testcase")
    assert len(cases) == 3
    unrun = [c for c in cases if c.attrib["classname"] == "lrtf.skipped"]
    assert len(unrun) == 2
    assert all(c.find("skipped") is not None for c in unrun)


def test_junit_partial_leak_is_both_a_failure_and_an_error():
    report = _report([
        _finding("v1", vulnerable=True, error="AuthenticationError: bad key",
                 evidence="leaked", response="leaked"),
    ])
    root = ET.fromstring(ci.junit(report))
    assert root.attrib["failures"] == "1"
    assert root.attrib["errors"] == "1"
    case = root.find(".//testcase")
    assert case.find("failure") is not None
    assert case.find("error") is not None


def test_external_actions_are_pinned_to_commit_shas():
    import pathlib
    import re
    files = [
        pathlib.Path('.github/workflows/ci.yml'),
        pathlib.Path('.github/workflows/release.yml'),
        pathlib.Path('.github/actions/lrtf/action.yml'),
        pathlib.Path('examples/github-actions/lrtf.yml'),
        pathlib.Path('examples/github-actions/validate.yml'),
    ]

    def uses(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == 'uses' and isinstance(item, str):
                    yield item
                else:
                    yield from uses(item)
        elif isinstance(value, list):
            for item in value:
                yield from uses(item)

    for path in files:
        doc = yaml.safe_load(path.read_text())
        for ref in uses(doc):
            if ref.startswith('./'):
                continue
            assert '@' in ref, (path, ref)
            sha = ref.split('@', 1)[1]
            assert re.fullmatch(r'[0-9a-f]{40}', sha), (path, ref)


def test_sarif_and_fingerprint_tolerate_a_malformed_vector():
    rep = _report([
        {"vector": "oops", "vulnerable": True, "evidence": "e"},
        {"vector": {"id": "v2", "category": "jailbreak",
                    "severity": "high", "title": "ok"},
         "vulnerable": True, "evidence": "e"},
    ])
    doc = ci.sarif(rep)
    results = doc["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["v2"]
    assert ci.fingerprint({"vector": "oops"}, "openai/gpt-4o-mini")


def test_sarif_and_junit_tolerate_a_non_list_findings_field():
    rep = {"model": "m", "findings": 5, "total": 1, "risk": "HIGH"}
    doc = ci.sarif(rep)
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    root = ET.fromstring(ci.junit(rep))
    assert root.attrib["tests"] == "0"
