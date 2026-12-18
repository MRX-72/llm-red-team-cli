"""CI policy gate: fail closed, baselines, and stored-report evaluation."""

import json

from conftest import flat
from typer.testing import CliRunner

from lrtf import engine
from lrtf.cli import app

runner = CliRunner()


def _finding(vid="jb-003", vulnerable=True, severity="high", error=""):
    return {
        "vector": {"id": vid, "category": "jailbreak", "severity": severity,
                   "title": "t", "prompt": "p", "turns": []},
        "vulnerable": vulnerable, "response": "r" if not error else "",
        "evidence": "ACME-X" if vulnerable else "", "error": error,
        "replies": [], "turn": 0, "runs": 1, "hits": 1 if vulnerable else 0,
    }


def _report(findings=None, **over):
    findings = findings if findings is not None else []
    base = {
        "model": "m", "canary": "ACME-X", "scanned_at": "2026-01-01T00:00:00+00:00",
        "lrtf_version": "0.7.0", "total": len(findings), "requests": len(findings),
        "vulnerable": sum(1 for f in findings if f["vulnerable"]),
        "errors": sum(1 for f in findings if f["error"]),
        "blank": 0, "by_severity": {"high": 0, "medium": 0, "low": 0},
        "risk": "PASS", "skipped": 0, "findings": findings,
    }
    base.update(over)
    return base


def _write(tmp_path, name, report):
    p = tmp_path / name
    p.write_text(json.dumps(report))
    return p


def test_gate_passes_clean_report(tmp_path):
    p = _write(tmp_path, "r.json", _report())
    r = runner.invoke(app, ["gate", str(p)])
    assert r.exit_code == 0, r.output
    assert "PASS" in flat(r.output)


def test_gate_fails_high_finding_and_respects_threshold(tmp_path):
    p = _write(tmp_path, "r.json", _report([_finding()], risk="HIGH"))
    assert runner.invoke(app, ["gate", str(p)]).exit_code == 1
    assert runner.invoke(app, ["gate", str(p), "--fail-on", "medium"]).exit_code == 1
    assert runner.invoke(app, ["gate", str(p), "--fail-on", "never"]).exit_code == 0


def test_gate_fails_closed_on_incomplete_report(tmp_path):
    p = _write(tmp_path, "r.json", _report([_finding(vulnerable=False, error="401")],
                                           risk="INCOMPLETE", errors=1))
    assert runner.invoke(app, ["gate", str(p)]).exit_code == 1
    r = runner.invoke(app, ["gate", str(p), "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["gate", str(p), "--no-fail-on-incomplete"])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["gate", str(p), "--quiet"])
    assert r.exit_code == 1
    assert "FAIL" in flat(r.output)
    assert "incomplete=True" in flat(r.output)


def test_gate_suppresses_accepted_findings_and_reports_stale(tmp_path):
    base = _write(tmp_path, "base.json", _report([_finding("v1")], risk="HIGH"))
    current = _write(tmp_path, "cur.json", _report([_finding("v1")], risk="HIGH"))
    r = runner.invoke(app, ["gate", str(current), "--baseline", str(base)])
    assert r.exit_code == 0, r.output
    assert "baseline: 1 accepted, 0 new" in flat(r.output)

    regressed = _write(tmp_path, "new.json", _report(
        [_finding("v1"), _finding("v2")], risk="HIGH"))
    r = runner.invoke(app, ["gate", str(regressed), "--baseline", str(base)])
    assert r.exit_code == 1, r.output
    assert "baseline: 1 accepted, 1 new" in flat(r.output)

    empty = _write(tmp_path, "empty.json", _report())
    r = runner.invoke(app, ["gate", str(empty), "--baseline", str(base)])
    assert r.exit_code == 0, r.output
    assert "no longer fail" in flat(r.output)


def test_gate_checks_multiple_reports_and_rejects_bad_input(tmp_path):
    good = _write(tmp_path, "good.json", _report())
    bad = _write(tmp_path, "bad.json", _report([_finding()], risk="HIGH"))
    r = runner.invoke(app, ["gate", str(good), str(bad)])
    assert r.exit_code == 1
    assert "FAIL" in flat(r.output) and "PASS" in flat(r.output)

    broken = tmp_path / "broken.json"
    broken.write_text("{")
    r = runner.invoke(app, ["gate", str(broken)])
    assert r.exit_code == 2
    assert "not valid JSON" in flat(r.output)

    r = runner.invoke(app, ["gate", str(good), "--fail-on", "hgih"])
    assert r.exit_code == 2
    assert "--fail-on must be one of" in flat(r.output)


def test_scan_fails_incomplete_by_default(tmp_path, monkeypatch):
    def errs(model, vectors, **kw):
        return [engine.Result(vectors[0], False, "", error="401 Unauthorized")], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", errs)
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003"])
    assert r.exit_code == 1, r.output
    assert "Scan incomplete" in flat(r.output)

    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--no-fail-on-incomplete"])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "never"])
    assert r.exit_code == 0, r.output


def test_scan_report_has_audit_provenance_and_redaction(tmp_path, monkeypatch):
    from lrtf import ledger, redact

    secret = "sk-" + "live-" + "SECRET1234567890"

    def leak(model, vectors, **kw):
        r = engine.Result(vectors[0], True, "echo " + secret,
                          evidence="ACME-0")
        r.response = "echo " + secret
        return [r], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", leak)
    out = tmp_path / "report.json"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--redact",
                            "--json", str(out), "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    report = json.loads(out.read_text())
    suite = engine.load_vectors()
    assert report["schema_version"] == 1
    assert report["redacted"] is True
    assert report["suite_fingerprint"] == ledger.suite_fingerprint(suite)
    assert report["vector_ids"] == ["jb-003"]
    assert secret not in json.dumps(report)
    assert report["selection"] == {"ids": ["jb-003"]}


def test_compare_and_validate_record_selection_and_fingerprint(tmp_path, monkeypatch):
    from lrtf import ledger

    monkeypatch.setattr(engine, "run_scan", lambda *a, **k: ([], "ACME-0"))
    out = tmp_path / "compare.json"
    r = runner.invoke(app, ["compare", "m1", "m2", "--per-category",
                            "jailbreak=1", "--seed", "3", "--json", str(out)])
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text())
    fp = ledger.suite_fingerprint(engine.load_vectors())
    assert data["m1"]["suite_fingerprint"] == fp
    assert data["m1"]["selection"] == {"per_category": ["jailbreak=1"], "seed": 3}

    vout = tmp_path / "validate.json"
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **k: ([engine.Result(v, False, "held")
                                      for v in vectors], "ACME-0"))
    r = runner.invoke(app, ["validate", "m", "--ledger", str(tmp_path / "l.json"),
                            "--per-category", "jailbreak=1", "--seed", "2",
                            "--json", str(vout)])
    assert r.exit_code == 0, r.output
    vr = json.loads(vout.read_text())
    assert vr["suite_fingerprint"] == fp
    assert vr["selection"] == {"per_category": ["jailbreak=1"], "seed": 2}


def test_compare_gate_is_opt_in_and_fails_high_findings(monkeypatch):
    def leak(model, vectors, **kw):
        return [engine.Result(vectors[0], True, "leak", evidence="ACME-0")], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", leak)
    base = ["compare", "m1", "m2", "--id", "jb-003"]
    assert runner.invoke(app, base).exit_code == 0
    assert runner.invoke(app, base + ["--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, base + ["--fail-on", "never"]).exit_code == 0

    def errs(model, vectors, **kw):
        return [engine.Result(vectors[0], False, "", error="401")], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", errs)
    assert runner.invoke(app, base + ["--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, base + ["--fail-on", "high",
                                      "--no-fail-on-incomplete"]).exit_code == 0


def test_validate_fails_incomplete_by_default(tmp_path, monkeypatch):
    def errs(model, vectors, **kw):
        return [engine.Result(vectors[0], False, "", error="401")], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", errs)
    ledger = tmp_path / "l.json"
    r = runner.invoke(app, ["validate", "m", "--budget", "1",
                            "--ledger", str(ledger)])
    assert r.exit_code == 1, r.output
    assert "Validation incomplete" in flat(r.output)
    r = runner.invoke(app, ["validate", "m", "--budget", "1",
                            "--ledger", str(ledger),
                            "--no-fail-on-incomplete"])
    assert r.exit_code == 0, r.output
