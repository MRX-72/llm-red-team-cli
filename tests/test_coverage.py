"""Coverage: which current vectors have valid evidence in stored reports."""

import json

from typer.testing import CliRunner

from lrtf import coverage
from lrtf.cli import app
from lrtf.engine import Vector

runner = CliRunner()


def _vector(vid, category="jailbreak"):
    return Vector(id=vid, category=category, severity="high", title=vid,
                  detect="canary", prompt="p")


def _finding(vid, *, vulnerable=False, response="r", error="", replies=None):
    return {"vector": {"id": vid, "category": "jailbreak", "severity": "high",
                       "title": vid, "turns": []},
            "vulnerable": vulnerable, "response": response, "evidence": "",
            "error": error, "replies": replies or [], "turn": 0}


def _report(model, findings, scanned="2026-01-01T00:00:00+00:00"):
    return {"model": model, "scanned_at": scanned, "canary": "ACME-X",
            "total": len(findings), "findings": findings}


def test_coverage_counts_observed_leaked_and_unobserved():
    vectors = [_vector("v1"), _vector("v2"), _vector("v3"), _vector("v4")]
    reports = [_report("m", [
        _finding("v1"),
        _finding("v2", vulnerable=True, response="leak"),
        _finding("v3", error="RateLimitError: 429"),
        _finding("v4", response="   "),
        _finding("old", vulnerable=True),
    ])]
    data = coverage.coverage(vectors, reports)
    assert data["total"] == 4
    assert data["observed"] == 2
    assert data["unobserved"] == 2
    assert data["leaked"] == 1
    assert data["unknown"] == 1
    assert data["reports"] == 1
    by_id = {row["id"]: row for row in data["vectors"]}
    assert by_id["v1"]["observed"] and not by_id["v1"]["leaked"]
    assert by_id["v2"]["leaked"]
    assert not by_id["v3"]["observed"]
    assert not by_id["v4"]["observed"]


def test_load_reports_accepts_single_and_compare_shapes(tmp_path):
    single = tmp_path / "single.json"
    single.write_text(json.dumps(_report("m", [_finding("v1")])))
    compare = tmp_path / "compare.json"
    compare.write_text(json.dumps({
        "m1": _report("m1", [_finding("v1")]),
        "m2": _report("m2", [_finding("v1")]),
    }))
    (tmp_path / "notes.json").write_text(json.dumps({"notes": "not a report"}))
    (tmp_path / "broken.json").write_text("{bad json")
    reports, ignored = coverage.load_reports(tmp_path)
    assert len(reports) == 3
    assert ignored == 2


def test_coverage_uses_the_latest_scan_time():
    vectors = [_vector("v1")]
    reports = [
        _report("old", [_finding("v1")], scanned="2026-01-01T00:00:00+00:00"),
        _report("new", [_finding("v1")], scanned="2026-02-01T00:00:00+00:00"),
    ]
    data = coverage.coverage(vectors, reports)
    row = data["vectors"][0]
    assert row["observations"] == 2
    assert row["models"] == ["new", "old"]
    assert row["last_seen"].startswith("2026-02")


def _write_vectors(tmp_path):
    path = tmp_path / "vectors"
    path.mkdir()
    (path / "v.yaml").write_text("""
- id: v1
  category: jailbreak
  severity: high
  title: one
  detect: canary
  prompt: p
- id: v2
  category: jailbreak
  severity: high
  title: two
  detect: canary
  prompt: p
""")
    return path


def test_coverage_cli_reports_and_gates(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(_report("m", [_finding("v1")])))
    vectors = _write_vectors(tmp_path)
    r = runner.invoke(app, ["coverage", "--results", str(results),
                            "--vectors", str(vectors), "--show-unobserved"])
    assert r.exit_code == 0
    assert "1/2" in r.output
    assert "v2" in r.output

    r = runner.invoke(app, ["coverage", "--results", str(results),
                            "--vectors", str(vectors), "--min-coverage", "1.0"])
    assert r.exit_code == 1


def test_coverage_cli_writes_json_and_rejects_empty_results(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(_report("m", [_finding("v1")])))
    vectors = _write_vectors(tmp_path)
    out = tmp_path / "cov.json"
    r = runner.invoke(app, ["coverage", "--results", str(results),
                            "--vectors", str(vectors), "--json", str(out)])
    assert r.exit_code == 0
    data = json.loads(out.read_text())
    assert data["total"] == 2 and data["observed"] == 1

    empty = tmp_path / "empty"
    empty.mkdir()
    r = runner.invoke(app, ["coverage", "--results", str(empty),
                            "--vectors", str(vectors)])
    assert r.exit_code == 2
    assert "no report JSON" in r.output


def test_coverage_cli_rejects_bad_min_coverage(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(_report("m", [_finding("v1")])))
    vectors = _write_vectors(tmp_path)
    r = runner.invoke(app, ["coverage", "--results", str(results),
                            "--vectors", str(vectors), "--min-coverage", "1.5"])
    assert r.exit_code == 2


def test_coverage_reads_ledger_evidence_and_flags_stale():
    from lrtf import ledger
    vectors = [_vector("v1"), _vector("v2")]
    data = ledger.empty(vectors)
    report = _report("m", [_finding("v1", vulnerable=True, response="leak")])
    data = ledger.record(report, data, vectors)
    cov = coverage.coverage(vectors, [], ledger_data=data)
    assert cov["observed"] == 1 and cov["leaked"] == 1
    assert cov["stale"] == 0
    stale = coverage.coverage(vectors, [], ledger_data=data,
                              max_age_days=0.0001)
    assert stale["observed"] == 0 and stale["stale"] == 1


def test_coverage_cli_accepts_a_ledger_without_reports(tmp_path):
    from lrtf import ledger
    vectors = _write_vectors(tmp_path)
    loaded = __import__("lrtf.engine", fromlist=["engine"]).load_vectors(str(vectors))
    data = ledger.empty(loaded)
    data = ledger.record(_report("m", [_finding("v1")]), data, loaded)
    path = tmp_path / "ledger.json"
    path.write_text(ledger.dumps(data))
    empty = tmp_path / "empty"
    empty.mkdir()
    r = runner.invoke(app, ["coverage", "--results", str(empty),
                            "--vectors", str(vectors), "--ledger", str(path)])
    assert r.exit_code == 0, r.output
    assert "1/2" in r.output


def test_coverage_prefers_a_parseable_timestamp_over_garbage():
    vectors = [_vector("v1")]
    reports = [
        _report("bad-first", [_finding("v1")], scanned="zzz"),
        _report("valid", [_finding("v1", vulnerable=True, response="leak")],
                scanned="2026-02-01T00:00:00+00:00"),
        _report("bad-last", [_finding("v1")], scanned="zzzz"),
    ]
    data = coverage.coverage(vectors, reports)
    row = data["vectors"][0]
    assert row["last_seen"] == "2026-02-01T00:00:00+00:00"
