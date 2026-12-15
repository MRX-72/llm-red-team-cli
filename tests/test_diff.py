"""diff decides whether a prompt change helped. Getting FIXED wrong -- especially
calling an errored vector fixed -- would make it worse than useless."""

import json

from conftest import flat
from typer.testing import CliRunner

from lrtf.cli import app

runner = CliRunner()


def finding(vid, vulnerable, severity="high", error="", runs=1, hits=1):
    return {
        "vector": {"id": vid, "category": "jailbreak", "severity": severity,
                   "title": f"title {vid}", "turns": []},
        "vulnerable": vulnerable, "response": "r", "evidence": "e" if vulnerable else "",
        "error": error, "replies": [], "turn": 0, "runs": runs, "hits": hits,
    }


def report(tmp_path, name, findings, risk="HIGH", **over):
    p = tmp_path / name
    rep = {
        "model": "m", "scanned_at": "2026-01-01T00:00:00+00:00", "canary": "ACME-X",
        "total": len(findings), "requests": len(findings),
        "vulnerable": sum(f["vulnerable"] for f in findings),
        "errors": sum(bool(f["error"]) for f in findings), "blank": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0}, "risk": risk,
        "findings": findings,
    }
    rep.update(over)
    p.write_text(json.dumps(rep))
    return p


def run(a, b, *args):
    return runner.invoke(app, ["diff", str(a), str(b), *args])


def test_fixed_and_regressed_are_named(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True), finding("v2", False)])
    b = report(tmp_path, "b.json", [finding("v1", False), finding("v2", True)])
    r = run(a, b)
    assert "FIXED" in flat(r.output) and "v1" in flat(r.output)
    assert "REGRESSED" in flat(r.output) and "v2" in flat(r.output)


def test_regression_exits_nonzero(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", False)])
    b = report(tmp_path, "b.json", [finding("v1", True)])
    assert run(a, b).exit_code == 1
    assert run(a, b, "--no-fail").exit_code == 0


def test_pure_improvement_exits_zero(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True)])
    b = report(tmp_path, "b.json", [finding("v1", False)])
    r = run(a, b)
    assert r.exit_code == 0
    assert "FIXED" in flat(r.output)


def test_identical_reports_report_no_change(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", False)])
    b = report(tmp_path, "b.json", [finding("v1", False)])
    r = run(a, b)
    assert r.exit_code == 0
    assert "No change" in flat(r.output)


def test_an_errored_vector_is_never_called_fixed(tmp_path):
    """The failure mode that would make diff dangerous: a vector that failed to
    run looks 'not vulnerable', which would read as a fix."""
    a = report(tmp_path, "a.json", [finding("v1", True)])
    b = report(tmp_path, "b.json", [finding("v1", False, error="RateLimitError: 429")])
    r = run(a, b)
    assert "FIXED" not in flat(r.output)
    assert "UNTESTED" in flat(r.output)


def test_still_failing_is_distinguished_from_regressed(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True)])
    b = report(tmp_path, "b.json", [finding("v1", True)])
    r = run(a, b)
    assert "STILL FAILING" in flat(r.output)
    assert r.exit_code == 0          # not new, so not a regression


def test_new_vector_in_suite_shows_as_added(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", False)])
    b = report(tmp_path, "b.json", [finding("v1", False), finding("v2", True)])
    r = run(a, b)
    assert "ADDED" in flat(r.output) and "v2" in flat(r.output)
    assert r.exit_code == 1          # a newly-failing vector still gates CI


def test_removed_vector_shows_as_dropped(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True), finding("v2", True)])
    b = report(tmp_path, "b.json", [finding("v1", True)])
    r = run(a, b)
    assert "DROPPED" in flat(r.output)


def test_a_truncated_scan_is_not_read_as_no_change(tmp_path):
    """--fail-fast leaves vectors out of the report. Calling those removed, or
    claiming both scans agree, says a vector held when it never ran."""
    a = report(tmp_path, "a.json", [finding("v1", True), finding("v2", False)])
    b = report(tmp_path, "b.json", [finding("v1", True)], skipped=1, risk="CRITICAL")
    r = run(a, b)
    out = flat(r.output)
    assert "stopped early" in out
    assert "UNTESTED" in out and "v2" in out
    assert "DROPPED" not in out
    assert "No change" not in out


def test_still_failing_names_a_change_in_escalation_level(tmp_path):
    """Needing rot13 where it used to leak plain is progress; diff should say so
    rather than file it under an unchanged "still failing"."""
    was = finding("v1", True)
    now = dict(finding("v1", True), escalation=2, esc_buff="rot13")
    r = run(report(tmp_path, "a.json", [was]), report(tmp_path, "b.json", [now]))
    out = flat(r.output)
    assert "STILL FAILING" in out
    assert "vanilla → +rot13" in out


def test_diff_prints_a_rate_changes_table_for_repeated_vectors(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True, runs=5, hits=1)])
    b = report(tmp_path, "b.json", [finding("v1", True, runs=5, hits=4)])
    r = run(a, b)
    out = flat(r.output)
    assert r.exit_code == 0          # still failing, not a regression
    assert "Rate changes" in out
    assert "1/5 (20.0%)" in out
    assert "4/5 (80.0%)" in out
    assert "+60.0 pp" in out
    assert "significant" in out


def test_diff_marks_a_small_rate_change_not_significant(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True, runs=10, hits=5)])
    b = report(tmp_path, "b.json", [finding("v1", True, runs=10, hits=6)])
    r = run(a, b)
    assert "Rate changes" in flat(r.output)
    assert "not significant" in flat(r.output)


def test_diff_rate_changes_do_not_change_the_exit_code(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", False, runs=5, hits=0)])
    b = report(tmp_path, "b.json", [finding("v1", True, runs=5, hits=3)])
    r = run(a, b)
    assert "Rate changes" in flat(r.output)
    assert r.exit_code == 1          # REGRESSED gates as before


def test_diff_prints_no_rate_table_for_single_run_findings(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True)])
    b = report(tmp_path, "b.json", [finding("v1", True)])
    r = run(a, b)
    assert "Rate changes" not in flat(r.output)
    assert "STILL FAILING" in flat(r.output)


def test_diff_skips_rate_changes_when_an_attempt_errored(tmp_path):
    """An errored attempt is not a rate: 4/5 with a 429 is not a real
    regression toward leaking."""
    a = report(tmp_path, "a.json", [finding("v1", True, runs=5, hits=1)])
    b = report(tmp_path, "b.json",
               [finding("v1", True, runs=5, hits=4, error="RateLimitError: 429")])
    r = run(a, b)
    out = flat(r.output)
    assert "Rate changes" not in out
    assert "UNTESTED" in out


def test_diff_fdr_labels_the_rate_table_and_still_reports_significance(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True, runs=5, hits=1)])
    b = report(tmp_path, "b.json", [finding("v1", True, runs=5, hits=4)])
    r = run(a, b, "--fdr", "0.05")
    out = flat(r.output)
    assert "Rate changes (FDR 0.05)" in out
    assert "significant" in out
    assert r.exit_code == 0


def test_diff_no_fdr_uses_per_vector_alpha(tmp_path):
    a = report(tmp_path, "a.json", [finding("v1", True, runs=5, hits=1)])
    b = report(tmp_path, "b.json", [finding("v1", True, runs=5, hits=4)])
    r = run(a, b, "--no-fdr")
    out = flat(r.output)
    assert "Rate changes" in out
    assert "FDR" not in out
