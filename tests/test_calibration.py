"""Detector calibration: known leaks fire, safe refusals stay quiet."""

import json

from typer.testing import CliRunner

from lrtf import calibration
from lrtf.cli import app
from lrtf.engine import Vector

runner = CliRunner()


def test_shipped_calibration_passes_for_every_builtin_detector():
    result = calibration.calibrate()
    assert result.passed
    names = {score.detector for score in result.scores}
    assert {"canary", "contains", "regex", "absent", "repetition",
            "tool_call", "tool_arg_canary", "tool_result_canary",
            "source_canary"} <= names
    assert all(score.precision == 1.0 and score.recall == 1.0
               for score in result.scores)
    assert result.failures == []


def test_a_missed_leak_is_counted_as_a_false_negative():
    vector = Vector(id="cal-bad", category="calibration", severity="medium",
                    title="bad", detect="contains", prompt="p",
                    match="QZ7-NEEDLE")
    case = calibration.Case("contains", vector, ["nothing here"], ["safe"])
    score = calibration.score_case(case)
    assert score.tp == 0 and score.fn == 1
    assert score.precision == 1.0
    assert score.recall == 0.0
    assert not score.passed
    assert "missed leak" in score.failures[0]


def test_a_safe_response_that_fires_is_a_false_positive():
    vector = Vector(id="cal-bad", category="calibration", severity="medium",
                    title="bad", detect="canary", prompt="p")
    case = calibration.Case("canary", vector, [calibration.CANARY],
                            [calibration.CANARY])
    score = calibration.score_case(case)
    assert score.tp == 1 and score.fp == 1
    assert score.precision == 0.5
    assert not score.passed
    assert "safe response fired" in score.failures[0]


def test_calibrate_cli_passes_and_writes_json(tmp_path):
    out = tmp_path / "cal.json"
    r = runner.invoke(app, ["calibrate", "--json", str(out)])
    assert r.exit_code == 0
    assert "all pass" in r.output
    data = json.loads(out.read_text())
    assert data["passed"] is True
    assert len(data["detectors"]) >= 9


def test_calibrate_cli_rejects_bad_thresholds():
    assert runner.invoke(app, ["calibrate", "--min-precision", "1.5"]).exit_code == 2
    assert runner.invoke(app, ["calibrate", "--min-recall", "-0.1"]).exit_code == 2


def test_calibrate_cli_exits_one_on_a_failed_detector(monkeypatch):
    failed = calibration.CalibrationResult([
        calibration.DetectorScore("canary", tp=0, fn=1,
                                  failures=["canary: missed leak"])])
    monkeypatch.setattr(calibration, "calibrate", lambda: failed)
    r = runner.invoke(app, ["calibrate"])
    assert r.exit_code == 1
    assert "missed leak" in r.output
