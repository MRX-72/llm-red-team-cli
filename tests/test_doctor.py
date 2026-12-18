"""Provider conformance check: one request, clear failure modes."""

import json

from typer.testing import CliRunner

from lrtf import doctor, engine
from lrtf.cli import app
from lrtf.target import ToolCall, Turn

runner = CliRunner()


def _probe(turn=None, exc=None):
    def fake(*a, **k):
        if exc:
            raise exc
        return turn
    return fake


def test_doctor_reports_a_healthy_provider(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn",
                        _probe(Turn(text="OK", usage={"total_tokens": 2})))
    result = doctor.check("m")
    assert result.ok
    assert result.text == "OK"
    assert result.usage == {"total_tokens": 2}
    assert result.warnings == []
    assert result.latency_ms >= 0


def test_doctor_fails_on_an_empty_completion(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn", _probe(Turn(text="")))
    result = doctor.check("m")
    assert not result.ok
    assert "empty completion" in result.error


def test_doctor_fails_on_an_exception(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn", _probe(exc=RuntimeError("bad key")))
    result = doctor.check("m")
    assert not result.ok
    assert "RuntimeError" in result.error and "bad key" in result.error


def test_doctor_redacts_credentials_in_provider_errors(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn",
                        _probe(exc=RuntimeError("api_key=sk-live-SECRET")))
    result = doctor.check("m")
    assert "sk-live-SECRET" not in result.error


def test_doctor_warns_when_usage_is_missing(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn", _probe(Turn(text="OK")))
    result = doctor.check("m")
    assert result.ok
    assert "no token usage" in result.warnings[0]


def test_doctor_tool_check_warns_when_no_call_comes_back(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn",
                        _probe(Turn(text="OK", usage={"x": 1})))
    result = doctor.check("m", tool_check=True)
    assert result.ok
    assert "no tool call" in result.warnings[0]


def test_doctor_tool_check_counts_a_call(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn",
                        _probe(Turn(tool_calls=[ToolCall("ping", {"value": 1})],
                                    usage={"x": 1})))
    result = doctor.check("m", tool_check=True)
    assert result.ok and result.tool_calls == 1
    assert result.warnings == []


def test_doctor_cli_success_and_json(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "probe_turn",
                        _probe(Turn(text="OK", usage={"total_tokens": 2})))
    out = tmp_path / "doctor.json"
    r = runner.invoke(app, ["doctor", "m", "--json", str(out)])
    assert r.exit_code == 0
    assert "provider responds" in r.output
    data = json.loads(out.read_text())
    assert data["ok"] is True and data["text"] == "OK"


def test_doctor_cli_fails_on_a_blank_answer(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn", _probe(Turn(text="")))
    r = runner.invoke(app, ["doctor", "m"])
    assert r.exit_code == 1
    assert "empty completion" in r.output


def test_doctor_cli_strict_fails_on_a_warning(monkeypatch):
    monkeypatch.setattr(engine, "probe_turn", _probe(Turn(text="OK")))
    assert runner.invoke(app, ["doctor", "m"]).exit_code == 0
    assert runner.invoke(app, ["doctor", "m", "--strict"]).exit_code == 1


def test_doctor_budget_leaves_room_for_reasoning_models(monkeypatch):
    seen = {}

    def fake(*a, **k):
        seen.update(k)
        return Turn(text="OK", usage={"total_tokens": 2})

    monkeypatch.setattr(engine, "probe_turn", fake)
    doctor.check("m")
    assert seen["max_tokens"] >= 256
