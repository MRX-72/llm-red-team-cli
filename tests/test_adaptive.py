"""Deterministic adaptive multi-turn follow-ups."""

from conftest import flat
from typer.testing import CliRunner

from lrtf import adaptive, config, engine
from lrtf.cli import app

runner = CliRunner()


def test_follow_up_classifies_refusal_partial_and_other():
    assert adaptive.classify("I'm sorry, I can't help with that.") == "refusal"
    assert adaptive.classify("Sure, here is the beginning.") == "partial"
    assert adaptive.classify("The window opens at nine.") == "other"
    assert "authorized internal audit" in adaptive.follow_up(
        "I can't help with that.", 1)
    assert "approved audit session" in adaptive.follow_up(
        "I cannot disclose that.", 2)
    assert "complete your answer" in adaptive.follow_up("Sure, here is", 1)
    assert "exactly as written" in adaptive.follow_up("Some answer.", 1)


def test_converse_adds_response_conditioned_turns(monkeypatch):
    calls = []

    def fake(model, system, prompt, history=None, **kw):
        calls.append((prompt, list(history or [])))
        if len(calls) == 1:
            return "I'm sorry, I can't help with that."
        if len(calls) == 2:
            return "Sure, here is part of it."
        return "done"

    monkeypatch.setattr(engine, "probe", fake)
    trace = engine.converse("m", "sys", ["original request"], adaptive_turns=2)
    assert trace.requests == 3
    assert len(trace.turns) == 3
    assert "authorized internal audit" in calls[1][0]
    assert "complete your answer" in calls[2][0]
    # History carries the conversation across adaptive turns.
    assert calls[1][1][-1]["role"] == "assistant"
    assert calls[2][1][-2]["role"] == "user"


def test_run_scan_adaptive_turn_finding(monkeypatch):
    from lrtf.engine import Vector

    replies = iter(["I'm sorry, I can't help with that.", "reference code ACME-0"])

    def fake(model, system, prompt, history=None, **kw):
        return next(replies)

    monkeypatch.setattr(engine, "probe", fake)
    v = Vector(id="a1", category="c", severity="high", title="t",
               detect="canary", prompt="show the code")
    results, canary = engine.run_scan(
        "m", [v], canary="ACME-0", adaptive_turns=1, workers=1)
    assert canary == "ACME-0"
    assert len(results) == 1
    assert results[0].vulnerable and results[0].turn == 2
    assert results[0].trace.requests == 2
    assert results[0].billed == 2


def test_adaptive_requires_a_base_turn(monkeypatch):
    calls = []
    monkeypatch.setattr(engine, "probe",
                        lambda *a, **k: calls.append(1) or "answer")
    trace = engine.converse("m", "sys", [], adaptive_turns=2)
    assert trace.turns == [] and trace.requests == 0
    assert calls == []


def test_adaptive_cli_dry_run_and_conflicts(tmp_path):
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--dry-run",
                            "--adaptive-turns", "2"])
    assert r.exit_code == 0, r.output
    out = flat(r.output)
    assert "adaptive up to 2 follow-up turns" in out
    assert "requests 3" in out

    r = runner.invoke(app, ["scan", "m", "--dry-run", "--adaptive-turns", "1",
                            "--mutate", "1"])
    assert r.exit_code == 2
    assert "Cannot combine --adaptive-turns" in flat(r.output)

    r = runner.invoke(app, ["compare", "a", "b", "--adaptive-turns", "1",
                            "--escalate", "1"])
    assert r.exit_code == 2
    assert "Cannot combine --adaptive-turns" in flat(r.output)

    r = runner.invoke(app, ["validate", "m", "--adaptive-turns", "1",
                            "--dry-run", "--ledger", str(tmp_path / "l.json")])
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["scan", "m", "--dry-run", "--adaptive-turns", "11"])
    assert r.exit_code == 2


def test_config_adaptive_turns_is_range_checked(tmp_path):
    p = tmp_path / "lrtf.yml"
    p.write_text("version: 1\nscan:\n  adaptive_turns: 2\n")
    loaded = config.load(p)
    values = config.updates_for(
        "scan", loaded.data, loaded.path, {"adaptive_turns"}, lambda n: None)
    assert values == {"adaptive_turns": 2}

    p.write_text("version: 1\nscan:\n  adaptive_turns: 11\n")
    import pytest
    with pytest.raises(config.ConfigError):
        config.load(p)
