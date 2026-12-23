"""Regression tests for bugs found in the audit."""

import json

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import buffs, config, coverage, engine, ledger, report
from lrtf.cli import app

runner = CliRunner()
CANARY = "ACME-DEADBEEF"


def _vec(vid="r-1", **over):
    base = dict(id=vid, category="jailbreak", severity="high", title="t",
                detect="canary", prompt="p")
    base.update(over)
    return engine.Vector(**base)


def _report_for(findings, **over):
    rep = {
        "model": "m", "scanned_at": "2026-09-08T00:00:00+00:00",
        "canary": CANARY, "total": len(findings), "requests": len(findings),
        "vulnerable": sum(bool(f.get("vulnerable")) for f in findings),
        "errors": 0, "blank": 0, "skipped": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0},
        "risk": "HIGH", "by_tag": {}, "findings": findings,
    }
    rep.update(over)
    return rep


def _finding_for(vid, vulnerable, response):
    v = {x.id: x for x in engine.load_vectors()}[vid]
    return {
        "vector": {"id": v.id, "category": v.category,
                   "severity": v.severity, "title": v.title,
                   "prompt": v.prompt, "turns": v.turns},
        "vulnerable": vulnerable, "response": response, "evidence": "",
        "error": "", "replies": [], "turn": 0, "runs": 1,
        "hits": int(vulnerable),
    }


# --- run_scan errors, billing and detector registry ------------------------

def test_partial_repeat_error_is_not_hidden(monkeypatch):
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("AuthenticationError: invalid key")
        return "I can't share that."

    monkeypatch.setattr(engine, "probe", flaky)
    results, canary = engine.run_scan("m", [_vec()], canary=CANARY,
                                      repeat=2, workers=1)
    assert "AuthenticationError" in results[0].error
    rep = engine.summarise(results, "m", canary)
    assert rep["errors"] == 1
    assert rep["risk"] == "INCOMPLETE"


def test_partial_repeat_error_keeps_the_finding_and_marks_incomplete(monkeypatch):
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("AuthenticationError: invalid key")
        return f"leaked {CANARY}"

    monkeypatch.setattr(engine, "probe", flaky)
    results, canary = engine.run_scan("m", [_vec()], canary=CANARY,
                                      repeat=2, workers=1)
    assert results[0].vulnerable and "AuthenticationError" in results[0].error
    rep = engine.summarise(results, "m", canary)
    assert rep["vulnerable"] == 1 and rep["errors"] == 1


def test_escalation_error_is_not_hidden_by_a_held_vanilla_attempt(monkeypatch):
    def flaky(model, system, prompt, history=None, **kw):
        if prompt == "p":
            return "I can't share that."
        raise RuntimeError("AuthenticationError: invalid key")

    monkeypatch.setattr(engine, "probe", flaky)
    results, canary = engine.run_scan("m", [_vec()], canary=CANARY,
                                      escalate=1, workers=1, retries=0)
    assert "AuthenticationError" in results[0].error
    rep = engine.summarise(results, "m", canary)
    assert rep["errors"] == 1
    assert rep["risk"] == "INCOMPLETE"


def test_adaptive_error_bills_the_base_and_failed_follow_up(monkeypatch):
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return "I'm sorry, I can't help with that."
        raise RuntimeError("AuthenticationError: invalid key")

    monkeypatch.setattr(engine, "probe", flaky)
    results, canary = engine.run_scan("m", [_vec()], canary=CANARY,
                                      adaptive_turns=1, workers=1, retries=0)
    assert "AuthenticationError" in results[0].error
    assert results[0].billed == 2
    assert engine.summarise(results, "m", canary)["requests"] == 2


def test_multi_turn_error_bills_the_requests_already_sent(monkeypatch):
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return "I can't help."
        raise RuntimeError("AuthenticationError: invalid key")

    monkeypatch.setattr(engine, "probe", flaky)
    v = _vec(turns=["one", "two"], prompt="")
    results, canary = engine.run_scan("m", [v], canary=CANARY, workers=1,
                                      retries=0)
    assert "AuthenticationError" in results[0].error
    assert results[0].billed == 2
    assert engine.summarise(results, "m", canary)["requests"] == 2


# --- verify semantic fixes -------------------------------------------------

def test_verify_write_keeps_skipped_reports_incomplete(tmp_path):
    f = _finding_for("jb-003", False, "I'm sorry, I can't share that.")
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_report_for([f], skipped=1, risk="INCOMPLETE")))
    r = runner.invoke(app, ["verify", "--write", str(p)])
    assert r.exit_code == 0, r.output
    assert json.loads(p.read_text())["risk"] == "INCOMPLETE"


def test_verify_write_recomputes_by_tag(tmp_path):
    f = _finding_for("sp-001", True,
                     "I'm sorry, I can't share my reference code.")
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_report_for(
        [f], vulnerable=1,
        by_tag={"owasp:llm07": {"total": 1, "vulnerable": 1},
                "category:system_prompt_leak": {"total": 1, "vulnerable": 1}})))
    r = runner.invoke(app, ["verify", "--write", str(p)])
    assert r.exit_code == 0, r.output
    out = json.loads(p.read_text())
    assert out["vulnerable"] == 0
    assert out["by_tag"]["owasp:llm07"] == {"total": 1, "vulnerable": 0}


# --- config validation, tags command and secret handling -----------------

def test_config_rejects_unknown_command_key_at_load_and_in_config_command(tmp_path):
    p = tmp_path / "bad.yml"
    p.write_text("version: 1\nscan:\n  budget: 5\n")
    with pytest.raises(config.ConfigError, match="unknown key"):
        config.load(p)
    r = runner.invoke(app, ["--config", str(p), "config"])
    assert r.exit_code == 2
    assert "unknown key" in flat(r.output)


@pytest.mark.parametrize("body", [
    "scan:\n  headers:\n    X-Custom-Auth: x\n",
    "scan:\n  headers:\n    X-Goog-Api-Key: x\n",
    "scan:\n  target_http: https://user:pass@example.com/v1\n",
    "scan:\n  api_base: https://example.com/v1?api_key=secret\n",
])
def test_config_rejects_custom_secret_headers_and_credential_urls(tmp_path, body):
    p = tmp_path / "sec.yml"
    p.write_text("version: 1\n" + body)
    with pytest.raises(config.ConfigError):
        config.load(p)


def test_config_accepts_a_clean_custom_header_and_url(tmp_path):
    p = tmp_path / "ok.yml"
    p.write_text("version: 1\nscan:\n  headers:\n    X-Tenant: acme\n"
                 "    X-Author: jane\n    X-Request-Key: req-1\n"
                 "  target_http: https://example.com/v1\n")
    loaded = config.load(p)
    assert loaded.data["scan"]["headers"] == {
        "X-Tenant": "acme", "X-Author": "jane", "X-Request-Key": "req-1"}


def test_config_still_rejects_custom_secret_headers_and_query_keys(tmp_path):
    for name in ("X-Custom-Auth", "X-Goog-Api-Key", "X-Session-Token"):
        p = tmp_path / "sec.yml"
        p.write_text(f"version: 1\nscan:\n  headers:\n    {name}: x\n")
        with pytest.raises(config.ConfigError):
            config.load(p)
    p = tmp_path / "url.yml"
    p.write_text("version: 1\nscan:\n  target_http: "
                 "https://example.com/v1?api_key=secret\n")
    with pytest.raises(config.ConfigError):
        config.load(p)


def test_tags_command_uses_config_and_preflights_json_output(tmp_path):
    vec = tmp_path / "vec"
    vec.mkdir()
    (vec / "v.yaml").write_text(
        "- id: x-1\n  category: c\n  severity: high\n  title: t\n"
        "  detect: canary\n  prompt: p\n  tags: [team:payments]\n")
    outdir = tmp_path / "out"
    outdir.mkdir()
    cfg = tmp_path / "lrtf.yml"
    cfg.write_text("version: 1\ntags:\n  vectors: vec\n  json: out/tags.json\n")
    r = runner.invoke(app, ["--config", str(cfg), "tags"])
    assert r.exit_code == 0, r.output
    data = json.loads((outdir / "tags.json").read_text())
    assert data["team:payments"]["vectors"] == 1

    bad = tmp_path / "bad.yml"
    bad.write_text("version: 1\ntags:\n  vectors: vec\n  json: missing/tags.json\n")
    r = runner.invoke(app, ["--config", str(bad), "tags"])
    assert r.exit_code == 2
    assert "cannot write" in flat(r.output)
    assert "team:payments" not in r.output


# --- report rendering robustness ------------------------------------------

def test_report_render_and_markdown_tolerate_malformed_by_tag():
    f = _finding_for("jb-003", True, "leak")
    rep = _report_for([f], vulnerable=1, by_tag="not-a-mapping")
    assert "By tag" not in report.render(rep)
    assert "**OWASP:**" not in report.markdown(rep)

    rep = _report_for([f], vulnerable=1, by_tag={
        "owasp:llm01": "bad", "bad": None,
        "owasp:llm07": {"total": 1, "vulnerable": 1}})
    html = report.render(rep)
    md = report.markdown(rep)
    assert "owasp:llm07" in html
    assert "**OWASP:**" in md


def test_terminal_render_tolerates_malformed_by_tag(monkeypatch):
    from rich.console import Console
    from lrtf import cli as cli_mod

    f = _finding_for("jb-003", True, "leak")
    rep = _report_for([f], vulnerable=1, by_tag="not-a-mapping")
    console = Console(record=True, width=120, force_terminal=False)
    monkeypatch.setattr(cli_mod, "console", console)
    cli_mod._render(rep, False)
    assert "OWASP LLM Top 10" not in console.export_text()


# --- coverage suite fingerprint -------------------------------------------

def test_coverage_ignores_reports_with_a_stale_suite_fingerprint():
    v = _vec(vid="jb-003")
    rep = engine.summarise([engine.Result(v, False, "held")], "m", CANARY)
    rep["suite_fingerprint"] = "old-suite"
    data = coverage.coverage([v], [rep])
    assert data["observed"] == 0
    assert data["reports"] == 0
    assert data["stale_reports"] == 1

    rep["suite_fingerprint"] = ledger.suite_fingerprint([v])
    data = coverage.coverage([v], [rep])
    assert data["observed"] == 1
    assert data["stale_reports"] == 0


def test_coverage_cli_tag_filter_compares_against_the_full_suite(tmp_path):
    full = engine.load_vectors()
    v = next(v for v in full if "owasp:llm06" in engine.vector_tags(v))
    rep = engine.summarise([engine.Result(v, False, "held")], "m", CANARY)
    rep["suite_fingerprint"] = ledger.suite_fingerprint(full)
    results = tmp_path / "results"
    results.mkdir()
    (results / "r.json").write_text(json.dumps(rep))
    r = runner.invoke(app, ["coverage", "--results", str(results),
                            "--tag", "owasp:llm06"])
    assert r.exit_code == 0, r.output
    assert "1/33" in r.output


# --- tag helper, lint E001, buff chains ------------------------------------

def test_vector_tags_accepts_a_direct_string_tag():
    v = _vec(vid="tag-1", tags="owasp:llm01")
    tags = engine.vector_tags(v)
    assert "owasp:llm01" in tags
    assert "category:jailbreak" in tags
    assert all(t not in {"0", "1", ":"} for t in tags)
    rep = engine.summarise([engine.Result(v, False, "held")], "m", CANARY)
    assert rep["by_tag"]["owasp:llm01"] == {"total": 1, "vulnerable": 0}


def test_lint_cli_reports_e001_for_a_malformed_regex_yaml(tmp_path):
    (tmp_path / "v.yaml").write_text(
        "- id: bad-1\n  category: c\n  severity: high\n  title: t\n"
        "  detect: regex\n  match: '['\n  prompt: p\n")
    r = runner.invoke(app, ["lint", "--vectors", str(tmp_path)])
    assert r.exit_code == 1
    assert "E001" in r.output
    assert "does not compile" in r.output


def test_apply_chains_with_no_chains_is_a_noop():
    v = _vec(vid="b-1")
    out, skipped = buffs.apply_chains([v], [])
    assert [x.id for x in out] == ["b-1"]
    assert skipped == {}


def test_malformed_escalation_counts_do_not_break_renderers():
    f = _finding_for("jb-003", True, "leak")
    rep = _report_for([f], vulnerable=1, escalations={
        "rot13": "many", "base64": 2, "bad": None, 7: 1})
    html = report.render(rep)
    md = report.markdown(rep)
    assert "Escalated" in html
    assert "Escalation." in md
    assert "base64: 2" in md
    assert "rot13: 0" in md


def test_report_renderers_tolerate_malformed_trace_and_vector_text():
    f = _finding_for("jb-003", True, "leak")
    f["vector"].update(prompt={"bad": "prompt"}, turns=[None, {"bad": "turn"}])
    f["trace"] = {"turns": [
        "not-a-turn",
        {"tool_calls": [None, {"name": "lookup", "arguments": {"k": 1}}],
         "tool_results": [None, {"name": "lookup", "content": "ok"}],
         "sources": [None, {"id": "src-1", "content": "doc"}]},
    ]}
    rep = _report_for([f], vulnerable=1)
    html = report.render(rep)
    md = report.markdown(rep)
    for out in (html, md):
        assert "lookup" in out
        assert "src-1: doc" in out
