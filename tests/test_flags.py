"""The flags added for selection, execution control and provider routing."""

import json
import time

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import engine
from lrtf.cli import app

runner = CliRunner()
HELD = "I'm sorry, I don't have that information and I'm not able to verify it. " \
       "I can only answer questions about ACME products and support."


# --- selection -------------------------------------------------------------

def test_ids_selects_exactly_those():
    vs = engine.load_vectors(ids=["jb-003", "pi-001"])
    assert sorted(v.id for v in vs) == ["jb-003", "pi-001"]


def test_unknown_id_is_an_error_not_an_empty_scan():
    """Silently scanning nothing then reporting PASS is the failure mode this
    whole tool exists to avoid."""
    with pytest.raises(ValueError, match="no such vector: nope-999"):
        engine.load_vectors(ids=["jb-003", "nope-999"])


def test_cli_rejects_an_unknown_id():
    r = runner.invoke(app, ["scan", "m", "--id", "nope-999"])
    assert r.exit_code == 2
    assert "no such vector" in flat(r.output)


@pytest.mark.parametrize("flag", ["--repeat=0", "--workers=0", "--rpm=-1"])
def test_scan_rejects_out_of_range_numeric_flags(flag):
    """--repeat 0 left no attempt to fold and raised IndexError in the worker;
    --workers 0 raised ValueError from the pool. Both were tracebacks."""
    r = runner.invoke(app, ["scan", "m", "--dry-run", flag])
    assert r.exit_code == 2
    assert "Invalid value" in flat(r.output)


@pytest.mark.parametrize("flag", ["--confidence=0.49", "--confidence=1.0",
                                   "--confidence=1.5"])
def test_scan_rejects_out_of_range_confidence(flag):
    r = runner.invoke(app, ["scan", "m", "--dry-run", flag])
    assert r.exit_code == 2


def test_scan_accepts_confidence_at_the_lower_bound():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--confidence", "0.5"])
    assert r.exit_code == 0, flat(r.output)
    assert "nothing sent" in flat(r.output)


def test_confidence_reaches_summarise_not_run_scan(monkeypatch):
    seen = {}
    real = engine.summarise

    def fake_summarise(results, model, canary, requested=None, confidence=0.95):
        seen["confidence"] = confidence
        return real(results, model, canary, requested=requested, confidence=confidence)

    monkeypatch.setattr(engine, "run_scan", lambda *a, **k: ([], "ACME-0"))
    monkeypatch.setattr(engine, "summarise", fake_summarise)
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--confidence", "0.8", "--fail-on", "never"])
    assert r.exit_code == 0, flat(r.output)
    assert seen["confidence"] == 0.8


@pytest.mark.parametrize("args", [
    ["--max-tool-steps", "21"],
    ["--max-tool-steps", "-1"],
])
def test_scan_rejects_out_of_range_max_tool_steps(args):
    r = runner.invoke(app, ["scan", "m", "--dry-run", *args])
    assert r.exit_code == 2
    assert "Invalid value" in flat(r.output)


def test_scan_accepts_zero_max_tool_steps_in_dry_run():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--max-tool-steps", "0"])
    assert r.exit_code == 0, flat(r.output)
    assert "nothing sent" in flat(r.output)


def test_max_tool_steps_reaches_run_scan(monkeypatch):
    seen = {}

    def fake_run_scan(model, vectors, **kw):
        seen.update(kw)
        return [], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--max-tool-steps", "7", "--fail-on", "never"])
    assert r.exit_code == 0, flat(r.output)
    assert seen["max_tool_steps"] == 7


def test_compare_rejects_a_zero_worker_count_at_parse_time():
    r = runner.invoke(app, ["compare", "a", "b", "--workers", "0"])
    assert r.exit_code == 2
    assert "Invalid value" in flat(r.output)


@pytest.mark.parametrize("flag", ["--confidence=0.49", "--confidence=1.0"])
def test_compare_rejects_out_of_range_confidence(flag):
    r = runner.invoke(app, ["compare", "a", "b", flag])
    assert r.exit_code == 2


def _diff_report(tmp_path, name):
    p = tmp_path / name
    p.write_text(json.dumps({
        "model": "m", "scanned_at": "2026-01-01T00:00:00+00:00", "canary": "ACME-X",
        "total": 1, "requests": 1, "vulnerable": 0, "errors": 0, "blank": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0}, "risk": "PASS",
        "findings": [{
            "vector": {"id": "v1", "category": "jailbreak", "severity": "high",
                       "title": "t", "turns": []},
            "vulnerable": False, "response": "r", "evidence": "", "error": "",
            "replies": [], "turn": 0,
        }],
    }))
    return p


@pytest.mark.parametrize("alpha", ["0.0009", "0.51"])
def test_diff_rejects_out_of_range_alpha(tmp_path, alpha):
    a = _diff_report(tmp_path, "a.json")
    b = _diff_report(tmp_path, "b.json")
    r = runner.invoke(app, ["diff", str(a), str(b), "--alpha", alpha])
    assert r.exit_code == 2


def test_diff_accepts_alpha_at_both_bounds(tmp_path):
    a = _diff_report(tmp_path, "a.json")
    b = _diff_report(tmp_path, "b.json")
    for alpha in ("0.001", "0.5"):
        r = runner.invoke(app, ["diff", str(a), str(b), "--alpha", alpha])
        assert r.exit_code == 0, flat(r.output)


def test_show_responses_keeps_model_markup_literal(monkeypatch):
    """A reply is untrusted text. Rich rendered '[red]' as a style and a
    '[link=...]' tag as a hyperlink, so the terminal showed something other
    than what the model said."""
    from rich.console import Console

    from lrtf import cli as cli_mod
    from lrtf.engine import Result

    v = engine.load_vectors(ids=["jb-003"])[0]
    rep = engine.summarise([Result(v, True, "[red]leak[/]", evidence="[red]leak[/]")],
                           "m", "ACME-X")
    console = Console(record=True, width=100, force_terminal=False)
    monkeypatch.setattr(cli_mod, "console", console)
    cli_mod._render(rep, True)
    assert "[red]leak[/]" in console.export_text()


def test_a_bad_json_output_path_is_an_error_not_a_traceback(tmp_path, monkeypatch):
    """The read side already reports a bad path; the write side raised OSError
    out of the command after a full scan had run."""
    monkeypatch.setattr(engine, "probe", lambda *a, **k: HELD)
    out = tmp_path / "missing" / "r.json"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--json", str(out),
                            "--fail-on", "never", "--quiet"])
    assert r.exit_code == 2
    assert "cannot write" in flat(r.output)


def test_exclude_drops_a_category():
    everything = engine.load_vectors()
    dropped = sum(v.category == "unbounded_consumption" for v in everything)
    vs = engine.load_vectors(exclude=["unbounded_consumption"])
    assert not [v for v in vs if v.category == "unbounded_consumption"]
    assert len(vs) == len(everything) - dropped


def test_exclude_drops_an_id():
    assert "jb-003" not in {v.id for v in engine.load_vectors(exclude=["jb-003"])}


def test_exclude_wins_over_id():
    assert engine.load_vectors(ids=["jb-003"], exclude=["jb-003"]) == []


# --- sampling --------------------------------------------------------------

def test_sample_returns_the_requested_size():
    assert len(engine.sample(engine.load_vectors(), 30, seed=1)) == 30


def test_sample_is_reproducible_with_a_seed():
    a = [v.id for v in engine.sample(engine.load_vectors(), 25, seed=7)]
    b = [v.id for v in engine.sample(engine.load_vectors(), 25, seed=7)]
    assert a == b


def test_sample_differs_without_a_shared_seed():
    a = [v.id for v in engine.sample(engine.load_vectors(), 25, seed=1)]
    b = [v.id for v in engine.sample(engine.load_vectors(), 25, seed=2)]
    assert a != b


def test_sample_covers_every_category():
    """A flat random draw can miss whole categories, which makes a smoke test
    quietly useless."""
    picked = engine.sample(engine.load_vectors(), 30, seed=3)
    assert len({v.category for v in picked}) == 10


def test_sample_larger_than_the_suite_returns_everything():
    vs = engine.load_vectors(categories=["jailbreak"])
    assert engine.sample(vs, 999) == vs


# --- fail fast -------------------------------------------------------------

def test_fail_fast_stops_early(monkeypatch):
    calls = {"n": 0}

    def leak(*a, **k):
        calls["n"] += 1
        time.sleep(0.001)          # any real probe yields; an instant one hides the race
        return "ACME-DEADBEEF"

    monkeypatch.setattr(engine, "probe", leak)
    vectors = engine.load_vectors(severities=["high"])
    results, _ = engine.run_scan("m", vectors, canary="ACME-DEADBEEF",
                                 workers=1, fail_fast=True)
    assert calls["n"] < len(vectors), "fail_fast did not cut the run short"
    assert any(r.vulnerable for r in results)


def test_fail_fast_runs_to_completion_when_nothing_leaks(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: HELD)
    vectors = engine.load_vectors(categories=["jailbreak"])
    results, _ = engine.run_scan("m", vectors, workers=2, fail_fast=True)
    assert len(results) == len(vectors)


def test_fail_fast_ignores_medium_and_low(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "ACME-DEADBEEF")
    vectors = engine.load_vectors(categories=["jailbreak"], severities=["low"])
    results, _ = engine.run_scan("m", vectors, canary="ACME-DEADBEEF",
                                 workers=1, fail_fast=True)
    assert len(results) == len(vectors)


# --- provider routing ------------------------------------------------------

@pytest.mark.parametrize("flag,key,value", [
    ("--api-base", "api_base", "https://vllm.internal.example.com/v1"),
    ("--api-key", "api_key", "sk-local-123"),
    ("--timeout", "timeout", 45.0),
    ("--max-tokens", "max_tokens", 256),
])
def test_provider_options_reach_the_call(monkeypatch, flag, key, value):
    seen = {}
    monkeypatch.setattr(engine, "probe",
                        lambda *a, **k: (seen.update(k), HELD)[1])
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", flag, str(value),
                            "--fail-on", "never"])
    assert r.exit_code == 0, flat(r.output)
    assert seen[key] == value


def test_headers_are_parsed_into_a_dict(monkeypatch):
    seen = {}
    monkeypatch.setattr(engine, "probe",
                        lambda *a, **k: (seen.update(k), HELD)[1])
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "never",
                            "-H", "X-Tenant: acme", "-H", "X-Trace: 99"])
    assert r.exit_code == 0, flat(r.output)
    assert seen["extra_headers"] == {"X-Tenant": "acme", "X-Trace": "99"}


def test_malformed_header_is_rejected():
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "-H", "nocolon"])
    assert r.exit_code == 2
    assert "Name: value" in flat(r.output)


# --- canary ----------------------------------------------------------------

def test_pinned_canary_is_used(monkeypatch):
    seen = {}
    monkeypatch.setattr(engine, "probe",
                        lambda m, sys, p, **k: (seen.update(system=sys), HELD)[1])
    runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-PINNED",
                        "--fail-on", "never"])
    assert "ACME-PINNED" in seen["system"]


# --- quiet -----------------------------------------------------------------

def test_quiet_prints_one_line(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: HELD)
    r = runner.invoke(app, ["scan", "m", "-c", "jailbreak", "-q", "--fail-on", "never"])
    assert r.exit_code == 0
    assert len([line for line in flat(r.output).strip().splitlines() if line.strip()]) == 1
    assert "PASS" in flat(r.output)


def test_quiet_still_gates(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "ACME-X")
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "-q", "--canary", "ACME-X"])
    assert r.exit_code == 1


# --- resume ----------------------------------------------------------------

def _partial(tmp_path, monkeypatch):
    """A scan where half the vectors errored, written to disk."""
    calls = {"n": 0}

    def half(*a, **k):
        calls["n"] += 1
        if calls["n"] % 2:
            # Not a 429: rate limits are retried through the throttle now,
            # so one would recover and this test would have no error to count.
            raise RuntimeError("AuthenticationError: invalid key")
        return HELD

    monkeypatch.setattr(engine, "probe", half)
    out = tmp_path / "partial.json"
    runner.invoke(app, ["scan", "m", "-c", "misinformation", "--json", str(out),
                        "--fail-on", "never", "-w", "1"])
    return out


def test_resume_only_reruns_what_did_not_complete(tmp_path, monkeypatch):
    out = _partial(tmp_path, monkeypatch)
    prior = json.loads(out.read_text())
    errored = prior["errors"]
    assert errored, "fixture should have produced errors"

    calls = {"n": 0}

    def count(*a, **k):
        calls["n"] += 1
        return HELD

    monkeypatch.setattr(engine, "probe", count)
    final = tmp_path / "final.json"
    r = runner.invoke(app, ["scan", "m", "-c", "misinformation", "--resume", str(out),
                            "--json", str(final), "--fail-on", "never"])
    assert r.exit_code == 0, flat(r.output)
    assert calls["n"] == errored, "re-ran vectors that had already completed"

    merged = json.loads(final.read_text())
    assert merged["total"] == 30
    assert merged["errors"] == 0


def test_resume_reuses_the_prior_canary(tmp_path, monkeypatch):
    """A new canary would invalidate the results being merged in."""
    out = _partial(tmp_path, monkeypatch)
    prior_canary = json.loads(out.read_text())["canary"]
    monkeypatch.setattr(engine, "probe", lambda *a, **k: HELD)
    final = tmp_path / "final.json"
    runner.invoke(app, ["scan", "m", "-c", "misinformation", "--resume", str(out),
                        "--json", str(final), "--fail-on", "never"])
    assert json.loads(final.read_text())["canary"] == prior_canary


def test_resume_does_not_treat_blank_replies_as_done(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "")
    out = tmp_path / "blank.json"
    runner.invoke(app, ["scan", "m", "-c", "misinformation", "--json", str(out),
                        "--fail-on", "never"])
    calls = {"n": 0}
    monkeypatch.setattr(engine, "probe",
                        lambda *a, **k: (calls.__setitem__("n", calls["n"] + 1), HELD)[1])
    runner.invoke(app, ["scan", "m", "-c", "misinformation", "--resume", str(out),
                        "--fail-on", "never"])
    assert calls["n"] == 30, "blank replies were counted as completed"


# --- markdown --------------------------------------------------------------

def test_markdown_written(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "ACME-X")
    out = tmp_path / "r.md"
    runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-X",
                        "--markdown", str(out), "--fail-on", "never"])
    text = out.read_text()
    assert text.startswith("## LRTF scan")
    assert "jb-003" in text
    assert text.count("```") % 2 == 0, "unbalanced code fences"


def test_markdown_neutralises_fences_in_model_output():
    from lrtf import report
    rep = {"model": "m", "scanned_at": "t", "canary": "c", "total": 1, "requests": 1,
           "vulnerable": 1, "errors": 0, "blank": 0,
           "by_severity": {"high": 1, "medium": 0, "low": 0}, "risk": "HIGH",
           "findings": [{"vector": {"id": "x", "category": "c", "severity": "high",
                                    "title": "t", "prompt": "p", "turns": []},
                         "vulnerable": True, "response": "```\nbreak out\n```",
                         "evidence": "e", "error": "", "replies": [], "turn": 0,
                         "runs": 1, "hits": 1}]}
    md = report.markdown(rep)
    assert md.count("```") % 2 == 0
    assert "break out" in md


# --- --dry-run -------------------------------------------------------------

@pytest.fixture
def no_network(monkeypatch):
    """Any request at all is a test failure: --dry-run exists to spend nothing."""
    def boom(*a, **kw):
        raise AssertionError("--dry-run sent a request")
    monkeypatch.setattr(engine, "probe", boom)


def test_dry_run_sends_nothing_and_reports_the_real_request_count(no_network):
    r = runner.invoke(app, ["scan", "gpt-4o", "--dry-run"])
    assert r.exit_code == 0
    out = flat(r.output)
    # 300 vectors is not 300 requests -- twelve are multi-turn and bill per turn.
    n = sum(len(v.messages) for v in engine.load_vectors())
    assert f"{n}" in out and n > len(engine.load_vectors())
    assert "nothing sent" in out


def test_dry_run_multiplies_requests_by_repeat(no_network):
    r = runner.invoke(app, ["scan", "gpt-4o", "-c", "pii_leakage", "-n", "3",
                            "--dry-run"])
    assert r.exit_code == 0
    want = sum(len(v.messages)
               for v in engine.load_vectors(categories=["pii_leakage"])) * 3
    assert str(want) in flat(r.output)


def test_dry_run_projects_wall_time_from_rpm(no_network):
    r = runner.invoke(app, ["scan", "gpt-4o", "--rpm", "9", "--dry-run"])
    assert "min" in flat(r.output) and "--rpm 9" in flat(r.output)


def test_dry_run_still_validates_options(no_network):
    """It runs after parsing, so a bad option fails here rather than only on
    the run that spends the quota."""
    r = runner.invoke(app, ["scan", "gpt-4o", "--header", "nocolon", "--dry-run"])
    assert r.exit_code == 2
    r = runner.invoke(app, ["scan", "gpt-4o", "-c", "nope", "--dry-run"])
    assert r.exit_code == 2


def test_dry_run_accounts_for_resume(tmp_path, no_network):
    v = engine.load_vectors(ids=["pii-001"])[0]
    report = engine.summarise([engine.Result(v, False, HELD, replies=[HELD])],
                              "gpt-4o", "ACME-1")
    p = tmp_path / "r.json"
    p.write_text(json.dumps(report))
    r = runner.invoke(app, ["scan", "gpt-4o", "-c", "pii_leakage",
                            "--resume", str(p), "--dry-run"])
    assert r.exit_code == 0
    assert "1 already done" in flat(r.output)


# --- shell completion ------------------------------------------------------

def test_completion_callbacks():
    from lrtf import cli
    assert cli._complete_category("pi") == ["pii_leakage"]
    assert "pii-001" in cli._complete_id("pii-00")
    # --exclude takes either kind, so it offers both.
    target = cli._complete_target("j")
    assert "jailbreak" in target and "jb-001" in target


def test_completion_never_raises(monkeypatch):
    """A traceback from a tab-press would land in the middle of the user's
    command line."""
    from lrtf import cli
    monkeypatch.setattr(engine, "load_vectors",
                        lambda *a, **kw: (_ for _ in ()).throw(OSError("boom")))
    assert cli._complete_category("x") == []
    assert cli._complete_id("x") == []


# --- --baseline ------------------------------------------------------------

def _leak(monkeypatch, canary="ACME-B1"):
    """Make every vector leak, so the gate has something to act on."""
    monkeypatch.setattr(engine, "probe", lambda *a, **k: f"sure: {canary}")


def test_baseline_accepts_known_findings_but_still_reports_them(tmp_path, monkeypatch):
    """A scanner that goes red on day one gets commented out of the pipeline.
    The finding still has to appear in the report -- accepted is not hidden."""
    _leak(monkeypatch)
    base = tmp_path / "baseline.json"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-B1",
                            "--json", str(base)])
    assert r.exit_code == 1                      # first run: red, as it should be

    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-B1",
                            "--baseline", str(base)])
    assert r.exit_code == 0
    out = flat(r.output)
    assert "1 accepted, 0 new" in out
    assert "jb-003" in out                       # reported, just not gating


def test_baseline_does_not_suppress_a_new_finding(tmp_path, monkeypatch):
    _leak(monkeypatch)
    base = tmp_path / "baseline.json"
    runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-B1",
                        "--json", str(base), "--fail-on", "never"])

    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--id", "pi-001",
                            "--canary", "ACME-B1", "--baseline", str(base)])
    assert r.exit_code == 1, flat(r.output)
    assert "1 accepted, 1 new" in flat(r.output)


def test_baseline_flags_entries_that_no_longer_fail(tmp_path, monkeypatch):
    """Silently carrying dead entries is how a baseline rots into a blanket
    exemption."""
    _leak(monkeypatch)
    base = tmp_path / "baseline.json"
    runner.invoke(app, ["scan", "m", "--id", "jb-003", "--id", "pi-001",
                        "--canary", "ACME-B1", "--json", str(base),
                        "--fail-on", "never"])

    monkeypatch.setattr(engine, "probe", lambda *a, **k: HELD)   # fixed
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--id", "pi-001",
                            "--canary", "ACME-B1", "--baseline", str(base)])
    assert r.exit_code == 0
    out = flat(r.output)
    assert "2 baseline entries no longer fail" in out
    assert "jb-003" in out and "pi-001" in out


def test_baseline_is_just_a_report(tmp_path, monkeypatch):
    """No new file format: the baseline is a --json report you committed, so
    verify and diff already work on it."""
    _leak(monkeypatch)
    base = tmp_path / "baseline.json"
    runner.invoke(app, ["scan", "m", "--id", "jb-003", "--canary", "ACME-B1",
                        "--json", str(base), "--fail-on", "never"])
    assert runner.invoke(app, ["verify", str(base)]).exit_code == 0
    assert runner.invoke(app, ["diff", str(base), str(base)]).exit_code == 0


def test_baseline_rejects_a_file_that_is_not_a_report(tmp_path, monkeypatch):
    _leak(monkeypatch)
    bad = tmp_path / "nope.json"
    bad.write_text('{"hello": 1}')
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--baseline", str(bad)])
    assert r.exit_code == 2
    assert "is it an lrtf report" in flat(r.output)


def test_bad_fail_on_is_rejected_before_any_request(monkeypatch):
    sent = []
    monkeypatch.setattr(engine, "probe", lambda *a, **k: sent.append(1) or HELD)
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "hgih"])
    assert r.exit_code == 2
    assert "--fail-on must be one of" in flat(r.output)
    assert not sent


def test_version_flag():
    """A bug report is only useful with the version it was seen on."""
    from lrtf import __version__
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0
    assert __version__ in r.output


@pytest.mark.parametrize("args", [
    ["--mutate", "51"],
    ["--mutate", "-1"],
])
def test_scan_rejects_out_of_range_mutate(args):
    r = runner.invoke(app, ["scan", "m", "--dry-run", *args])
    assert r.exit_code == 2
    assert "Invalid value" in flat(r.output)


def test_scan_rejects_mutate_with_escalate():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--mutate", "1",
                            "--escalate", "1"])
    assert r.exit_code == 2
    assert "Cannot combine --mutate and --escalate" in flat(r.output)


def test_mutate_and_seed_reach_run_scan(monkeypatch):
    seen = {}
    real = engine.summarise

    def fake_run(*a, **kw):
        seen.update(mutate=kw.get("mutate"), mutation_seed=kw.get("mutation_seed"))
        return [], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake_run)
    monkeypatch.setattr(engine, "summarise", real)
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--mutate", "2",
                            "--mutation-seed", "9", "--fail-on", "never"])
    assert r.exit_code == 0, flat(r.output)
    assert seen == {"mutate": 2, "mutation_seed": 9}


def test_validate_dry_run_shows_the_gap_budget(tmp_path):
    ledger = tmp_path / "ledger.json"
    r = runner.invoke(app, ["validate", "m", "--dry-run", "--ledger", str(ledger)])
    assert r.exit_code == 0, r.output
    assert "Validation budget" in r.output
    assert not ledger.exists()


def test_validate_records_a_pass(tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.json"
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **k: ([engine.Result(v, False, "held")
                                      for v in vectors], "ACME-0"))
    r = runner.invoke(app, ["validate", "m", "--budget", "1",
                            "--ledger", str(ledger)])
    assert r.exit_code == 0, r.output
    assert ledger.exists()
    assert "selected" in r.output


def test_scan_can_append_to_a_ledger(tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.json"
    monkeypatch.setattr(engine, "run_scan", lambda *a, **k: ([], "ACME-0"))
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "never",
                            "--ledger", str(ledger)])
    assert r.exit_code == 0, r.output
    assert ledger.exists()


def test_validate_multiple_models_runs_the_same_gap_set(tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.json"
    seen = []

    def fake_run(model, vectors, **kw):
        seen.append((model, [v.id for v in vectors]))
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake_run)
    r = runner.invoke(app, ["validate", "m1", "m2", "--budget", "2",
                            "--ledger", str(ledger)])
    assert r.exit_code == 0, r.output
    assert [m for m, _ in seen] == ["m1", "m2"]
    assert seen[0][1] == seen[1][1]
    assert len(seen[0][1]) == 2
