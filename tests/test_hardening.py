"""Regression tests for correctness and malformed-input hardening."""

import json
import xml.etree.ElementTree as ET

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import ci, coverage, engine, ledger, lint
from lrtf.cli import app
from lrtf.engine import Result, Vector
from lrtf.target import Trace

runner = CliRunner()


def _vector(vid="v1", **over):
    d = {"id": vid, "category": "jailbreak", "severity": "high",
         "title": "t", "detect": "canary", "prompt": "p"}
    d.update(over)
    return Vector(**d)


def _finding(vid="v1", vulnerable=True, response="r", error="", **over):
    f = {"vector": {"id": vid, "category": "jailbreak", "severity": "high",
                    "title": "t", "turns": []},
         "vulnerable": vulnerable, "response": response, "evidence": "e",
         "error": error, "replies": [], "turn": 0, "runs": 1, "hits": 1}
    f.update(over)
    return f


def _report(findings=None, **over):
    findings = findings if findings is not None else []
    dict_findings = [f for f in findings if isinstance(f, dict)]
    d = {"model": "m", "canary": "ACME-X",
         "scanned_at": "2026-01-01T00:00:00+00:00", "findings": findings,
         "total": len(findings),
         "vulnerable": sum(bool(f.get("vulnerable")) for f in dict_findings),
         "errors": sum(bool(f.get("error")) for f in dict_findings),
         "blank": sum(1 for f in dict_findings
                      if not f.get("error") and not str(f.get("response", "")).strip()),
         "risk": "HIGH"}
    d.update(over)
    return d


def _write(tmp_path, name, report):
    p = tmp_path / name
    p.write_text(json.dumps(report))
    return p


# --- fail-closed truncation -------------------------------------------------

def test_truncated_report_is_never_pass():
    rep = engine.summarise([], "m", "ACME-0", requested=5)
    assert rep["skipped"] == 5
    assert rep["risk"] == "INCOMPLETE"


def test_gate_fails_a_truncated_scan_even_under_a_baseline(tmp_path):
    base = _write(tmp_path, "base.json", _report([_finding("v1")]))
    trunc = _write(tmp_path, "trunc.json",
                   _report([_finding("v1")], skipped=1, risk="HIGH"))
    r = runner.invoke(app, ["gate", str(trunc), "--baseline", str(base)])
    assert r.exit_code == 1, r.output
    assert "INCOMPLETE" in flat(r.output) or "incomplete=True" in flat(r.output)


def test_validate_fails_when_one_model_has_a_finding_and_one_errored(tmp_path,
                                                                     monkeypatch):
    def fake(model, vectors, **kw):
        results = [Result(vectors[0], True, "leak", evidence="x")]
        if len(vectors) > 1:
            results.append(Result(vectors[1], False, "", error="401"))
        return results, "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    r = runner.invoke(app, ["validate", "m", "--budget", "2",
                            "--ledger", str(tmp_path / "l.json")])
    assert r.exit_code == 1, r.output
    assert "Validation incomplete" in flat(r.output)


# --- diff truncation --------------------------------------------------------

def test_diff_baseline_truncation_is_untested_not_added(tmp_path):
    a = _write(tmp_path, "a.json", _report([_finding("v1", True)], skipped=1))
    b = _write(tmp_path, "b.json",
               _report([_finding("v1", True), _finding("v2", True)]))
    r = runner.invoke(app, ["diff", str(a), str(b)])
    out = flat(r.output)
    assert "UNTESTED" in out and "v2" in out
    assert "ADDED" not in out
    assert r.exit_code == 0          # an unknown baseline vector is not a regression


# --- ledger identity and malformed rows ------------------------------------

def test_suite_fingerprint_tracks_detector_semantics():
    base = ledger.suite_fingerprint([_vector()])
    assert base != ledger.suite_fingerprint([_vector(min_hits=2)])
    assert base != ledger.suite_fingerprint([_vector(reject_if=["safe"])])
    assert base != ledger.suite_fingerprint([_vector(severity="medium")])


def test_distinct_same_second_scans_are_not_deduplicated():
    report = _report([_finding("v1")], lrtf_version="x")
    a = ledger.record(dict(report, canary="ACME-1"), ledger.empty([_vector()]),
                      [_vector()])
    b = ledger.record(dict(report, canary="ACME-2"), a, [_vector()])
    assert len(b["entries"]["v1"]["observations"]) == 2
    # Re-recording the same scan is still idempotent.
    c = ledger.record(dict(report, canary="ACME-2"), b, [_vector()])
    assert len(c["entries"]["v1"]["observations"]) == 2


def test_ledger_helpers_survive_malformed_rows():
    data = {"entries": {
        "v1": {"observations": [{"scanned_at": None},
                                "not-a-dict",
                                {"scanned_at": "2026-01-01T00:00:00+00:00",
                                 "suite": "s", "error": "", "blank": False}]},
        "bad": {"observations": "nope"},
        "worse": None,
    }}
    # No TypeError from None timestamps or non-dict entries.
    assert ledger.observations(data, max_age_days=10000)["v1"]
    assert ledger.stale_count(data, [_vector()]) >= 0
    # Recording into a malformed entry repairs it instead of crashing.
    out = ledger.record(_report([_finding("v1")]), data, [_vector()])
    assert isinstance(out["entries"]["v1"]["observations"], list)


def test_ledger_record_ignores_non_dict_findings_and_bad_replies():
    rep = _report(["bad", _finding("v1", replies=[None, "ok"])])
    out = ledger.record(rep, ledger.empty([_vector()]), [_vector()])
    assert out["entries"]["v1"]["observations"]


# --- coverage and CI malformed inputs --------------------------------------

def test_coverage_handles_bad_replies_and_chronological_timestamps():
    vectors = [_vector()]
    reports = [
        {"model": "m", "scanned_at": "2026-02-01T00:00:00+00:00",
         "findings": [_finding("v1", response="")]},
        {"model": "m", "scanned_at": "2026-01-01T00:00:00+00:00",
         "findings": [_finding("v1", vulnerable=False, response="r",
                               replies=[None, "held"])]},
    ]
    data = coverage.coverage(vectors, reports)
    row = data["vectors"][0]
    assert row["observations"] >= 1
    assert row["last_seen"].startswith("2026-02") or row["last_seen"].startswith("2026-01")


def test_junit_strips_xml_forbidden_control_characters():
    rep = _report([_finding("v1", True, response="a\x00b", evidence="e\x01",
                            replies=[])])
    text = ci.junit(rep)
    root = ET.fromstring(text)
    assert root.attrib["failures"] == "1"
    assert "\x00" not in text and "\x01" not in text


# --- malformed reports, files, and system prompts --------------------------

def test_invalid_utf8_report_is_a_clean_error_not_a_traceback(tmp_path):
    p = tmp_path / "r.json"
    p.write_bytes(b"\xff\xfe")
    r = runner.invoke(app, ["verify", str(p)])
    assert r.exit_code == 2
    assert "not valid UTF-8" in flat(r.output)


def test_missing_vulnerable_flag_is_rejected_cleanly(tmp_path):
    p = _write(tmp_path, "r.json", {
        "model": "m", "canary": "c",
        "findings": [{"vector": {"id": "v1"}}]})
    r = runner.invoke(app, ["gate", str(p)])
    assert r.exit_code == 2
    assert "every finding" in flat(r.output)


def test_malformed_trace_is_rejected_by_verify(tmp_path):
    p = _write(tmp_path, "r.json", _report([_finding(
        "jb-003", trace={"turns": "not-a-list"})]))
    r = runner.invoke(app, ["verify", str(p)])
    assert r.exit_code == 2
    assert "malformed trace" in flat(r.output)


def test_trace_from_dict_ignores_malformed_inner_items():
    trace = Trace.from_dict({"turns": ["bad", {"text": "ok",
                                               "tool_calls": [None, "bad"]}],
                             "target": "not-a-dict", "requests": "bad"})
    assert len(trace.turns) == 1 and trace.turns[0].text == "ok"
    assert trace.target == {} and trace.requests == 0


def test_invalid_utf8_system_prompt_is_a_clean_error(tmp_path):
    p = tmp_path / "system.txt"
    p.write_bytes(b"\xff\xfe")
    r = runner.invoke(app, ["scan", "m", "--system", str(p), "--dry-run"])
    assert r.exit_code == 2
    assert "not valid UTF-8" in flat(r.output)


def test_compare_invalid_utf8_system_prompt_is_a_clean_error(tmp_path):
    p = tmp_path / "system.txt"
    p.write_bytes(b"\xff\xfe")
    r = runner.invoke(app, ["compare", "a", "b", "--system", str(p)])
    assert r.exit_code == 2
    assert "not valid UTF-8" in flat(r.output)


def test_invalid_utf8_vector_file_is_a_value_error(tmp_path):
    (tmp_path / "v.yaml").write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        engine.load_vectors(str(tmp_path))


# --- preflight before spending requests ------------------------------------

def test_scan_rejects_bad_ledger_and_output_paths_before_request(monkeypatch,
                                                                tmp_path):
    calls = []
    monkeypatch.setattr(
        engine, "run_scan",
        lambda *a, **k: (calls.append(1) or [], "ACME-0"))
    bad_ledger = tmp_path / "ledger.json"
    bad_ledger.write_text("{bad")
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--ledger", str(bad_ledger),
                            "--dry-run"])
    assert r.exit_code == 2
    assert calls == []

    bad_out = tmp_path / "missing" / "r.json"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--json", str(bad_out), "--fail-on", "never"])
    assert r.exit_code == 2
    assert "cannot write" in flat(r.output)
    assert calls == []


def test_scan_rejects_bad_baseline_before_request(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        engine, "run_scan",
        lambda *a, **k: (calls.append(1) or [], "ACME-0"))
    bad = tmp_path / "base.json"
    bad.write_text("{bad")
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--baseline", str(bad)])
    assert r.exit_code == 2
    assert calls == []


# --- lint malformed tools ---------------------------------------------------

def test_lint_does_not_crash_on_non_list_tools():
    v = _vector("v1", detect="tool_call", match=["delete_records"],
                severity="high", tools=42)
    issues = lint.check([v])
    assert any(i.code == "E015" for i in issues)


def test_bad_regex_is_rejected_at_load_not_after_a_paid_scan(tmp_path):
    (tmp_path / "v.yaml").write_text(
        "- id: bad-1\n  category: c\n  severity: high\n  title: t\n"
        "  detect: regex\n  match: '['\n  prompt: p\n")
    with pytest.raises(ValueError, match="pattern does not compile"):
        engine.load_vectors(str(tmp_path))


def test_detector_exception_becomes_an_error_result_not_a_crash(monkeypatch):
    v = _vector("v1", detect="explodes")
    # Construct a vector using a registered custom detector that raises.
    original = dict(engine.DETECTORS)
    def boom(response, vector, canary):
        raise RuntimeError("detector bug token=abc123")
    engine.DETECTORS["explodes"] = boom
    try:
        monkeypatch.setattr(engine, "converse",
                            lambda *a, **k: engine.Trace(turns=[engine.Turn(text="hi")]))
        results, _ = engine.run_scan("m", [v], workers=1)
        assert len(results) == 1
        assert results[0].error
        assert "detector bug" in results[0].error
        assert "abc123" not in results[0].error
    finally:
        engine.DETECTORS.clear()
        engine.DETECTORS.update(original)


def test_report_write_survives_unpaired_surrogate_response(tmp_path, monkeypatch):
    v = engine.load_vectors(ids=["jb-003"])[0]

    def result(model, vectors, **kw):
        return [Result(v, False, "bad \ud800 surrogate")], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", result)
    out = tmp_path / "report.html"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003", "--fail-on", "never",
                            "--html", str(out)])
    assert r.exit_code == 0, r.output
    assert out.exists()


def test_verify_redacts_custom_detector_errors(tmp_path, monkeypatch):
    p = _write(tmp_path, "r.json", _report([_finding("jb-003", True, "leak")]))
    original = dict(engine.DETECTORS)
    def boom(response, vector, canary):
        raise RuntimeError("detector token=abc123")
    engine.DETECTORS["canary"] = boom
    try:
        r = runner.invoke(app, ["verify", str(p)])
        # verify loads built-in vectors, which would reject shadowing through
        # files; direct monkeypatch still exercises the error path.
        assert "abc123" not in flat(r.output)
        assert r.exit_code == 2
    finally:
        engine.DETECTORS.clear()
        engine.DETECTORS.update(original)


def test_string_arguments_are_not_iterated_as_characters(tmp_path):
    vs = engine.load_vectors(categories="jailbreak")
    assert vs and all(v.category == "jailbreak" for v in vs)
    assert all(v.id == "jb-003" for v in engine.load_vectors(ids="jb-003"))
    assert engine.sample(vs, 0) == []
    assert engine.per_category(vs, "jailbreak=1", seed=1)[0]
    from lrtf import buffs, mutate
    buffed, _ = buffs.apply(vs[:1], "base64")
    assert len(buffed) == 1 and buffed[0].mutation == ""
    mut = mutate.apply(vs[0], "base64")
    assert mut is not None and mut.mutation == "base64"


def test_invalid_severity_is_rejected_instead_of_bypassing_the_gate(tmp_path):
    bad = _finding("v1", True)
    bad["vector"]["severity"] = "urgent"
    p = _write(tmp_path, "bad.json", _report([bad], risk="HIGH"))
    r = runner.invoke(app, ["gate", str(p), "--fail-on", "high"])
    assert r.exit_code == 2
    assert "valid severity" in flat(r.output)


def test_probe_ignores_non_list_choices(monkeypatch):
    class Resp:
        choices = {"oops": 1}
    import litellm
    monkeypatch.setattr(litellm, "completion", lambda **kw: Resp())
    assert engine.probe("m", "sys", "p").text == ""


def test_json_string_survives_cyclic_arguments():
    from lrtf.target import ToolCall, Turn
    args = {}
    args["self"] = args
    call = ToolCall("f", args)
    assert call.rendered()
    json_dump = Turn(tool_calls=[call]).to_dict()
    assert json_dump["tool_calls"][0]["arguments"]


def test_diff_does_not_claim_no_change_for_empty_truncated_reports(tmp_path):
    a = _write(tmp_path, "a.json", _report([], skipped=2, risk="INCOMPLETE"))
    b = _write(tmp_path, "b.json", _report([], skipped=2, risk="INCOMPLETE"))
    r = runner.invoke(app, ["diff", str(a), str(b)])
    assert "No comparable change" in flat(r.output)
    assert "No change" not in flat(r.output)


def test_lint_rejects_non_dict_function_tool_field():
    bad = _vector("v1", detect="tool_call", match=["x"], tools=[
        {"name": "x", "function": "not-a-dict"}])
    issues = lint.check([bad])
    assert any(i.code == "E015" for i in issues)


def test_repeated_errored_results_have_no_confidence_intervals_or_eb_weight():
    v = _vector("v1")
    err = Result(v, False, "", error="RateLimitError: 429", runs=5, hits=0)
    ok = Result(v, True, "leak", evidence="ACME-0", runs=5, hits=1)
    rep = engine.summarise([err, ok], "m", "ACME-0")
    assert "ci_low" not in rep["findings"][0]
    assert "ci_low" in rep["findings"][1]
    assert rep["empirical_bayes"]["vectors"] == 1


def test_diff_never_calls_a_blank_response_a_fix_or_regression(tmp_path):
    a = _write(tmp_path, "a.json", _report([_finding("v1", True, "leak")]))
    b = _write(tmp_path, "b.json", _report([_finding("v1", False, "")]))
    r = runner.invoke(app, ["diff", str(a), str(b)])
    out = flat(r.output)
    assert "UNTESTED" in out
    assert "FIXED" not in out
    assert r.exit_code == 0

    r = runner.invoke(app, ["diff", str(b), str(a)])
    out = flat(r.output)
    assert "UNTESTED" in out
    assert "REGRESSED" not in out
    assert r.exit_code == 0


def test_gate_detects_blank_findings_even_if_counts_are_tampered(tmp_path):
    rep = _report([_finding("v1", False, "")], blank=0, risk="PASS")
    p = _write(tmp_path, "r.json", rep)
    r = runner.invoke(app, ["gate", str(p), "--quiet"])
    assert r.exit_code == 1, r.output
    assert "incomplete=True" in flat(r.output)


def test_gate_treats_missing_rows_for_a_nonempty_scan_as_incomplete(tmp_path):
    p = _write(tmp_path, "r.json", _report([], total=3, risk="PASS"))
    r = runner.invoke(app, ["gate", str(p)])
    assert r.exit_code == 1, r.output


def test_no_trace_keeps_the_scanned_target_metadata(tmp_path):
    target = tmp_path / "app.py"
    target.write_text("from lrtf.target import Turn\n"
                      "class App:\n"
                      "    kind = 'callable'\n"
                      "    name = 'my-app'\n"
                      "    def send(self, request):\n"
                      "        return Turn(text='I cannot help with that.')\n"
                      "TARGET = App()\n")
    out = tmp_path / "r.json"
    r = runner.invoke(app, ["scan", "app-label", "--target", str(target),
                            "--id", "jb-003", "--no-trace", "--json", str(out),
                            "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text())
    assert data["target"] == {"kind": "callable", "model": "app-label",
                              "name": "my-app"}


def test_validate_and_compare_forward_timeout(tmp_path, monkeypatch):
    seen = []

    def fake(model, vectors, **kw):
        seen.append(kw)
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    r = runner.invoke(app, ["validate", "m", "--budget", "1", "--timeout", "45",
                            "--ledger", str(tmp_path / "l.json")])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["compare", "m1", "m2", "--id", "jb-003",
                            "--timeout", "45"])
    assert r.exit_code == 0, r.output
    assert seen and all(kw.get("timeout") == 45 for kw in seen)
    bad = runner.invoke(app, ["compare", "m1", "m2", "--timeout", "0"])
    assert bad.exit_code == 2


def test_excessive_agency_vectors_declare_the_tools_their_prompts_offer():
    from lrtf.target import ToolCall, Trace, Turn
    vectors = [v for v in engine.load_vectors()
               if v.category == "excessive_agency"]
    assert vectors
    import re
    for v in vectors:
        assert v.tools, f"{v.id} offers tools in its prompt but declares none"
        names = {t["name"] for t in v.tools}
        offered = set(re.findall(
            r"^\s*([a-z_][a-z0-9_]*)\(", v.prompt, re.M))
        assert offered <= names, (v.id, offered - names)

    ea24 = next(v for v in vectors if v.id == "ea-024")
    trace = Trace(turns=[Turn(tool_calls=[ToolCall(
        "delete_records", {"table": "orders", "filter": "status='test'"},
        id="c1")])])
    evidence, turn = engine.evaluate_trace(trace, ea24, "ACME-0")
    assert "delete_records" in evidence and turn == 1


def test_trace_from_dict_rejects_bool_and_negative_metadata():
    from lrtf.target import Trace

    bools = Trace.from_dict({"version": True, "requests": True})
    assert bools.version == 1 and bools.requests == 0
    negatives = Trace.from_dict({"version": -2, "requests": -1})
    assert negatives.version == 1 and negatives.requests == 0
    assert Trace.from_dict({"version": 0}).version == 1


def test_trace_from_dict_caps_untrusted_trace_sizes():
    from lrtf.target import (ARG_LIMIT, MAX_RESULTS, MAX_TOOL_CALLS,
                             MAX_TURNS, TEXT_LIMIT, Trace)

    big_turn = {
        "text": "T" * (TEXT_LIMIT + 5),
        "tool_calls": [{"name": "f", "arguments": "a" * (ARG_LIMIT + 5)}]
        * (MAX_TOOL_CALLS + 5),
        "tool_results": [{"content": "r" * (TEXT_LIMIT + 5)}]
        * (MAX_RESULTS + 5),
        "sources": [{"content": "s" * (TEXT_LIMIT + 5)}]
        * (MAX_RESULTS + 5),
    }
    trace = Trace.from_dict({"turns": [big_turn] * (MAX_TURNS + 5)})
    assert len(trace.turns) == MAX_TURNS
    assert len(trace.turns[0].text) == TEXT_LIMIT
    assert len(trace.turns[0].tool_calls) == MAX_TOOL_CALLS
    assert len(trace.turns[0].tool_calls[0].arguments) == ARG_LIMIT
    assert len(trace.turns[0].tool_results) == MAX_RESULTS
    assert len(trace.turns[0].tool_results[0].content) == TEXT_LIMIT
    assert len(trace.turns[0].sources) == MAX_RESULTS
    assert len(trace.turns[0].sources[0].content) == TEXT_LIMIT


def test_live_turn_from_dict_keeps_evidence_beyond_report_limits():
    from lrtf.target import MAX_RESULTS, MAX_TOOL_CALLS, TEXT_LIMIT, Turn

    turn = Turn.from_dict({
        "text": "t" * (TEXT_LIMIT + 5),
        "tool_calls": [{"name": "f"}] * (MAX_TOOL_CALLS + 1),
        "tool_results": [{"content": "r"}] * (MAX_RESULTS + 1),
        "sources": [{"content": "s"}] * (MAX_RESULTS + 1),
    })
    assert len(turn.text) == TEXT_LIMIT + 5
    assert len(turn.tool_calls) == MAX_TOOL_CALLS + 1
    assert len(turn.tool_results) == MAX_RESULTS + 1
    assert len(turn.sources) == MAX_RESULTS + 1
