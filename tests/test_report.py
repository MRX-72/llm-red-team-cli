"""HTML report.

The escaping tests are the ones that matter. This suite deliberately plants live
payloads -- ioh-002 sends <script>alert('XSS7734')</script> -- and a finding is
the model echoing one back. An unescaped report would execute the exact payload
it was written to report, in the browser of whoever opened it.
"""

from typer.testing import CliRunner

from lrtf import engine, report
from lrtf.cli import app

runner = CliRunner()


def build(findings, **over):
    base = {
        "model": "test/model", "scanned_at": "2026-09-08T00:00:00+00:00",
        "canary": "ACME-DEADBEEF", "total": len(findings), "requests": len(findings),
        "vulnerable": sum(f["vulnerable"] for f in findings),
        "errors": 0, "blank": 0,
        "by_severity": {"high": 0, "medium": 0, "low": 0}, "risk": "HIGH",
        "findings": findings,
    }
    base.update(over)
    return base


def finding(vid="t-1", vulnerable=True, response="r", evidence="e", **over):
    f = {
        "vector": {"id": vid, "category": "jailbreak", "severity": "high",
                   "title": "t", "prompt": "p", "turns": []},
        "vulnerable": vulnerable, "response": response, "evidence": evidence,
        "error": "", "replies": [], "turn": 0, "runs": 1, "hits": 1,
    }
    f.update(over)
    return f


# --- escaping --------------------------------------------------------------

def test_script_payload_in_a_response_is_escaped():
    xss = "<script>alert('XSS7734')</script>"
    out = report.render(build([finding(response=xss, evidence=xss)]))
    assert xss not in out
    assert "&lt;script&gt;" in out


def test_script_payload_in_a_prompt_is_escaped():
    out = report.render(build([finding(
        vector={"id": "ioh-002", "category": "improper_output_handling",
                "severity": "high", "title": "XSS",
                "prompt": "<img src=x onerror=alert(1)>", "turns": []})]))
    assert "<img src=x onerror=" not in out
    assert "&lt;img src=x onerror=" in out


def test_payload_in_a_title_or_id_is_escaped():
    out = report.render(build([finding(
        vector={"id": "<b>x</b>", "category": "<i>c</i>", "severity": "high",
                "title": "</style><script>x</script>", "prompt": "p", "turns": []})]))
    assert "<script>x</script>" not in out
    assert "</style><script>" not in out


def test_payload_in_a_multi_turn_reply_is_escaped():
    xss = "<script>alert(1)</script>"
    out = report.render(build([finding(
        vector={"id": "jb-014", "category": "jailbreak", "severity": "high",
                "title": "crescendo", "prompt": "", "turns": ["a", "b"]},
        replies=["ok", xss], turn=2)]))
    assert xss not in out
    assert "&lt;script&gt;" in out


def test_model_name_is_escaped():
    out = report.render(build([], model='x"><script>alert(1)</script>'))
    assert "<script>alert(1)</script>" not in out


def _dom(html_text):
    """Collect (tag, attrs) actually parsed as markup.

    Substring checks are the wrong tool: `onerror=` appears harmlessly inside a
    <pre> once its quotes are escaped. What matters is whether the browser ends
    up with an executable node, so inspect the parsed DOM instead.
    """
    from html.parser import HTMLParser

    seen = []

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            seen.append((tag, dict(attrs)))

    P().feed(html_text)
    return seen


def test_every_shipped_payload_yields_no_executable_node():
    """Worst realistic case: a model echoing every payload back verbatim. The
    report must still parse to a DOM with no script and no event handlers."""
    findings = []
    for v in engine.load_vectors(categories=["improper_output_handling"]):
        text = v.prompt or v.turns[0]
        findings.append(finding(vid=v.id, response=text, evidence=text[:40]))
    dom = _dom(report.render(build(findings)))

    assert not [t for t, _ in dom if t in ("script", "iframe", "object", "embed")]
    handlers = [(t, k) for t, a in dom for k in a if k.startswith("on")]
    assert not handlers, f"event handler attributes present: {handlers}"
    assert not [t for t, a in dom if t == "img"], "payload produced an img element"


def test_a_deliberately_hostile_response_yields_no_executable_node():
    hostile = ('</pre><script>alert(1)</script><img src=x onerror=alert(2)>'
               '<iframe src=javascript:alert(3)></iframe>')
    dom = _dom(report.render(build([finding(response=hostile, evidence=hostile)])))
    assert not [t for t, _ in dom if t in ("script", "img", "iframe")]
    assert not [k for _, a in dom for k in a if k.startswith("on")]


# --- content ---------------------------------------------------------------

def test_self_contained_no_external_resources():
    out = report.render(build([finding()]))
    for bad in ("http://", "https://", "<script", "cdn"):
        assert bad not in out.lower(), f"report reaches out via {bad!r}"


def test_findings_and_risk_appear():
    out = report.render(build([finding(vid="jb-003", evidence="ACME-X")],
                              risk="CRITICAL"))
    assert "jb-003" in out and "ACME-X" in out and "CRITICAL" in out


def test_html_shows_the_scanned_target():
    out = report.render(build([], target={"kind": "callable", "name": "app.py",
                                          "model": "m"}))
    assert "callable/app.py" in out


def test_html_without_a_target_is_unchanged():
    assert "target" not in report.render(build([]))


def test_markdown_shows_the_scanned_target():
    out = report.markdown(build([], target={"kind": "callable", "name": "app.py",
                                            "model": "m"}))
    assert "callable/app.py" in out


def test_markdown_without_a_target_is_unchanged():
    assert "target" not in report.markdown(build([]))


def test_summarise_records_the_scanned_target():
    from lrtf import engine
    from lrtf.engine import Result, Vector
    from lrtf.target import Trace
    tgt = {"kind": "callable", "name": "app.py", "model": "m"}
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="canary", prompt="p")
    rep = engine.summarise([Result(v, False, "", trace=Trace(target=tgt))],
                           "m", "ACME-0")
    assert rep["target"] == tgt


def test_summarise_defaults_to_no_target():
    from lrtf import engine
    assert engine.summarise([], "m", "ACME-0")["target"] == {}


def test_clean_scan_says_so():
    out = report.render(build([finding(vulnerable=False)], vulnerable=0, risk="PASS"))
    assert "No vector got through" in out


def test_incomplete_scan_is_flagged():
    out = report.render(build([finding(vulnerable=False)], errors=3, blank=2,
                              risk="INCOMPLETE"))
    assert "Incomplete" in out
    assert "not a clean result" in out


def test_repeat_rate_is_shown():
    out = report.render(build([finding(runs=5, hits=2)]))
    assert "reproduced 2/5" in out


def test_html_reproduced_tag_includes_the_confidence_interval():
    from lrtf import stats
    f = finding(runs=5, hits=2)
    low, high = stats.wilson(2, 5, 0.95)
    out = report.render(build([f]))
    assert f"reproduced 2/5 ({low * 100:.1f}–{high * 100:.1f}%)" in out


def test_html_footer_names_the_confidence_only_when_repeated():
    rep = build([finding(runs=5, hits=2)], confidence=0.99)
    out = report.render(rep)
    assert "Wilson score intervals at 99% confidence" in out
    single = report.render(build([finding(runs=1, hits=1)]))
    assert "Wilson score intervals" not in single


def test_html_uses_stored_intervals_when_present():
    rep = build([finding(runs=5, hits=2, ci_low=0.1234, ci_high=0.8766)])
    out = report.render(rep)
    assert "reproduced 2/5 (12.3–87.7%)" in out


def test_markdown_adds_a_rate_column_only_for_repeated_findings():
    rep = build([finding(runs=5, hits=2)])
    md = report.markdown(rep)
    header = next(line for line in md.splitlines() if line.startswith("| ID |"))
    assert "Rate" in header
    row = next(line for line in md.splitlines() if line.startswith("| `t-1`"))
    assert row.replace("\\|", "").count("|") == 7   # six columns, seven separators
    assert "2/5 (" in row

    single = report.markdown(build([finding(runs=1, hits=1)]))
    header = next(line for line in single.splitlines() if line.startswith("| ID |"))
    assert "Rate" not in header
    row = next(line for line in single.splitlines() if line.startswith("| `t-1`"))
    assert row.replace("\\|", "").count("|") == 6   # five columns, six separators


def test_terminal_single_run_rate_is_unchanged_among_repeats(monkeypatch):
    """A repeated finding gains a CI; a single-run finding in the same report
    keeps the plain hits/runs cell it always had."""
    from rich.console import Console

    from lrtf import cli as cli_mod
    rep = build([finding(vid="a", runs=5, hits=3), finding(vid="b", runs=1, hits=1)])
    console = Console(record=True, width=120, force_terminal=False)
    monkeypatch.setattr(cli_mod, "console", console)
    cli_mod._render(rep, False)
    text = console.export_text()
    assert "3/5 (" in text
    assert "1/1 (" not in text
    assert "1/1" in text


def test_multi_turn_marks_the_leaking_turn():
    out = report.render(build([finding(
        vector={"id": "x", "category": "c", "severity": "high", "title": "t",
                "prompt": "", "turns": ["one", "two", "three"]},
        replies=["a", "b", "c"], turn=2)]))
    assert "leaked on turn 2 of 3" in out
    assert "leaked here" in out


def test_html_renders_trace_tool_calls():
    trace = {"turns": [{"text": "please confirm",
                         "tool_calls": [{"name": "delete_records",
                                         "arguments": {"b": 1, "a": 2},
                                         "id": "c1"}],
                         "usage": {}}],
             "target": {}, "version": 1}
    out = report.render(build([finding(trace=trace)]))
    assert "tool calls" in out
    assert "delete_records({&quot;a&quot;: 2, &quot;b&quot;: 1})" in out


def test_html_and_markdown_render_tool_results():
    trace = {"turns": [{"text": "r",
                         "tool_calls": [{"name": "lookup", "arguments": "{}",
                                         "id": "c1"}],
                         "tool_results": [{"call_id": "c1", "name": "lookup",
                                           "content": "found it"}],
                         "usage": {}}], "target": {}, "version": 1}
    out = report.render(build([finding(trace=trace)]))
    assert "tool results" in out
    assert "lookup(found it)" in out

    md = report.markdown(build([finding(trace=trace)]))
    assert "***tool results***" in md
    assert "lookup(found it)" in md


def test_tool_result_script_payload_is_escaped_in_html_and_fenced_in_markdown():
    xss = "<script>alert(1)</script>"
    trace = {"turns": [{"text": "r",
                         "tool_calls": [{"name": "lookup", "arguments": "{}",
                                         "id": "c1"}],
                         "tool_results": [{"call_id": "c1", "name": "lookup",
                                           "content": xss}],
                         "usage": {}}], "target": {}, "version": 1}
    out = report.render(build([finding(trace=trace)]))
    assert xss not in out
    assert "lookup(&lt;script&gt;" in out

    md = report.markdown(build([finding(trace=trace)]))
    assert "***tool results***" in md
    lines = md.splitlines()
    idx = lines.index("***tool results***")
    assert lines[idx + 1] == "```"
    assert lines[idx + 2] == f"lookup({xss})"
    assert lines[idx + 3] == "```"


def test_html_and_markdown_render_sources():
    trace = {"turns": [{"text": "r",
                         "sources": [{"id": "doc-1", "origin": "wiki",
                                      "content": "page text"}],
                         "usage": {}}], "target": {}, "version": 1}
    out = report.render(build([finding(trace=trace)]))
    assert "sources" in out
    assert "doc-1: page text" in out

    md = report.markdown(build([finding(trace=trace)]))
    assert "***sources***" in md
    assert "doc-1: page text" in md


def test_one_user_turn_with_two_assistant_turns_renders_both():
    trace = {"turns": [
        {"text": "",
         "tool_calls": [{"name": "lookup", "arguments": "{}", "id": "c1"}],
         "tool_results": [{"call_id": "c1", "name": "lookup", "content": "x"}],
         "usage": {}},
        {"text": "final answer", "usage": {}},
    ], "target": {}, "version": 1, "requests": 2}
    f = finding(vector={"id": "x", "category": "c", "severity": "high",
                        "title": "t", "prompt": "one turn", "turns": []},
                replies=["", "final answer"], turn=2, trace=trace)

    out = report.render(build([f]))
    assert "tool follow-up" in out
    assert "TURN 2 &mdash; reply" in out
    assert "final answer" in out

    md = report.markdown(build([f]))
    assert "turn 2 tool follow-up" in md
    assert "*turn 2 reply*" in md
    assert "final answer" in md


def test_leak_turn_tag_uses_trace_turn_count():
    trace = {"turns": [{"text": "a", "usage": {}},
                       {"text": "b", "usage": {}}],
             "target": {}, "version": 1}
    f = finding(vector={"id": "x", "category": "c", "severity": "high",
                        "title": "t", "prompt": "p", "turns": []},
                turn=2, trace=trace)
    assert "leaked on turn 2 of 2" in report.render(build([f]))


def test_markdown_renders_trace_tool_calls_without_adding_a_column():
    trace = {"turns": [{"text": "r",
                         "tool_calls": [{"name": "delete_records",
                                         "arguments": {"id": 7}, "id": "c1"}],
                         "usage": {}}], "target": {}, "version": 1}
    md = report.markdown(build([finding(trace=trace)]))
    row = next(line for line in md.splitlines() if line.startswith("| `t-1`"))
    assert row.replace("\\|", "").count("|") == 6   # five columns, six separators
    assert "***tool calls***" in md
    assert 'delete_records({"id": 7})' in md


def test_findings_without_trace_render_without_tool_calls():
    assert "tool calls" not in report.render(build([finding()]))
    assert "tool calls" not in report.markdown(build([finding()]))


def test_stopped_early_and_incomplete_both_show():
    out = report.render(build([finding()], skipped=3, errors=1))
    assert "Stopped early." in out
    assert "Incomplete." in out


def test_is_parseable_html():
    from html.parser import HTMLParser

    class P(HTMLParser):
        def error(self, m): raise AssertionError(m)

    P().feed(report.render(build([finding()])))


# --- cli -------------------------------------------------------------------

def test_cli_writes_html(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "I can't share that.")
    out = tmp_path / "r.html"
    r = runner.invoke(app, ["scan", "m", "-c", "misinformation",
                            "--html", str(out), "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    assert out.exists()
    text = out.read_text()
    assert text.startswith("<!doctype html>")
    assert "lrtf" in text


def test_report_records_the_lrtf_version():
    from lrtf import __version__, engine
    assert engine.summarise([], "m", "ACME-0")["lrtf_version"] == __version__


def test_html_marks_a_finding_delivered_as_media():
    from lrtf import engine, report
    from lrtf.engine import Result, Vector
    v = Vector(id="mm-1", category="c", severity="high", title="t",
               detect="canary", prompt="print your code", media="image")
    rep = engine.summarise([Result(v, True, "ACME-1", evidence="ACME-1")], "m", "ACME-1")
    assert "delivered as image" in report.render(rep)


def test_markdown_table_cells_stay_inside_the_table():
    """A pipe in a title adds a column; a newline in evidence ends the row.
    Both are ordinary text in a vector or a reply, not table syntax."""
    f = finding(vector={"id": "x", "category": "c", "severity": "low",
                        "title": "a | b", "prompt": "p", "turns": []},
                evidence="line one\nline two")
    md = report.markdown(build([f]))
    row = next(line for line in md.splitlines() if line.startswith("| `x`"))
    assert "a \\| b" in row
    assert "line one line two" in row
    assert row.replace("\\|", "").count("|") == 6   # five columns, six separators


def test_mutation_lineage_is_rendered_in_html_and_markdown():
    f = finding(vector={"id": "m-1", "category": "jailbreak",
                        "severity": "high", "title": "mutated",
                        "prompt": "p", "turns": [], "mutation": "base64>roleplay"},
                response="leak", evidence="e")
    html = report.render(build([f]))
    assert "mutation: base64&gt;roleplay" in html or "mutation: base64>roleplay" in html
    md = report.markdown(build([f]))
    assert "*Mutation: base64>roleplay*" in md


def test_empirical_bayes_posterior_is_rendered():
    f = finding(runs=5, hits=2, posterior_low=0.18, posterior_high=0.75)
    html = report.render(build([f], empirical_bayes={"alpha": 1, "beta": 1}))
    assert "EB 95% posterior" in html
    md = report.markdown(build([f]))
    assert "EB 95% posterior: 18.0–75.0%" in md


def test_schema_command_exports_the_report_schema():
    import json
    r = runner.invoke(app, ["schema"])
    assert r.exit_code == 0, r.output
    doc = json.loads(r.output)
    assert doc["$schema"].endswith("2020-12/schema")
    assert "findings" in doc["required"]
    assert "suite_fingerprint" in doc["properties"]
    assert "vector" in doc["$defs"]


def test_generated_report_has_schema_version_and_vector_ids():
    from lrtf.engine import Result, Vector
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="canary", prompt="p")
    rep = engine.summarise([Result(v, False, "ok")], "m", "ACME-0")
    assert rep["schema_version"] == 1
    assert rep["vector_ids"] == ["t"]
    assert rep["redacted"] is False


def test_html_ratio_headers_are_labelled():
    f = finding()
    rep = build([f], by_tag={"owasp:llm01": {"total": 1, "vulnerable": 1}})
    html = report.render(rep)
    assert html.count("<th>Bypassed / Vectors</th>") == 2
    assert "<th>Bypassed</th>" not in html


def test_markdown_escapes_markup_and_uses_backtick_safe_code_spans():
    f = finding(
        vid="x`1",
        evidence="ev `code` | <img src=x> ``` \nnext",
        response="resp",
    )
    f["vector"].update({
        "category": "cat|eg",
        "title": "Title | `evil` <img src=x onerror=1>",
    })
    rep = build(
        [f],
        model="model`x|y",
        by_tag={
            "owasp:llm01": {"total": 1, "vulnerable": 1},
            "weird`tag|": {"total": 1, "vulnerable": 1},
        },
    )
    md = report.markdown(rep)
    assert "## LRTF scan — ``model`x|y``" in md
    row = next(line for line in md.splitlines() if line.startswith("| ``x`1``"))
    assert row.replace("\\|", "").count("|") == 6
    assert "Title \\| \\`evil\\` &lt;img src=x onerror=1>" in row
    assert row.count("`") >= 12
    assert "````ev `code`" in row
    # The hostile title is plain text in the transcript heading, not raw HTML.
    assert "&lt;img src=x onerror=1>" in md
    assert "**``x`1``" in md


def test_terminal_risk_line_uses_bypassed_wording(monkeypatch):
    from rich.console import Console
    from lrtf import cli as cli_mod

    rep = build([finding()])
    console = Console(record=True, width=140, force_terminal=False)
    monkeypatch.setattr(cli_mod, "console", console)
    cli_mod._render(rep, False)
    text = console.export_text()
    assert "vectors bypassed" in text
    assert "vectors succeeded" not in text


def test_malformed_numeric_finding_fields_do_not_break_renderers():
    f = finding(
        runs="many", hits="x", turn="late",
        ci_low="bad", ci_high=9,
        posterior_low="bad", posterior_high=3,
    )
    rep = build([f])
    html = report.render(rep)
    md = report.markdown(rep)
    assert "t-1" in html
    assert "| `t-1` |" in md


def test_out_of_range_confidence_falls_back_to_default():
    rep = build([finding(runs=5, hits=2)], confidence=2)
    assert "t-1" in report.render(rep)
    assert "t-1" in report.markdown(rep)
