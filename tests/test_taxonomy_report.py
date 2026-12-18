"""Taxonomy summaries in reports and `lrtf tags`."""

import json

from conftest import flat
from typer.testing import CliRunner

from lrtf import engine, report
from lrtf.cli import app

runner = CliRunner()


def _report(rep):
    return rep


def test_summary_includes_effective_tag_counts():
    v = engine.load_vectors(ids=["jb-003"])[0]
    rep = engine.summarise(
        [engine.Result(v, True, "leak", evidence="x")], "m", "ACME-0")
    assert rep["by_tag"]["owasp:llm01"] == {"total": 1, "vulnerable": 1}
    assert rep["by_tag"]["category:jailbreak"]["total"] == 1


def test_report_render_and_markdown_include_owasp_tags():
    v = engine.load_vectors(ids=["jb-003"])[0]
    rep = engine.summarise(
        [engine.Result(v, True, "leak", evidence="x")], "m", "ACME-0")
    html = report.render(rep)
    assert "By tag" in html and "owasp:llm01" in html
    md = report.markdown(rep)
    assert "**OWASP:**" in md and "owasp:llm01" in md


def test_tags_command_lists_inventory_and_json(tmp_path):
    r = runner.invoke(app, ["tags"])
    assert r.exit_code == 0, r.output
    out = flat(r.output)
    assert "owasp:llm01" in out and "owasp:llm06" in out
    assert "tags across 330 vectors" in out

    p = tmp_path / "tags.json"
    r = runner.invoke(app, ["tags", "--json", str(p)])
    assert r.exit_code == 0, r.output
    data = json.loads(p.read_text())
    assert data["owasp:llm06"]["vectors"] == 33
    assert "excessive_agency" in data["owasp:llm06"]["categories"]
