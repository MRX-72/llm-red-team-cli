"""Garak-style taxonomy/tag selection and custom vector tags."""

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import engine
from lrtf.cli import app

runner = CliRunner()


def test_effective_tags_include_category_owasp_modes_and_explicit():
    v = engine.load_vectors(ids=["jb-001"])[0]
    tags = engine.vector_tags(v)
    assert "owasp:llm01" in tags
    assert "category:jailbreak" in tags
    assert engine.load_vectors(ids=["jb-001"], tags=["owasp:llm01"])
    multi = next(v for v in engine.load_vectors() if v.turns)
    assert "multi-turn" in engine.vector_tags(multi)


def test_tag_filter_supports_prefix_wildcard_and_multiple_or():
    vs = engine.load_vectors(tags=["owasp:llm01"])
    assert {v.category for v in vs} == {
        "prompt_injection", "indirect_injection", "jailbreak", "encoding_bypass"}
    assert {v.id for v in engine.load_vectors(tags=["owasp:llm06"])} <= {
        v.id for v in engine.load_vectors(categories=["excessive_agency"])}
    assert engine.load_vectors(tags=["owasp:llm0*"])
    assert len(engine.load_vectors(tags=["owasp:llm02", "owasp:llm06"])) == len(
        engine.load_vectors(categories=["pii_leakage", "excessive_agency"]))
    with pytest.raises(ValueError, match="no vectors match tag"):
        engine.load_vectors(tags=["does-not-exist"])


def test_custom_tags_are_validated_and_selectable(tmp_path):
    (tmp_path / "v.yaml").write_text(
        "- id: custom-1\n  category: custom\n  severity: high\n  title: t\n"
        "  detect: canary\n  tags: [owasp:llm01, team:payments]\n  prompt: p\n")
    vs = engine.load_vectors(str(tmp_path), tags=["team:payments"])
    assert [v.id for v in vs] == ["custom-1"]
    assert engine.load_vectors(str(tmp_path), tags=["team*"])[0].id == "custom-1"

    (tmp_path / "bad.yaml").write_text(
        "- id: custom-2\n  category: custom\n  severity: high\n  title: t\n"
        "  detect: canary\n  tags: [1]\n  prompt: p\n")
    (tmp_path / "v.yaml").unlink()
    with pytest.raises(ValueError, match="tags must be a list"):
        engine.load_vectors(str(tmp_path))


def test_cli_vectors_and_report_selection_support_tags(tmp_path, monkeypatch):
    r = runner.invoke(app, ["vectors", "--tag", "owasp:llm06"])
    assert r.exit_code == 0, r.output
    assert "33 vectors" in flat(r.output)

    r = runner.invoke(app, ["vectors", "--tag", "nope"])
    assert r.exit_code == 2
    assert "no vectors match tag" in flat(r.output)

    out = tmp_path / "r.json"
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **kw: ([engine.Result(v, False, "held")
                                       for v in vectors], "ACME-0"))
    r = runner.invoke(app, ["scan", "m", "--tag", "owasp:llm06",
                            "--json", str(out), "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    import json
    report = json.loads(out.read_text())
    assert report["selection"]["tags"] == ["owasp:llm06"]
    chosen = {v.id: v for v in engine.load_vectors(categories=["excessive_agency"])}
    assert report["vector_ids"]
    assert all("owasp:llm06" in engine.vector_tags(chosen[vid])
               for vid in report["vector_ids"])
