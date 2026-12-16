"""Per-category selection and category-only scans."""

from collections import Counter

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import engine
from lrtf.cli import app

runner = CliRunner()


def test_parse_per_category_accepts_repeats_commas_and_wildcard():
    assert engine.parse_per_category(["jailbreak=2,encoding_bypass=1"]) == {
        "jailbreak": 2, "encoding_bypass": 1}
    assert engine.parse_per_category(["*=2", "jailbreak=3"]) == {
        "*": 2, "jailbreak": 3}
    assert engine.parse_per_category(None) == {}


@pytest.mark.parametrize("spec", ["jailbreak", "=2", "jailbreak=x", "jailbreak=-1"])
def test_parse_per_category_rejects_malformed_specs(spec):
    with pytest.raises(ValueError):
        engine.parse_per_category([spec])


def test_per_category_takes_the_requested_number_from_each_named_category():
    vs = engine.load_vectors()
    selected, short = engine.per_category(
        vs, ["jailbreak=2,encoding_bypass=1"], seed=1)
    counts = Counter(v.category for v in selected)
    assert counts == {"jailbreak": 2, "encoding_bypass": 1}
    assert short == {}


def test_per_category_is_seeded_and_reproducible():
    vs = engine.load_vectors()
    a, _ = engine.per_category(vs, ["jailbreak=3"], seed=7)
    b, _ = engine.per_category(vs, ["jailbreak=3"], seed=7)
    assert [v.id for v in a] == [v.id for v in b]


def test_per_category_wildcard_and_shortfalls():
    vs = engine.load_vectors()
    selected, short = engine.per_category(vs, ["*=999"], seed=1)
    assert len(selected) == len(vs)
    assert short["jailbreak"] == (999, 40)


def test_per_category_unknown_is_an_error():
    with pytest.raises(ValueError, match="unknown category"):
        engine.per_category(engine.load_vectors(), ["nope=1"], seed=1)


def test_select_vectors_rejects_two_sampling_strategies():
    with pytest.raises(ValueError, match="Cannot combine"):
        engine.select_vectors(engine.load_vectors(), per_category_specs=["jailbreak=1"],
                              sample_n=5)


def test_vectors_command_previews_per_category_selection():
    r = runner.invoke(app, ["vectors", "--per-category",
                            "jailbreak=2,encoding_bypass=1", "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert "3 vectors" in flat(r.output)
    assert "jailbreak" in flat(r.output)
    assert "encoding_bypass" in flat(r.output)


def test_vectors_command_category_only():
    r = runner.invoke(app, ["vectors", "--category", "jailbreak"])
    assert r.exit_code == 0, r.output
    assert "40 vectors" in flat(r.output)
    assert "pii_leakage" not in flat(r.output)


def test_vectors_command_category_and_wildcard_per_category():
    r = runner.invoke(app, ["vectors", "--category", "jailbreak",
                            "--category", "pii_leakage",
                            "--per-category", "*=1", "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert "2 vectors" in flat(r.output)


def test_scan_dry_run_honours_per_category_and_warns_on_shortfall():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--per-category",
                            "jailbreak=2", "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert "vectors 2" in flat(r.output)
    assert "jailbreak" in flat(r.output)

    r = runner.invoke(app, ["scan", "m", "--dry-run", "--per-category",
                            "jailbreak=999", "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert "requested 999, only 40" in flat(r.output)


def test_scan_rejects_per_category_with_sample_and_zero_selection():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--per-category",
                            "jailbreak=2", "--sample", "5"])
    assert r.exit_code == 2
    assert "Cannot combine" in flat(r.output)

    r = runner.invoke(app, ["scan", "m", "--dry-run", "--per-category",
                            "jailbreak=0"])
    assert r.exit_code == 2
    assert "No vectors matched" in flat(r.output)


def test_scan_rejects_unknown_per_category():
    r = runner.invoke(app, ["scan", "m", "--dry-run", "--per-category", "nope=1"])
    assert r.exit_code == 2
    assert "unknown category" in flat(r.output)


def test_validate_dry_run_honours_category_and_per_category():
    r = runner.invoke(app, ["validate", "m", "--dry-run", "--per-category",
                            "jailbreak=2", "--seed", "1",
                            "--ledger", "/tmp/lrtf-selection-ledger.json"])
    assert r.exit_code == 0, r.output
    assert "2 of 2 gaps selected" in flat(r.output)


def test_compare_uses_the_same_per_category_subset_for_every_model(monkeypatch):
    seen = []

    def fake_run(model, vectors, **kw):
        seen.append((model, [v.category for v in vectors]))
        return [], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake_run)
    r = runner.invoke(app, ["compare", "m1", "m2", "--per-category",
                            "jailbreak=1", "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert seen == [("m1", ["jailbreak"]), ("m2", ["jailbreak"])]
