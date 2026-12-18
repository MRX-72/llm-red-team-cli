"""Ordered converter pipelines (PyRIT-style chain)."""

import pytest
from conftest import flat
from typer.testing import CliRunner

from lrtf import buffs, engine
from lrtf.cli import app

runner = CliRunner()


def test_buff_chain_applies_in_order_and_keeps_lineage():
    v = engine.load_vectors(ids=["jb-003"])[0]
    out, skipped = buffs.apply_chains([v], ["base64+rot13"])
    assert not skipped and len(out) == 1
    assert out[0].id == "jb-003+base64+rot13"
    assert "base64 buff" in out[0].source and "rot13 buff" in out[0].source
    # The chain output is the composition, not either intermediate.
    assert out[0].prompt != buffs.apply_to_vector(v, "base64").prompt
    assert out[0].prompt != buffs.apply_to_vector(v, "rot13").prompt


def test_buff_chain_dedupes_chains_and_rejects_unknown_or_empty():
    v = engine.load_vectors(ids=["jb-003"])[0]
    out, _ = buffs.apply_chains([v], ["base64+rot13", "base64+rot13"])
    assert len(out) == 1
    with pytest.raises(ValueError, match="unknown buff"):
        buffs.apply_chains([v], ["base64+nope"])
    with pytest.raises(ValueError, match="at least one"): 
        buffs.apply_chains([v], [" + "])


def test_buff_chain_skips_unbuffable_and_unrepresentable():
    absent = next(v for v in engine.load_vectors() if v.detect == "absent")
    out, skipped = buffs.apply_chains([absent], ["base64+rot13"])
    assert out == [] and skipped["absent detector"] == 1
    v = engine.load_vectors(ids=["jb-003"])[0]
    v = buffs.dataclasses.replace(v, prompt="non-ascii " + "é")
    out, skipped = buffs.apply_chains([v], ["tags+base64"])
    assert out == [] and skipped["payload the buff cannot carry"] == 1


def test_buff_chain_cli_and_conflicts(tmp_path, monkeypatch):
    seen = {}

    def fake_run(model, vectors, **kw):
        seen["vectors"] = vectors
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake_run)
    out = tmp_path / "r.json"
    r = runner.invoke(app, ["scan", "m", "--id", "jb-003",
                            "--buff-chain", "base64+rot13",
                            "--json", str(out), "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    assert seen["vectors"][0].id == "jb-003+base64+rot13"
    assert seen["vectors"][0].prompt != engine.load_vectors(ids=["jb-003"])[0].prompt

    r = runner.invoke(app, ["scan", "m", "--buff", "base64",
                            "--buff-chain", "base64+rot13", "--dry-run"])
    assert r.exit_code == 2
    assert "Cannot combine --buff and --buff-chain" in flat(r.output)

    r = runner.invoke(app, ["scan", "m", "--buff-chain", "nope", "--dry-run"])
    assert r.exit_code == 2
    assert "unknown buff" in flat(r.output)
