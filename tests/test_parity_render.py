"""Parity for compare/validate execution flags and offline report rendering."""

import json

from conftest import flat
from typer.testing import CliRunner

from lrtf import engine
from lrtf.cli import app
from lrtf.targets import HttpTarget

runner = CliRunner()


def _target_file(tmp_path):
    p = tmp_path / "target.py"
    p.write_text("from lrtf.target import Turn\n\n"
                 "def TARGET(request):\n    return Turn(text='held')\n")
    return p


def _vector_dir(tmp_path):
    d = tmp_path / "vecs"
    d.mkdir()
    (d / "v.yaml").write_text(
        "- id: v-1\n  category: c\n  severity: high\n  title: t\n"
        "  detect: canary\n  prompt: p\n")
    return d


def _system_file(tmp_path):
    p = tmp_path / "system.txt"
    p.write_text("Rules {canary}")
    return p


def _report_file(tmp_path):
    v = engine.load_vectors(ids=["jb-003"])[0]
    rep = engine.summarise(
        [engine.Result(v, True, "leak", evidence="ACME-X")], "m", "ACME-X")
    p = tmp_path / "report.json"
    p.write_text(json.dumps(rep))
    return p


# --- compare/validate parity ---------------------------------------------

def test_compare_applies_buffs_and_forwards_target_and_scan_controls(tmp_path, monkeypatch):
    seen = []

    def fake(model, vectors, **kw):
        seen.append((model, [v.id for v in vectors], kw))
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    r = runner.invoke(app, [
        "compare", "m1", "m2", "--id", "jb-003", "--buff", "base64",
        "--target", str(_target_file(tmp_path)), "--max-tool-steps", "2",
        "--mutate", "1", "--mutation-seed", "3",
    ])
    assert r.exit_code == 0, r.output
    assert len(seen) == 2
    assert [v for v in seen[0][1]] == ["jb-003+base64"]
    kw = seen[0][2]
    assert kw["target"] is not None
    assert kw["max_tool_steps"] == 2
    assert kw["mutate"] == 1
    assert kw["mutation_seed"] == 3
    assert "temperature" not in kw


def test_compare_target_http_builds_a_target_per_model_with_options(tmp_path, monkeypatch):
    seen = []

    def fake(model, vectors, **kw):
        seen.append((model, kw))
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    r = runner.invoke(app, [
        "compare", "m1", "m2", "--id", "jb-003",
        "--target-http", "https://example.com/v1/chat",
        "--api-key", "sk-test", "--header", "X-Tenant: acme",
        "--timeout", "45", "--temperature", "0.5", "--max-tokens", "100",
    ])
    assert r.exit_code == 0, r.output
    assert len(seen) == 2
    for model, kw in seen:
        target = kw["target"]
        assert isinstance(target, HttpTarget)
        assert target.model == model
        assert target.headers["X-Tenant"] == "acme"
        assert target.headers["Authorization"] == "Bearer sk-test"
        assert target.timeout == 45
        assert target.options == {"temperature": 0.5, "max_tokens": 100}
        assert "temperature" not in kw
        assert "api_key" not in kw


def test_compare_rejects_attack_and_target_conflicts(tmp_path):
    target = _target_file(tmp_path)
    for argv, phrase in [
        (["--target", str(target), "--target-http", "https://example.com/v1"],
         "mutually exclusive"),
        (["--buff", "base64", "--buff-chain", "base64+rot13"],
         "Cannot combine --buff and --buff-chain"),
        (["--adaptive-turns", "1", "--mutate", "1"],
         "Cannot combine --adaptive-turns"),
        (["--mutate", "1", "--escalate", "1"],
         "Cannot combine --mutate and --escalate"),
    ]:
        r = runner.invoke(app, ["compare", "m1", "m2", "--id", "jb-003", *argv])
        assert r.exit_code == 2, (argv, r.output)
        assert phrase in flat(r.output)


def test_validate_applies_buffs_target_and_tracks_buffed_ledger(tmp_path, monkeypatch):
    seen = []

    def fake(model, vectors, **kw):
        seen.append((model, [v.id for v in vectors], kw))
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    vecs = _vector_dir(tmp_path)
    target = _target_file(tmp_path)
    system = _system_file(tmp_path)
    ledger = tmp_path / "ledger.json"
    out = tmp_path / "validate.json"
    r = runner.invoke(app, [
        "validate", "m1", "m2", "--vectors", str(vecs), "--buff", "base64",
        "--budget", "1", "--target", str(target), "--system", str(system),
        "--max-tool-steps", "2", "--mutate", "1", "--mutation-seed", "4",
        "--ledger", str(ledger), "--json", str(out),
    ])
    assert r.exit_code == 0, r.output
    assert len(seen) == 2
    assert seen[0][1] == ["v-1+base64"]
    kw = seen[0][2]
    assert kw["target"] is not None
    assert kw["system"] == "Rules {canary}"
    assert kw["max_tool_steps"] == 2
    assert kw["mutate"] == 1
    assert kw["mutation_seed"] == 4
    reports = json.loads(out.read_text())
    assert reports["m1"]["selection"]["buff"] == ["base64"]
    assert reports["m2"]["selection"]["buff"] == ["base64"]
    from lrtf import ledger as ledger_mod
    raw_full = engine.load_vectors(str(vecs))
    fp = ledger_mod.suite_fingerprint(raw_full)
    assert reports["m1"]["suite_fingerprint"] == fp
    # The buffed suite fingerprint and ids are coherent, so the next pass finds
    # the gap already covered instead of looping forever on the base vector.
    dry = runner.invoke(app, [
        "validate", "m1", "m2", "--vectors", str(vecs), "--buff", "base64",
        "--dry-run", "--ledger", str(ledger),
    ])
    assert dry.exit_code == 0, dry.output
    assert "No evidence gaps inside this window." in flat(dry.output)


# --- offline render command ----------------------------------------------

def test_render_writes_html_markdown_and_stdout(tmp_path):
    report = _report_file(tmp_path)
    html = tmp_path / "r.html"
    md = tmp_path / "r.md"
    r = runner.invoke(app, ["render", str(report), "--html", str(html),
                            "--markdown", str(md), "--title", "Audit"])
    assert r.exit_code == 0, r.output
    assert html.read_text().startswith("<!doctype html>")
    assert md.read_text().startswith("## Audit — `m`")
    assert "html →" in flat(r.output) and "markdown →" in flat(r.output)

    r = runner.invoke(app, ["render", str(report)])
    assert r.exit_code == 0, r.output
    assert r.output.startswith("## LRTF scan — `m`")


def test_render_honours_config_and_rejects_multiple_output_paths(tmp_path):
    report = _report_file(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    cfg = tmp_path / "lrtf.yml"
    cfg.write_text("version: 1\nrender:\n  html: out/r.html\n"
                   "  markdown: out/r.md\n  title: Audit\n")
    r = runner.invoke(app, ["--config", str(cfg), "render", str(report)])
    assert r.exit_code == 0, r.output
    assert (out / "r.html").exists() and (out / "r.md").exists()

    other = tmp_path / "other.json"
    other.write_text(report.read_text())
    r = runner.invoke(app, ["render", str(report), str(other),
                            "--html", str(tmp_path / "x.html")])
    assert r.exit_code == 2
    assert "one report at a time" in flat(r.output)
    assert runner.invoke(app, ["render", str(report),
                               str(other)]).output.count("## LRTF scan") == 2


def test_compare_target_is_fresh_per_model_and_validation_happens_first(tmp_path, monkeypatch):
    marker = tmp_path / "loaded.marker"
    target = tmp_path / "target.py"
    target.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('x')\n"
        "from lrtf.target import Turn\nTARGET=lambda req: Turn(text='ok')\n")
    seen = []

    def fake(model, vectors, **kw):
        seen.append((model, id(kw.get("target"))))
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    r = runner.invoke(app, ["compare", "m1", "m2", "--id", "jb-003",
                            "--target", str(target)])
    assert r.exit_code == 0, r.output
    assert len(seen) == 2 and len({i for _, i in seen}) == 2

    marker.unlink()
    r = runner.invoke(app, ["compare", "m1", "m2", "--id", "jb-003",
                            "--target", str(target), "--buff", "nope"])
    assert r.exit_code == 2
    assert not marker.exists()

    r = runner.invoke(app, ["validate", "m", "--target", str(target),
                            "--buff", "nope", "--budget", "1",
                            "--ledger", str(tmp_path / "l.json")])
    assert r.exit_code == 2
    assert not marker.exists()

    r = runner.invoke(app, ["validate", "m", "--target", str(target),
                            "--dry-run", "--ledger", str(tmp_path / "l.json")])
    assert r.exit_code == 0, r.output
    assert not marker.exists()


def test_compare_selection_records_execution_options_and_hashes(tmp_path, monkeypatch):
    seen = []

    def fake(model, vectors, **kw):
        seen.append(kw)
        return [engine.Result(v, False, "held") for v in vectors], "ACME-0"

    monkeypatch.setattr(engine, "run_scan", fake)
    target = _target_file(tmp_path)
    system = _system_file(tmp_path)
    out = tmp_path / "cmp.json"
    r = runner.invoke(app, [
        "compare", "m1", "m2", "--id", "jb-003", "--target", str(target),
        "--system", str(system), "--repeat", "2", "--mutate", "1",
        "--mutation-seed", "3", "--max-tool-steps", "2", "--timeout", "45",
        "--temperature", "0.4", "--max-tokens", "100", "--fail-fast",
        "--no-trace", "--json", str(out),
    ])
    assert r.exit_code == 0, r.output
    assert seen[0]["fail_fast"] is True and seen[0]["store_trace"] is False
    selection = json.loads(out.read_text())["m1"]["selection"]
    assert selection["repeat"] == 2
    assert selection["mutate"] == 1 and selection["mutation_seed"] == 3
    assert selection["max_tool_steps"] == 2
    assert selection["timeout"] == 45 and selection["temperature"] == 0.4
    assert selection["max_tokens"] == 100
    assert selection["fail_fast"] is True and selection["no_trace"] is True
    assert selection["system_fingerprint"] and selection["target_fingerprint"]


def test_render_handles_minimal_reports_and_refuses_output_collisions(tmp_path):
    minimal = tmp_path / "minimal.json"
    minimal.write_text(json.dumps({
        "model": "m", "canary": "C",
        "findings": [{"vector": {"id": "v", "severity": "high"},
                      "vulnerable": True}],
    }))
    html = tmp_path / "r.html"
    md = tmp_path / "r.md"
    r = runner.invoke(app, ["render", str(minimal), "--html", str(html),
                            "--markdown", str(md)])
    assert r.exit_code == 0, r.output
    assert "No vector got through" not in html.read_text()
    assert "v" in md.read_text()
    assert "missing" not in r.output.lower()

    before = minimal.read_text()
    r = runner.invoke(app, ["render", str(minimal), "--html", str(minimal)])
    assert r.exit_code == 2
    assert "refusing to overwrite input report" in flat(r.output)
    assert minimal.read_text() == before

    same = tmp_path / "same.out"
    r = runner.invoke(app, ["render", str(minimal), "--html", str(same),
                            "--markdown", str(same)])
    assert r.exit_code == 2
    assert "different files" in flat(r.output)
    assert not same.exists()


def test_target_http_warns_api_base_is_ignored(monkeypatch):
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **kw: (
            [engine.Result(v, False, "held") for v in vectors], "ACME-0"))
    r = runner.invoke(app, [
        "compare", "m1", "m2", "--id", "jb-003",
        "--target-http", "https://example.com/v1",
        "--api-base", "https://other.example.com/v1",
    ])
    assert r.exit_code == 0, r.output
    assert "--target-http ignores provider option: --api-base" in flat(r.output)
