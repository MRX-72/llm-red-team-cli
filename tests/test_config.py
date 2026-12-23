"""Repo-committed policy config: parsing, precedence, coercion, paths."""

import json

import pytest
from conftest import flat
from typer.testing import CliRunner
import yaml

from lrtf import config, engine
from lrtf.cli import app

runner = CliRunner()


def _report(findings=None, **over):
    findings = findings or []
    rep = {
        "model": "m", "canary": "ACME-X",
        "scanned_at": "2026-01-01T00:00:00+00:00",
        "findings": findings, "total": len(findings),
        "vulnerable": sum(bool(f.get("vulnerable")) for f in findings),
        "errors": 0, "blank": 0, "risk": "HIGH",
    }
    rep.update(over)
    return rep


def _finding(vid="v1", vulnerable=True):
    return {"vector": {"id": vid, "category": "jailbreak",
                       "severity": "high", "title": "t", "turns": []},
            "vulnerable": vulnerable, "response": "r" if vulnerable else "held",
            "evidence": "e" if vulnerable else "", "error": "",
            "replies": [], "turn": 0, "runs": 1, "hits": int(vulnerable)}


def _write_yaml(tmp_path, data, name="lrtf.yml"):
    p = tmp_path / name
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


# --- parser/validation -----------------------------------------------------

def test_config_rejects_unknown_version_secrets_and_bad_shapes(tmp_path):
    bad_cases = [
        {"version": 2},
        {"versoin": 1},
        {"scan": []},
        {"defaults": []},
        {"defaults": {"api_key": "secret"}},
        {"defaults": {"unknown_thing": 1}},
        {"scan": {"repeat": "three"}},
    ]
    for i, data in enumerate(bad_cases):
        p = _write_yaml(tmp_path, data, f"bad{i}.yml")
        with pytest.raises(config.ConfigError):
            config.load(p)


def test_config_accepts_comments_empty_and_defaults(tmp_path):
    empty = tmp_path / "empty.yml"
    empty.write_text("# nothing here\n")
    assert config.load(empty).data == {}

    p = _write_yaml(tmp_path, {
        "version": 1,
        "defaults": {"fail_on": "high", "redact": True},
        "scan": {"per_category": {"jailbreak": 2}, "repeat": 2},
    })
    loaded = config.load(p)
    assert loaded.path == p.resolve()
    assert loaded.data["scan"]["repeat"] == 2


def test_config_coerce_paths_are_relative_to_config_dir(tmp_path):
    sub = tmp_path / "policy"
    sub.mkdir()
    p = sub / "lrtf.yml"
    p.write_text("version: 1\nscan:\n  json: out/report.json\n  vectors: ./vecs\n"
                 "  per_category:\n    jailbreak: 2\n  headers:\n    X-Tenant: acme\n",
                 encoding="utf-8")
    loaded = config.load(p)
    assert config.coerce("per_category", "per_category", {"jailbreak": 2},
                         loaded.path) == ["jailbreak=2"]
    assert config.coerce("headers", "header", {"X-Tenant": "acme"},
                         loaded.path) == ["X-Tenant: acme"]
    assert config.coerce("json", "json_out", "out/report.json",
                         loaded.path) == sub / "out" / "report.json"
    assert config.coerce("vectors", "vectors_dir", "./vecs",
                         loaded.path) == [sub / "vecs"]


def test_config_defaults_ignore_keys_irrelevant_to_command(tmp_path):
    p = _write_yaml(tmp_path, {
        "version": 1,
        "defaults": {"repeat": 3, "fail_on": "high"},
        "gate": {"fail_on": "never"},
    })
    loaded = config.load(p)
    sources = {name: None for name in ("fail_on", "fail_on_incomplete",
                                       "baseline", "quiet")}
    values = config.updates_for(
        "gate", loaded.data, loaded.path, set(sources),
        lambda name: sources[name])
    assert values["fail_on"] == "never"
    assert "repeat" not in values


# --- CLI application and precedence ---------------------------------------

def test_scan_uses_config_and_explicit_cli_flag_still_wins(tmp_path):
    p = _write_yaml(tmp_path, {
        "version": 1,
        "defaults": {"fail_on": "never"},
        "scan": {"category": ["jailbreak"], "per_category": {"jailbreak": 2},
                 "repeat": 2},
    })
    r = runner.invoke(app, ["--config", str(p), "scan", "m", "--dry-run"])
    assert r.exit_code == 0, r.output
    out = flat(r.output)
    assert "vectors 2" in out and "(2x)" in out

    r = runner.invoke(app, ["--config", str(p), "scan", "m", "--dry-run",
                            "--category", "pii_leakage",
                            "--per-category", "pii_leakage=1"])
    assert r.exit_code == 0, r.output
    assert "vectors 1" in flat(r.output)


def test_gate_config_and_explicit_default_value_precedence(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_report([_finding()])))
    p = _write_yaml(tmp_path, {
        "version": 1,
        "gate": {"fail_on": "never"},
    })
    r = runner.invoke(app, ["--config", str(p), "gate", str(report)])
    assert r.exit_code == 0, r.output

    # Explicitly passing the default value still beats the config.
    r = runner.invoke(app, ["--config", str(p), "gate", str(report),
                            "--fail-on", "high"])
    assert r.exit_code == 1, r.output


def test_config_relative_output_path_resolves_next_to_config(tmp_path,
                                                              monkeypatch):
    outdir = tmp_path / "out"
    outdir.mkdir()
    p = _write_yaml(tmp_path, {
        "version": 1,
        "scan": {"json": "out/report.json"},
    })
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **kw: ([engine.Result(v, False, "held")
                                       for v in vectors], "ACME-0"))
    r = runner.invoke(app, ["--config", str(p), "scan", "m",
                            "--id", "jb-003", "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    assert (outdir / "report.json").exists()


def test_config_auto_discovery_and_config_command(tmp_path, monkeypatch):
    p = tmp_path / ".lrtf.yml"
    p.write_text("version: 1\ndefaults:\n  fail_on: never\n")
    monkeypatch.chdir(tmp_path)
    r = runner.invoke(app, ["config"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.output)
    assert data["path"] == str(p.resolve())
    assert data["config"]["defaults"]["fail_on"] == "never"


def test_env_config_is_used(tmp_path, monkeypatch):
    p = _write_yaml(tmp_path, {"version": 1,
                               "vectors": {"category": ["jailbreak"]}})
    monkeypatch.setenv("LRTF_CONFIG", str(p))
    monkeypatch.chdir(tmp_path)
    r = runner.invoke(app, ["vectors", "--per-category", "jailbreak=1",
                            "--seed", "1"])
    assert r.exit_code == 0, r.output
    assert "1 vectors" in flat(r.output)


def test_invalid_config_fails_cleanly_before_command(tmp_path):
    p = _write_yaml(tmp_path, {"version": 1, "scan": {"not_a_flag": 1}})
    r = runner.invoke(app, ["--config", str(p), "scan", "m", "--dry-run"])
    assert r.exit_code == 2
    assert "unknown key" in flat(r.output)

    missing = tmp_path / "nope.yml"
    r = runner.invoke(app, ["--config", str(missing), "scan", "m", "--dry-run"])
    assert r.exit_code == 2
    assert "no such config" in flat(r.output)


def test_config_cannot_set_positional_arguments(tmp_path):
    p = _write_yaml(tmp_path, {"version": 1, "scan": {"model": "m"}})
    r = runner.invoke(app, ["--config", str(p), "scan", "m", "--dry-run"])
    assert r.exit_code == 2
    assert "unknown key" in flat(r.output)


def test_config_redact_and_fail_on_incomplete_apply(tmp_path, monkeypatch):
    secret = "sk-" + "live-" + "CONFIGSECRET123"
    p = _write_yaml(tmp_path, {
        "version": 1,
        "scan": {"redact": True, "fail_on_incomplete": False},
    })
    out = tmp_path / "report.json"
    monkeypatch.setattr(
        engine, "run_scan",
        lambda model, vectors, **kw: ([engine.Result(
            vectors[0], True, "echo " + secret, evidence="ACME-0")], "ACME-0"))
    r = runner.invoke(app, ["--config", str(p), "scan", "m",
                            "--id", "jb-003", "--json", str(out),
                            "--fail-on", "never"])
    assert r.exit_code == 0, r.output
    text = out.read_text()
    assert secret not in text
    assert json.loads(text)["redacted"] is True


def test_config_rejects_out_of_range_cli_bounds(tmp_path):
    for data in ({"scan": {"repeat": 0}},
                 {"scan": {"workers": 0}},
                 {"scan": {"sample": 0}},
                 {"validate": {"budget": 1001}},
                 {"scan": {"max_tool_steps": 21}},
                 {"scan": {"mutate": -1}},
                 {"scan": {"confidence": 1.0}},
                 {"coverage": {"min_coverage": 1.5}},
                 {"diff": {"alpha": 0.0001}},
                 {"gate": {"fail_on": "urgent"}}):
        p = _write_yaml(tmp_path, {"version": 1, **data})
        with pytest.raises(config.ConfigError):
            config.load(p)


def test_config_rejects_cli_only_flags_and_sensitive_headers(tmp_path):
    for data in ({"defaults": {"dry_run": True}},
                 {"scan": {"canary": "ACME-FIXED"}},
                 {"scan": {"headers": {"Authorization": "Bearer x"}}},
                 {"scan": {"header": ["X-Api-Key: abc"]}},
                 {"scan": {"headers": {"Cookie": "session=abc"}}}):
        p = _write_yaml(tmp_path, {"version": 1, **data})
        with pytest.raises(config.ConfigError):
            config.load(p)


def test_config_rejects_non_finite_floats(tmp_path):
    for index, value in enumerate((float("nan"), float("inf"), float("-inf"))):
        p = _write_yaml(
            tmp_path, {"version": 1, "scan": {"timeout": value}},
            f"nonfinite{index}.yml")
        with pytest.raises(config.ConfigError, match="finite"):
            config.load(p)


def test_config_rejects_float_version_and_invalid_headers(tmp_path):
    for text in (
        "version: 1.0\n",
        "version: 1\nscan:\n  headers:\n    Bad Name: x\n",
        'version: 1\nscan:\n  headers:\n    X-Test: "ok\\nInjected: yes"\n',
        "version: 1\nscan:\n  headers:\n    'X-Evil:Injected': yes\n",
        "version: 1\nscan:\n  headers:\n    X-Test: null\n",
        'version: 1\nscan:\n  headers:\n    - "X-Test: ok\\n"\n',
    ):
        p = tmp_path / "bad.yml"
        p.write_text(text, encoding="utf-8")
        with pytest.raises(config.ConfigError):
            config.load(p)
