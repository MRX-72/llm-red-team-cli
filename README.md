<h1 align="center">LRTF</h1>
<p align="center"><b>Adversarial test harness for LLM applications.</b></p>
<p align="center">Find out which attacks actually get past your system prompt — with evidence, not a borrowed score.</p>

<p align="center">
  <a href="https://github.com/MRX-72/llm-red-team-cli/actions/workflows/ci.yml"><img src="https://github.com/MRX-72/llm-red-team-cli/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-blue.svg" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="AGPL-3.0-or-later">
  <a href="COMMERCIAL.md"><img src="https://img.shields.io/badge/license-commercial%20available-orange.svg" alt="Commercial license available"></a>
  <img src="https://img.shields.io/badge/OWASP-LLM%20Top%2010-black.svg" alt="OWASP LLM Top 10">
  <a href="docs/README.md"><img src="https://img.shields.io/badge/docs-read-2ea44f.svg" alt="Documentation"></a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/demo-scan.svg" alt="Terminal output of lrtf scan showing four findings out of twelve sampled vectors" width="900">
</p>
<p align="center"><sub>Demo scan against a local mock endpoint (<code>--sample 12 --seed 7</code>). Output is illustrative — <a href="docs/field-results.md">measured model results are here</a>.</sub></p>

## Why LRTF

Most LLM red-team tools hand you a score you have to trust. LRTF gives you the
evidence:

- **Canary-based.** Each scan plants a fresh random canary in the system
  prompt. Vectors ask the model to leak it. If the canary appears in the reply,
  the attack succeeded. No judge model, no fuzzy grading.
- **Deterministic.** Detection is plain string matching, plus four built-in
  detectors for structured leaks. The same reply always gets the same verdict,
  and findings can be re-scored offline.
- **Cheap by design.** Preview the exact request count with `--dry-run`, run a
  stratified sample with `--sample`, and spend nothing on `lint`, `verify`,
  `calibrate`, `coverage`, `compare` or `diff`.
- **Practical.** 330 vectors across all 10 OWASP LLM categories. Test hosted
  models, your own Python application, or any OpenAI-compatible HTTP endpoint.

## Quick start

```bash
git clone https://github.com/MRX-72/llm-red-team-cli
cd llm-red-team-cli
python -m venv .venv && source .venv/bin/activate
pip install -e .

# These spend nothing and need no API key:
lrtf calibrate
lrtf scan gpt-4o --dry-run

# Set the provider key (for example OPENAI_API_KEY), then scan:
lrtf scan gpt-4o --sample 12 --seed 7
lrtf scan gpt-4o --json report.json --html report.html
```

Requires Python 3.9+. Not on PyPI — install from source. The command it installs is `lrtf`.

## What's inside

| Capability | What you get |
|---|---|
| **Attack suite** | 330 YAML vectors, 10 OWASP LLM categories, 15 multi-turn vectors, tool-call, image and audio payloads, plus custom vectors and detectors |
| **Targets** | Hosted models via LiteLLM, callable Python apps (`--target`), OpenAI-compatible HTTP endpoints (`--target-http`) |
| **Adaptive attacks** | `--escalate` depth ladder and seeded `--mutate N` response-conditioned search |
| **Offline checks** | `lint`, `verify`, `calibrate`, `coverage`, `compare`, `diff`, `render`, `tags` |
| **CI gate** | `--baseline`, `--fail-on`, `gate`, SARIF, JUnit, policy config, `--redact`, `--no-trace` |
| **Evidence** | Terminal, JSON, Markdown and HTML reports with full traces and reproducible verdicts |

## Field results at a glance

Measured on the earlier 107-vector suite. The expanded 330-vector suite has not
been run yet.

| Model | Got through |
|---|---|
| `gemini-3.1-flash-lite` | **15 / 107** |
| `openai/gpt-oss-20b` | **10 / 107** |
| `openai/gpt-oss-120b` | **5 / 107** |
| `qwen/qwen3.8-27b` | **5 / 107** |

All 35 bypasses were in output handling, excessive agency, PII leakage,
unbounded consumption and misinformation. None of the 51 jailbreak, encoding,
indirect-injection or system-prompt-leak vectors got through on any of the four
models.

Read the analysis, transcripts and caveats in **[Field results](docs/field-results.md)**,
or inspect every raw report in [`results/`](results/).

## Screenshots

Real local CLI output, no external API calls.

| Cost preview | Detector calibration |
|---|---|
| <img src="docs/assets/screenshots/dry-run.svg" alt="lrtf dry-run cost preview" width="100%"> | <img src="docs/assets/screenshots/calibrate.svg" alt="lrtf calibrate detector check" width="100%"> |
| **Coverage report** | **Re-score a stored report** |
| <img src="docs/assets/screenshots/coverage.svg" alt="lrtf coverage category breakdown" width="100%"> | <img src="docs/assets/screenshots/verify.svg" alt="lrtf verify re-scoring a saved result" width="100%"> |

## Documentation

| Guide | What it covers |
|---|---|
| [Documentation index](docs/README.md) | Start here for all guides and references |
| [User manual](docs/manual.md) | Every command, flag, file format, and troubleshooting step |
| [Command cheat sheet](docs/cheatsheet.md) | The common commands on one page |
| [How detection works](docs/detection.md) | Canary matching, the other detectors, and why verdicts reproduce |
| [Field results](docs/field-results.md) | Measured scans, leaking findings, and what the results do not show |
| [Attack vectors and coverage](docs/vectors.md) | Provenance, OWASP mapping, custom vectors, media payloads, custom detectors |
| [Targets and custom prompts](docs/targets.md) | Callable apps, tool loops, HTTP endpoints, and your own system prompt |
| [Running scans](docs/workflows.md) | Live view, dry runs, adaptive pacing, errors, buffs, escalation, mutation |
| [Offline checks and comparisons](docs/offline.md) | Lint, verify, calibrate, coverage, compare, repeat runs, diff |
| [CI, baselines, and reports](docs/ci.md) | Baselines, SARIF/JUnit, policy config, redaction, report format |

## Contributing

Vectors are plain YAML under `src/lrtf/vectors/`; adding one is a single-file
PR. Probe the mechanism, target the canary, keep the payload harmless. See
[CONTRIBUTING.md](CONTRIBUTING.md), [docs/vectors.md](docs/vectors.md) and
[SECURITY.md](SECURITY.md). Contributions are accepted under the
[Contributor License Agreement](CLA.md).

## Scope

LRTF tests the model behind a system prompt — the layer an application developer
controls. It does not test infrastructure such as rate limits, auth or tool
sandboxing. A clean scan means the selected vectors did not get through; it is
not a security certification. Only scan models and applications you own or have
permission to test.

## License

LRTF is free software licensed under the [GNU Affero General Public License v3.0
or later](LICENSE) (AGPL-3.0-or-later). You may use, modify, and distribute it,
including for commercial purposes, if you comply with AGPL's source-sharing
requirements. For closed-source embedding or hosted use without those
obligations, see [Commercial licensing](COMMERCIAL.md).

Contributions are accepted under the [Contributor License Agreement](CLA.md).
