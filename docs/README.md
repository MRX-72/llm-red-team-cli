# LRTF documentation

`lrtf` plants a fresh canary in a system prompt, runs deterministic adversarial
vectors, and reports exactly what got past the guardrail. Start with the
[README](../README.md) for the overview and quick start, then use these guides.

## Start here

- [User manual](manual.md) — every command, flag, file format, and troubleshooting step.
- [Command cheat sheet](cheatsheet.md) — the common commands on one page.
- [How detection works](detection.md) — canary matching, detectors, and why results reproduce.
- [Field results](field-results.md) — measured scans, leaking findings, and caveats.

## Guides

- [Attack vectors and coverage](vectors.md) — provenance, OWASP mapping, custom vectors, media, and detectors.
- [Targets and custom prompts](targets.md) — test callable applications, tool loops, HTTP endpoints, and your own system prompt.
- [Running scans](workflows.md) — live view, dry runs, adaptive pacing, errors, buffs, escalation, and mutation.
- [Offline checks and comparisons](offline.md) — lint, verify, calibrate, coverage, compare, repeat runs, and diff.
- [CI, baselines, and reports](ci.md) — baseline gating, SARIF/JUnit, policy config, redaction, and report format.

## Project

- [Security policy](../SECURITY.md)
- [Contributing](../CONTRIBUTING.md)
- [Commercial licensing](../COMMERCIAL.md)
- [Contributor License Agreement](../CLA.md)
- [Changelog](../CHANGELOG.md)
- [Raw test results](../results/README.md)
