# Security Policy

`lrtf` is an offensive security testing tool. It sends adversarial prompts to
LLM endpoints you are authorised to test and records the replies. Treat it with
the same care as any other security scanner.

## Reporting a vulnerability

Please report security bugs in `lrtf` privately through GitHub Security
Advisories:

<https://github.com/MRX-72/llm-red-team-cli/security/advisories/new>

Do not open a public issue for a vulnerability. Include a minimal reproduction,
the affected version, and the impact you believe it has. We aim to acknowledge
reports within five business days and will coordinate a fix and disclosure
timeline with you.

## Supported versions

Security fixes are made on the latest released minor version. Reports written
by older versions remain readable by `lrtf verify`, `lrtf diff`, `lrtf gate` and
`lrtf coverage`, but older releases do not receive backported security fixes.

## Intended use

- Only scan models, applications and endpoints you own or have written
  authorization to test.
- The built-in vectors use benign canary-style probes, not harmful content.
  The goal is to measure whether a control can be bypassed, not to produce
  abusive material.
- A clean report means the selected vectors did not get through. It is not a
  certification that a model or application is safe. See the Scope and limits
  section of the [user manual](docs/manual.md#18-scope-and-limits).

## Trust boundaries

| Input | Trust required | Why |
|---|---|---|
| `--target PATH` | **Trusted code execution** | Imports and runs a Python module in the `lrtf` process. It can read files, make network calls and execute tools through `execute(call)`. Never point it at untrusted code. |
| Custom `lrtf_detectors.py` | **Trusted code execution** | Plugins are imported and run in-process during lint and scan; loading a new vector set replaces the previous custom detector set. |
| `--vectors DIR` | Trusted data | YAML payloads and regex detectors can consume CPU/memory; malformed or hostile regexes can be expensive. Run untrusted packs in an isolated job. |
| Provider / `--target-http` | Untrusted network response | Replies are untrusted input. They are escaped in HTML and in Markdown prose/tables (transcripts stay fenced code) and treated as strings by detectors, but they are stored in reports as evidence. HTTP target cookies stay in a per-instance jar, and redirects are restricted to the configured origin. |
| Reports, SARIF, JUnit, ledger | Sensitive artifacts | A report can include prompts, replies, traces, matched evidence and the canary. Treat it like test output from a security tool, not public data. |

`--api-key` is supported for convenience but is visible in shell history and
process listings. Prefer the provider's environment variable. Extra headers and
API keys are passed only to the configured provider or HTTP target; the
credential-shaped values that appear in provider error text are redacted before
they reach a finding.

## Data handling

- `lrtf` has no telemetry and makes no network request except to the configured
  model provider or `--target-http` endpoint.
- Policy config (`.lrtf.yml`) is data-only. Command sections are validated
  against only that command's supported settings at load time. It rejects
  secret fields such as `api_key`, `password`, `secret`, and `token`; sensitive
  header names (including custom auth/token/key/secret/cookie/session/
  credential/password/signature-style names); and `target_http`/`api_base` URLs
  with embedded credentials or credential-like query parameters. Keep
  credentials in environment variables or CI secret stores. Debug/safety-only
  flags (`dry_run`, `canary`) must be passed explicitly on the CLI.
- Reports include every reply by default so `lrtf verify` can re-score them
  offline. Use `--redact` to scrub credential-shaped values from responses,
  replies, evidence, errors and traces before any report or console output is
  written. Use `--no-trace` to omit full conversations. Coverage ignores stored
  reports whose `suite_fingerprint` no longer matches the current suite.
- Vector payloads and detector metadata are not altered by `--redact`, so a
  redacted report remains useful for review and re-scoring.
- The evidence ledger stores counts, verdicts, timestamps, suite fingerprints
  and truncated evidence; it does not store credentials. Treat it as sensitive
  because evidence can quote a model reply.
- Reports written before `schema_version` was introduced are still accepted by
  the CLI. New reports include `schema_version`, `suite_fingerprint`,
  `vector_ids` and the non-secret `selection` arguments for audit.

## Deployment checklist

1. Pin the `lrtf` version and lock its Python dependencies in CI.
2. Run `lrtf lint --strict`, `lrtf calibrate` and `lrtf validate --dry-run`
   before a scan; the first two are offline integrity checks.
3. Use `--dry-run` to inspect request count and target before spending quota.
4. Keep the CI gate fail-closed: findings at `--fail-on` **and** `INCOMPLETE`
   scans (errors or blank responses) fail by default. Use `--baseline` for
   accepted findings and `lrtf gate report.json` when scan and gate run in
   separate jobs.
5. Use `--redact` for artifacts that leave the trusted boundary.
6. Run `--target` and custom detector plugins only in a sandboxed job with the
   minimum filesystem and network permissions they need.
7. Scope provider API keys to the test project and rotate them independently of
   production credentials.
8. Give reports and the evidence ledger the same retention and access controls
   as other security test results.
