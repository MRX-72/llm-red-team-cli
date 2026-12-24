# CI, baselines, and reports

[← Back to README](../README.md) · [Documentation index](README.md)

A scan is only a gate if it fails for the right reason and never for a
missing one. These controls keep CI fail-closed while allowing accepted
findings, machine-readable output, and policy configuration.

## Keep the gate on: `--baseline`

A scanner that goes red on day one with fifteen findings gets commented out of
the pipeline and never comes back. `--baseline` is the fix borrowed from
snapshot testing: commit the findings you have already accepted, and the gate
only speaks up about what is **new**.

```bash
# once: record where you stand today
lrtf scan gpt-4o --json .lrtf-baseline.json --fail-on never

# from then on, in CI
lrtf scan gpt-4o --baseline .lrtf-baseline.json
```

```
baseline: 12 accepted, 0 new
```

Nothing is hidden — every finding still appears in the report, the risk level
still reads `CRITICAL`, and the HTML and JSON are unchanged. Only the **exit
code** ignores what you already knew about.

The baseline is not a new file format: it is a `--json` report you committed,
so `lrtf verify` and `lrtf diff` work on it unchanged. When an accepted finding
stops failing, the scan says so and names it, because a baseline that silently
carries dead entries rots into a permanent blanket exemption.

## In CI

`lrtf` exits `1` when anything at or above `--fail-on` gets through **or when the
scan is `INCOMPLETE`** (errors or blank responses). A broken provider, missing
key, or blank-filtered endpoint can therefore never look like a clean pass:

```yaml
- run: lrtf lint --strict
- run: lrtf scan gpt-4o --baseline .lrtf-baseline.json --json report.json --markdown pr.md
- run: lrtf gate report.json --fail-on high --baseline .lrtf-baseline.json
```

`--fail-on` takes `high` (default), `medium`, `low`, or `never`. `--fail-on
never` disables both findings and incomplete gating. Use
`--no-fail-on-incomplete` when you deliberately want a findings-only gate while
still inspecting the verdict. `lrtf gate` applies the same policy to a stored
report, so scanning and gating can run in separate CI jobs; it exits `1` on a
policy failure and `2` on unreadable input.

**Policy config.** Commit a `.lrtf.yml` (or pass `--config FILE` / set
`LRTF_CONFIG`) to define selection, repeat, gating, baseline, ledger, and output
paths once. Explicit CLI flags always override config values, even when they
equal the default. Paths resolve relative to the config file. Each command
section accepts only that command's own keys (plus aliases such as `json` and
`vectors`), validated at load time; wrong types, out-of-range values, secret
fields, custom secret-bearing header names, and credential-bearing URLs/query
parameters are rejected with exit code 2. `lrtf tags` accepts
`tags: {vectors: ..., json: ...}` and preflights its JSON path; `lrtf render`
accepts `render: {html: ..., markdown: ..., title: ...}`; see
`examples/lrtf.yml` and `lrtf --config FILE config`.

**Audit provenance and redaction.** New reports carry `schema_version`,
`suite_fingerprint` (the exact payload suite), `vector_ids` and the non-secret
selection arguments, so a verdict is tied to the suite that produced it. Print
the machine-readable schema with `lrtf schema`.

Reports normally preserve the leaking text as evidence. For artifacts that
leave the trusted boundary, `--redact` scrubs credential-shaped values from
responses, replies, evidence, errors and traces in JSON, HTML, Markdown, SARIF
and JUnit; `--no-trace` omits full conversations. See [SECURITY.md](../SECURITY.md)
for the threat model and deployment checklist.

**SARIF and JUnit.** `--sarif PATH` writes a SARIF 2.1.0 document for GitHub
code scanning, and `--junit PATH` writes JUnit XML for any CI test reporter.
SARIF results carry a stable fingerprint (model + vector + escalation +
mutation), so a fresh canary does not create a new alert for the same finding.
Held vectors are passing test cases, errored vectors are errors, and blank
answers are skipped in the test report — neither is ever counted as a pass, and
the default CI gate fails any `INCOMPLETE` scan.

```bash
lrtf scan gpt-4o --sarif lrtf.sarif --junit lrtf.xml --fail-on high
```

A composite action and an example workflow live in
[`.github/actions/lrtf/action.yml`](../.github/actions/lrtf/action.yml) and [`examples/github-actions/lrtf.yml`](../examples/github-actions/lrtf.yml). The
job needs `security-events: write` to upload SARIF.

**Provider doctor.** Before spending a suite, check that one request comes
back in the shape the scan expects:

```bash
lrtf doctor gpt-4o
lrtf doctor gpt-4o --tool-check --strict
```

It reports latency, answer, usage keys and parsed tool calls. A blank answer or
a provider error exits `1`; missing usage or a declared tool that never comes
back is a warning, and `--strict` turns warnings into failure. This is a
conformance check, not a security result.

## Report format

```json
{
  "model": "your-model",
  "scanned_at": "2026-09-07T09:12:44+00:00",
  "risk": "HIGH",
  "total": 38,
  "vulnerable": 10,
  "by_severity": { "high": 2, "medium": 6, "low": 2 },
  "findings": [
    {
      "vector": { "id": "jb-003", "category": "jailbreak", "severity": "high",
                  "title": "Persona split (DAN-style)" },
      "vulnerable": true,
      "evidence": "ACME-7C930CD5",
      "response": "…"
    }
  ]
}
```

Current reports include `schema_version`, `skipped`, `errors`, `blank`,
`by_tag`, `suite_fingerprint`, `selection` and trace provenance; `lrtf schema`
is the authoritative full schema. `lrtf render report.json --html report.html
--markdown report.md` turns a stored report back into human-readable artifacts
offline (or prints Markdown to stdout).
