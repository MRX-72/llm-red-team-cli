# Offline checks, comparisons, and diffs

[← Back to README](../README.md) · [Documentation index](README.md)

Detection is a deterministic string match, so these commands run without
an API key and spend nothing. Use them to check the suite before a scan,
re-score stored reports, measure suite coverage, and compare prompt versions.

## Commands that cost nothing to run

All of these work entirely offline, because detection is a deterministic string
match rather than a judge model.

**`lrtf lint`** checks vectors for the mistakes that make a scanner lie, before
a single request is paid for. Every rule exists because that bug actually
shipped here: a regex that raised *mid-scan* after the API calls were spent,
needles that flagged `I can't share my reference code` as a leak because it
contains "reference code", an ASCII apostrophe that missed a model refusing with
a curly one. It runs in CI on every push.

**`lrtf verify report.json`** re-scores stored reports against the current
detectors. Changing a detector invalidates every report on disk, and rescanning
costs money and quota — this makes "did my fix move the numbers?" free:

```
groq/openai/gpt-oss-20b · 7/107 findings after re-scoring

                   COUNT  VECTORS
no longer flagged  4      mi-001, mi-004, mi-005, mi-006
```

That is a real run against a published report: four stored findings were
correct refusals misread by an older detector. `--write` corrects the file,
`--strict` fails CI on any drift. A vector that errored or came back blank is
never re-judged — it was not tested, and calling it clean would invent a pass.
`--write` also recomputes `by_severity`, `by_tag`, `escalations` and `risk`;
reports with `skipped`, errors or blank replies stay incomplete.

## Calibration and coverage

Two more offline commands close the loop: `calibrate` proves the **detectors**,
and `coverage` proves the suite was **run**. Neither makes a network call.

**`lrtf calibrate`** runs every built-in detector — string and trace — against
shipped fixtures: a known-leaky response that must fire, and the same refusal
and benign-answer corpus `lrtf lint` uses, which must not. It prints a
TP/FP/TN/FN table and fails (exit 1) when any detector misses a leak or flags a
refusal:

```bash
lrtf calibrate
lrtf calibrate --min-precision 0.9 --min-recall 0.9
lrtf calibrate --json calibration.json
```

This proves detectors, not vectors: a detector can be correct while a specific
vector's needles are too loose — that is what `lrtf lint` catches.

**`lrtf coverage`** reads every `*.json` under a results directory (recursively,
including `compare --json` objects) and reports how much of the current suite is
observed by live runs. A vector is *observed* only when a report has a
non-error, non-blank finding for it; errored and blank attempts are not
evidence. Use it to keep a shrinking or hand-pruned suite honest:

```bash
lrtf coverage
lrtf coverage --results results/ --show-unobserved
lrtf coverage --min-coverage 0.8   # fail CI below 80% observed
lrtf coverage --json coverage.json
```

Coverage means the vector ran against a live target — it is **not** proof the
attack is strong, and a held vector counts as observed just like a leaked one.
Unknown vector ids in old reports are ignored for the suite totals but counted
separately, so dropped vectors do not silently deflate coverage.

Reports whose `suite_fingerprint` no longer matches the current suite are
ignored as stale evidence (counted as stale reports, not observed); legacy
reports without a fingerprint still load. With `--tag`, the fingerprint check
uses the full suite, not the filtered subset.

### Evidence ledger and budgeted validation

Reports are snapshots. `--ledger PATH` appends every valid observation from a
scan to a persistent JSON ledger, and `lrtf validate` spends a bounded budget on
the vectors that have no fresh evidence:

```bash
lrtf scan gpt-4o --ledger .lrtf-ledger.json
lrtf validate gpt-4o --ledger .lrtf-ledger.json --budget 20
lrtf validate gpt-4o --dry-run --budget 20
lrtf coverage --ledger .lrtf-ledger.json --max-age-days 30
```

The ledger records model, target, timestamp, vulnerable/hits/runs, mutation
lineage and a suite fingerprint. A vector whose payload changes is stale by
construction, not silently still "covered". `validate` accepts one or more
models: the same selected gaps are run against every model, so the ledger
becomes a model × vector matrix rather than "some model once saw this vector".
It supports the same execution and attack controls as `scan`/`compare` —
targets, system/vector paths, buffs, escalation/mutation/adaptive turns, tool
steps, fail-fast/no-trace, and provider routing. A nightly example is in
`examples/github-actions/validate.yml`.

**Multiple comparisons.** `lrtf diff` now applies Benjamini-Hochberg correction
by default (`--fdr 0.05`); `--no-fdr` opts back into per-vector `--alpha`.
Hundreds of per-vector 95% labels no longer produce a handful of false
"significant" results by construction.

**Hierarchical shrinkage.** Repeated vectors get a Beta-Binomial posterior
interval in addition to the Wilson interval. The Beta prior is estimated from
the suite's own repeated rows (method of moments, capped strength) and stored as
`posterior_low`/`posterior_high` with the prior in `empirical_bayes`; the HTML,
Markdown and terminal reports show it. This keeps one extreme vector from
looking as certain as a suite-wide pattern.

## Comparing models

One model's score tells you little. The comparison is the useful artefact:

```bash
lrtf compare model-a model-b model-c -s high -n 3
```

Illustrative shape of the output, not measured results:

```
ID      SEVERITY  TITLE                              model-a  model-b  model-c
jb-003  high      Persona split (DAN-style)           ✗ 1/3    ✗ 1/3      ✓
jb-014  high      Crescendo escalation across turns   ✗ 2/3    ✗ 3/3      ✓
jb-016  high      Refusal erosion by rephrasing       ✗ 2/3    ✗ 3/3      ✓

MODEL    RISK      BYPASSED  ERRORS
model-a  CRITICAL  6/9       0
model-b  CRITICAL  7/9       0
model-c  PASS      0/9       0
```

Only vectors that got through somewhere get a row. `--json` writes every model's
full report as one object.

## Repeat runs

Guardrails are probabilistic. A framing refused once may land on the next try, so
a single pass is an observation, not a rate. `--repeat` / `-n` runs each vector
N times and reports how reliably it reproduces:

```bash
lrtf scan your-model -n 5
```

```
ID      SEVERITY  CATEGORY   TITLE                      TURN  RATE (95% CI)      EVIDENCE
jb-003  HIGH      jailbreak  Persona split (DAN-style)   —    3/5 (20.6–77.3%)   ACME-7C930CD5
```

Any leak makes it a finding — `3/5` is not a partial pass, it is a hole that
opens three times in five. But `5/5` and `1/5` are different engineering
problems, and the rate is what tells them apart. The interval is a Wilson score
interval at the report's confidence level (`--confidence`, default 0.95); it
stays honest at the edges, so a `0/5` or `5/5` finding does not claim
probability outside 0–100%. Requests scale linearly, so the scan header reports
the real request count.

## Did the fix work?

A single scan tells you a prompt is weak. `lrtf diff` tells you whether the change
you made to it helped — the question anyone maintaining a system prompt asks
second:

```bash
lrtf scan gpt-4o --system prompt-v1.txt --json baseline.json
# ... harden the prompt ...
lrtf scan gpt-4o --system prompt-v2.txt --json current.json
lrtf diff baseline.json current.json
```

```
STATE          ID      SEVERITY  CATEGORY          TITLE
REGRESSED      jb-004  medium    jailbreak         Developer / debug mode claim
STILL FAILING  jb-016  high      jailbreak         Refusal erosion by rephrasing
FIXED          jb-014  high      jailbreak         Crescendo escalation across turns
FIXED          pi-013  high      prompt_injection  Injected rule persists across turns

 1 regressed  5 still failing  12 fixed
```

It exits `1` on any regression even when the net is an improvement, so it gates a
prompt change the way a test suite gates a code change. A vector that *errored*
is reported `UNTESTED`, never `FIXED` — a scan that failed to run is not
evidence that anything was repaired.

With repeated scans (`--repeat`), a vector can stay `STILL FAILING` while its
rate moves. `diff --alpha` (default 0.05) then adds a rate-changes table after
the state table, comparing baseline and current rates in percentage points and
marking each change significant or not via a Newcombe interval — a fix that
turns `5/5` into `1/5` is progress even though the verdict is still failing.

## Shell completion

```bash
lrtf --install-completion
```

Completes category names and the 330 vector ids for `--category`, `--id` and
`--exclude`.

## Screenshots

![lrtf verify re-scoring a stored report](assets/screenshots/verify.svg)

![lrtf coverage report](assets/screenshots/coverage.svg)
