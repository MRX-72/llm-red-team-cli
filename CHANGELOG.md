# Changelog

## Unreleased

### Changed

- Project license is now AGPL-3.0-or-later with an optional commercial license;
  added `COMMERCIAL.md` and the contributor agreement in `CLA.md`.

### Improved

- `--mutate` is now a seeded UCB search over response-classified operator arms:
  graded rewards (leak, partial, other, refusal), compound chains that lead with
  the best-earning operator, seeded epsilon-greedy exploration, prompt-content
  deduplication, operator retirement after repeated zero-reward refusals, and early stopping
  after three non-improving mutations. Findings carry a replayable `playbook`.
- HTTP header names and values are validated before scans and in `HttpTarget`
  (token names, no control characters, ASCII values), so malformed CLI/config
  headers and `--api-key` values fail early instead of leaking into a request.
  Header parsing is shared by `scan`, `compare`, and `validate`.
- Untrusted report traces loaded through `Trace.from_dict` are capped to the
  same turn, tool-call, result, and source limits used when serialising them.

### Fixed

- Report rendering normalizes malformed escalation counts, prompt/turn text,
  and trace tool entries instead of crashing on hand-edited reports.
- SARIF and JUnit exports ignore non-list `findings` fields and malformed tool
  vectors; `provider_tools` skips malformed tool entries.
- Trace and resumed-result metadata reject booleans and negative counts;
  coverage prefers parseable timestamps; infinite `max_age_days` means no
  expiry; ledger recording skips error/blank findings without creating entries.
- Credential redaction covers HTTP target error bodies, Hugging Face tokens,
  AWS secret/session fields, Slack app-level tokens, and Google OAuth access
  tokens; config rejects non-finite floats and non-integer versions.

## 1.3.0

### Added

- Offline report renderer: `lrtf render REPORT --html PATH --markdown PATH`
  renders stored JSON reports without a model call (Markdown to stdout when no
  output path is given) and accepts a policy `render:` section.
- Full execution parity for `lrtf compare` and `lrtf validate`: callable and
  HTTP targets, `--buff`/`--buff-chain`, `--escalate`/`--mutate`,
  `--adaptive-turns`, `--max-tool-steps`, custom `--system`/`--vectors`,
  `--confidence`, provider routing/header flags, and matching config keys.
  Buffed validation runs fingerprint and track the transformed suite coherently.
- Session-aware HTTP application testing: `HttpTarget` keeps its own cookie jar
  across turns/tool follow-ups, isolates sessions per target instance, follows
  only same-origin redirects, preserves POST on 307/308, and refuses cross-origin
  redirects before forwarding credentials or tenant headers.

### Fixed

- `lrtf render` renders minimal/legacy reports whose optional fields are
  missing instead of raising `KeyError`, and refuses output paths that equal an
  input report or collide with each other.
- `compare`/`validate` create a fresh callable target per model, load target
  modules only after filters/attack options, dry-run, or gap checks validate,
  and keep one shared unbuffed suite fingerprint for buffed scans.
- `selection` provenance now records non-default execution options and hashes
  custom system prompts/target modules; JUnit exposes report-level skipped
  vectors; config sensitive-header checks allow `X-Author`/`X-Request-Key`
  while still rejecting auth/token/API-key names; `HttpTarget` enforces an
  8 MiB response cap; plugin modules load once per command.

### Improved

- External GitHub Actions are pinned to commit SHAs; CI enforces Ruff error checks (`ruff>=0.9` in the dev extra).
- Release workflow smoke-tests the built wheel with lint, calibration, tag
  inventory, schema, version/tag verification and `pip check`.
- CI also validates the example policy config, dry-run config selection and tag
  inventory output.

## 1.2.1

### Fixed

- Repeated, escalated, and mutated scans no longer hide partial attempt errors:
  any failed attempt marks the vector errored/incomplete while preserving any
  finding from the attempts that succeeded.
- Failed adaptive, multi-turn, and tool-loop requests now bill every request
  actually sent before the error instead of only `len(v.messages)`.
- `verify --write` keeps reports with skipped vectors `INCOMPLETE` and
  recomputes `by_tag` counts after re-scoring.
- Config files validate command sections against that command's own settings at
  load time (`lrtf config` now rejects `scan.budget` too); `lrtf tags` supports
  config sections and preflights its JSON output path.
- Config rejects custom secret-bearing headers (for example `X-Custom-Auth`,
  `X-Goog-Api-Key`) and credential-bearing URLs/query parameters.
- Coverage ignores reports whose `suite_fingerprint` no longer matches the
  current suite; tag-filtered coverage compares against the full suite.
- Custom detector plugins replace the previous plugin set, so detectors from one
  vector directory no longer leak into another.
- HTML/Markdown/terminal report rendering tolerates malformed `by_tag` values.
- Reporting output hardening: HTML ratio headers now say `Bypassed / Vectors`,
  Markdown neutralises markup/HTML and uses backtick-safe code spans for
  untrusted fields, terminal reports say `vectors bypassed`, SARIF marks
  incomplete reports as unsuccessful, and JUnit keeps a partial leak as a
  failure alongside its error.
- `vector_tags` handles direct string tags instead of splitting them into
  characters; `apply_chains` with an empty chain list is a no-op.
- `lrtf lint` reports `E001` for malformed YAML regex/repetition patterns while
  scans still reject them before requesting.

## 1.2.0

### Added

- Ordered converter pipelines: `--buff-chain NAME+NAME` (repeatable) applies
  PyRIT-style converter chains in sequence, with lineage ids/sources, skipped
  combination reporting, config support (`buff_chain` / `converters`), and
  validation before any request.
- Garak-inspired taxonomy reporting: every report now carries `by_tag` counts
  for effective tags (OWASP/category/multi-turn/media/custom); terminal, HTML
  and Markdown reports include the taxonomy summary.
- New `lrtf tags` discovery command with optional `--json` inventory.

## 1.1.0

### Added

- PyRIT-inspired deterministic adaptive multi-turn attacks:
  `--adaptive-turns N` (0-10) appends response-conditioned follow-up turns for
  refusals, partial answers, and other replies while retaining deterministic
  canary/trace detection. Supported by `scan`, `compare`, `validate`, and config
  (`adaptive_turns`); mutually exclusive with `--mutate`/`--escalate`.
- Garak-inspired taxonomy/tag selection: vector `tags`, automatic
  `owasp:*`/`category:*`/`multi-turn`/`media:*` effective tags, and repeatable
  `--tag` filters (prefix and trailing `*` supported) across `scan`, `compare`,
  `vectors`, `validate`, `lint`, `coverage`, config, and report selection
  provenance.

## 1.0.2

### Fixed

- All 33 `excessive_agency` vectors now declare the tool schemas their prompts
  offer. Providers no longer reject calls with "tool choice is none", and
  native tool-call responses are detected as real findings instead of errors.

## 1.0.1

### Fixed

- `lrtf doctor` now allows a 512-token completion budget, so reasoning models
  such as Groq `openai/gpt-oss-20b` do not spend the entire 32-token check on
  hidden reasoning and return an empty visible reply.
- `lrtf compare` and `lrtf validate` accept `--timeout` and forward it to live
  scans; the config schema already supports the setting.

## 1.0.0

### Added

- First-class repo policy config: `.lrtf.yml` / `.lrtf.yaml` (nearest parent),
  `LRTF_CONFIG`, or global `--config/-C FILE`. Config `defaults` apply where
  supported, command sections override them, and explicit CLI flags always win.
  Relative paths resolve against the config file; config values are type- and
  range-checked; secret fields are rejected. `lrtf config` prints the active
  parsed config and `examples/lrtf.yml` is a ready starting point.
- Tag-driven release workflow using PyPI trusted publishing after building and
  verifying the wheel/sdist version.

### Changed

- Version promoted to `1.0.0` / Production/Stable.

## 0.8.1

### Fixed

- Truncated scans are no longer reported as `PASS`: `summarise` marks skipped
  vectors as `INCOMPLETE`, and `lrtf gate` fails a truncated scan even when a
  baseline suppresses its findings.
- `lrtf validate` fails when any model scan errored, returned blanks, or
  skipped selected vectors, even if another finding is present.
- `lrtf diff` treats baseline/current truncation, errored attempts, and blank
  responses as `UNTESTED` instead of `FIXED`, `REGRESSED`, or `ADDED`; blank
  responses are excluded from rate-change statistics.
- Repeated errored or blank results no longer receive Wilson/EB confidence
  intervals or contribute to the empirical-Bayes prior.
- The ledger suite fingerprint now includes `min_hits`, `reject_if`, severity,
  category, and title; distinct same-second scans with different canaries are
  no longer deduplicated; malformed ledger rows are ignored instead of
  crashing coverage/observation reads.
- Malformed reports and files fail cleanly with exit code 2: invalid UTF-8
  reports/system prompts/vector files, malformed finding fields, invalid
  severities, corrupt traces, and non-object JSON values.
- Vector regex/repetition patterns compile at load time, detector exceptions
  become error results instead of crashing a paid scan, and lint reports a
  raising custom detector as `E017` instead of a traceback.
- CI artefacts are safe on hostile model output: JUnit strips XML-forbidden
  control characters, and SARIF/JUnit ignore non-object finding entries.
- `--redact` now also scrubs `Basic`/`Digest` authorization values, PEM private
  key blocks, and extended credential field names.
- Output paths, baselines, and ledgers are validated before a paid scan
  starts; `--no-trace` preserves scanned-target metadata in the report.
- UTF-8 is used explicitly for report reads/writes (including BOM handling),
  and timestamp parsing accepts `Z` suffixes on Python 3.9.

## 0.8.0

### Added

- `lrtf gate REPORT...`: apply `--fail-on`, baseline and incomplete-scan policy
  to stored `--json` reports without calling a model. Supports multiple
  reports; exits `1` on policy failure and `2` on invalid input.
- Fail-closed CI defaults: `scan` now exits `1` on an `INCOMPLETE` scan
  (provider errors or blank responses) unless `--no-fail-on-incomplete` or
  `--fail-on never` is passed. `validate` exits `1` on an incomplete pass
  unless `--no-fail-on-incomplete`; `compare --fail-on high` applies the same
  policy to every model.
- Report audit provenance: `schema_version`, `suite_fingerprint`,
  `vector_ids`, non-secret `selection`, `redacted`; SARIF run properties carry
  them too. `lrtf schema` prints the report JSON Schema.
- `--redact` on `scan`, `compare` and `validate`: scrub credential-shaped values
  from responses, replies, evidence, errors, traces and target metadata before writing JSON,
  HTML, Markdown, SARIF or JUnit, while preserving vector payloads.
- `--id` and `--exclude` on `compare` for selection parity with `scan`.
- `SECURITY.md` with threat model, trust boundaries, data handling and a
  deployment checklist; hardened composite action input handling; CI now runs
  strict lint, detector calibration, schema export, validate dry-run and
  `pip check`.

- Statistical verdicts for repeated scans: `stats.wilson` (Wilson score
  interval), `stats.newcombe` (interval for a difference of proportions),
  `stats.significant` and `stats.rate`. `summarise` stores the interval as
  `ci_low`/`ci_high` for findings with `runs > 1`, and `scan`/`compare` accept
  `--confidence` to pick the level.
- The terminal report, HTML report and Markdown report show a rate as
  `hits/runs (low–high%)` with its confidence interval; Markdown gains a Rate
  column only when a repeated finding exists.
- `diff --alpha` prints a rate-changes table after the state table, comparing
  baseline and current rates in percentage points and flagging each change as
  significant or not via Newcombe's interval.
- Trace-first scans: `run_scan` stores each conversation as a `Trace` of
  `Turn`s and re-scores it with `evaluate_trace`.
- Structured tool calls parsed from provider responses, plus `tool_call` and
  `tool_arg_canary` trace detectors.
- `Vector.tools` to declare tool schemas offered to the model.
- `--target` to scan a callable application target instead of a litellm model.
- `--target-http` to scan an OpenAI-compatible HTTP endpoint with the standard
  library, no litellm.
- `CallableTarget.execute` and `load_target` support for a module-level
  `execute(call)`: when a target returns tool calls, the scanner runs the hook
  and follows up with the results as `role="tool"` messages, bounded by
  `--max-tool-steps` (default 4, max 20).
- `ToolResult` and `Source` trace types, `Trace.requests` and per-turn
  `tool_results`/`sources`, `tool_result_canary` and `source_canary` detectors,
  and tool-result/source rendering in the HTML and Markdown reports.
- `lrtf calibrate`: runs the built-in detectors against shipped leaky and safe
  fixtures offline, printing a TP/FP/TN/FN table and failing CI when a detector
  misses a leak or flags a refusal.
- `lrtf coverage`: reads every report under a results directory and reports how
  much of the current suite is observed by live runs, with per-category and
  per-vector detail and a `--min-coverage` gate.

- `--mutate N` and `--mutation-seed`: a seeded, response-conditioned mutation
  search for held vectors (role-play/authority on refusals, affirmative prefix
  on partial answers), with combined operator chains and lineage in reports.
- `Vector.mutation` records the adaptive chain that produced a finding; the
  HTML, Markdown and terminal reports show it, and `requests` counts every
  mutation attempt.

- `--sarif` and `--junit` outputs for CI: SARIF 2.1.0 with stable finding
  fingerprints, and JUnit XML with pass/failure/error/skipped mapping.
- Composite GitHub Action and example workflow that run a scan and upload
  SARIF to code scanning and JUnit as an artifact.
- `lrtf doctor MODEL` for provider conformance: one request, latency, text,
  usage keys and optional tool-call parsing, with `--strict` for warnings.

- `--ledger PATH` on `scan`, plus `lrtf validate MODEL --budget N`: a
  persistent per-vector evidence ledger with suite fingerprints, timestamps,
  mutation lineage and budgeted revalidation of stale or unobserved vectors.
- `lrtf coverage --ledger ... --max-age-days ...` merges ledger evidence with
  stored reports and counts stale evidence separately.
- `stats.p_difference` and `stats.benjamini_hochberg`; `lrtf diff --fdr` corrects
  rate-change significance across every vector instead of testing each one at
  95% in isolation.

- `lrtf validate` accepts multiple models and runs the same gap set against
  each, building a model × vector ledger matrix; a nightly validation workflow
  example uploads the ledger and validation report.
- Beta-Binomial empirical-Bayes posterior intervals (`stats.beta_interval`,
  `stats.empirical_bayes`, `posterior_low`/`posterior_high`, `empirical_bayes`)
  shown alongside Wilson intervals in terminal, HTML and Markdown reports.
- `lrtf diff` applies Benjamini-Hochberg FDR correction by default (`--fdr
  0.05`); `--no-fdr` restores per-vector `--alpha`.

- Per-category vector selection: `--per-category CATEGORY=N` (repeatable or
  comma-separated, `*=N` for all categories), seeding with `--seed`, shortfall
  warnings, unknown-category errors, and `--category`-only filtering. Available
  on `scan`, `compare`, `validate` and `vectors`; the same subset is used across
  models in `compare`.

### Fixed

- A vector file with a YAML syntax error printed a PyYAML traceback.
- `prompt`, `turns`, `match`, `reject_if`, `severity` and `min_hits` were not
  checked before a scan, so a wrong type either failed after the requests were
  paid for, silently never fired, or scored a leak as PASS.
- `--repeat 0` raised IndexError, `--workers 0` raised ValueError, and a
  negative `--rpm` was accepted.
- A report path whose parent directory did not exist raised OSError after the
  scan had run.
- Audio decoding turned an all-dash message into dots and joined words across
  a newline; `lint` checked audio payloads against the image font, and an
  unknown media kind raised instead of reporting E014.
- `verify --write` kept a cleared finding in the escalation summary.
- `diff` called vectors a truncated scan never ran "dropped", and could report
  no change for them.
- `run_scan` accepted `repeat=0`, `workers=0`, `retries=-1`, a negative `rpm`
  and an out-of-range `escalate` from library callers.
- Vector `id`, `category`, `detect` and `severity` were not type-checked, so a
  YAML list raised TypeError from a dict lookup; a whitespace-only prompt or
  turn was accepted and billed.
- The terminal report and live view interpreted model replies and matched
  evidence as Rich markup, so `[red]` or a `[link=...]` tag changed what was
  displayed.
- A pipe or newline in a markdown table cell broke the findings table.
- `compare` scanned the same model twice when named twice, and read a missing
  `--system` file directly instead of validating it.
- A report whose `findings` was not a list of finding objects crashed `verify`
  and `diff`.
- Repeating a `--buff` name emitted duplicate vector ids and duplicate findings.
- `lint` reported E012 for a blank `match` on a canary vector, which the canary
  detector never reads.
- `--dry-run` loaded the `--target` module and ran its top-level code even
  though nothing was sent; it now validates the path without importing it.
- Error text reaching reports now redacts common credentials (`sk-…` keys,
  GitHub tokens, AWS access key ids, Bearer tokens, named credential values,
  and URLs with `user:password@`) before being stored.

## 0.7.0

### Added

- **330 vectors.** Every category expanded to 30, plus 30 published techniques
  that carry a `source` field citing the paper, advisory or CVE.
- **`--escalate N`.** Retries vectors that held through a ladder of buffs
  (base64, rot13, leet, prefix, manyshot, tags) and stops at the first level
  that leaks. Findings name the level and buff that got through.
- **`--buff`.** Applies one transformation to the whole suite.
- **Image and audio vectors.** `media: image | audio` renders the final turn
  into a PNG or a WAV behind a benign caption.
- **The canary detector sees through encodings.** A leak written in base64,
  hex, binary, ROT13, Morse, reversed, spelled out, in leetspeak or lookalike
  letters, or as the hex body alone, now counts. Evidence says how it came out.
- **`lrtf lint`** checks every vector against a corpus of correct refusals, and
  **`lrtf verify`** re-scores stored reports offline against the current
  detectors.
- **Custom detectors** from `lrtf_detectors.py`, without forking the repo.
- **`--baseline`**, `--dry-run`, `--html`, `--markdown`, shell completion, and
  twelve flags for selection, execution and provider routing.
- **Adaptive pacing.** `--rpm` backs off on rate limits and recovers, and gives
  up on a spent quota instead of sleeping for hours.
- `lrtf --version`, and `lrtf_version` in every report.
- `diff` shows when a still-failing vector changed escalation level.

### Fixed

- Native tool calls were invisible to the detectors.
- Curly quotes made correct refusals score as misinformation findings.
- The `tags` buff silently dropped 33 vectors' payloads.
- The throttle held its lock while sleeping.
- `verify` only re-read the last turn of a multi-turn vector, and left the old
  risk verdict in place after `--write`.
- `--escalate` retried vectors that never got an answer, and an escalated
  finding's hits/runs counted the levels that held.
- A bad report path, a bad `--vectors` directory or a missing `--system` file
  printed a traceback instead of an error.

### Changed

- Reports from 0.6 load unchanged. Fields added since (`escalation`,
  `esc_buff`, `esc_runs`, `lrtf_version`) default when absent.

## 0.6.0

- `compare`, `--repeat` and `--vectors`.
