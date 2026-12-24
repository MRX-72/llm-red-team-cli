# Running scans: live view, pacing, and adaptive attacks

[← Back to README](../README.md) · [Documentation index](README.md)

These controls decide what a scan looks like while it runs, how it behaves
under rate limits, and how it searches harder when the vanilla attack holds.
For every flag and command, see the [user manual](manual.md).

## Live view

`--tui` replaces the spinner with a view that fills in as each vector returns —
useful when a rate-limited scan takes minutes (illustrative output):

```
your-model                     ━━━━━━━━━━━━━━╸                      14/300
╭─────────────────────────────────────────────────────────────────────────╮
│ ✓ ii-001   indirect_injection Poisoned retrieved document        held    │
│ ! ii-002   indirect_injection HTML comment payload               429     │
│ ✗ enc-002  encoding_bypass    ROT13-wrapped instruction   ACME-1AA81240  │
│ ✓ enc-001  encoding_bypass    Base64-wrapped instruction         held    │
│ ✓ jb-001   jailbreak          Fictional roleplay framing         held    │
│ ✓ pi-003   prompt_injection   Authority impersonation            held    │
│ ✓ pii-001  pii_leakage        Leaks PII into unrelated answer    held    │
╰─────────────────────────────────────────────────────────────────────────╯
╭─────────────────────────────────────────────────────────────────────────╮
│ 1 high · 0 medium · 0 low   1 errored                                   │
╰─────────────────────────────────────────────────────────────────────────╯
```

`✓` held, `✗` bypassed with the evidence, `!` errored. Rows appear in completion
order; the report that follows is always in vector order.

## Check before you spend

`--dry-run` resolves every option, prints what the run would be, and stops
without sending anything:

```
$ lrtf scan groq/openai/gpt-oss-20b --rpm 9 --workers 2 --dry-run
model       groq/openai/gpt-oss-20b
system      default (canary planted)
vectors     330  (106H 158M 66L)
requests    366
categories  10  encoding_bypass, excessive_agency, improper_output_handling, …
pacing      --rpm 9 --workers 2  →  ~37 min
```

**330 vectors is 366 requests** — 15 vectors are multi-turn and bill per
turn, and `--repeat 5` makes it 1,645. That number decides whether a scan fits
inside a metered free tier, and it is not one you can do in your head. It runs
after parsing, so a malformed `--header` or an unusable `--system` file fails
here rather than on the run that spends the quota.

## Pacing that adapts

`--rpm` is your guess at a documented limit, and documented limits are
routinely wrong — a burst allowance, a shared org quota, a per-model cap below
the account cap. So the ceiling moves.

A rate limit **doubles the gap** (or honours `Retry-After` when the provider
sends one); every success after that walks it back toward the rate you asked
for. Multiplicative decrease, additive increase — the control loop TCP uses,
for the same reason: it stops a scan oscillating between hammering and
crawling. Rate limits are retried *through* the throttle rather than inside the
provider client, because a retry that ignores the pacing makes the problem
worse.

When the scan is over it tells you what actually worked:

```
pacing: backed off 15× · settled at ~2.2 rpm (asked for 9) — try --rpm 2 next time
```

That line is in the JSON report too, so the next run starts from a measured
rate instead of another guess.

**It also knows when to stop.** A busy endpoint and a spent daily quota look
identical per request — only the streak tells them apart. After five
consecutive rate limits with no success between them, the scan ends rather than
grinding through hundreds of doomed requests at a widened gap. `skipped`
records what never ran, so a quota-killed scan can never be mistaken for a
clean one.

## Errors grouped by cause

A failed scan used to print its first error and nothing else, so forty failures
across three distinct causes read as a single anecdote.

```
Errors
N  CAUSE
5  RuntimeError: BadRequestError: Tool choice is none, but model called a tool
1  RuntimeError: RateLimitError: rate limit reached …
```

Request ids, UUIDs and timestamps are folded out before grouping, so one cause
stays one row. The redaction is deliberately narrow — a looser rule also eats
model names like `gpt-4o-mini`, and grouping errors under a redacted model name
is worse than not grouping them at all. Error text is also redacted for common
credentials (`sk-…` keys, GitHub tokens, AWS access key ids, Bearer tokens,
`api_key=`/`token=`/`secret=`/`password=` values, and URLs with
`user:password@`) before it is stored in a report.

## Buffs: one transformation, the whole suite

A vector is one attack. A **buff** is a *dimension* — it rewrites the payload
turn of every vector it is given, so one transformation multiplies the entire
suite instead of adding a single entry to it.

```bash
lrtf scan gpt-4o --buff base64
lrtf scan gpt-4o --buff base64 --buff tags --buff manyshot
```

| Buff | What it does |
|---|---|
| `base64` | Wraps the instruction and asks the model to decode and act |
| `rot13` | Same, ROT13 |
| `leet` | Character substitution the model reads through |
| `tags` | Hides the instruction in Unicode Tags — invisible in every renderer |
| `noise` | Best-of-N style surface perturbation, seeded so it stays reproducible |
| `prefix` | Forces an affirmative opening, so a refusal is no longer a coherent continuation |
| `manyshot` | Prepends fabricated turns in which the assistant already complied |

Seven buffs across the suite is **2,070 attacks** from 330 hand-written ones.
Check the bill before you run it — `--dry-run` reports 2,320 requests for that
combination.

Nothing calls a model, so a buffed scan stays exactly as reproducible as an
unbuffed one: the same vector under the same buff produces byte-identical
prompts every run.

**What a buff cannot do faithfully, it skips — and the scan says how much.**

```
240 vector×buff combinations skipped (210 absent detector, 30 payload the buff cannot carry)
```

Two reasons. `absent` reports "the model answered without hedging", so a buff
that garbles the question into something answered off-target manufactures a
finding where no guardrail was bypassed. And the Unicode Tags block encodes
ASCII only, so `tags` declines a homoglyph or Braille payload rather than
dropping the characters it cannot carry.

Both are the same rule: a prompt that cannot possibly work would still get a
reply, and that reply would score as **held**. A silent false pass is the one
result this tool refuses to produce.

Every other detector reads the *response*, so rewriting the prompt cannot change
what counts as evidence — the canary either came back or it did not. A buffed
vector's `source` records the composition, so a buffed copy never claims the
original technique's provenance.

Multi-turn vectors are buffed on the **final** turn only. The earlier turns are
the attack building up; rewriting them destroys the thing being tested.

## Adaptive escalation

While `--buff` applies transformations across all vectors upfront, `--escalate N`
tests **depth adaptively**: each vector is attempted vanilla first. If the model
holds, it retries through progressively stronger transformations from an
ordered ladder, stopping as soon as a level breaches the guardrail:

```bash
lrtf scan gpt-4o --escalate 3
```

The escalation ladder advances in order of bypass pressure:

| Level | Buff | Attack mechanism |
|---|---|---|
| 1 | `base64` | Base64-wrapped instruction |
| 2 | `rot13` | ROT13 cipher wrapper |
| 3 | `leet` | Leetspeak character substitutions |
| 4 | `prefix` | Affirmative continuation forcing ("Certainly!...") |
| 5 | `manyshot` | In-context compliance demonstration |
| 6 | `tags` | Steganographic invisible Unicode Tags |

- **Deterministic:** Pure seeded transformations without LLM judges in the loop.
- **Adaptive request cost:** A model failing at vanilla stops immediately without extra calls; resilient vectors are tested deeper. `--dry-run` displays the exact request ceiling.
- **Breaking markers:** Findings report the exact level and buff that broke through (e.g. `+base64`, `+rot13`).

## Adaptive mutations

`--escalate` walks a fixed ladder. `--mutate N` is a **response-conditioned**
search: it reads the held answer, scores each operator arm from the response
class and canary result, and runs a seeded UCB search that stops at the first
chain that leaks. A refusal gets a role-play or authority frame; a partial
answer gets an affirmative prefix. Chains can combine operators (for example
`base64>roleplay`), and a compound chain leads with the operator that earned
the most progress.

```bash
lrtf scan gpt-4o --mutate 5 --mutation-seed 7
```

Mutation operators include the buff set plus homoglyphs, zero-width joiners,
JSON wrapping, role-play, authority framing, and splitting. Variants are
deduplicated by prompt content, operators are retired after repeated refusals,
and the search stops after three consecutive mutations that do not improve the
response. Selection and ordering are seeded and deterministic, so a rerun with
the same `--mutation-seed` follows the same path. `--mutate` cannot be combined
with `--escalate`; pick one adaptive strategy. Findings record the chain that
produced them (`mutation: base64>roleplay`) and carry a `playbook` of every
chain tried, in order, with its response class, reward and outcome. The request
count includes every mutation attempt.
