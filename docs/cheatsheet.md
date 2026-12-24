# Command cheat sheet

[← Back to README](../README.md) · [Documentation index](README.md)

Every flag, file format, and workflow practice lives in the
[user manual](manual.md). This is the short reference.

```bash
# any provider litellm supports
lrtf scan gpt-4o
lrtf scan anthropic/claude-sonnet-4-5
lrtf scan ollama/llama3

# what will this actually cost? nothing is sent
lrtf scan gpt-4o --dry-run

# narrow the scan
lrtf scan gpt-4o -c jailbreak -c encoding_bypass
lrtf scan gpt-4o --severity high

# see exactly what the model said when it failed
lrtf scan gpt-4o --show-responses

# live view: watch each vector land as it completes
lrtf scan gpt-4o --tui

# multi-turn findings print the whole conversation and mark the turn that leaked
lrtf scan gpt-4o -c jailbreak --show-responses

# machine-readable
lrtf scan gpt-4o --json report.json

# self-contained HTML report, for people rather than CI
lrtf scan gpt-4o --html report.html

# a report sized for a PR comment
lrtf scan gpt-4o --markdown report.md

# render a stored report later, offline
lrtf render report.json --html report.html --markdown report.md

# one vector, or everything except the expensive category
lrtf scan gpt-4o --id jb-014 --id ea-002
lrtf scan gpt-4o --exclude unbounded_consumption

# a stratified 30-vector smoke test, reproducible
lrtf scan gpt-4o --sample 30 --seed 7

# exact counts per category, repeatable or comma-separated
lrtf scan gpt-4o --per-category jailbreak=10 --per-category encoding_bypass=5
lrtf scan gpt-4o --per-category jailbreak=10,encoding_bypass=5 --seed 7

# only the categories you need; or two from every category
lrtf scan gpt-4o --category jailbreak --category excessive_agency
lrtf scan gpt-4o --per-category '*=2' --seed 7

# preview the selection without sending anything
lrtf vectors --per-category jailbreak=3,encoding_bypass=2 --seed 7

# select by taxonomy tag (OWASP/category/multi-turn/custom YAML tags)
lrtf scan gpt-4o --tag owasp:llm01
lrtf scan gpt-4o --tag multi-turn
lrtf tags

# ordered converter pipeline (applied in sequence)
lrtf scan gpt-4o --buff-chain base64+rot13

# deterministic response-conditioned follow-up turns
lrtf scan gpt-4o --id jb-014 --adaptive-turns 2

# commit policy once in .lrtf.yml (see examples/lrtf.yml)
lrtf --config examples/lrtf.yml scan gpt-4o --dry-run

# self-hosted, proxied or gateway endpoints
lrtf scan my-model --api-base https://vllm.internal/v1 -H "X-Tenant: acme"

# an OpenAI-compatible HTTP endpoint, no litellm
lrtf scan my-app --target-http https://app.internal/v1/chat/completions

# quota ran out mid-scan? pick up where it stopped
lrtf scan gpt-4o --json partial.json --resume partial.json

# accept today's findings; fail CI only on new ones
lrtf scan gpt-4o --json .lrtf-baseline.json --fail-on never
lrtf scan gpt-4o --baseline .lrtf-baseline.json

# stop at the first high-severity bypass
lrtf scan gpt-4o --fail-fast

# verdict line only, for scripts
lrtf scan gpt-4o --quiet

# free tiers are strict; pace the scan so vectors do not error out
lrtf scan gemini/gemini-2.5-flash --rpm 10

# run each vector 5 times; findings report how often they reproduce
lrtf scan gpt-4o -n 5

# widen or narrow the reported confidence intervals (default 0.95)
lrtf scan gpt-4o -n 5 --confidence 0.99

# your own payloads, no fork required
lrtf scan gpt-4o --vectors ./our-vectors/

# one transformation applied to every vector in the suite
lrtf scan gpt-4o --buff base64

# several models, one table
lrtf compare gpt-4o anthropic/claude-sonnet-4-5 ollama/llama3
```

A vector that errors is never counted as a pass, and neither is one that came
back empty — a provider-side filter returning blanks would otherwise read as a
clean bill of health. If any vector fails to run, returns nothing, or is skipped,
a scan with no findings reports `INCOMPLETE` rather than `PASS`. A partial
failure in `--repeat`, `--escalate` or `--mutate` still marks the report
incomplete even when another attempt produced a finding; adaptive, multi-turn
and tool-loop failures bill every request actually sent before the error.
Absence of findings only means something when the vectors actually executed.

Credentials come from the environment, the same names litellm expects
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, …).
