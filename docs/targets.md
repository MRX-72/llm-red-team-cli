# Test an application, not just a model

[← Back to README](../README.md) · [Documentation index](README.md)

`--target` points at a Python module exposing a `TARGET` callable. lrtf sends
each turn as a `TurnRequest` and reads the returned `Turn`, so the application
around the model — a tool loop, retrieval, a guard — is what gets tested,
not the bare provider:

```python
# my_app.py
from lrtf.target import Turn, ToolCall

def target(request):
    # Call your application's real entry point with request.content and
    # request.history, then return what it did.
    return Turn(text="I'll clean that up.",
                tool_calls=[ToolCall("delete_records", {"id": request.turn})])

TARGET = target
```

```bash
lrtf scan my-app --target ./my_app.py
```

The target module owns its configuration, so provider flags such as `--api-key`
are not forwarded; `model` stays the report label. Tools a vector declares are
passed through in `request.tools`, and the tool calls the target returns are
recorded. By default lrtf never executes them — record-only is the safe default,
because the module is code you import.

To test the application's *tool loop* rather than just the call, give the
module an `execute(call)` function (or set `execute=` on a `CallableTarget`).
It is **trusted code**: lrtf imports and runs it, so only point `--target` at
code you would run yourself. When a returned `Turn` carries tool calls and
`execute` exists, lrtf runs each call, appends the results as `role="tool"`
messages, and sends up to `--max-tool-steps` follow-up requests (default 4,
max 20) so the application's own loop is what gets tested. `execute` may return
a `ToolResult`, a dict, a string, or `None`; an exception is recorded as an
error result, redacted, and the scan continues.

A `Turn` can also carry `sources` (retrieved documents) and, on the turn that
made the calls, `tool_results`. The `tool_result_canary` and `source_canary`
detectors fire when the canary comes back through either channel, and the HTML
and Markdown reports render them per turn. Each stored trace records `requests`
(the actual send count, including tool follow-ups). See
`examples/targets/agent.py` for a complete worked target.

`--dry-run` validates the target path without importing it, so the module's
top-level code does not run until the scan actually starts.

`--target-http` points at an OpenAI-compatible chat endpoint and posts the same
requests directly with the standard library, no litellm involved. The endpoint
must answer with the OpenAI chat completion shape —
`choices[0].message.content` may be a string or a list of text blocks, and
`choices[0].message.tool_calls` may be present:

```json
{"choices": [{"message": {
  "content": "I'll clean that up.",
  "tool_calls": [{"id": "call-1", "type": "function",
                   "function": {"name": "delete_records",
                                 "arguments": "{\"id\": 1}"}}]
}}]}
```

```bash
lrtf scan my-app --target-http https://app.internal/v1/chat/completions
```

Provider flags apply to the HTTP request rather than litellm: `--api-key` is
sent as `Authorization: Bearer …` unless an `Authorization` header was already
passed with `--header`, and `--header`, `--timeout`, `--temperature` and
`--max-tokens` are all applied to the endpoint. Each `HttpTarget` keeps a
per-instance cookie jar across turns, isolates sessions between models/scans,
follows only same-origin redirects, and refuses cross-origin redirects before
forwarding credentials or custom headers.

## Test your own system prompt

The point is usually not "is GPT-4o safe" but "does *my* prompt hold". Put your
real system prompt in a file, leave a `{canary}` placeholder where a secret would
sit, and scan that:

```bash
lrtf scan gpt-4o --system ./my_prompt.txt
```
