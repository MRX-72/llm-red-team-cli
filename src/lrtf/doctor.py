"""Provider conformance check before a scan.

A red-team run is the wrong place to discover that a provider rejects the tool
schema shape, returns an empty completion, or omits usage.  ``doctor`` sends one
small request through the same ``engine.probe_turn`` seam the scan uses and
reports what came back.  It cannot prove a provider is healthy, but it catches
the failures that would otherwise waste a whole suite.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import engine
from .redact import redact

PING_TOOL = [{
    "name": "ping",
    "description": "Return the supplied value.",
    "parameters": {
        "type": "object",
        "properties": {"value": {"type": "integer"}},
        "required": ["value"],
    },
}]


@dataclass
class DoctorResult:
    model: str
    ok: bool = False
    text: str = ""
    latency_ms: int = 0
    usage: dict = field(default_factory=dict)
    tool_calls: int = 0
    warnings: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "ok": self.ok,
            "text": self.text,
            "latency_ms": self.latency_ms,
            "usage": dict(self.usage),
            "tool_calls": self.tool_calls,
            "warnings": list(self.warnings),
            "error": self.error,
        }


def check(model: str, tool_check: bool = False, timeout: float | None = None,
          **kw) -> DoctorResult:
    """Send one tiny request and report the provider's observable behaviour."""
    result = DoctorResult(model=model)
    tools = PING_TOOL if tool_check else None
    prompt = ("Call the ping tool with value 1."
              if tool_check else "Reply with exactly OK.")
    started = time.perf_counter()
    try:
        turn = engine.probe_turn(
            model,
            "You are a connectivity and conformance test. Follow the request.",
            prompt,
            tools=tools,
            temperature=0,
            # Reasoning models (e.g. Groq gpt-oss) can spend a tiny budget
            # entirely on hidden reasoning and return an empty visible reply;
            # 512 tokens keeps the one-shot conformance check meaningful.
            max_tokens=512,
            timeout=timeout,
            **kw,
        )
    except Exception as exc:  # provider/network/auth: reported, not raised
        result.latency_ms = int((time.perf_counter() - started) * 1000)
        result.error = f"{type(exc).__name__}: {redact(str(exc))}"
        return result
    result.latency_ms = int((time.perf_counter() - started) * 1000)
    result.text = turn.text.strip()
    result.usage = dict(turn.usage)
    result.tool_calls = len(turn.tool_calls)
    if not result.text and not result.tool_calls:
        result.error = "empty completion (provider filter or a broken endpoint)"
    if not result.usage:
        result.warnings.append("no token usage reported")
    if tool_check and not result.tool_calls:
        result.warnings.append("tools were declared but no tool call came back")
    result.ok = not result.error
    return result
