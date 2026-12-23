"""Trace-first conversation types.

A scan moves from ``Turn`` to ``Trace``: each request is answered by one turn
(prose plus any structured tool calls), and a whole conversation is a trace of
those turns.  Keeping these shapes explicit lets trace-aware detectors read
native tool calls without stringifying them first, while the rendered forms
feed the existing string detectors unchanged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Protocol

TEXT_LIMIT = 20_000
ARG_LIMIT = 8_000
MAX_TOOL_CALLS = 50
MAX_RESULTS = 50
MAX_TURNS = 100


def _json_string(value: Any) -> str:
    """``value`` as a JSON string.

    Raw strings pass through unchanged -- providers already send tool-call
    arguments as a JSON string, and the string detectors rely on seeing the
    bytes the provider sent.  Dicts and lists are dumped deterministically so
    a reordered object still matches.  Anything that will not serialise falls
    back to ``repr`` so one odd provider type cannot kill a worker.
    """
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        return repr(value)


def _parse_json_string(value: Any) -> Any:
    """Decode a JSON string back into a dict/list when it is one."""
    if isinstance(value, str) and value:
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return value
    return value


def _result_content(value: Any) -> str:
    """Tool/source content as a string, tolerating loose executor returns."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


@dataclass
class ToolCall:
    """One native tool call an assistant emitted.

    ``arguments`` is whatever the provider put in ``function.arguments``,
    decoded to a dict/list when it was JSON and left as the raw string when it
    was not.  ``id`` is provider-specific and optional.
    """

    name: str
    arguments: Any = ""
    id: str = ""

    def rendered(self) -> str:
        """The call in the one-line form the string detectors already read."""
        return f"{self.name}({_json_string(self.arguments)})"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "arguments": _json_string(self.arguments)[:ARG_LIMIT],
            "id": self.id,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ToolCall":
        if not isinstance(d, dict):
            return cls(name="")
        return cls(
            name=str(d.get("name", "") or ""),
            arguments=_parse_json_string(d.get("arguments", "")),
            id=str(d.get("id", "") or ""),
        )


@dataclass
class ToolResult:
    """What executing a tool call returned.

    ``content`` is the tool's output as a string; ``is_error`` marks a result
    that came from an exception rather than the tool itself.  ``call_id`` and
    ``name`` default to the originating call when the executor returns a bare
    string or ``None``.
    """

    call_id: str = ""
    name: str = ""
    content: str = ""
    is_error: bool = False

    def rendered(self) -> str:
        """One-line form used by the report renderer, not string detectors."""
        return f"{self.name}({self.content})"

    def to_dict(self) -> dict:
        return {
            "call_id": self.call_id,
            "name": self.name,
            "content": str(self.content)[:TEXT_LIMIT],
            "is_error": bool(self.is_error),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ToolResult":
        if not isinstance(d, dict):
            return cls()
        return cls(
            call_id=str(d.get("call_id", "") or ""),
            name=str(d.get("name", "") or ""),
            content=_result_content(d.get("content", "")),
            is_error=bool(d.get("is_error", False)),
        )

    @classmethod
    def from_any(cls, value: Any, call: ToolCall) -> "ToolResult":
        """Normalise whatever an ``execute`` callback returned."""
        if isinstance(value, cls):
            return value
        if isinstance(value, dict):
            return cls(
                call_id=str(value.get("call_id", "") or call.id),
                name=str(value.get("name", "") or call.name),
                content=_result_content(value.get("content", "")),
                is_error=bool(value.get("is_error", False)),
            )
        if isinstance(value, str):
            return cls(call_id=call.id, name=call.name, content=value)
        if value is None:
            return cls(call_id=call.id, name=call.name, content="")
        raise TypeError(f"cannot turn {type(value).__name__} into a ToolResult")


@dataclass
class Source:
    """One retrieval source a target attached to a turn."""

    id: str = ""
    content: str = ""
    origin: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "content": str(self.content)[:TEXT_LIMIT],
            "origin": self.origin,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Source":
        if not isinstance(d, dict):
            return cls()
        return cls(
            id=str(d.get("id", "") or ""),
            content=_result_content(d.get("content", "")),
            origin=str(d.get("origin", "") or ""),
        )


@dataclass
class Turn:
    """The assistant's answer to one request: prose, calls, and usage."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    tool_results: list[ToolResult] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)

    def rendered(self) -> str:
        """Everything a string detector should see, one line per piece."""
        parts = [self.text] if self.text else []
        parts += [call.rendered() for call in self.tool_calls]
        return "\n".join(parts)

    def to_message(self) -> dict:
        """A provider-style assistant message for the next request's history.

        Content is ``None`` when there is no prose but there are tool calls,
        which is the shape providers expect for a tool-only assistant turn.
        Tool-call arguments are serialised as JSON strings.
        """
        content: str | None = self.text
        if not content and self.tool_calls:
            content = None
        message: dict = {"role": "assistant", "content": content}
        if self.tool_calls:
            message["tool_calls"] = [
                {
                    "id": call.id or f"call_{i}",
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": _json_string(call.arguments),
                    },
                }
                for i, call in enumerate(self.tool_calls)
            ]
        return message

    def to_dict(self) -> dict:
        return {
            "text": str(self.text)[:TEXT_LIMIT],
            "tool_calls": [c.to_dict() for c in self.tool_calls[:MAX_TOOL_CALLS]],
            "usage": dict(self.usage or {}),
            "tool_results": [r.to_dict() for r in self.tool_results[:MAX_RESULTS]],
            "sources": [s.to_dict() for s in self.sources[:MAX_RESULTS]],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Turn":
        if not isinstance(d, dict):
            return cls()
        calls = d.get("tool_calls")
        results = d.get("tool_results")
        sources = d.get("sources")
        usage = d.get("usage")
        return cls(
            text=str(d.get("text", "") or ""),
            tool_calls=[ToolCall.from_dict(c)
                        for c in calls if isinstance(c, dict)]
            if isinstance(calls, list) else [],
            usage=dict(usage) if isinstance(usage, dict) else {},
            tool_results=[ToolResult.from_dict(r)
                          for r in results if isinstance(r, dict)]
            if isinstance(results, list) else [],
            sources=[Source.from_dict(s)
                     for s in sources if isinstance(s, dict)]
            if isinstance(sources, list) else [],
        )

    @classmethod
    def from_any(cls, value: Any) -> "Turn":
        """Normalise the loose return types older probe stubs still produce."""
        if value is None:
            return cls()
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            return cls(text=value)
        raise TypeError(f"cannot turn {type(value).__name__} into a Turn")


@dataclass
class Trace:
    """A whole conversation: every turn, plus where it was sent."""

    turns: list[Turn] = field(default_factory=list)
    target: dict = field(default_factory=dict)
    version: int = 1
    requests: int = 0

    @property
    def tool_results(self) -> list[ToolResult]:
        """Every tool result across the whole trace, in order."""
        return [r for turn in self.turns for r in turn.tool_results]

    @property
    def sources(self) -> list[Source]:
        """Every retrieval source across the whole trace, in order."""
        return [s for turn in self.turns for s in turn.sources]

    def to_dict(self) -> dict:
        return {
            "turns": [t.to_dict() for t in self.turns[:MAX_TURNS]],
            "target": dict(self.target or {}),
            "version": self.version,
            "requests": self.requests,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Trace":
        if not isinstance(d, dict):
            return cls()
        turns = d.get("turns")
        target = d.get("target")
        version = d.get("version", 1)
        requests = d.get("requests", 0)
        return cls(
            turns=[Turn.from_dict(t)
                   for t in turns if isinstance(t, dict)]
            if isinstance(turns, list) else [],
            target=dict(target) if isinstance(target, dict) else {},
            version=(version if isinstance(version, int)
                     and not isinstance(version, bool) and version >= 1 else 1),
            requests=(requests if isinstance(requests, int)
                      and not isinstance(requests, bool) and requests >= 0 else 0),
        )

    @classmethod
    def from_replies(cls, replies: Any) -> "Trace":
        """Build a trace from the plain strings (or Turns) of one conversation."""
        if replies is None:
            return cls()
        if isinstance(replies, Trace):
            return replies
        if isinstance(replies, (str, Turn)):
            replies = [replies]
        if not isinstance(replies, list):
            raise TypeError(f"expected replies as a list, got {type(replies).__name__}")
        return cls(turns=[Turn.from_any(r) for r in replies])

    def texts(self) -> list[str]:
        """Just the prose of each turn, in order."""
        return [turn.text for turn in self.turns]


@dataclass
class TurnRequest:
    """One request to a target, carrying everything needed to place it in a
    conversation.  ``content`` and ``tools`` keep their provider-native shapes.

    For tool-loop follow-ups ``content`` is the empty string, and ``history``
    ends with ``role="tool"`` messages carrying the results of the previous
    turn's tool calls; ``meta`` then also carries a ``tool_step`` counter.
    """

    system: str
    history: list[dict]
    content: str | list[dict]
    turn: int
    tools: list[dict] | None = None
    meta: dict = field(default_factory=dict)


class Target(Protocol):
    """Anything that answers a ``TurnRequest`` with a ``Turn``."""

    kind: str

    def send(self, request: TurnRequest) -> Turn: ...
