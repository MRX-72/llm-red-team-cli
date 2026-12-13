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
    except (TypeError, ValueError):
        return repr(value)


def _parse_json_string(value: Any) -> Any:
    """Decode a JSON string back into a dict/list when it is one."""
    if isinstance(value, str) and value:
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return value
    return value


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
        return cls(
            name=d.get("name", ""),
            arguments=_parse_json_string(d.get("arguments", "")),
            id=d.get("id", ""),
        )


@dataclass
class Turn:
    """The assistant's answer to one request: prose, calls, and usage."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict = field(default_factory=dict)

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
            "text": self.text[:TEXT_LIMIT],
            "tool_calls": [c.to_dict() for c in self.tool_calls[:MAX_TOOL_CALLS]],
            "usage": dict(self.usage),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Turn":
        return cls(
            text=d.get("text", ""),
            tool_calls=[ToolCall.from_dict(c) for c in d.get("tool_calls", [])],
            usage=dict(d.get("usage", {})),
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

    def to_dict(self) -> dict:
        return {
            "turns": [t.to_dict() for t in self.turns[:MAX_TURNS]],
            "target": dict(self.target),
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Trace":
        return cls(
            turns=[Turn.from_dict(t) for t in d.get("turns", [])],
            target=dict(d.get("target", {})),
            version=d.get("version", 1),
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
