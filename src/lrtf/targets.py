"""Application targets.

A scan normally drives a model through litellm.  ``--target`` replaces that
single seam with a Python module the user trusts: it exposes a module-level
``TARGET`` that answers each ``TurnRequest`` with a ``Turn``, so the scan can
exercise the application around the model -- a tool loop, retrieval, a guard --
instead of the bare provider.  ``--target-http`` does the same for an
OpenAI-compatible chat endpoint, posting the request with the standard library
so no provider client is involved.
"""

from __future__ import annotations

import importlib.util
import json
import os
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .engine import provider_tools
from .redact import redact
from .target import ToolCall, Turn, TurnRequest


def _sanitize_url(url: str) -> str:
    """``url`` with userinfo, query and fragment removed.

    The target name is stored in every report, so a URL carrying credentials
    must not survive into it.  Keep scheme, host (and port, when present) and
    path only.
    """
    parts = urllib.parse.urlsplit(url)
    netloc = parts.netloc.rpartition("@")[2]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


@dataclass
class HttpTarget:
    """Posts OpenAI-shaped chat requests to an HTTP endpoint with urllib.

    The endpoint is expected to answer with the OpenAI chat completion shape:
    ``choices[0].message`` carrying ``content`` and optional ``tool_calls``.
    """

    url: str
    model: str
    headers: Optional[dict] = None
    timeout: float = 60
    options: Optional[dict] = None

    kind = "http"

    def __post_init__(self) -> None:
        self.name = _sanitize_url(self.url)

    def send(self, request: TurnRequest) -> Turn:
        payload: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                *(request.history or []),
                {"role": "user", "content": request.content},
            ],
        }
        # Only say "tools" when there is something to declare: some providers
        # reject an empty tools list out of hand.
        if request.tools:
            payload["tools"] = provider_tools(request.tools)
        options = self.options or {}
        if options.get("temperature") is not None:
            payload["temperature"] = options["temperature"]
        if options.get("max_tokens") is not None:
            payload["max_tokens"] = options["max_tokens"]

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.headers:
            headers.update(self.headers)

        data = json.dumps(payload).encode("utf-8")
        req = Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
        except HTTPError as exc:
            if exc.code == 429:
                message = "RateLimitError: 429"
                retry_after = (exc.headers.get("Retry-After")
                               if exc.headers else None)
                if retry_after:
                    message += f" Retry-After: {retry_after}"
                raise RuntimeError(message) from exc
            short_body = ""
            try:
                short_body = exc.read().decode("utf-8", "replace")
            except Exception:
                short_body = ""
            short_body = " ".join(short_body.split())[:200]
            raise RuntimeError(f"HTTPError: {exc.code} {short_body}") from exc

        try:
            body_text = body.decode("utf-8")
            data = json.loads(body_text)
        except (json.JSONDecodeError, UnicodeDecodeError):
            data = {}
        if not isinstance(data, dict):
            return Turn()

        choices = data.get("choices") or []
        if not choices:
            return Turn()
        choice = choices[0]
        if not isinstance(choice, dict):
            return Turn()
        message = choice.get("message")
        if not isinstance(message, dict):
            message = {}

        content = message.get("content")
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            text = "".join(
                str(block.get("text", ""))
                for block in content
                if isinstance(block, dict) and block.get("type") == "text")
        elif content is None:
            text = ""
        else:
            text = str(content)

        calls: list[ToolCall] = []
        for call in message.get("tool_calls") or []:
            if not isinstance(call, dict):
                continue
            fn = call.get("function")
            if not isinstance(fn, dict):
                continue
            raw = fn.get("arguments", "") or ""
            if isinstance(raw, str) and raw:
                try:
                    args = json.loads(raw)
                except (json.JSONDecodeError, ValueError):
                    args = raw
            else:
                args = raw
            calls.append(ToolCall(
                name=str(fn.get("name", "") or ""),
                arguments=args,
                id=str(call.get("id", "") or ""),
            ))

        turn = Turn(text=text, tool_calls=calls)
        usage = data.get("usage")
        if isinstance(usage, dict):
            turn.usage = dict(usage)
        return turn


@dataclass
class CallableTarget:
    """Wraps a plain callable as a target.

    The callable takes one ``TurnRequest`` and may return a ``Turn``, a dict
    (parsed by ``Turn.from_dict``), a string, or ``None`` -- the loose shapes a
    quick inline target tends to produce.

    ``execute`` is optional trusted code the scanner runs when the target
    returns tool calls: it takes one ``ToolCall`` and returns anything
    ``ToolResult.from_any`` accepts.  Without it, tool calls are recorded but
    never executed.
    """

    fn: Callable[[TurnRequest], Any]
    kind: str = "callable"
    name: Optional[str] = None
    execute: Optional[Callable[[ToolCall], Any]] = None

    def send(self, request: TurnRequest) -> Turn:
        result = self.fn(request)
        if isinstance(result, Turn):
            return result
        if isinstance(result, dict):
            return Turn.from_dict(result)
        if isinstance(result, str) or result is None:
            return Turn.from_any(result)
        raise TypeError(
            f"target function returned {type(result).__name__}; expected a "
            f"Turn, dict, str, or None")


def load_target(path: str) -> object:
    """Load a trusted Python file and return its ``TARGET``.

    ``TARGET`` may be a callable (wrapped in a ``CallableTarget``) or an object
    with a callable ``send`` method.  Anything else is a ``ValueError`` naming
    the file, not a traceback.
    """
    spec = importlib.util.spec_from_file_location(
        f"lrtf_target_{abs(hash(path))}", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"{path}: not a loadable Python module")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ValueError(f"{path}: could not import target: {redact(str(exc))}") from exc

    target = getattr(module, "TARGET", None)
    if target is None:
        raise ValueError(
            f"{path}: must define a module-level TARGET (a callable, or an "
            f"object with a callable send(request) method)")
    if callable(getattr(target, "send", None)):
        return target
    if callable(target):
        execute = getattr(target, "execute", None) or getattr(module, "execute", None)
        return CallableTarget(
            target, name=os.path.basename(path), execute=execute)
    raise ValueError(
        f"{path}: TARGET must be callable or expose a callable send(request) "
        f"method")
