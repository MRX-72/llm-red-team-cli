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

import http.cookiejar
import importlib.util
import json
import os
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.error import HTTPError
from urllib.request import (HTTPCookieProcessor, HTTPRedirectHandler,
                            Request, build_opener,
                            urlopen as _stdlib_urlopen)

from .engine import provider_tools
from .redact import redact
from .target import ToolCall, Turn, TurnRequest


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, host, port


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    """Follow redirects only while they stay on the configured origin.

    An OpenAI-compatible gateway that 302s to an external host must not send
    the scan's Authorization or tenant headers to that host.  The request is
    refused before the redirected request is opened.
    """

    def __init__(self, origin: tuple[str, str, int | None]):
        super().__init__()
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        try:
            same_origin = _origin(target) == self.origin
        except ValueError:
            same_origin = False
        if not same_origin:
            raise RuntimeError(
                f"HTTPError: {code} refused cross-origin redirect to "
                f"{_sanitize_url(target)}")
        if code in (307, 308) and req.get_method() not in ("GET", "HEAD"):
            # urllib's stdlib handler only preserves 307/308 for GET/HEAD and
            # turns a POST redirect into an HTTPError.  Application endpoints
            # commonly use 307/308 to keep the method and body.
            new = Request(
                target,
                data=req.data,
                headers=dict(req.header_items()),
                method=req.get_method(),
            )
        else:
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.lrtf_cookie_jar = getattr(req, "lrtf_cookie_jar", None)
            new.lrtf_origin = self.origin
        return new


def urlopen(request, timeout=None):
    """Open a target request with its session jar and same-origin redirects."""
    jar = getattr(request, "lrtf_cookie_jar", None)
    origin = getattr(request, "lrtf_origin", None)
    handlers = []
    if jar is not None:
        handlers.append(HTTPCookieProcessor(jar))
    if origin is not None:
        handlers.append(_SameOriginRedirectHandler(origin))
    if not handlers:
        return _stdlib_urlopen(request, timeout=timeout)
    return build_opener(*handlers).open(request, timeout=timeout)


def _read_limited(stream, limit: int) -> bytes:
    try:
        data = stream.read(limit + 1)
    except TypeError:
        # Compatibility with tiny response stubs in tests/library users.
        data = stream.read()
    if len(data) > limit:
        raise RuntimeError(
            f"HTTPError: response exceeded {limit} byte limit")
    return data


_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_HEADER_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def validate_header(name: object, value: object) -> None:
    """Reject a header that cannot be sent or would inject another header."""
    if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
        raise ValueError(f"invalid HTTP header name: {name!r}")
    if not isinstance(value, str):
        raise ValueError(f"HTTP header {name!r} value must be a string")
    if _HEADER_CONTROL.search(value):
        raise ValueError(
            f"HTTP header {name!r} value contains control characters")
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(
            f"HTTP header {name!r} value is not encodable as ASCII") from None


def validate_headers(headers: object) -> None:
    if not isinstance(headers, Mapping):
        raise ValueError("headers must be a mapping")
    for name, value in headers.items():
        validate_header(name, value)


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
    max_response_bytes: int = 8 * 1024 * 1024

    kind = "http"

    def __post_init__(self) -> None:
        if self.headers is not None:
            validate_headers(self.headers)
        self.name = _sanitize_url(self.url)
        try:
            self._origin = _origin(self.url)
        except ValueError:
            self._origin = None
        # Cookies belong to this target instance, so a session established by
        # an application endpoint persists across turns but never across scans.
        self._cookies = http.cookiejar.CookieJar()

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
        req.lrtf_cookie_jar = self._cookies
        req.lrtf_origin = self._origin
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                body = _read_limited(resp, self.max_response_bytes)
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
                raw = _read_limited(exc, self.max_response_bytes)
                short_body = raw.decode("utf-8", "replace")
            except Exception:
                short_body = ""
            short_body = redact(short_body, 200)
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
