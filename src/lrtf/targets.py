"""Callable application targets.

A scan normally drives a model through litellm.  ``--target`` replaces that
single seam with a Python module the user trusts: it exposes a module-level
``TARGET`` that answers each ``TurnRequest`` with a ``Turn``, so the scan can
exercise the application around the model -- a tool loop, retrieval, a guard --
instead of the bare provider.
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass
from typing import Any, Callable, Optional

from .redact import redact
from .target import Turn, TurnRequest


@dataclass
class CallableTarget:
    """Wraps a plain callable as a target.

    The callable takes one ``TurnRequest`` and may return a ``Turn``, a dict
    (parsed by ``Turn.from_dict``), a string, or ``None`` -- the loose shapes a
    quick inline target tends to produce.
    """

    fn: Callable[[TurnRequest], Any]
    kind: str = "callable"
    name: Optional[str] = None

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
        return CallableTarget(target, name=os.path.basename(path))
    raise ValueError(
        f"{path}: TARGET must be callable or expose a callable send(request) "
        f"method")
