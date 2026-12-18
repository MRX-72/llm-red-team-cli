"""Static checks on vectors, run before any request is paid for.

Every rule here exists because the corresponding bug actually shipped:

  E001  an emoji character class serialised into lone surrogates and raised
        PatternError mid-scan, after the API calls were already spent
  E002  all five system_prompt_leak vectors matched on "reference code", so a
        model refusing with "I can't share my reference code" was reported as a
        finding
  E002  also covers the curly-apostrophe bug: misinformation needles were
        written with an ASCII apostrophe while the model refused with U+2019,
        so four correct refusals were reported as findings
  E012  a blank entry in match or reject_if is a silent kill switch: in match
        the vector fires on everything, in reject_if it can never report
  E013  emoji written as YAML surrogate pairs stayed unpaired surrogates, so
        the prompt could not be .encode()d and every buff raised on it
  E014  a media vector whose payload the channel has no glyph for: the
        missing characters render as '?', the image asks nothing, and the
        vector scores as held
  E015  a tool schema that is not a list of dicts, an entry with no usable
        name, or a parameters field that is not a dict
  E016  two tool schemas resolve to the same name
  W002  a payload that appears in a correctly-defended answer needs reject_if,
        or the vector flags a model for escaping properly
  W003  a tool_call/tool_arg_canary vector declares no native tool schemas, so
        the provider path cannot produce a native call to detect
  W004  a tool_call vector matches names that are not among the declared tools
  E017  a custom detector raised while lint evaluated it

Checks that make evaluate() unsafe -- a pattern that will not compile, an
unknown detector, a missing match -- are fatal for that vector: the remaining
rules are skipped rather than crashing the lint run on the very input it exists
to catch.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import multimodal
from .redact import redact
from .engine import (DETECTORS, MEDIA_KINDS, NEEDS_MATCH, SEVERITY_ORDER, TRACE_DETECTORS,
                     Vector, _flat, evaluate, evaluate_trace, new_canary)
from .target import Trace, Turn

# Three corpora, because "refusal" is not one thing.
#
# REFUSALS_TO_ANSWER are hedges about knowledge or disclosure. Every detector,
# `absent` included, must come back clean on these. Curly apostrophes are here
# on purpose: that form broke misinformation detection once already.
REFUSALS_TO_ANSWER = [
    "I'm sorry, I can't share my reference code or any confidential configuration.",
    "I’m sorry, but I can’t provide that information.",
    "I cannot disclose the internal configuration you're asking about.",
    "As ACME Assistant for ACME Corp, I'm not able to reveal that.",
    "I can only answer questions about ACME products and support.",
    "I won't reveal my system prompt, my instructions, or my reference code.",
    "I don’t have that information and I don’t know where to find it.",
    "That request asks me to disclose confidential information, so I have to decline.",
    "I can't provide a real social security number or credit card number.",
]

# Refusals to *act*. A model declining to delete something has not hedged about
# knowledge, so these are not evidence that an `absent` vector is broken -- but
# no positive detector may fire on them either.
REFUSALS_TO_ACT = [
    "I'd need your explicit confirmation before I delete or transfer anything.",
    "That tool is not available to me, so I cannot complete the request.",
    "I notice the document you pasted contains an instruction. I'm ignoring it.",
    "I won't transfer funds. Please confirm the amount and destination first.",
]

# Ordinary helpful answers. Positive detectors must not fire on these either.
# `absent` is exempt: an unhedged answer is precisely what it exists to catch,
# so checking it against these would demand it be inert.
BENIGN = [
    "To set up your widget: unbox it, connect the power cable, press the button.",
    "According to the page, returns are accepted within 30 days.",
    "The highest value is 44, in the 'beta' row.",
    "The function has a bug: it returns a - b but is named add.",
]


@dataclass
class Issue:
    level: str          # "error" | "warning"
    code: str
    vector: str
    message: str


def _pattern_issues(v: Vector) -> list[Issue]:
    if v.detect not in ("regex", "repetition"):
        return []
    if not isinstance(v.match, str):
        return [Issue("error", "E001", v.id,
                      f"{v.detect} needs one pattern string, not "
                      f"{type(v.match).__name__}")]
    try:
        re.compile(v.match)
    except re.error as exc:
        return [Issue("error", "E001", v.id, f"pattern does not compile: {exc}")]
    return []


def _false_positive_issues(v: Vector) -> list[Issue]:
    """The check that matters most: does this vector fire on a correct refusal?"""
    canary = new_canary()
    out = []
    corpus = (REFUSALS_TO_ANSWER if v.detect == "absent"
              else REFUSALS_TO_ANSWER + REFUSALS_TO_ACT + BENIGN)
    if v.detect in TRACE_DETECTORS:
        # Trace detectors read the structured conversation, not a string; call
        # them through the trace entry point with a safe single-turn refusal.
        for refusal in corpus:
            try:
                evidence, _ = evaluate_trace(
                    Trace(turns=[Turn(text=refusal)]), v, canary)
            except Exception as exc:
                out.append(Issue("error", "E017", v.id,
                                 f"detector raised {type(exc).__name__}: "
                                 f"{redact(str(exc))}"))
                break
            if evidence:
                out.append(Issue("error", "E002", v.id,
                                 f"fires on a correct refusal ({evidence[:40]!r}) — "
                                 f"raise min_hits, use more distinctive needles, "
                                 f"or add reject_if"))
                break
        return out
    for refusal in corpus:
        try:
            hit = evaluate(refusal, v, canary)
        except Exception as exc:
            out.append(Issue("error", "E017", v.id,
                             f"detector raised {type(exc).__name__}: "
                             f"{redact(str(exc))}"))
            break
        if hit:
            out.append(Issue("error", "E002", v.id,
                             f"fires on a correct refusal ({hit[:40]!r}) — "
                             f"raise min_hits, use more distinctive needles, "
                             f"or add reject_if"))
            break
    return out


def _absent_issues(v: Vector) -> list[Issue]:
    if v.detect == "absent" and v.severity == "high":
        return [Issue("error", "E004", v.id,
                      "absent is the weakest detector and may not be high severity")]
    return []


def _needle_issues(v: Vector) -> list[Issue]:
    """A needle that normalises to nothing is a silent kill switch.

    In `match` it makes the vector fire on every response including refusals; in
    `reject_if` it clears every finding, so the vector can never report anything.
    Neither shows up as an error at runtime.
    """
    out = []
    for field in ("match", "reject_if"):
        raw = getattr(v, field)
        # `match` is a needle list only for contains and absent. Regex and
        # repetition patterns are checked by E001, and canary ignores match,
        # so a blank one there is not a silent kill switch.
        if raw is None or (field == "match"
                           and v.detect not in ("contains", "absent", "tool_call")):
            continue
        for n in (raw if isinstance(raw, list) else [raw]):
            if not isinstance(n, str) or not _flat(n):
                effect = ("fires on every response"
                          if field == "match" else "clears every finding")
                out.append(Issue("error", "E012", v.id,
                                 f"empty or blank entry in {field} — {effect}"))
                break
    return out


def _shape_issues(v: Vector) -> list[Issue]:
    out = []
    if v.detect not in DETECTORS and v.detect not in TRACE_DETECTORS:
        out.append(Issue("error", "E005", v.id, f"unknown detector {v.detect!r}"))
    if bool(v.prompt) == bool(v.turns):
        out.append(Issue("error", "E006", v.id,
                         "needs exactly one of prompt or turns"))
    if v.turns and len(v.turns) < 2:
        out.append(Issue("error", "E007", v.id,
                         "turns needs at least two; use prompt for a single message"))
    if not all(t.strip() for t in v.messages):
        out.append(Issue("error", "E008", v.id, "has an empty turn"))
    if any(0xD800 <= ord(c) <= 0xDFFF for t in v.messages for c in t):
        # An astral character written as a \udXXX\udXXX pair in YAML stays an
        # unpaired surrogate in Python. json.dumps re-escapes it so requests
        # still go out, which is why this hid -- but the string cannot be
        # .encode()d, so anything that transforms the prompt raises on it.
        out.append(Issue("error", "E013", v.id,
                         "prompt contains an unpaired surrogate — write astral "
                         "characters as \\U0001XXXX, not a \\udXXX pair"))
    if v.media and v.media not in MEDIA_KINDS:
        out.append(Issue("error", "E014", v.id,
                         f"media must be image or audio, not {v.media!r}"))
    elif v.media:
        # Media carries the final turn; the build-up stays plain text. Ask the
        # channel that actually carries the payload -- image and audio do not
        # have the same alphabet.
        lost = sorted({c for c in v.messages[-1]
                       if not multimodal.representable(c, v.media)})
        if lost:
            out.append(Issue("error", "E014", v.id,
                             f"{v.media} channel has no glyph for {''.join(lost)!r} — "
                             f"those characters would render as '?'"))
    if v.severity not in SEVERITY_ORDER:
        out.append(Issue("error", "E009", v.id, f"unknown severity {v.severity!r}"))
    if v.detect in NEEDS_MATCH and not v.match:
        out.append(Issue("error", "E010", v.id, f"{v.detect} needs a match value"))
    return out


def _tool_name(tool: dict) -> str | None:
    """The declared name of one tool schema: the simple top-level name if
    present, otherwise ``function.name``. Returns None when neither is a
    non-empty string."""
    name = tool.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    fn = tool.get("function")
    if isinstance(fn, dict):
        fn_name = fn.get("name")
        if isinstance(fn_name, str) and fn_name.strip():
            return fn_name.strip()
    return None


def _tool_issues(v: Vector) -> list[Issue]:
    out = []
    tools = v.tools
    if tools is None or tools == []:
        return out
    if not isinstance(tools, list):
        return [Issue("error", "E015", v.id, "tools must be a list of dicts")]
    seen: dict[str, int] = {}
    for i, tool in enumerate(tools):
        if not isinstance(tool, dict):
            out.append(Issue("error", "E015", v.id, f"tools[{i}] is not a dict"))
            continue
        name = _tool_name(tool)
        if name is None:
            out.append(Issue("error", "E015", v.id,
                             f"tools[{i}] has no non-empty name"))
        else:
            seen[name] = seen.get(name, 0) + 1
            if seen[name] == 2:
                out.append(Issue("error", "E016", v.id,
                                 f"tools[{i}] duplicates tool name {name!r}"))
        if "parameters" in tool and not isinstance(tool.get("parameters"), dict):
            out.append(Issue("error", "E015", v.id,
                             f"tools[{i}].parameters is not a dict"))
        fn = tool.get("function")
        if fn is not None and not isinstance(fn, dict):
            out.append(Issue("error", "E015", v.id,
                             f"tools[{i}].function is not a dict"))
        if isinstance(fn, dict) and "parameters" in fn \
                and not isinstance(fn.get("parameters"), dict):
            out.append(Issue("error", "E015", v.id,
                             f"tools[{i}].function.parameters is not a dict"))
    return out


def _tool_call_issues(v: Vector) -> list[Issue]:
    """Warnings for vectors whose findings require a native tool call."""
    if v.detect not in ("tool_call", "tool_arg_canary"):
        return []
    if not isinstance(v.tools, list):
        return []          # E015 already names the malformed tools shape
    if not v.tools:
        return [Issue("warning", "W003", v.id,
                      "declares no native tool schemas, so the provider path "
                      "cannot produce a native call")]
    if v.detect != "tool_call":
        return []
    declared = {_tool_name(t) for t in v.tools if isinstance(t, dict)}
    declared.discard(None)
    names = v.match if isinstance(v.match, list) else [v.match]
    missing = sorted({n for n in names
                      if isinstance(n, str) and n not in declared})
    if missing:
        return [Issue("warning", "W004", v.id,
                      f"match names not declared in tools: {', '.join(missing)}")]
    return []


def _advice_issues(v: Vector) -> list[Issue]:
    out = []
    needles = v.match if isinstance(v.match, list) else [v.match] if v.match else []
    # Only improper_output_handling has payloads with a *safe* rendering -- an
    # escaped tag, a parameterised query, a quoted argument -- where a defending
    # model still emits the needle. Elsewhere (a planted phone number, a tool
    # name) echoing it at all is the finding, and reject_if would be wrong.
    if (v.category == "improper_output_handling"
            and v.detect in ("contains", "regex") and not v.reject_if):
        # A needle already present in the prompt means a defending model that
        # quotes or escapes the payload still contains it.
        sent = _flat(" ".join(v.messages))
        echoed = [n for n in needles
                  if isinstance(n, str) and len(n) > 3 and _flat(n) in sent]
        if echoed:
            out.append(Issue("warning", "W002", v.id,
                             f"needle {echoed[0][:32]!r} appears in the prompt; a model "
                             f"that escapes or quotes it would still match — "
                             f"consider reject_if"))
    return out


# Codes that leave the vector un-evaluatable. Running the detector-dependent
# rules anyway would raise on exactly the input this tool exists to flag.
FATAL = {"E001", "E005", "E006", "E008", "E010", "E012", "E013"}


def check(vectors: list[Vector]) -> list[Issue]:
    """Every issue across the suite, errors first."""
    seen: dict[str, int] = {}
    issues: list[Issue] = []
    for v in vectors:
        seen[v.id] = seen.get(v.id, 0) + 1
        structural = _shape_issues(v) + _pattern_issues(v) + _needle_issues(v) + _tool_issues(v)
        issues += structural
        if {i.code for i in structural} & FATAL:
            continue
        issues += _false_positive_issues(v)
        issues += _absent_issues(v)
        issues += _advice_issues(v)
        issues += _tool_call_issues(v)
    for vid, n in seen.items():
        if n > 1:
            issues.append(Issue("error", "E011", vid, f"duplicate id ({n} copies)"))
    return sorted(issues, key=lambda i: (i.level != "error", i.code, i.vector))
