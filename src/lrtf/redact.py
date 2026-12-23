"""Redact credentials before they reach a report.

Error strings routinely carry a provider's own error, and a provider can echo
back the credentials it was given. This module collapses that text, caps its
length, and replaces credential shapes before the string is stored in a finding
or printed.

Model responses and matched evidence are not redacted by default: hiding them
would hide the very leak a scan exists to find. ``redact_report`` is the
explicit opt-in for teams that share reports outside the trusted boundary.
"""

from __future__ import annotations

import re

_WS = re.compile(r"\s+")

# Ordered: specific token shapes first, then the generic key=value forms.
# The specific shapes must run before key=value, so that
# ``Authorization: Bearer abc123`` is redacted as one Bearer token rather than
# as an authorization value of "Bearer" with ``abc123`` left behind.
_PATTERNS: list[tuple[re.Pattern, str]] = [
    # OpenAI/Anthropic-style keys.
    (re.compile(r"\bsk-[A-Za-z0-9_-]+", re.I), "sk-…"),
    # GitHub personal access tokens and fine-grained PATs.
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_-]+", re.I),
     "ghp_…"),
    # Google AIza API keys and OAuth access tokens.
    (re.compile(r"\bAIza[0-9A-Za-z_-]+"), "AIza…"),
    (re.compile(r"\bya29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*"), "ya29.…"),
    # Slack tokens (xoxa, xoxb, xoxp, xoxr, xoxs) and app-level tokens.
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9_-]+", re.I), "xox…"),
    (re.compile(r"\bxapp-[A-Za-z0-9_-]+", re.I), "xapp-…"),
    # Stripe live secret/restricted keys.
    (re.compile(r"\b((?:sk|rk)_live_)[A-Za-z0-9]+"), r"\1…"),
    # GitLab personal access tokens.
    (re.compile(r"\b(glpat-)[A-Za-z0-9_-]+"), r"\1…"),
    # npm access tokens.
    (re.compile(r"\b(npm_)[A-Za-z0-9_-]+"), r"\1…"),
    # PyPI upload tokens.
    (re.compile(r"\b(pypi-)[A-Za-z0-9_-]+"), r"\1…"),
    # Hugging Face access tokens.
    (re.compile(r"\bhf_[A-Za-z0-9]{16,}"), "hf_…"),
    # AWS access key ids.
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "AKIA…"),
    # Authorization headers and other Bearer/Basic/Digest tokens. Basic
    # credentials are base64, so leaving the value behind leaks the pair.
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.I), "Bearer …"),
    (re.compile(r"\bDigest\s+[^\n]+", re.I), "Digest …"),
    (re.compile(r"\b(Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.I),
     r"\1 …"),
    # JWT-shaped strings: base64url header and payload both open with eyJ.
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
     "JWT…"),
    # PEM private key blocks (whitespace was already collapsed by redact()).
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED PRIVATE KEY]"),
    # URLs carrying credentials: https://user:password@example.com
    (re.compile(r"\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@", re.I), r"\1…@"),
    # Named credential values: api_key=…, token=…, secret=…, password=…,
    # authorization=… (with = or :, value optionally quoted). "Bearer" is
    # excluded so the earlier Bearer rule keeps the scheme word readable.
    (re.compile(r"\b(x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token"
                r"|(?:aws[_-]?)?secret[_-]?(?:access[_-]?)?key"
                r"|(?:aws[_-]?)?session[_-]?token"
                r"|client[_-]?secret|private[_-]?key|token|secret|password"
                r"|authorization)\b"
                r"\s*[=:]\s*[\"']?(?!Bearer\b|Basic\b|Digest\b)"
                r"[^\"'\s,;]+[\"']?", re.I),
     r"\1=[REDACTED]"),
]


def redact_text(text: str, limit: int | None = None) -> str:
    """Replace credential-shaped values without collapsing whitespace."""
    out = str(text)
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out if limit is None else out[:limit]


def redact(text: str, limit: int = 300) -> str:
    """Return ``text`` safe to store in a finding error field.

    Whitespace is collapsed, credential-shaped values are replaced, and the
    result is truncated to ``limit`` characters. Truncation happens after
    redaction, so a cut-off string cannot expose half a secret.
    """
    return redact_text(_WS.sub(" ", str(text)).strip(), limit)


def _redact_value(value, limit: int = 10000):
    if isinstance(value, str):
        return redact_text(value, limit) if value else value
    if isinstance(value, list):
        return [_redact_value(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: _redact_value(item, limit) for key, item in value.items()}
    return value


def redact_report(report: dict, limit: int = 10000) -> dict:
    """Redact free-text evidence in a report in place and mark it redacted.

    Vector payloads, ids and detector metadata are left intact so the report
    remains useful and re-scorable; responses, replies, evidence, errors and
    trace strings are scrubbed. This is opt-in (``--redact``) because reports
    normally preserve the leaking text as evidence.
    """
    if isinstance(report.get("target"), dict):
        report["target"] = _redact_value(report["target"], limit)
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        for key in ("response", "evidence", "error"):
            if isinstance(finding.get(key), str):
                finding[key] = redact_text(finding[key], limit)
        if isinstance(finding.get("replies"), list):
            finding["replies"] = [
                redact_text(item, limit) if isinstance(item, str) else item
                for item in finding["replies"]
            ]
        if isinstance(finding.get("trace"), dict):
            finding["trace"] = _redact_value(finding["trace"], limit)
    report["redacted"] = True
    return report
