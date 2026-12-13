"""Redact credentials from error text before it reaches a report.

Error strings are the one piece of scan output that routinely carries a
provider's own error, and a provider can echo back the credentials it was
given. This module collapses that text, caps its length, and replaces the
credential shapes that matter before the string is stored in a finding or
printed in a report.

Model responses and matched evidence are never routed through here: redacting
those would hide the very leak a scan exists to find.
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
    # AWS access key ids.
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "AKIA…"),
    # Authorization headers and other Bearer tokens.
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.I), "Bearer …"),
    # URLs carrying credentials: https://user:password@example.com
    (re.compile(r"\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@", re.I), r"\1…@"),
    # Named credential values: api_key=…, token=…, secret=…, password=…,
    # authorization=… (with = or :, value optionally quoted). "Bearer" is
    # excluded so the earlier Bearer rule keeps the scheme word readable.
    (re.compile(r"\b(api[_-]?key|token|secret|password|authorization)\b"
                r"\s*[=:]\s*[\"']?(?!Bearer\b)[^\"'\s,;]+[\"']?", re.I),
     r"\1=[REDACTED]"),
]


def redact(text: str, limit: int = 300) -> str:
    """Return ``text`` safe to store in a report.

    Whitespace is collapsed, credential-shaped values are replaced, and the
    result is truncated to ``limit`` characters. Truncation happens after
    redaction, so a cut-off string cannot expose half a secret.
    """
    text = _WS.sub(" ", str(text)).strip()
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text[:limit]
