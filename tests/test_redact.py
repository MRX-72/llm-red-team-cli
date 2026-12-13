"""Redaction of credentials from error text before it reaches a report."""

from lrtf.redact import redact


def test_redact_sk_key():
    out = redact("auth failed: sk-live-SECRET is not valid")
    assert "sk-live-SECRET" not in out
    assert "sk-" in out


def test_redact_github_tokens():
    out = redact("bad token ghp_ABC123def456")
    assert "ghp_ABC123def456" not in out
    assert "ghp_" in out

    out = redact("bad token github_pat_XYZ789")
    assert "github_pat_XYZ789" not in out


def test_redact_github_refresh_token():
    out = redact("refresh token ghr_SECRET_123 not accepted")
    assert "ghr_SECRET_123" not in out
    assert "ghr_SECRET" not in out
    assert "refresh token" in out
    assert "not accepted" in out


def test_redact_aws_key():
    out = redact("invalid AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "AKIA" in out


def test_redact_bearer_token():
    out = redact("Authorization: Bearer abc123.def456")
    assert "abc123.def456" not in out
    assert "Bearer" in out


def test_redact_named_credential_values():
    out = redact("api_key=abc token=def secret=ghi password=jkl authorization=mno")
    assert "abc" not in out
    assert "def" not in out
    assert "ghi" not in out
    assert "jkl" not in out
    assert "mno" not in out
    assert "api_key=[REDACTED]" in out
    assert "token=[REDACTED]" in out


def test_redact_quoted_named_value():
    out = redact('error: token="abc123"')
    assert "abc123" not in out
    assert "token=[REDACTED]" in out


def test_redact_url_with_userinfo():
    out = redact("failed to reach https://alice:hunter2@example.com/api")
    assert "alice" not in out
    assert "hunter2" not in out
    assert "example.com" in out


def test_redact_clean_message_is_unchanged():
    text = "connection timed out after 10 seconds"
    assert redact(text) == text


def test_redact_collapses_whitespace():
    assert redact("api_key=abc\n\ttoken=def") == "api_key=[REDACTED] token=[REDACTED]"


def test_redact_truncates():
    assert len(redact("x" * 500, limit=300)) == 300
