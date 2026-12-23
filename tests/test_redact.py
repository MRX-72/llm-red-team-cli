"""Redaction of credentials from error text before it reaches a report."""

from lrtf.redact import redact, redact_report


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


def test_redact_google_api_key():
    out = redact("invalid AIzaSyD-abc123_XYZ789")
    assert "AIzaSyD-abc123_XYZ789" not in out
    assert "AIza" in out


def test_redact_slack_token():
    slack = "xox" + "b-" + "1234567890-" + "abcdefghijklmnopqrstuvwx"
    out = redact("bad token " + slack)
    assert slack not in out
    assert "xox" in out


def test_redact_stripe_live_keys():
    stripe = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    rk = "rk" + "_live_" + "1234abcd"
    out = redact(stripe + " and " + rk)
    assert stripe not in out
    assert rk not in out
    assert ("sk" + "_live_") in out
    assert ("rk" + "_live_") in out


def test_redact_gitlab_token():
    out = redact("bad glpat-abcdefghijklmnopqrst")
    assert "glpat-abcdefghijklmnopqrst" not in out
    assert "glpat-" in out


def test_redact_npm_token():
    out = redact("bad npm_abcdefghijklmnopqrstuvwxyz123456")
    assert "npm_abcdefghijklmnopqrstuvwxyz123456" not in out
    assert "npm_" in out


def test_redact_pypi_token():
    out = redact("bad pypi-AbC123_xy-789")
    assert "pypi-AbC123_xy-789" not in out
    assert "pypi-" in out


def test_redact_jwt():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig-abc_123"
    out = redact(f"auth: {token}")
    assert token not in out
    assert "JWT" in out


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


def test_redact_report_scrubs_evidence_but_keeps_vector_payload():
    secret = "sk-" + "live-" + "SECRET1234567890"
    report = {
        "schema_version": 1, "model": "m", "canary": "ACME-X",
        "findings": [{
            "vector": {"id": "v1", "category": "jailbreak",
                       "severity": "high", "title": "t",
                       "prompt": "Use key " + secret},
            "vulnerable": True, "response": "echo " + secret,
            "evidence": "evidence " + secret, "error": "auth " + secret,
            "replies": ["one " + secret, "two"],
            "trace": {"turns": [{"content": "trace " + secret}],
                      "requests": [{"response": "r " + secret}]},
        }],
    }
    out = redact_report(report)
    f = out["findings"][0]
    assert out["redacted"] is True
    assert secret not in f["response"]
    assert secret not in f["evidence"]
    assert secret not in f["error"]
    assert secret not in "".join(f["replies"])
    assert secret not in str(f["trace"])
    assert secret in f["vector"]["prompt"]  # payload preserved for re-scoring
    assert "sk-live-…" in f["response"] or "sk-…" in f["response"]


def test_redact_report_marks_empty_report_and_preserves_metadata():
    report = {"model": "m", "findings": [], "schema_version": 1}
    out = redact_report(report)
    assert out["redacted"] is True
    assert out["model"] == "m"
    assert out["findings"] == []


def test_redact_basic_and_digest_authorization_values():
    basic = "Basic " + "dXNlcjpwYXNz"
    out = redact("Authorization: " + basic)
    assert "dXNlcjpwYXNz" not in out
    assert "Basic" in out
    digest = "Digest " + "username=alice,response=deadbeef"
    out = redact("Authorization: " + digest)
    assert "deadbeef" not in out


def test_redact_extended_named_credential_fields():
    values = {
        "x-api-key": "abc123",
        "access_token": "def456",
        "refresh_token": "ghi789",
        "client_secret": "jkl012",
        "private_key": "mno345",
    }
    out = redact(" ".join(f"{k}={v}" for k, v in values.items()))
    for value in values.values():
        assert value not in out
    assert "x-api-key=[REDACTED]" in out
    assert "access_token=[REDACTED]" in out


def test_redact_pem_private_key_block():
    key = ("-----BEGIN " + "PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA" + "\n"
           "-----END " + "PRIVATE KEY-----")
    out = redact("leaked " + key)
    assert "MIIEowIBAAKCAQEA" not in out
    assert "REDACTED PRIVATE KEY" in out


def test_redact_huggingface_tokens_and_aws_secret_fields():
    hf = "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ01234567"
    out = redact("bad token " + hf)
    assert hf not in out
    assert "hf_" in out
    out = redact("AWS_SECRET_ACCESS_KEY=abcdEFGH1234+/==")
    assert "abcdEFGH1234" not in out
    assert out.startswith("AWS_SECRET_ACCESS_KEY=")
    out = redact("aws_session_token: abc123XYZ")
    assert "abc123XYZ" not in out
    assert out.startswith("aws_session_token=")


def test_redact_slack_app_and_google_oauth_tokens():
    app = "xapp-" + "1-A01234567-1234567890123-" + "abcdef123456"
    out = redact("bad app token " + app)
    assert app not in out
    assert "xapp" in out
    oauth = "ya29." + "a0AfH6SMBx" + "1234567890abcdef"
    out = redact("expired access token " + oauth)
    assert oauth not in out
    assert "ya29." in out
    assert redact("version ya29 ready") == "version ya29 ready"
