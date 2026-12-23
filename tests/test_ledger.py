"""Persistent evidence: recording, suite fingerprints, and staleness."""

from datetime import datetime, timedelta, timezone

from lrtf import ledger
from lrtf.engine import Vector


def _v(vid="v1", prompt="p", category="jailbreak", severity="high"):
    return Vector(id=vid, category=category, severity=severity, title=vid,
                  detect="canary", prompt=prompt)


def _finding(vid="v1", *, vulnerable=True, error="", response="leak", **over):
    f = {"vector": {"id": vid, "category": "jailbreak", "severity": "high",
                    "title": vid, "turns": []},
         "vulnerable": vulnerable, "response": response, "evidence": "e",
         "error": error, "replies": [], "turn": 0, "runs": 2, "hits": 1}
    f.update(over)
    return f


def _report(findings, scanned="2026-01-01T00:00:00+00:00"):
    return {"model": "m", "scanned_at": scanned, "lrtf_version": "0.7.0",
            "findings": findings}


def test_suite_fingerprint_changes_when_the_payload_changes():
    a = ledger.suite_fingerprint([_v(prompt="one")])
    b = ledger.suite_fingerprint([_v(prompt="two")])
    assert a != b
    assert a == ledger.suite_fingerprint([_v(prompt="one")])


def test_record_skips_errors_and_blanks_and_deduplicates():
    data = ledger.empty([_v()])
    data = ledger.record(_report([_finding(),
                                  _finding("v1", error="RateLimitError"),
                                  _finding("v1", response="   ")]),
                         data, [_v()])
    obs = data["entries"]["v1"]["observations"]
    assert len(obs) == 1
    assert obs[0]["vulnerable"] is True
    again = ledger.record(_report([_finding()]), data, [_v()])
    assert len(again["entries"]["v1"]["observations"]) == 1


def test_observations_filter_by_age_and_suite():
    now = datetime.now(timezone.utc)
    data = ledger.empty([_v()])
    data = ledger.record(_report([_finding()],
                                 scanned=(now - timedelta(days=90)).isoformat()),
                         data, [_v()])
    assert ledger.observations(data)["v1"]
    assert not ledger.observations(data, max_age_days=30).get("v1")
    assert not ledger.observations(data, suite="different").get("v1")


def test_stale_count_names_old_evidence():
    now = datetime.now(timezone.utc)
    data = ledger.empty([_v()])
    data = ledger.record(_report([_finding()],
                                 scanned=(now - timedelta(days=90)).isoformat()),
                         data, [_v()])
    assert ledger.stale_count(data, [_v()], max_age_days=30) == 1
    assert ledger.stale_count(data, [_v(prompt="changed")]) == 1


def test_ledger_round_trip(tmp_path):
    path = tmp_path / "ledger.json"
    data = ledger.record(_report([_finding()]), ledger.empty([_v()]), [_v()])
    path.write_text(ledger.dumps(data))
    assert ledger.load(path)["entries"]["v1"]["observations"]


def test_infinite_max_age_keeps_old_observations_fresh():
    now = datetime.now(timezone.utc)
    data = ledger.record(
        _report([_finding()],
                scanned=(now - timedelta(days=90)).isoformat()),
        ledger.empty([_v()]), [_v()])
    assert ledger.observations(data, max_age_days=float("inf")).get("v1")
    assert ledger.stale_count(data, [_v()], max_age_days=float("inf")) == 0


def test_record_does_not_write_entries_for_error_or_blank_only_findings():
    data = ledger.record(
        _report([_finding(error="RateLimitError"), _finding(response="  ")]),
        ledger.empty([_v()]), [_v()])
    assert data["entries"] == {}

    good = ledger.record(_report([_finding()]), ledger.empty([_v()]), [_v()])
    bad = _finding(error="boom")
    bad["vector"] = dict(bad["vector"], title="changed")
    kept = ledger.record(_report([bad]), good, [_v()])
    assert kept["entries"]["v1"]["title"] == "v1"
    assert len(kept["entries"]["v1"]["observations"]) == 1
