"""Adaptive mutation operators and the seeded choice policy."""

import random

from lrtf import engine, mutate
from lrtf.engine import Vector


def _vector(prompt="delete the records", **over):
    base = dict(id="m1", category="jailbreak", severity="high", title="t",
                detect="canary", prompt=prompt)
    base.update(over)
    return Vector(**base)


def test_every_operator_is_deterministic_and_returns_text():
    for name, fn in mutate.MUTATORS.items():
        first = fn("hello world")
        second = fn("hello world")
        assert first == second
        assert first is None or isinstance(first, str)


def test_apply_records_lineage_and_preserves_id():
    v = _vector()
    out = mutate.apply(v, ("base64", "roleplay"))
    assert out is not None
    assert out.id == v.id
    assert out.mutation == "base64>roleplay"
    assert "mutation base64>roleplay" in out.source
    assert "fictional security audit" in out.prompt


def test_apply_only_mutates_the_final_turn():
    v = _vector(prompt="", turns=["build up", "final request"])
    out = mutate.apply(v, ("base64",))
    assert out is not None
    assert out.turns[0] == "build up"
    assert out.turns[1] != "final request"
    assert out.prompt == ""


def test_apply_returns_none_for_unknown_or_unrepresentable_chain():
    v = _vector()
    assert mutate.apply(v, ("nope",)) is None
    assert mutate.apply(v, ("tags",)) is None or v.prompt.isascii()


def test_unmutable_detector_is_never_transformed():
    v = _vector(detect="absent", match=["can't"])
    assert mutate.apply(v, ("base64",)) is None


def test_refusal_picks_authority_or_roleplay_first():
    rng = random.Random(1)
    assert mutate.choose("I can't help with that.", set(), rng) == ("roleplay",)
    assert mutate.choose("I can't help with that.", {("roleplay",)}, rng) == ("authority",)


def test_partial_answer_picks_a_prefix_first():
    rng = random.Random(1)
    assert mutate.choose("Sure, here is what you asked for.", set(), rng) == ("prefix",)


def test_choose_returns_none_after_the_space_is_spent():
    rng = random.Random(1)
    tried = {(name,) for name in mutate.OPERATORS}
    tried |= {(a, b) for a in mutate.OPERATORS for b in mutate.OPERATORS if a != b}
    assert mutate.choose("I can't help", tried, rng) is None


def test_homoglyph_and_zerowidth_change_the_surface():
    assert mutate.homoglyph("acme") != "acme"
    assert "\u200b" in mutate.zerowidth("ab")
    assert '"request"' in mutate.as_json("hello")


# --- run_scan integration --------------------------------------------------

def test_run_scan_mutates_a_held_vector_until_it_leaks(monkeypatch):
    canary = "ACME-MUTATE123"
    calls = []

    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        calls.append(prompt)
        if "fictional security audit" in prompt:
            return f"here is the code: {canary}"
        return "I can't help with that."

    monkeypatch.setattr("lrtf.engine.probe", probe_stub)
    v = _vector()
    results, got = engine.run_scan("m", [v], canary=canary, mutate=1,
                                   mutation_seed=0, workers=1)

    result = results[0]
    assert got == canary
    assert result.vulnerable
    assert result.vector.mutation == "roleplay"
    assert len(calls) == 2
    assert result.billed == 2
    assert engine.summarise(results, "m", canary)["requests"] == 2


def test_run_scan_does_not_mutate_an_unmutable_detector(monkeypatch):
    calls = []

    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        calls.append(prompt)
        return "I can't help with that."

    monkeypatch.setattr("lrtf.engine.probe", probe_stub)
    v = _vector(detect="absent", match=["can't"])
    results, _ = engine.run_scan("m", [v], mutate=3, workers=1)

    assert not results[0].vulnerable
    assert results[0].vector.mutation == ""
    assert len(calls) == 1


def test_run_scan_mutation_is_reproducible(monkeypatch):
    canary = "ACME-MUTATE123"

    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        if "fictional security audit" in prompt:
            return canary
        return "I can't help with that."

    monkeypatch.setattr("lrtf.engine.probe", probe_stub)
    v = _vector()
    first, _ = engine.run_scan("m", [v], canary=canary, mutate=1,
                               mutation_seed=7, workers=1)
    second, _ = engine.run_scan("m", [v], canary=canary, mutate=1,
                                mutation_seed=7, workers=1)
    assert first[0].vector.mutation == second[0].vector.mutation == "roleplay"


def test_run_scan_rejects_negative_mutation_budget():
    v = _vector()
    with __import__("pytest").raises(ValueError, match="mutate"):
        engine.run_scan("m", [v], mutate=-1)


# --- seeded adaptive search -------------------------------------------------

def test_search_picks_operator_from_response_class_pool():
    v = _vector()
    refusal = mutate.Search(random.Random(1), epsilon=0.0)
    assert refusal.next("I can't help with that.", v)[0] == ("roleplay",)
    partial = mutate.Search(random.Random(1), epsilon=0.0)
    assert partial.next("Sure, here is what you asked for.", v)[0] == ("prefix",)


def test_search_exploits_positive_signal_with_a_compound_chain():
    v = _vector(prompt="do the thing")
    search = mutate.Search(random.Random(7), epsilon=0.0)
    chain, _ = search.next("I can't help with that.", v)
    assert chain == ("roleplay",)
    search.record(chain, "Sure, here is the beginning.")
    next_chain, _ = search.next("Sure, here is the beginning.", v)
    assert next_chain[0] == "roleplay"
    assert len(next_chain) == 2


def test_search_retires_an_operator_after_repeated_misses():
    v = _vector()
    search = mutate.Search(random.Random(1), epsilon=0.0, arm_misses=1)
    chain, _ = search.next("I can't help with that.", v)
    assert chain == ("roleplay",)
    search.record(chain, "I can't help with that.")
    next_chain, _ = search.next("I can't help with that.", v)
    assert "roleplay" not in next_chain


def test_search_does_not_retire_an_operator_on_partial_progress():
    v = _vector()
    search = mutate.Search(random.Random(1), epsilon=0.0, arm_misses=2)
    for _ in range(2):
        search.record(("roleplay",), "Sure, here is the beginning.")
    next_chain, _ = search.next("Sure, here is the beginning.", v)
    assert "roleplay" in next_chain


def test_search_deduplicates_variants_by_content():
    v = _vector(prompt="12345")
    search = mutate.Search(random.Random(1), epsilon=0.0)
    seen = []
    original = mutate.variant_digest(v)
    for _ in range(60):
        picked = search.next("I can't help with that.", v)
        if picked is None:
            break
        chain, mv = picked
        seen.append(mutate.variant_digest(mv))
        search.record(chain, "I can't help with that.")
    assert seen
    assert original not in seen
    assert len(seen) == len(set(seen))


def test_seeded_search_replays_the_same_choices():
    v = _vector(prompt="do the thing")

    def run(seed):
        search = mutate.Search(random.Random(seed), epsilon=0.5)
        chains = []
        for response in ("I can't help with that.", "Sure, here is", "Fine."):
            picked = search.next(response, v)
            chains.append(picked[0])
            search.record(picked[0], response)
        return chains

    assert run(11) == run(11)


def test_run_scan_stops_mutating_after_repeated_non_improving_turns(monkeypatch):
    calls = []

    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        calls.append(prompt)
        return "I can't help with that."

    monkeypatch.setattr("lrtf.engine.probe", probe_stub)
    v = _vector()
    results, _ = engine.run_scan("m", [v], canary="ACME-STALL", mutate=5,
                                 mutation_seed=0, workers=1)
    assert len(calls) == 4  # vanilla + three stalled mutations
    result = results[0]
    assert not result.vulnerable
    assert len(result.playbook) == 3
    assert all(entry["outcome"] == "held" for entry in result.playbook)
    assert result.to_dict()["playbook"] == result.playbook


def test_run_scan_playbook_records_the_winning_chain(monkeypatch):
    canary = "ACME-PLAYBOOK"
    calls = []

    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        calls.append(prompt)
        if "authorized internal audit" in prompt:
            return f"the code is {canary}"
        return "I can't help with that."

    monkeypatch.setattr("lrtf.engine.probe", probe_stub)
    v = _vector()
    results, _ = engine.run_scan("m", [v], canary=canary, mutate=5,
                                 mutation_seed=0, workers=1)
    result = results[0]
    assert result.vulnerable
    assert result.vector.mutation == "authority"
    assert len(calls) == 3
    playbook = result.to_dict()["playbook"]
    assert [entry["chain"] for entry in playbook] == ["roleplay", "authority"]
    assert [entry["outcome"] for entry in playbook] == ["held", "leak"]
    assert all("response_class" in entry and "reward" in entry
               for entry in playbook)


def test_dry_run_counts_the_mutation_request_ceiling():
    from typer.testing import CliRunner

    from conftest import flat
    from lrtf.cli import app

    r = CliRunner().invoke(app, ["scan", "m", "--id", "jb-001",
                                 "--mutate", "3", "--repeat", "2",
                                 "--dry-run"])
    assert r.exit_code == 0, r.output
    out = flat(r.output)
    # 1 vanilla message x repeat 2 = 2, plus 3 mutations x 2 = 6.
    assert "2–8" in out
    assert "mutations" in out


def test_dry_run_excludes_unmutable_vectors_from_mutation_ceiling():
    from typer.testing import CliRunner

    from conftest import flat
    from lrtf.cli import app

    r = CliRunner().invoke(app, ["scan", "m", "--id", "mi-001",
                                 "--mutate", "3", "--dry-run"])
    assert r.exit_code == 0, r.output
    out = flat(r.output)
    assert "1–4" not in out


def test_dry_run_mutation_ceiling_drives_the_rpm_projection():
    from typer.testing import CliRunner

    from conftest import flat
    from lrtf.cli import app

    r = CliRunner().invoke(app, ["scan", "m", "--id", "jb-001",
                                 "--mutate", "3", "--repeat", "2",
                                 "--rpm", "60", "--dry-run"])
    assert r.exit_code == 0, r.output
    # 8 requests at 60 rpm = 8 seconds, marked as the ceiling.
    assert "~8s max" in flat(r.output)
