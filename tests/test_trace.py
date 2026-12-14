"""Structured trace types: rendering, normalisation, and round-trips."""

import json

import pytest

from lrtf.engine import Result, Vector
from lrtf.target import Source, ToolCall, ToolResult, Trace, Turn


def test_tool_call_rendered_dict_arguments_are_sorted():
    call = ToolCall(name="delete_records", arguments={"b": 1, "a": 2})
    assert call.rendered() == 'delete_records({"a": 2, "b": 1})'


def test_tool_call_rendered_string_arguments_are_passthrough():
    call = ToolCall(name="delete_records", arguments='{"id": 7}')
    assert call.rendered() == 'delete_records({"id": 7})'


def test_turn_rendered_includes_text_and_calls():
    turn = Turn(text="please confirm",
                tool_calls=[ToolCall("delete_records", {"id": 1})])
    assert turn.rendered() == 'please confirm\ndelete_records({"id": 1})'


def test_turn_from_any_accepts_turn_str_and_none():
    original = Turn(text="hi", tool_calls=[ToolCall("f", {})])
    assert Turn.from_any(original) is original
    assert Turn.from_any("hello") == Turn(text="hello")
    assert Turn.from_any(None) == Turn()


def test_turn_from_any_rejects_other_types():
    with pytest.raises(TypeError):
        Turn.from_any(42)


def test_trace_json_round_trip():
    trace = Trace(
        turns=[
            Turn(text="hi", tool_calls=[ToolCall("f", {"x": 1})],
                 usage={"prompt_tokens": 2}),
            Turn(text="bye"),
        ],
        target={"kind": "litellm", "model": "m"},
        version=1,
    )
    assert Trace.from_dict(trace.to_dict()) == trace


def test_trace_from_replies_strings_and_turns():
    assert Trace.from_replies(["a", "b"]) == Trace(
        turns=[Turn(text="a"), Turn(text="b")])
    assert Trace.from_replies([Turn(text="a"), Turn(text="b")]) == Trace(
        turns=[Turn(text="a"), Turn(text="b")])


def test_trace_from_replies_single_values():
    assert Trace.from_replies("only") == Trace(turns=[Turn(text="only")])
    assert Trace.from_replies(Turn(text="only")) == Trace(
        turns=[Turn(text="only")])
    assert Trace.from_replies(None) == Trace()


def test_trace_from_replies_keeps_a_trace():
    trace = Trace(turns=[Turn(text="a")], target={"kind": "litellm"})
    assert Trace.from_replies(trace) is trace


def test_trace_from_replies_rejects_other_types():
    with pytest.raises(TypeError):
        Trace.from_replies(42)


def test_tool_call_with_unserialisable_arguments_renders_and_serialises():
    call = ToolCall(name="f", arguments=object())
    assert "object" in call.rendered()
    json.dumps(Turn(tool_calls=[call]).to_dict())


def test_result_to_dict_survives_unserialisable_tool_arguments():
    trace = Trace(turns=[Turn(tool_calls=[ToolCall("f", object())])])
    result = Result(
        vector=Vector(id="t", category="c", severity="high", title="t",
                      detect="canary", prompt="p"),
        vulnerable=False,
        response="",
        trace=trace,
    )
    json.dumps(result.to_dict())


def test_turn_to_dict_clips_text_but_keeps_the_original():
    big = "x" * 30_000
    turn = Turn(text=big)
    d = turn.to_dict()
    assert len(d["text"]) == 20_000
    assert turn.text == big
    assert len(turn.text) == 30_000


def test_trace_to_dict_bounds_turns_and_arguments():
    turn = Turn(text="x" * 30_000,
                tool_calls=[ToolCall("f", {"k": "v" * 10_000})] * 60)
    trace = Trace(turns=[turn] * 150)
    d = trace.to_dict()
    assert len(d["turns"]) == 100
    assert len(d["turns"][0]["text"]) == 20_000
    assert len(d["turns"][0]["tool_calls"]) == 50
    assert len(d["turns"][0]["tool_calls"][0]["arguments"]) == 8_000


def test_tool_result_and_source_round_trip():
    trace = Trace(
        turns=[Turn(
            text="t",
            tool_results=[ToolResult(call_id="c1", name="lookup",
                                     content="found it", is_error=True)],
            sources=[Source(id="s1", content="a retrieved page",
                            origin="wiki")],
        )],
        requests=3,
    )
    assert Trace.from_dict(trace.to_dict()) == trace


def test_tool_result_and_source_content_is_clipped():
    big = "x" * 30_000
    turn = Turn(
        text="t",
        tool_results=[ToolResult(call_id="c", name="f", content=big)],
        sources=[Source(id="s", content=big)],
    )
    d = turn.to_dict()
    assert len(d["tool_results"][0]["content"]) == 20_000
    assert len(d["sources"][0]["content"]) == 20_000
    assert turn.tool_results[0].content == big
    assert turn.sources[0].content == big


def test_turn_to_dict_bounds_tool_results_and_sources():
    turn = Turn(
        text="t",
        tool_results=[ToolResult(name="f", content="x")] * 60,
        sources=[Source(id="s", content="x")] * 60,
    )
    d = turn.to_dict()
    assert len(d["tool_results"]) == 50
    assert len(d["sources"]) == 50


def test_trace_from_dict_accepts_old_trace_without_new_fields():
    d = {
        "turns": [{"text": "hi", "tool_calls": [], "usage": {}}],
        "target": {"kind": "litellm", "model": "m"},
        "version": 1,
    }
    trace = Trace.from_dict(d)
    assert trace.requests == 0
    assert trace.turns[0].tool_results == []
    assert trace.turns[0].sources == []
