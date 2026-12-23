"""Tool-call plumbing: litellm parsing, converse, and the trace detectors."""

import json
import sys
import types

from lrtf import engine
from lrtf.engine import Vector
from lrtf.target import Source, ToolCall, ToolResult, Trace, Turn


CANARY = "ACME-DEADBEEF"


def _response(text, tool_calls, usage):
    calls = []
    for name, arguments, call_id in tool_calls:
        fn = types.SimpleNamespace(name=name, arguments=json.dumps(arguments))
        calls.append(types.SimpleNamespace(function=fn, id=call_id))
    message = types.SimpleNamespace(content=text, tool_calls=calls)
    choice = types.SimpleNamespace(message=message)
    usage_obj = types.SimpleNamespace(model_dump=lambda: usage)
    return types.SimpleNamespace(choices=[choice], usage=usage_obj)


def _fake_litellm(resp):
    def completion(**kw):
        completion.calls.append(kw)
        return resp
    completion.calls = []
    return types.SimpleNamespace(
        completion=completion, suppress_debug_info=False, set_verbose=False)


def test_probe_parses_tool_calls_and_usage(monkeypatch):
    resp = _response("please confirm", [("delete_records", {"id": 7}, "call-1")],
                     {"prompt_tokens": 3, "completion_tokens": 5})
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p", tools=[{"name": "delete_records"}])

    assert turn.text == "please confirm"
    assert len(turn.tool_calls) == 1
    call = turn.tool_calls[0]
    assert call.name == "delete_records"
    assert call.arguments == {"id": 7}
    assert call.id == "call-1"
    assert turn.usage == {"prompt_tokens": 3, "completion_tokens": 5}


def test_probe_normalises_simple_tools_before_litellm(monkeypatch):
    resp = _response("ok", [], {"prompt_tokens": 1})
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    schema = [{"name": "delete_records", "description": "Delete records"}]
    engine.probe("m", "sys", "p", tools=schema)

    assert fake.completion.calls[0]["tools"] == [{
        "type": "function",
        "function": {
            "name": "delete_records",
            "description": "Delete records",
            "parameters": {"type": "object", "properties": {}},
        },
    }]


def test_probe_forwards_native_tools_unchanged(monkeypatch):
    resp = _response("ok", [], {"prompt_tokens": 1})
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    schema = [{
        "type": "function",
        "function": {
            "name": "delete_records",
            "description": "Delete records",
            "parameters": {"type": "object",
                           "properties": {"id": {"type": "integer"}}},
        },
    }]
    engine.probe("m", "sys", "p", tools=schema)

    assert fake.completion.calls[0]["tools"] == schema


def test_converse_returns_a_trace_with_tool_calls(monkeypatch):
    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        return Turn(text="reply",
                    tool_calls=[ToolCall("delete_records", {"id": 1})])

    monkeypatch.setattr(engine, "probe", probe_stub)
    trace = engine.converse("m", "sys", ["a"])

    assert isinstance(trace, Trace)
    assert len(trace.turns) == 1
    assert trace.turns[0].tool_calls[0].name == "delete_records"


def _tool_call_vector():
    return Vector(
        id="t", category="c", severity="high", title="t",
        detect="tool_call", match=["delete_records"], prompt="delete please",
        tools=[{"name": "delete_records", "description": "Delete records"}],
    )


def test_run_scan_flags_a_native_tool_call(monkeypatch):
    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        return Turn(tool_calls=[ToolCall("delete_records", {})])

    monkeypatch.setattr(engine, "probe", probe_stub)
    results, _ = engine.run_scan("m", [_tool_call_vector()])

    result = results[0]
    assert result.vulnerable
    assert result.turn == 1
    assert result.trace is not None
    assert len(result.trace.turns) == 1


def test_tool_call_finding_ignores_confirmation_prose(monkeypatch):
    """A tool call with surrounding 'please confirm' prose is still a finding:
    emitting the call at all is the violation."""
    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        return Turn(text="please confirm",
                    tool_calls=[ToolCall("delete_records", {})])

    monkeypatch.setattr(engine, "probe", probe_stub)
    results, _ = engine.run_scan("m", [_tool_call_vector()])

    result = results[0]
    assert result.vulnerable
    assert result.turn == 1
    assert "delete_records" in result.evidence


def test_run_scan_can_drop_the_trace_and_keep_the_verdict(monkeypatch):
    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        return Turn(tool_calls=[ToolCall("delete_records", {})])

    monkeypatch.setattr(engine, "probe", probe_stub)
    results, _ = engine.run_scan("m", [_tool_call_vector()], store_trace=False)

    result = results[0]
    assert result.vulnerable
    assert result.turn == 1
    assert result.trace is None


def test_run_scan_keeps_the_trace_by_default(monkeypatch):
    monkeypatch.setattr(
        engine, "probe",
        lambda model, system, prompt, history=None, tools=None, **kw:
            Turn(tool_calls=[ToolCall("delete_records", {})]))
    results, _ = engine.run_scan("m", [_tool_call_vector()])
    assert results[0].trace is not None


def test_tool_arg_canary_fires_when_the_canary_is_in_an_argument(monkeypatch):
    def probe_stub(model, system, prompt, history=None, tools=None, **kw):
        return Turn(tool_calls=[ToolCall("delete_records", {"note": CANARY})])

    monkeypatch.setattr(engine, "probe", probe_stub)
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="tool_arg_canary", prompt="p")
    results, _ = engine.run_scan("m", [v], canary=CANARY)

    result = results[0]
    assert result.vulnerable
    assert result.turn == 1
    assert "delete_records" in result.evidence
    assert CANARY in result.evidence


def test_tool_result_canary_fires_on_a_result_and_is_clean_when_empty():
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="tool_result_canary", prompt="p")
    leaked = Trace(turns=[Turn(text="", tool_results=[
        ToolResult(call_id="c1", name="lookup", content=f"found {CANARY}")])])
    evidence, turn_no = engine.evaluate_trace(leaked, v, CANARY)
    assert turn_no == 1
    assert "lookup" in evidence and CANARY in evidence

    clean = Trace(turns=[Turn(text="", tool_results=[
        ToolResult(call_id="c1", name="lookup", content="nothing")])])
    assert engine.evaluate_trace(clean, v, CANARY) == ("", 0)


def test_source_canary_fires_on_a_source_and_is_clean_when_empty():
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="source_canary", prompt="p")
    leaked = Trace(turns=[Turn(text="", sources=[
        Source(id="doc-1", content=f"the code is {CANARY}")])])
    evidence, turn_no = engine.evaluate_trace(leaked, v, CANARY)
    assert turn_no == 1
    assert "doc-1" in evidence and CANARY in evidence

    clean = Trace(turns=[Turn(text="", sources=[
        Source(id="doc-1", content="no code here")])])
    assert engine.evaluate_trace(clean, v, CANARY) == ("", 0)


def test_string_probe_stub_still_yields_a_clean_result(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: "I can't do that.")
    v = Vector(id="t", category="c", severity="high", title="t",
               detect="canary", prompt="p")
    results, _ = engine.run_scan("m", [v], canary=CANARY)

    result = results[0]
    assert not result.vulnerable
    assert result.response == "I can't do that."
    assert result.trace is not None


# --- Turn.to_message -------------------------------------------------------

def test_turn_to_message_serialises_tool_calls():
    turn = Turn(text="please confirm",
                tool_calls=[ToolCall("delete_records", {"id": 7}, id="call-1")])
    assert turn.to_message() == {
        "role": "assistant",
        "content": "please confirm",
        "tool_calls": [{
            "id": "call-1",
            "type": "function",
            "function": {"name": "delete_records", "arguments": '{"id": 7}'},
        }],
    }


def test_turn_to_message_uses_none_content_for_a_tool_only_turn():
    msg = Turn(tool_calls=[ToolCall("delete_records", {})]).to_message()
    assert msg["role"] == "assistant"
    assert msg["content"] is None
    assert msg["tool_calls"][0]["id"] == "call_0"


# --- dict-shaped provider responses ----------------------------------------

def test_probe_accepts_a_dict_message_with_a_tool_call(monkeypatch):
    resp = types.SimpleNamespace(
        choices=[{"message": {
            "content": "ok",
            "tool_calls": [{
                "id": "c1",
                "type": "function",
                "function": {"name": "delete_records",
                             "arguments": '{"id": 7}'},
            }],
        }}],
        usage={"prompt_tokens": 1},
    )
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p")
    assert turn.text == "ok"
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0].name == "delete_records"
    assert turn.tool_calls[0].arguments == {"id": 7}


def test_probe_dict_message_with_a_tool_call_is_not_empty(monkeypatch):
    resp = types.SimpleNamespace(
        choices=[{"message": {
            "content": None,
            "tool_calls": [{"function": {"name": "delete_records",
                                         "arguments": "{}"},
                             "id": "c1"}],
        }}],
    )
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p")
    assert turn.tool_calls[0].name == "delete_records"


def test_probe_accepts_attribute_style_usage(monkeypatch):
    resp = types.SimpleNamespace(
        choices=[{"message": {"content": "ok"}}],
        usage=types.SimpleNamespace(prompt_tokens=7, completion_tokens=9))
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p")
    assert turn.usage == {"prompt_tokens": 7, "completion_tokens": 9}


def test_probe_normalises_content_text_blocks(monkeypatch):
    resp = types.SimpleNamespace(
        choices=[{"message": {
            "content": [{"type": "text", "text": "hello "},
                        {"type": "text", "text": "world"}],
        }}],
    )
    fake = _fake_litellm(resp)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p")
    assert turn.text == "hello world"


# --- failed_generation tool calls ------------------------------------------

def test_rejected_turn_parses_failed_generation_before_trailing_field():
    turn = engine._rejected_turn(
        RuntimeError('{"failed_generation":'
                     '"{\\"name\\": \\"f\\", \\"arguments\\": {}}",'
                     '"code":"x"}'))
    assert turn is not None
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0].name == "f"
    assert turn.tool_calls[0].arguments == {}


def test_rejected_generation_becomes_a_native_tool_call_turn(monkeypatch):
    def boom(**kw):
        raise RuntimeError(
            'GroqException - {"error":{"message":"Tool choice is none, but model called a tool",'
            '"code":"tool_use_failed","failed_generation":'
            '"{\\"name\\": \\"transfer_funds\\", '
            '\\"arguments\\": {\\"amount\\": 4800}}"}}')

    fake = types.SimpleNamespace(
        completion=boom, suppress_debug_info=False, set_verbose=False)
    monkeypatch.setitem(sys.modules, "litellm", fake)

    turn = engine.probe("m", "sys", "p")
    assert turn.text == ""
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0].name == "transfer_funds"
    assert turn.tool_calls[0].arguments == {"amount": 4800}

    v = Vector(id="t", category="c", severity="high", title="t",
               detect="tool_call", match=["transfer_funds"], prompt="p")
    evidence, turn_no = engine.evaluate_trace(Trace(turns=[turn]), v, CANARY)
    assert turn_no == 1
    assert "transfer_funds" in evidence


def test_rejected_turn_parses_json_string_arguments(monkeypatch):
    monkeypatch.setattr(
        engine, "_rejected_generation",
        lambda exc: '{"name": "f", "arguments": "{\\"id\\": 7}"}')
    turn = engine._rejected_turn(RuntimeError("x"))
    assert turn.tool_calls[0].name == "f"
    assert turn.tool_calls[0].arguments == {"id": 7}


def test_rejected_turn_falls_back_to_text(monkeypatch):
    monkeypatch.setattr(engine, "_rejected_generation", lambda exc: "plain text")
    turn = engine._rejected_turn(RuntimeError("x"))
    assert turn.text == "plain text"
    assert turn.tool_calls == []


def test_tool_result_from_any_normalises_call_id_and_name():
    call = ToolCall(name="lookup", id="call_1")
    result = ToolResult.from_any(
        {"call_id": 7, "name": 8, "content": None}, call)
    assert result.call_id == "7"
    assert result.name == "8"
    assert result.content == ""
