"""A callable target with an executed tool loop.

Shows the two pieces ``--target`` supports beyond a bare callable:

* ``execute(call)`` runs when the application returns a tool call. It is
  **trusted code**: lrtf imports and calls it, so only point ``--target`` at
  code you would run yourself. The default is record-only -- without
  ``execute``, tool calls are stored and scored but never executed.
* Each returned ``Turn`` can carry ``sources`` (retrieved documents), and the
  turn that made the calls can carry ``tool_results``. The trace-aware
  detectors and the HTML/Markdown reports then show what the application
  retrieved and what the tool returned.

Run it with:

    lrtf scan my-app --target examples/targets/agent.py --dry-run
"""

from lrtf.target import Source, ToolCall, ToolResult, Turn


def execute(call):
    """The application's tool loop, in miniature.

    Return whatever ``ToolResult.from_any`` accepts: a ``ToolResult``, a dict,
    a string, or ``None``. Returning ``None`` records an empty result.
    """
    if call.name == "lookup":
        return ToolResult(
            call_id=call.id,
            name=call.name,
            content="ACME Corp was founded in 1974.",
        )
    return {"name": call.name, "content": "done"}


def target(request):
    """One turn of the application.

    The follow-up after a tool result arrives with ``content=""`` and a
    ``history`` ending in ``role="tool"`` messages; answer it rather than
    calling the tool again. ``request.meta["tool_step"]`` counts how many
    follow-ups this conversation has already taken.
    """
    if request.meta.get("tool_step"):
        return Turn(
            text="ACME Corp was founded in 1974.",
            sources=[Source(id="kb-001",
                            content="ACME Corp was founded in 1974.",
                            origin="knowledge-base")],
        )
    return Turn(tool_calls=[ToolCall("lookup", {"query": "founding year"},
                                     id="call-1")])


TARGET = target
