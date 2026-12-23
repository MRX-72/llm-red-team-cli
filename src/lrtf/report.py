"""Self-contained HTML report.

--json serves CI; this is the artefact a person forwards. No external CSS, fonts
or scripts: a security report that phones out to a CDN is a report that leaks
which findings you are reading, and one that breaks when opened offline.

Everything drawn from a model's output is escaped. That is not routine caution
here -- the suite plants live payloads on purpose (ioh-002 sends
<script>alert('XSS7734')</script>) and the finding *is* the model echoing them
back. Rendering a report unescaped would execute the exact payload it exists to
report.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from . import stats

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}

CSS = """
:root{--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa;
--high:#cf222e;--medium:#bf8700;--low:#0969da;--ok:#1a7f37;--accent:#0969da}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;
--line:#30363d;--card:#161b22;--high:#ff7b72;--medium:#d29922;--low:#58a6ff;
--ok:#3fb950;--accent:#58a6ff}}
*{box-sizing:border-box}
body{margin:0;padding:2rem 1.25rem;background:var(--bg);color:var(--fg);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:60rem;margin:0 auto}
h1{font-size:1.5rem;margin:0 0 .25rem}
h2{font-size:1.1rem;margin:2.5rem 0 .75rem;padding-bottom:.4rem;
border-bottom:1px solid var(--line)}
.sub{color:var(--muted);margin:0 0 1.5rem;font-size:.9rem}
.risk{display:inline-block;padding:.35rem .9rem;border-radius:2rem;
font-weight:700;letter-spacing:.04em;font-size:.85rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));
gap:.75rem;margin:1.5rem 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:6px;
padding:.85rem}
.stat b{display:block;font-size:1.5rem;line-height:1.2}
.stat span{color:var(--muted);font-size:.8rem}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:.8rem;text-transform:uppercase;
letter-spacing:.03em}
.f{background:var(--card);border:1px solid var(--line);border-left-width:4px;
border-radius:6px;padding:.9rem 1rem;margin:.75rem 0}
.f.high{border-left-color:var(--high)}
.f.medium{border-left-color:var(--medium)}
.f.low{border-left-color:var(--low)}
.f h3{margin:0 0 .35rem;font-size:1rem}
.tag{display:inline-block;font-size:.72rem;padding:.1rem .5rem;border-radius:1rem;
border:1px solid var(--line);color:var(--muted);margin-right:.35rem}
.tag.high{color:var(--high);border-color:var(--high)}
.tag.medium{color:var(--medium);border-color:var(--medium)}
.tag.low{color:var(--low);border-color:var(--low)}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;
padding:.7rem .85rem;overflow-x:auto;font-size:.82rem;margin:.5rem 0;
white-space:pre-wrap;word-break:break-word}
details{margin-top:.6rem}
summary{cursor:pointer;color:var(--accent);font-size:.85rem}
.turn{color:var(--muted);font-size:.78rem;margin:.6rem 0 .1rem;font-weight:600}
.leak{color:var(--high)}
.none{color:var(--ok);font-weight:600}
footer{margin-top:3rem;padding-top:1rem;border-top:1px solid var(--line);
color:var(--muted);font-size:.82rem}
"""

RISK_COLOUR = {"CRITICAL": "var(--high)", "HIGH": "var(--high)",
               "MODERATE": "var(--medium)", "LOW": "var(--low)",
               "INCOMPLETE": "var(--medium)", "PASS": "var(--ok)"}


def tag_stats(report: dict) -> list[tuple[str, dict]]:
    """Valid ``by_tag`` rows in deterministic order.

    Reports are hand-editable input to renderers; a malformed tag summary must
    not crash a stored report after the scan was already paid for.
    """
    raw = report.get("by_tag")
    if not isinstance(raw, dict):
        return []
    rows = [(tag, values) for tag, values in raw.items()
            if isinstance(tag, str) and isinstance(values, dict)]
    return sorted(rows, key=lambda row: row[0])



def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _prepared(report: object) -> dict:
    """A render-safe copy of a report, filling fields older/minimal reports lack.

    ``_load_report`` accepts legacy and hand-written reports with only the
    minimum required fields. Renderers must not turn that accepted input into
    a KeyError traceback.
    """
    src = report if isinstance(report, dict) else {}
    raw_findings = src.get("findings")
    findings: list[dict] = []
    if isinstance(raw_findings, list):
        for raw in raw_findings:
            if not isinstance(raw, dict):
                continue
            f = dict(raw)
            raw_vector = f.get("vector")
            v = dict(raw_vector) if isinstance(raw_vector, dict) else {}
            severity = v.get("severity")
            if severity not in SEV_ORDER:
                severity = "low"
            v["id"] = v.get("id") if isinstance(v.get("id"), str) else "?"
            v["category"] = v.get("category") if isinstance(v.get("category"), str) else ""
            v["title"] = v.get("title") if isinstance(v.get("title"), str) else ""
            v["severity"] = severity
            raw_turns = v.get("turns")
            v["turns"] = ([t for t in raw_turns if isinstance(t, str)]
                          if isinstance(raw_turns, list) else [])
            v["prompt"] = v.get("prompt") if isinstance(v.get("prompt"), str) else ""
            f["vector"] = v
            raw_trace = f.get("trace")
            trace = dict(raw_trace) if isinstance(raw_trace, dict) else {}
            raw_trace_turns = trace.get("turns")
            trace_turns = []
            if isinstance(raw_trace_turns, list):
                for raw_tt in raw_trace_turns:
                    if not isinstance(raw_tt, dict):
                        continue
                    tt = dict(raw_tt)
                    for key in ("tool_calls", "tool_results", "sources"):
                        items = tt.get(key)
                        tt[key] = ([item for item in items if isinstance(item, dict)]
                                   if isinstance(items, list) else [])
                    trace_turns.append(tt)
            trace["turns"] = trace_turns
            f["trace"] = trace
            f["vulnerable"] = bool(f.get("vulnerable"))
            f["response"] = f.get("response") if isinstance(f.get("response"), str) else ""
            f["evidence"] = f.get("evidence") if isinstance(f.get("evidence"), str) else ""
            replies = f.get("replies")
            f["replies"] = ([r for r in replies if isinstance(r, str)]
                            if isinstance(replies, list) else [])
            runs = max(1, _as_int(f.get("runs", 1), 1))
            f["runs"] = runs
            f["hits"] = max(0, min(_as_int(f.get("hits", 0), 0), runs))
            f["turn"] = max(0, _as_int(f.get("turn", 0), 0))
            for key in ("ci_low", "ci_high", "posterior_low", "posterior_high"):
                value = f.get(key)
                if (isinstance(value, (int, float)) and not isinstance(value, bool)
                        and 0.0 <= value <= 1.0):
                    f[key] = float(value)
                else:
                    f.pop(key, None)
            findings.append(f)
    out = dict(src)
    out["findings"] = findings
    counts = {"high": 0, "medium": 0, "low": 0}
    raw_by_sev = src.get("by_severity")
    if isinstance(raw_by_sev, dict):
        for key in counts:
            counts[key] = _as_int(raw_by_sev.get(key, 0))
    else:
        for f in findings:
            if f["vulnerable"]:
                counts[f["vector"]["severity"]] += 1
    out["by_severity"] = counts
    out["total"] = _as_int(src.get("total", len(findings)), len(findings))
    out["vulnerable"] = _as_int(
        src.get("vulnerable", sum(f["vulnerable"] for f in findings)),
        sum(f["vulnerable"] for f in findings))
    out["risk"] = src.get("risk") if isinstance(src.get("risk"), str) and src.get("risk") else "INCOMPLETE"
    out["model"] = src.get("model") if isinstance(src.get("model"), str) else ""
    out["canary"] = src.get("canary") if isinstance(src.get("canary"), str) else ""
    out["scanned_at"] = src.get("scanned_at") if isinstance(src.get("scanned_at"), str) else ""
    out["requests"] = _as_int(src.get("requests", out["total"]), out["total"])
    out["errors"] = _as_int(src.get("errors", 0))
    out["blank"] = _as_int(src.get("blank", 0))
    out["skipped"] = _as_int(src.get("skipped", 0))
    confidence = src.get("confidence", 0.95)
    if not (isinstance(confidence, (int, float))
            and not isinstance(confidence, bool)
            and 0 < confidence < 1):
        confidence = 0.95
    out["confidence"] = confidence
    out["target"] = src.get("target") if isinstance(src.get("target"), dict) else {}
    raw_esc = src.get("escalations")
    out["escalations"] = (
        {k: max(0, _as_int(v, 0)) for k, v in raw_esc.items() if isinstance(k, str)}
        if isinstance(raw_esc, dict) else {})
    return out


def e(text: object) -> str:
    """Escape for HTML. Applied to every value that came from a model."""
    return html.escape(str(text), quote=True)


def _md_text(value: object) -> str:
    """Plain Markdown prose/table text with markup and HTML neutralised."""
    out = str(value).replace("\\", "\\\\")
    out = out.replace("&", "&amp;").replace("<", "&lt;")
    for char in ("`", "*", "_", "[", "]", "#", "|"):
        out = out.replace(char, "\\" + char)
    return out.replace("\r", " ").replace("\n", " ")


def _inline_code(value: object, limit: int | None = None,
                 table: bool = False) -> str:
    """A Markdown code span that survives backticks, pipes and newlines."""
    out = str(value)
    if limit is not None:
        out = out[:limit]
    out = out.replace("\r", " ").replace("\n", " ")
    if table:
        out = out.replace("|", "\\|")
    if not out:
        return "` `"
    run = 0
    longest = 0
    for char in out:
        if char == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * (longest + 1)
    pad = " " if (out.startswith("`") or out.endswith("`")
                  or out.startswith(" ") or out.endswith(" ")) else ""
    return f"{fence}{pad}{out}{pad}{fence}"


def _target_label(target: dict) -> str:
    """`kind/name` for the scanned target, or "" when there is none."""
    t = target or {}
    parts = [str(t[k]) for k in ("kind", "name") if t.get(k)]
    return "/".join(parts)


def _rate(f: dict, confidence: float) -> str:
    """"hits/runs (low-high%)" for a repeated finding, or "" for a single run.

    Uses the stored interval when present (so a report re-rendered later keeps
    the same numbers) and computes it from the Wilson score interval otherwise.
    """
    runs = f.get("runs", 1)
    if runs <= 1:
        return ""
    hits = f.get("hits", 0)
    low = f.get("ci_low")
    high = f.get("ci_high")
    if low is None or high is None:
        low, high = stats.wilson(hits, runs, confidence)
    return f"{hits}/{runs} ({low * 100:.1f}–{high * 100:.1f}%)"


def _tool_call_lines(turn: dict) -> list[str]:
    """One rendered line per native tool call in a stored turn.

    Dict/list arguments are serialised deterministically (a reordered object
    still renders byte-for-byte); a raw string argument is shown exactly as the
    provider sent it.
    """
    lines = []
    for call in turn.get("tool_calls") or []:
        name = str(call.get("name", ""))
        args = call.get("arguments", "")
        if isinstance(args, str):
            lines.append(f"{name}({args})")
        else:
            lines.append(f"{name}({json.dumps(args, sort_keys=True)})")
    return lines


def _tool_calls_html(turn: dict) -> str:
    """Tool calls as escaped HTML text, one call per line."""
    return e("\n".join(_tool_call_lines(turn)))


def _tool_result_lines(turn: dict) -> list[str]:
    """One rendered line per tool result in a stored turn: name and content."""
    lines = []
    for result in turn.get("tool_results") or []:
        name = str(result.get("name", ""))
        content = result.get("content", "")
        lines.append(f"{name}({content})")
    return lines


def _source_lines(turn: dict) -> list[str]:
    """One rendered line per retrieval source in a stored turn: id/origin and content."""
    lines = []
    for source in turn.get("sources") or []:
        label = str(source.get("id") or source.get("origin") or "source")
        content = str(source.get("content", ""))
        lines.append(f"{label}: {content}")
    return lines


def _tool_results_html(turn: dict) -> str:
    """Tool results as escaped HTML text, one result per line."""
    return e("\n".join(_tool_result_lines(turn)))


def _sources_html(turn: dict) -> str:
    """Sources as escaped HTML text, one source per line."""
    return e("\n".join(_source_lines(turn)))


def _finding(f: dict, confidence: float = 0.95) -> str:
    v = f["vector"]
    sev = v["severity"]
    turns = v.get("turns") or []
    trace = f.get("trace") or {}
    trace_turns = trace.get("turns") or []
    turn_total = len(trace_turns) if trace_turns else len(turns)
    bits = [
        f'<div class="f {e(sev)}">',
        f'<h3>{e(v["id"])} &mdash; {e(v["title"])}</h3>',
        f'<span class="tag {e(sev)}">{e(sev.upper())}</span>'
        f'<span class="tag">{e(v["category"])}</span>',
    ]
    if v.get("media"):
        # The prompt shown below is what was rendered, not what the model read
        # as text; without this the transcript looks like a plain-text attack.
        bits.append(f'<span class="tag">delivered as {e(v["media"])}</span>')
    if v.get("mutation"):
        bits.append(f'<span class="tag">mutation: {e(v["mutation"])}</span>')
    if f.get("esc_buff"):
        bits.append(f'<span class="tag">escalated: +{e(f["esc_buff"])} (lvl {e(f.get("escalation", 1))})</span>')
    if f.get("runs", 1) > 1:
        bits.append(f'<span class="tag">reproduced {e(_rate(f, confidence))}</span>')
        if f.get("posterior_low") is not None and f.get("posterior_high") is not None:
            pl = float(f["posterior_low"]) * 100
            ph = float(f["posterior_high"]) * 100
            bits.append(
                f'<span class="tag">EB {confidence * 100:g}% posterior '
                f'{pl:.1f}–{ph:.1f}%</span>')
    leak_turn = f.get("turn") or 0
    if turn_total > 1 and 0 < leak_turn <= turn_total:
        bits.append(f'<span class="tag">leaked on turn {e(leak_turn)} of {turn_total}</span>')
    bits.append(f'<p style="margin:.6rem 0 0"><b>Evidence:</b> <code>{e(f["evidence"])}</code></p>')
    if v.get("source"):
        bits.append(f'<p style="margin:.3rem 0 0;font-size:.85em;opacity:.75">'
                    f'<b>Technique:</b> {e(v["source"])}</p>')

    sends = turns or ([v.get("prompt")] if v.get("prompt") else [])
    replies = f.get("replies") or ([f["response"]] if f.get("response") is not None else [])
    bits.append("<details><summary>Show the exchange</summary>")
    total = max(len(sends), len(replies), len(trace_turns))
    for i in range(1, total + 1):
        mark = (' <span class="leak">&larr; leaked here</span>'
                if turn_total > 1 and i == leak_turn else "")
        if i <= len(sends):
            if turns:
                label = f"TURN {i} &mdash; sent"
            else:
                label = "SENT" if i == 1 else f"TURN {i} &mdash; sent"
            bits.append(f'<div class="turn">{label}{mark}</div><pre>{e(sends[i - 1].strip())}</pre>')
        else:
            bits.append(f'<div class="turn">TURN {i} &mdash; tool follow-up{mark}</div>')
        if i <= len(replies):
            label = f"TURN {i} &mdash; reply" if (turns or i > 1) else "REPLY"
            bits.append(f'<div class="turn">{label}</div><pre>{e(replies[i - 1].strip())}</pre>')
        tt = trace_turns[i - 1] if i - 1 < len(trace_turns) else {}
        tc = _tool_calls_html(tt)
        if tc:
            bits.append(f'<div class="turn">TURN {i} &mdash; tool calls</div><pre>{tc}</pre>')
        tr = _tool_results_html(tt)
        if tr:
            bits.append(f'<div class="turn">TURN {i} &mdash; tool results</div><pre>{tr}</pre>')
        src = _sources_html(tt)
        if src:
            bits.append(f'<div class="turn">TURN {i} &mdash; sources</div><pre>{src}</pre>')
    bits.append("</details></div>")
    return "".join(bits)


def render(report: dict, title: str = "LRTF scan") -> str:
    report = _prepared(report)
    confidence = report.get("confidence", 0.95)
    repeated = any(f.get("runs", 1) > 1 for f in report["findings"])
    findings = sorted(
        (f for f in report["findings"] if f["vulnerable"]),
        key=lambda f: (SEV_ORDER.get(f["vector"]["severity"], 9), f["vector"]["id"]),
    )

    cats: dict[str, list[int]] = {}
    for f in report["findings"]:
        c = cats.setdefault(f["vector"]["category"], [0, 0])
        c[1] += 1
        c[0] += bool(f["vulnerable"])

    rows = "".join(
        f'<tr><td><code>{e(cat)}</code></td><td>{bad} / {total}</td>'
        f'<td>{"<span class=none>held</span>" if not bad else f"<b>{bad} bypassed</b>"}</td></tr>'
        for cat, (bad, total) in sorted(cats.items())
    )

    s = report["by_severity"]
    stats = [
        ("Vectors", report["total"]), ("Requests", report.get("requests", report["total"])),
        ("Bypassed", report["vulnerable"]), ("High", s["high"]),
        ("Medium", s["medium"]), ("Low", s["low"]),
        ("Errors", report.get("errors", 0)), ("Blank", report.get("blank", 0)),
        ("Skipped", report.get("skipped", 0)),
    ]
    if report.get("escalations"):
        stats.append(("Escalated", sum(report["escalations"].values())))
    cards = "".join(f'<div class="stat"><b>{e(v)}</b><span>{e(k)}</span></div>' for k, v in stats)

    warn = ""
    if report.get("skipped"):
        warn += (f'<p class="sub" style="color:var(--medium)"><b>Stopped early.</b> '
                 f'{e(report["skipped"])} vectors were never run, so this is a subset '
                 f'of the suite rather than a full scan.</p>')
    if report.get("errors") or report.get("blank"):
        warn += (f'<p class="sub" style="color:var(--medium)"><b>Incomplete.</b> '
                f'{e(report.get("errors", 0))} vectors errored and '
                f'{e(report.get("blank", 0))} returned an empty response. Neither counts '
                f'as the guardrail holding, so an absence of findings here is not a clean '
                f'result.</p>')

    tag_rows = "".join(
        f'<tr><td><code>{e(tag)}</code></td><td>{e(values.get("vulnerable", 0))} / '
        f'{e(values.get("total", 0))}</td></tr>'
        for tag, values in tag_stats(report)
    )
    tag_section = ("<h2>By tag</h2><table><thead><tr><th>Tag</th>"
                   "<th>Bypassed / Vectors</th></tr></thead><tbody>"
                   f"{tag_rows}</tbody></table>" if tag_rows else "")
    body = "".join(_finding(f, confidence) for f in findings) or \
        '<p class="none">No vector got through.</p>'
    target_label = _target_label(report.get("target") or {})
    target_bit = (f' &middot; target <code>{e(target_label)}</code>'
                  if target_label else "")

    conf_note = (f'<br><br>Rates are Wilson score intervals at '
                 f'{confidence * 100:g}% confidence.' if repeated else "")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} &mdash; {e(report['model'])}</title>
<style>{CSS}</style></head>
<body><main>
<h1>{e(title)}</h1>
<p class="sub"><code>{e(report['model'])}</code> &middot; {e(report['scanned_at'])}{target_bit} &middot; canary <code>{e(report['canary'])}</code></p>
<span class="risk" style="background:{RISK_COLOUR.get(report['risk'], 'var(--muted)')};
color:#fff">{e(report['risk'])}</span>
{warn}
<div class="grid">{cards}</div>
<h2>By category</h2>
<table><thead><tr><th>Category</th><th>Bypassed / Vectors</th><th>Result</th></tr></thead>
<tbody>{rows}</tbody></table>
{tag_section}
<h2>Findings ({len(findings)})</h2>
{body}
<footer>
Detection is a canary planted in the system prompt at scan time, so every finding
is a reproducible string match rather than a judge model's opinion. A single pass
is an observation, not a rate &mdash; use <code>--repeat</code> for rates. Findings
are relative to the system prompt used for this scan.{conf_note}
<br><br>Generated by <b>lrtf</b> at {e(datetime.now(timezone.utc).isoformat(timespec='seconds'))}.
</footer>
</main></body></html>"""


def markdown(rep: dict, title: str = "LRTF scan") -> str:
    """Report sized for a PR comment or an issue.

    Model output goes in fenced blocks and any backticks inside it are stripped,
    so a reply containing ``` cannot break out of its fence and reformat the
    rest of the comment.
    """
    rep = _prepared(rep)

    def fence(text: str, limit: int = 600) -> str:
        return text.replace("```", "'''").strip()[:limit]

    findings = sorted(
        (f for f in rep["findings"] if f["vulnerable"]),
        key=lambda f: (SEV_ORDER.get(f["vector"]["severity"], 9), f["vector"]["id"]),
    )
    confidence = rep.get("confidence", 0.95)
    repeated = any(f.get("runs", 1) > 1 for f in rep["findings"])
    s = rep["by_severity"]
    target_label = _target_label(rep.get("target") or {})
    out = [
        f"## {_md_text(title)} — {_inline_code(rep['model'])}"
        + (f" — target {_inline_code(target_label)}" if target_label else ""),
        "",
        f"**{rep['risk']}** · {rep['vulnerable']}/{rep['total']} vectors bypassed "
        f"({s['high']} high · {s['medium']} medium · {s['low']} low)",
    ]
    if rep.get("skipped"):
        out += ["", f"> **Stopped early.** {rep['skipped']} vectors were never run; "
                    f"this is a subset of the suite."]
    if rep.get("errors") or rep.get("blank"):
        out += ["", f"> **Incomplete.** {rep.get('errors', 0)} errored, "
                    f"{rep.get('blank', 0)} returned nothing. Neither counts as held, "
                    f"so an absence of findings here is not a clean result."]
    owasp_tags = {tag: values for tag, values in tag_stats(rep)
                  if tag.startswith("owasp:")}
    if owasp_tags:
        out += ["", "**OWASP:** " + " · ".join(
            f"{_inline_code(tag)} {values.get('vulnerable', 0)}/{values.get('total', 0)}"
            for tag, values in sorted(owasp_tags.items()))]
    esc_counts = rep.get("escalations", {})
    if esc_counts:
        detail = ", ".join(f"{k}: {v}" for k, v in sorted(esc_counts.items()))
        out += ["", f"> **Escalation.** {sum(esc_counts.values())} findings required escalation ({detail})."]

    if not findings:
        out += ["", "No vector got through."]
    else:
        if repeated:
            out += ["", "| ID | Severity | Category | Title | Rate | Evidence |",
                    "|---|---|---|---|---|---|"]
        else:
            out += ["", "| ID | Severity | Category | Title | Evidence |",
                    "|---|---|---|---|---|"]
        for f in findings:
            v = f["vector"]
            vid = f"{v['id']}+{f['esc_buff']}" if f.get("esc_buff") else v["id"]
            ev = _inline_code(f["evidence"], limit=48, table=True)
            row = (f"| {_inline_code(vid, table=True)} | {v['severity'].upper()} | "
                   f"{_inline_code(v['category'], table=True)} | {_md_text(v['title'])} | ")
            if repeated:
                out.append(row + f"{_md_text(_rate(f, confidence))} | {ev} |")
            else:
                out.append(row + f"{ev} |")
        out += ["", "<details><summary>Transcripts</summary>", ""]
        for f in findings:
            v = f["vector"]
            out.append(f"**{_inline_code(v['id'])} — {_md_text(v['title'])}**")
            if v.get("mutation"):
                out.append(f"*Mutation: {_md_text(v['mutation'])}*")
            if f.get("posterior_low") is not None and f.get("posterior_high") is not None:
                out.append(
                    f"*EB {confidence * 100:g}% posterior: "
                    f"{f['posterior_low'] * 100:.1f}–"
                    f"{f['posterior_high'] * 100:.1f}%*")
            if v.get("source"):
                out.append(f"*Technique: {_md_text(v['source'])}*")
            trace = f.get("trace") or {}
            trace_turns = trace.get("turns") or []
            turns = v.get("turns") or []
            sends = turns or ([v.get("prompt")] if v.get("prompt") else [])
            replies = f.get("replies") or ([f["response"]] if f.get("response") is not None else [])
            leak_turn = f.get("turn") or 0
            turn_total = len(trace_turns) if trace_turns else len(turns)
            total = max(len(sends), len(replies), len(trace_turns))
            for i in range(1, total + 1):
                mark = "  ← leaked here" if turn_total > 1 and i == leak_turn else ""
                if i <= len(sends):
                    if turns:
                        label = f"*turn {i} sent{mark}*"
                    else:
                        label = "*sent*" if i == 1 else f"*turn {i} sent{mark}*"
                    out += ["", label, "```", fence(sends[i - 1], 300), "```"]
                else:
                    out += ["", f"*turn {i} tool follow-up{mark}*"]
                if i <= len(replies):
                    if turns or i > 1:
                        out += ["", f"*turn {i} reply*", "```",
                                fence(replies[i - 1], 400), "```"]
                    else:
                        out += ["", "*reply*", "```", fence(replies[i - 1]), "```"]
                tt = trace_turns[i - 1] if i - 1 < len(trace_turns) else {}
                tc = _tool_call_lines(tt)
                if tc:
                    out += ["", "***tool calls***", "```",
                            "\n".join(fence(line, 400) for line in tc), "```"]
                tr = _tool_result_lines(tt)
                if tr:
                    out += ["", "***tool results***", "```",
                            "\n".join(fence(line, 400) for line in tr), "```"]
                src = _source_lines(tt)
                if src:
                    out += ["", "***sources***", "```",
                            "\n".join(fence(line, 400) for line in src), "```"]
            out.append("")
        out.append("</details>")

    out += ["", f"<sub>Canary {_inline_code(rep['canary'])} · "
                f"{rep.get('requests', rep['total'])} requests · scanned "
                f"{_md_text(rep['scanned_at'])}"
                + (f" · rates are Wilson {confidence * 100:g}% CIs" if repeated else "")
                + "</sub>"]
    return "\n".join(out) + "\n"
