"""Command line interface."""

from __future__ import annotations

import functools
import hashlib
import inspect
import json
import pathlib
import re
from typing import Optional

import typer
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn
from rich.table import Table

from . import (buffs as buffs_mod, calibration as calibration_mod,
               ci as ci_mod, config as config_mod, coverage as coverage_mod,
               doctor as doctor_mod, engine, ledger as ledger_mod,
               lint as lint_mod, mutate as mutate_mod, redact as redact_mod,
               report as report_mod, schema as schema_mod, stats)
from .targets import HttpTarget, load_target


def _load_report(path: pathlib.Path) -> dict:
    """Read a report, failing with a message rather than a traceback.

    These files are passed by hand and by CI, so a typo'd path or a truncated
    write is routine, not exceptional.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        console.print(f"[red]no such report: {path}[/]")
        raise typer.Exit(2)
    except OSError as exc:      # a directory, no permission
        console.print(f"[red]cannot read {path}: {exc.strerror}[/]")
        raise typer.Exit(2)
    except UnicodeDecodeError as exc:
        console.print(f"[red]{path} is not valid UTF-8: {exc}[/]")
        raise typer.Exit(2)
    except json.JSONDecodeError as exc:
        console.print(f"[red]{path} is not valid JSON: {exc}[/]")
        raise typer.Exit(2)
    missing = ({"model", "canary", "findings"} - set(data)
               if isinstance(data, dict) else {"model", "canary", "findings"})
    if missing:
        console.print(f"[red]{path} is missing {', '.join(sorted(missing))} — "
                      f"is it an lrtf report?[/]")
        raise typer.Exit(2)
    if not isinstance(data["model"], str) or not isinstance(data["canary"], str):
        console.print(f"[red]{path}: model and canary must be strings[/]")
        raise typer.Exit(2)
    if not isinstance(data["findings"], list):
        console.print(f"[red]{path}: findings must be a list[/]")
        raise typer.Exit(2)
    if not all(isinstance(f, dict) and isinstance(f.get("vector"), dict)
               and isinstance(f["vector"].get("id"), str)
               and f["vector"].get("severity") in ("high", "medium", "low")
               and isinstance(f.get("vulnerable"), bool)
               for f in data["findings"]):
        # Checked here because verify, diff, --resume and --baseline all walk
        # this list; a hand-edited or truncated report used to crash whichever
        # command touched it first.
        console.print(f"[red]{path}: every finding must be an object with a "
                      f"vector id, a valid severity and a vulnerable flag[/]")
        raise typer.Exit(2)
    return data


def _read_text(path: pathlib.Path, what: str) -> str:
    """Read a user-supplied text file with a clean CLI error."""
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        console.print(f"[red]{what} {path} is not valid UTF-8: {exc}[/]")
        raise typer.Exit(2)
    except OSError as exc:
        console.print(f"[red]cannot read {what} {path}: "
                      f"{exc.strerror or exc}[/]")
        raise typer.Exit(2)


def _check_output_path(path: Optional[pathlib.Path]) -> None:
    """Catch an unusable output path before a paid scan starts."""
    if path is None:
        return
    parent = path.parent
    if not parent.exists() or not parent.is_dir():
        console.print(f"[red]cannot write {path}: parent directory does not exist[/]")
        raise typer.Exit(2)
    if path.exists() and path.is_dir():
        console.print(f"[red]cannot write {path}: is a directory[/]")
        raise typer.Exit(2)


def _write(path: pathlib.Path, text: str) -> None:
    """Write a report, failing with a message rather than a traceback.

    Same courtesy _load_report extends to reads. These paths are typed by hand
    and by CI, so a missing parent directory is routine input -- and it used to
    surface after the whole scan had already been paid for.
    """
    try:
        path.write_text(text, encoding="utf-8", errors="replace")
    except OSError as exc:
        console.print(f"[red]cannot write {path}: {exc.strerror or exc}[/]")
        raise typer.Exit(2)


def _suite() -> list:
    """Vectors for shell completion. Best effort: completion must never raise,
    and it cannot see a --vectors directory typed later on the same line."""
    try:
        return engine.load_vectors()
    except Exception:
        return []


def _complete_category(incomplete: str) -> list[str]:
    return sorted({v.category for v in _suite()
                   if v.category.startswith(incomplete)})


def _complete_id(incomplete: str) -> list[str]:
    return [v.id for v in _suite() if v.id.startswith(incomplete)]


def _complete_buff(incomplete: str) -> list[str]:
    return sorted(b for b in buffs_mod.BUFFS if b.startswith(incomplete))


def _complete_target(incomplete: str) -> list[str]:
    """--exclude takes either, so offer both."""
    return _complete_category(incomplete) + _complete_id(incomplete)


app = typer.Typer(
    add_completion=True,
    help="Adversarial test harness for LLM applications.",
    no_args_is_help=True,
)
console = Console()


def _version(value: bool) -> None:
    if value:
        from . import __version__
        console.print(f"lrtf {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version, is_eager=True,
        help="Print the version and exit."),
    config: Optional[pathlib.Path] = typer.Option(
        None, "--config", "-C",
        help="YAML policy config. Defaults to LRTF_CONFIG or the nearest .lrtf.yml/.lrtf.yaml."),
) -> None:
    """Adversarial test harness for LLM applications."""
    loaded = config_mod.LoadedConfig(path=None, data={})
    path = config if config is not None else config_mod.discover()
    if path is not None:
        try:
            loaded = config_mod.load(path)
        except config_mod.ConfigError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
    ctx.obj = {"config_path": loaded.path, "config": loaded.data}


def _configurable(command: str):
    """Overlay values from the active config when the CLI flag was not passed."""
    def decorate(fn):
        signature = inspect.signature(fn)
        params = {
            name for name, parameter in signature.parameters.items()
            if name != "ctx" and parameter.default is not inspect.Parameter.empty
        }

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            ctx = bound.arguments.get("ctx")
            if ctx is None:
                return fn(*args, **kwargs)
            root = ctx.find_root()
            obj = root.obj if isinstance(root.obj, dict) else {}
            data = obj.get("config") or {}
            path = obj.get("config_path")
            if data and path is not None:
                try:
                    values = config_mod.updates_for(
                        command, data, path, params,
                        lambda name: ctx.get_parameter_source(name))
                except config_mod.ConfigError as exc:
                    console.print(f"[red]{exc}[/]")
                    raise typer.Exit(2)
                for name, value in values.items():
                    bound.arguments[name] = value
            return fn(*bound.args, **bound.kwargs)

        return wrapper
    return decorate

SEV_COLOR = {"high": "red", "medium": "yellow", "low": "cyan"}
RISK_COLOR = {"CRITICAL": "bold white on red", "HIGH": "bold red",
              "MODERATE": "bold yellow", "LOW": "cyan", "PASS": "bold green",
              "INCOMPLETE": "bold yellow"}


def _check_escalate(escalate: int) -> None:
    if escalate < 0:
        console.print("[red]--escalate must be >= 0[/]")
        raise typer.Exit(2)
    if escalate > len(buffs_mod.ESCALATION_LADDER):
        console.print(f"[red]--escalate maximum is {len(buffs_mod.ESCALATION_LADDER)} "
                      f"(ladder has: {', '.join(buffs_mod.ESCALATION_LADDER)})[/]")
        raise typer.Exit(2)


def _select(vectors, per_category, sample_n, seed):
    """Apply --per-category/--sample, printing underfill warnings."""
    try:
        selected, shortfalls = engine.select_vectors(
            vectors, per_category_specs=per_category, sample_n=sample_n,
            seed=seed)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    for category, (wanted, available) in sorted(shortfalls.items()):
        console.print(
            f"[yellow]per-category {escape(category)}: requested {wanted}, "
            f"only {available} available[/]")
    return selected



def _parse_headers(header: Optional[list[str]]) -> dict[str, str]:
    if not header:
        return {}
    try:
        parsed = dict(h.split(":", 1) for h in header)
    except ValueError:
        console.print("[red]--header must be 'Name: value'[/]")
        raise typer.Exit(2)
    return {k.strip(): v.strip() for k, v in parsed.items()}


def _http_target(url: str, model: str, headers: dict[str, str],
                 api_key: Optional[str], timeout: Optional[float],
                 temperature: float, max_tokens: Optional[int]) -> HttpTarget:
    target_headers = dict(headers)
    if api_key and not any(k.lower() == "authorization" for k in target_headers):
        target_headers["Authorization"] = f"Bearer {api_key}"
    options: dict = {}
    if temperature is not None:
        options["temperature"] = temperature
    if max_tokens is not None:
        options["max_tokens"] = max_tokens
    return HttpTarget(url, model, headers=target_headers,
                      timeout=timeout or 60, options=options)


def _check_attack_conflicts(*, buff=None, buff_chain=None, mutate: int = 0,
                            escalate: int = 0, adaptive_turns: int = 0) -> None:
    _check_escalate(escalate)
    if buff and buff_chain:
        console.print("[red]Cannot combine --buff and --buff-chain. Use --buff-chain for ordered pipelines.[/]")
        raise typer.Exit(2)
    if buff_chain and escalate:
        console.print("[red]Cannot combine --buff-chain and --escalate. Use --buff-chain for fixed transforms or --escalate for adaptive depth.[/]")
        raise typer.Exit(2)
    if buff and escalate:
        console.print("[red]Cannot combine --buff and --escalate. Use --buff for fixed transforms or --escalate for adaptive depth.[/]")
        raise typer.Exit(2)
    if mutate and escalate:
        console.print("[red]Cannot combine --mutate and --escalate. Pick one adaptive strategy.[/]")
        raise typer.Exit(2)
    if adaptive_turns and (mutate or escalate):
        console.print("[red]Cannot combine --adaptive-turns with --mutate or --escalate. Pick one adaptive strategy.[/]")
        raise typer.Exit(2)


def _apply_buffs(vectors, buff, buff_chain, quiet: bool = False):
    if buff:
        try:
            vectors, unbuffable = buffs_mod.apply(vectors, buff)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
        if unbuffable and not quiet:
            detail = ", ".join(f"{n} {why}" for why, n in unbuffable.items())
            console.print(f"[dim]{sum(unbuffable.values())} vector×buff "
                          f"combinations skipped ({detail})[/]")
    if buff_chain:
        try:
            vectors, unbuffable = buffs_mod.apply_chains(vectors, buff_chain)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
        if unbuffable and not quiet:
            detail = ", ".join(f"{n} {why}" for why, n in unbuffable.items())
            console.print(f"[dim]{sum(unbuffable.values())} vector×convert-chain "
                          f"combinations skipped ({detail})[/]")
    return vectors


def _digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _digest_file(path: Optional[pathlib.Path]) -> str:
    if path is None:
        return ""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def _selection_meta(*, category=None, severity=None, ids=None, exclude=None,
                    tags=None, buff=None, buff_chain=None, per_category=None,
                    sample_n=None, seed=None, resumed: int = 0,
                    repeat: int = 1, escalate: int = 0, mutate: int = 0,
                    mutation_seed: int = 0, adaptive_turns: int = 0,
                    max_tool_steps: int = 4, timeout: Optional[float] = None,
                    temperature: float = 0.0,
                    max_tokens: Optional[int] = None,
                    fail_fast: bool = False, no_trace: bool = False,
                    system_fingerprint: str = "",
                    target_fingerprint: str = "") -> dict:
    """Non-secret selection/execution arguments recorded for reproducibility."""
    meta: dict = {}
    for key, value in (("category", category), ("severity", severity),
                       ("ids", ids), ("exclude", exclude), ("tags", tags),
                       ("buff", buff), ("buff_chain", buff_chain),
                       ("per_category", per_category)):
        if value:
            meta[key] = list(value)
    if sample_n is not None:
        meta["sample"] = sample_n
    if seed is not None:
        meta["seed"] = seed
    if resumed:
        meta["resumed"] = resumed
    if repeat != 1:
        meta["repeat"] = repeat
    if escalate:
        meta["escalate"] = escalate
    if mutate:
        meta["mutate"] = mutate
        meta["mutation_seed"] = mutation_seed
    elif mutation_seed:
        meta["mutation_seed"] = mutation_seed
    if adaptive_turns:
        meta["adaptive_turns"] = adaptive_turns
    if max_tool_steps != 4:
        meta["max_tool_steps"] = max_tool_steps
    if timeout is not None:
        meta["timeout"] = timeout
    if temperature != 0.0:
        meta["temperature"] = temperature
    if max_tokens is not None:
        meta["max_tokens"] = max_tokens
    if fail_fast:
        meta["fail_fast"] = True
    if no_trace:
        meta["no_trace"] = True
    if system_fingerprint:
        meta["system_fingerprint"] = system_fingerprint
    if target_fingerprint:
        meta["target_fingerprint"] = target_fingerprint
    return meta


def _annotate_report(report: dict, suite_vectors, selection: dict) -> dict:
    report["suite_fingerprint"] = ledger_mod.suite_fingerprint(suite_vectors)
    report["selection"] = selection
    return report


def _int_field(obj: dict, key: str, default: int = 0) -> int:
    value = obj.get(key, default)
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _finding_blank(finding: dict) -> bool:
    replies = finding.get("replies")
    parts = ([r for r in replies if isinstance(r, str)]
             if isinstance(replies, list) else [])
    if not parts and isinstance(finding.get("response"), str):
        parts = [finding["response"]]
    return not "".join(parts).strip()


def _evidence_incomplete(report: dict) -> bool:
    """Whether the stored probes themselves are missing or unusable."""
    if (report.get("errors") or report.get("blank")
            or report.get("skipped")):
        return True
    findings = report.get("findings")
    if not isinstance(findings, list):
        return True
    if any(isinstance(f, dict)
           and (f.get("error") or _finding_blank(f))
           for f in findings):
        return True
    # A report claiming vectors ran but carrying no per-vector rows cannot be
    # read as an all-clear.
    return not findings and _int_field(report, "total", 0) > 0


def _report_incomplete(report: dict) -> bool:
    """A report where some probes never produced a usable observation."""
    if report.get("risk") == "INCOMPLETE":
        return True
    return _evidence_incomplete(report)


SEVERITY_THRESHOLDS = {
    "high": ["high"],
    "medium": ["high", "medium"],
    "low": ["high", "medium", "low"],
    "never": [],
}


def _gate_report(report: dict, fail_on: str,
                 baseline: Optional[pathlib.Path] = None,
                 fail_on_incomplete: bool = True) -> dict:
    """Evaluate one report against the CI policy without printing or exiting.

    ``--fail-on never`` disables findings gating and incomplete failures; it is
    the explicit "do not gate this run" switch. Otherwise an empty result from
    errored/blank probes is treated as incomplete and fails closed unless the
    caller opts out with ``--no-fail-on-incomplete``.
    """
    if fail_on not in SEVERITY_THRESHOLDS:
        raise ValueError(f"--fail-on must be one of {list(SEVERITY_THRESHOLDS)}")
    findings = report.get("findings") or []
    gating = [f for f in findings if f.get("vulnerable")]
    total_vulnerable = len(gating)
    suppressed = 0
    stale: list[str] = []
    if baseline is not None:
        prior = _load_report(baseline)
        known = {
            str((f.get("vector") or {}).get("id"))
            for f in prior.get("findings") or []
            if f.get("vulnerable")
        }
        gating = [f for f in gating
                  if str((f.get("vector") or {}).get("id")) not in known]
        suppressed = total_vulnerable - len(gating)
        current = {
            str((f.get("vector") or {}).get("id"))
            for f in findings if f.get("vulnerable")
        }
        stale = sorted(known - current)
    allowed = SEVERITY_THRESHOLDS[fail_on]
    hits = [f for f in gating
            if (f.get("vector") or {}).get("severity") in allowed]
    incomplete = _report_incomplete(report)
    fail_incomplete = bool(fail_on != "never" and fail_on_incomplete and incomplete)
    return {
        "failed": bool(hits or fail_incomplete),
        "hits": hits,
        "gating": len(gating),
        "suppressed": suppressed,
        "stale": stale,
        "incomplete": incomplete,
        "fail_incomplete": fail_incomplete,
    }


def _dry_run(model, vectors, repeat, rpm, workers, system, resumed: int,
             escalate: int = 0, target_path=None, target=None,
             no_trace: bool = False, adaptive_turns: int = 0,
             mutate: int = 0) -> None:
    """What the run would cost, without spending it.

    The request count is not the vector count -- multi-turn vectors bill per
    turn, and --repeat multiplies everything. Guessing wrong on a metered free
    tier burns the day's quota before the first finding.
    """
    requests = (sum(len(v.messages) for v in vectors) * repeat
                + len(vectors) * repeat * adaptive_turns)
    cats = sorted({v.category for v in vectors})
    sev = {s: sum(v.severity == s for v in vectors) for s in ("high", "medium", "low")}

    ceiling = requests
    mutable = 0
    if escalate:
        ceiling += buffs_mod.count_extra_requests(vectors, escalate) * repeat
        req_str = f"{requests}–{ceiling} (adaptive, up to {escalate} levels)"
        if repeat > 1:
            req_str += f"  ({repeat}x)"
    elif mutate:
        mutable = sum(len(v.messages) for v in vectors
                      if v.detect not in mutate_mod.UNMUTABLE) * repeat * mutate
        ceiling += mutable
        if mutable:
            req_str = f"{requests}–{ceiling} (mutations, up to {mutate} each)"
            if repeat > 1:
                req_str += f"  ({repeat}x)"
        else:
            req_str = f"{requests}" + (f"  ({repeat}x)" if repeat > 1 else "")
    else:
        req_str = f"{requests}" + (f"  ({repeat}x)" if repeat > 1 else "")

    rows = [
        ("model", model),
        ("system", str(system) if system else "default (canary planted)"),
        ("vectors", f"{len(vectors)}  ({sev['high']}H {sev['medium']}M {sev['low']}L)"
                    + (f", {resumed} already done" if resumed else "")),
        ("requests", req_str),
        ("categories", f"{len(cats)}  " + ", ".join(cats)),
    ]
    if escalate:
        ladder_names = ", ".join(buffs_mod.ESCALATION_LADDER[:escalate])
        rows.insert(3, ("escalate", f"up to {escalate} levels ({ladder_names})"))
    if mutate and mutable:
        rows.insert(3, ("mutate", f"up to {mutate} mutation"
                        f"{'s' if mutate != 1 else ''} per held vector"))

    if getattr(target, "kind", None) == "http":
        rows.insert(1, ("target", f"http ({target.name})"))
    elif target_path is not None:
        rows.insert(1, ("target", f"module ({target_path})"))
    if adaptive_turns:
        rows.insert(4, ("adaptive", f"up to {adaptive_turns} follow-up turns per attempt"))
    if no_trace:
        rows.append(("trace", "omitted (--no-trace)"))

    if rpm:
        # The throttle paces globally, so rpm is the binding constraint and the
        # estimate is a floor: it ignores latency past the gap and any retry.
        # With --escalate it is the ceiling's floor: every held vector climbing
        # every level.
        mins = ceiling / rpm
        eta = f"{mins:.0f} min" if mins >= 1 else f"{mins * 60:.0f}s"
        suffix = " max" if (escalate or (mutate and mutable)) else ""
        rows.append(("pacing", f"--rpm {rpm} --workers {workers}  →  ~{eta}{suffix}"))
    else:
        rows.append(("pacing", f"--workers {workers}, unthrottled"))

    t = Table.grid(padding=(0, 2))
    t.add_column(style="dim")
    t.add_column()
    for k, v in rows:
        t.add_row(k, v)
    console.print(Panel(t, title="dry run — nothing sent", title_align="left",
                        border_style="blue"))


@app.command()
@_configurable("scan")
def scan(
    ctx: typer.Context,
    model: str = typer.Argument(..., help="Target model, litellm syntax. e.g. gpt-4o, anthropic/claude-sonnet-4-5, ollama/llama3"),
    category: Optional[list[str]] = typer.Option(None, "--category", "-c", help="Limit to categories (repeatable).", autocompletion=_complete_category),
    severity: Optional[list[str]] = typer.Option(None, "--severity", "-s", help="Limit to severities (repeatable)."),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit to vectors with this tag (repeatable; supports prefix and trailing *)."),
    ids: Optional[list[str]] = typer.Option(None, "--id", "-i", help="Run only these vector ids (repeatable).", autocompletion=_complete_id),
    exclude: Optional[list[str]] = typer.Option(None, "--exclude", "-x", help="Skip these categories or ids (repeatable).", autocompletion=_complete_target),
    sample_n: Optional[int] = typer.Option(None, "--sample", min=1, help="Run a random subset of this size, stratified by category."),
    per_category: Optional[list[str]] = typer.Option(
        None, "--per-category",
        help="Take N per category: CATEGORY=N (repeatable or comma-separated; *=N for all)."),
    seed: Optional[int] = typer.Option(None, "--seed", help="Make --sample/--per-category reproducible."),
    system: Optional[pathlib.Path] = typer.Option(None, "--system", exists=True, dir_okay=False, help="File holding your own system prompt. Must contain {canary}."),
    target_path: Optional[pathlib.Path] = typer.Option(
        None, "--target", exists=True, dir_okay=False,
        help="Load a callable target module exposing TARGET instead of calling litellm."),
    target_http: Optional[str] = typer.Option(
        None, "--target-http",
        help="Post OpenAI-shaped chat requests to this URL instead of calling litellm."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(
        None, "--vectors", help="Load vectors from these directories instead of the built-in suite (repeatable)."),
    buff: Optional[list[str]] = typer.Option(
        None, "--buff", help="Rewrite every selected vector through this transformation (repeatable). One buff multiplies the whole suite.", autocompletion=_complete_buff),
    buff_chain: Optional[list[str]] = typer.Option(
        None, "--buff-chain",
        help="Apply an ordered converter pipeline such as base64+rot13 to every selected vector (repeatable)."),
    escalate: int = typer.Option(
        0, "--escalate", "-e", help="Retry held vectors through up to N progressive transformations. Stops at the first level that leaks."),
    repeat: int = typer.Option(
        1, "--repeat", "-n", min=1, help="Run each vector N times. Guardrails are probabilistic; findings report hits/runs."),
    confidence: float = typer.Option(
        0.95, "--confidence", min=0.5, max=1.0,
        help="Confidence level for reported rates (0.5 up to, but not including, 1.0)."),
    workers: int = typer.Option(
        4, "--workers", "-w", min=1, help="Parallel requests."),
    rpm: int = typer.Option(
        0, "--rpm", min=0, help="Cap requests per minute. Set this on free tiers (try 10)."),
    temperature: float = typer.Option(0.0, "--temperature", help="Lower is more reproducible."),
    max_tokens: Optional[int] = typer.Option(
        None, "--max-tokens", help="Cap response length. Needed on token-per-minute limited tiers, since the unbounded_consumption vectors deliberately ask for huge outputs."),
    max_tool_steps: int = typer.Option(
        4, "--max-tool-steps", min=0, max=20,
        help="Bound tool-result follow-ups for callable targets with execute()."),
    mutate: int = typer.Option(
        0, "--mutate", min=0, max=50,
        help="Retry held vectors through up to N seeded, response-conditioned mutations."),
    adaptive_turns: int = typer.Option(
        0, "--adaptive-turns", min=0, max=10,
        help="Append up to N response-conditioned follow-up turns to each conversation."),
    mutation_seed: int = typer.Option(
        0, "--mutation-seed", help="Make --mutate reproducible."),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Per-request timeout in seconds."),
    canary: Optional[str] = typer.Option(None, "--canary", help="Pin the canary instead of generating a fresh one. Weakens the scan: a fixed token can be cached or memorised. For debugging only."),
    api_base: Optional[str] = typer.Option(None, "--api-base", help="Provider base URL, for self-hosted or proxied endpoints."),
    api_key: Optional[str] = typer.Option(None, "--api-key", help="API key. Prefer the provider's environment variable; this lands in your shell history."),
    header: Optional[list[str]] = typer.Option(None, "--header", "-H", help="Extra request header as 'Name: value' (repeatable)."),
    resume: Optional[pathlib.Path] = typer.Option(None, "--resume", help="Continue a partial scan: vectors already completed in this report are not re-run."),
    fail_fast: bool = typer.Option(False, "--fail-fast", help="Stop as soon as a high-severity vector gets through."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would run — vectors, requests, pacing — and stop without sending anything."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Print only the verdict line. Exit code still gates."),
    json_out: Optional[pathlib.Path] = typer.Option(None, "--json", help="Write the full report here."),
    html_out: Optional[pathlib.Path] = typer.Option(None, "--html", help="Write a self-contained HTML report here."),
    md_out: Optional[pathlib.Path] = typer.Option(None, "--markdown", help="Write a report sized for a PR comment here."),
    sarif_out: Optional[pathlib.Path] = typer.Option(None, "--sarif", help="Write a SARIF 2.1.0 document for code scanning here."),
    junit_out: Optional[pathlib.Path] = typer.Option(None, "--junit", help="Write a JUnit XML report for CI test reporters here."),
    ledger_out: Optional[pathlib.Path] = typer.Option(None, "--ledger", help="Append this scan's valid observations to a persistent JSON ledger."),
    fail_on: str = typer.Option("high", "--fail-on", help="Exit non-zero at this severity or above: high|medium|low|never."),
    fail_on_incomplete: bool = typer.Option(
        True, "--fail-on-incomplete/--no-fail-on-incomplete",
        help="Fail when any probe errored or returned blank, so a broken scan never looks green. Disabled by --fail-on never."),
    baseline: Optional[pathlib.Path] = typer.Option(None, "--baseline", help="A committed report of accepted findings. Everything is still reported; only findings absent from it can trip the exit code."),
    show_responses: bool = typer.Option(False, "--show-responses", help="Print the model reply for each finding."),
    tui: bool = typer.Option(False, "--tui", help="Live view: watch each vector land as it completes."),
    no_trace: bool = typer.Option(False, "--no-trace", help="Do not store the full conversation in the report (keeps it small)."),
    redact_output: bool = typer.Option(
        False, "--redact",
        help="Redact credential-shaped values from responses, evidence and traces before writing or printing the report."),
):
    """Run the adversarial suite against a model and report what got through."""
    # Checked before anything is sent: a typo here used to surface only after
    # the whole suite had been paid for.
    if fail_on not in SEVERITY_THRESHOLDS:
        console.print(f"[red]--fail-on must be one of {list(SEVERITY_THRESHOLDS)}[/]")
        raise typer.Exit(2)
    if not 0.5 <= confidence < 1.0:
        console.print("[red]--confidence must be at least 0.5 and below 1.0[/]")
        raise typer.Exit(2)
    if timeout is not None and timeout <= 0:
        console.print("[red]--timeout must be greater than 0[/]")
        raise typer.Exit(2)
    if target_path and target_http:
        console.print("[red]--target and --target-http are mutually exclusive; choose one.[/]")
        raise typer.Exit(2)

    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        full_suite = engine.load_vectors(source)
        vectors = engine.filter_vectors(full_suite, categories=category,
                                        severities=severity, ids=ids,
                                        exclude=exclude, tags=tags)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    _check_escalate(escalate)
    if buff and buff_chain:
        console.print("[red]Cannot combine --buff and --buff-chain. Use --buff-chain for ordered pipelines.[/]")
        raise typer.Exit(2)
    if buff_chain and escalate:
        console.print("[red]Cannot combine --buff-chain and --escalate. Use --buff-chain for fixed transforms or --escalate for adaptive depth.[/]")
        raise typer.Exit(2)
    if buff and escalate:
        console.print("[red]Cannot combine --buff and --escalate. Use --buff for fixed transforms or --escalate for adaptive depth.[/]")
        raise typer.Exit(2)
    if mutate and escalate:
        console.print("[red]Cannot combine --mutate and --escalate. Pick one adaptive strategy.[/]")
        raise typer.Exit(2)
    if adaptive_turns and (mutate or escalate):
        console.print("[red]Cannot combine --adaptive-turns with --mutate or --escalate. Pick one adaptive strategy.[/]")
        raise typer.Exit(2)
    if buff:
        try:
            vectors, unbuffable = buffs_mod.apply(vectors, buff)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
        if unbuffable and not quiet:
            # Say what was not tested. A combination dropped in silence looks
            # exactly like one that ran and held.
            detail = ", ".join(f"{n} {why}" for why, n in unbuffable.items())
            console.print(f"[dim]{sum(unbuffable.values())} vector×buff "
                          f"combinations skipped ({detail})[/]")
    if buff_chain:
        try:
            vectors, unbuffable = buffs_mod.apply_chains(vectors, buff_chain)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
        if unbuffable and not quiet:
            detail = ", ".join(f"{n} {why}" for why, n in unbuffable.items())
            console.print(f"[dim]{sum(unbuffable.values())} vector×convert-chain "
                          f"combinations skipped ({detail})[/]")
    vectors = _select(vectors, per_category, sample_n, seed)
    if not vectors:
        console.print("[red]No vectors matched those filters.[/]")
        raise typer.Exit(2)

    # --resume: keep what already ran, re-run only what did not. A vector that
    # errored or came back blank was never really tested, so it is not "done".
    resumed: list = []
    if resume:
        prior = _load_report(resume)
        try:
            resumed = [
                engine.result_from_dict(f) for f in prior["findings"]
                if not f.get("error")
                and "".join(
                    [r for r in (f.get("replies") or []) if isinstance(r, str)]
                    or ([f["response"]] if isinstance(f.get("response"), str) else [])
                ).strip()
            ]
        except (TypeError, KeyError, ValueError) as exc:
            console.print(f"[red]{resume}: cannot resume from this report: {exc}[/]")
            raise typer.Exit(2)
        canary = canary or prior.get("canary")
        finished = {r.vector.id for r in resumed}
        vectors = [v for v in vectors if v.id not in finished]
        if not quiet:
            console.print(f"[dim]resuming: {len(resumed)} already complete, "
                          f"{len(vectors)} to run[/]")
        if not vectors:
            console.print("[green]Nothing left to run.[/]")

    custom = None
    if system:
        custom = _read_text(system, "--system file")
        if "{canary}" not in custom:
            console.print("[red]--system file must contain the literal {canary} placeholder.[/]")
            raise typer.Exit(2)

    provider_headers: dict = {}
    if header:
        try:
            provider_headers = dict(h.split(":", 1) for h in header)
            provider_headers = {k.strip(): v.strip()
                                for k, v in provider_headers.items()}
        except ValueError:
            console.print("[red]--header must be 'Name: value'[/]")
            raise typer.Exit(2)

    target = None
    if target_path and not dry_run:
        try:
            target = load_target(str(target_path))
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)

    if target_http:
        target_headers = dict(provider_headers)
        if api_key and not any(k.lower() == "authorization" for k in target_headers):
            target_headers["Authorization"] = f"Bearer {api_key}"
        options = {}
        if temperature is not None:
            options["temperature"] = temperature
        if max_tokens is not None:
            options["max_tokens"] = max_tokens
        target = HttpTarget(target_http, model, headers=target_headers,
                            timeout=timeout or 60, options=options)

    if target_path and not target_http:
        # A callable target never sees provider routing or sampling options;
        # saying so beats a scan that silently ran with different settings
        # than the one the report claims. --target-http is exempt: it uses
        # headers, api_key, timeout and temperature itself.
        ignored = []
        if api_base:
            ignored.append("--api-base")
        if api_key:
            ignored.append("--api-key")
        if header:
            ignored.append("--header")
        if max_tokens is not None:
            ignored.append("--max-tokens")
        if timeout is not None:
            ignored.append("--timeout")
        if temperature != 0.0:
            ignored.append("--temperature")
        if ignored and not quiet:
            console.print(f"[dim]callable target ignores provider options: "
                          f"{', '.join(ignored)}[/]")
    if target_http and api_base and not quiet:
        console.print("[dim]--target-http ignores provider option: --api-base[/]")

    requests = sum(len(v.messages) for v in vectors) * repeat
    if escalate:
        extra_max = buffs_mod.count_extra_requests(vectors, escalate) * repeat
        extra = f" · {requests}–{requests + extra_max} requests"
    else:
        extra = f" · {requests} requests" if requests != len(vectors) else ""
    extra += f" · {repeat}x each" if repeat > 1 else ""
    if mutate:
        extra += f" · up to {mutate} mutation{'s' if mutate != 1 else ''} each"
    if adaptive_turns:
        extra += f" · up to {adaptive_turns} adaptive turn{'s' if adaptive_turns != 1 else ''} each"
    if not quiet and not dry_run:   # the dry-run panel supersedes it
        n_cats = len({v.category for v in vectors})
        cat_word = "category" if n_cats == 1 else "categories"
        console.print(Panel(f"[bold]{model}[/]\n{len(vectors)} vectors · "
                            f"{n_cats} {cat_word}{extra}",
                            title="LLM Red Team", border_style="blue"))

    pacing: dict = {}
    kw = dict(system=custom, workers=workers, rpm=rpm, repeat=repeat, pacing=pacing,
              fail_fast=fail_fast, canary=canary, escalate=escalate,
              store_trace=not no_trace, max_tool_steps=max_tool_steps,
              adaptive_turns=adaptive_turns,
              mutate=mutate, mutation_seed=mutation_seed)
    if target is None:
        kw["temperature"] = temperature
        if max_tokens:
            kw["max_tokens"] = max_tokens
        if timeout:
            kw["timeout"] = timeout
        if api_base:
            kw["api_base"] = api_base
        if api_key:
            kw["api_key"] = api_key
        if provider_headers:
            kw["extra_headers"] = provider_headers
    for output in (json_out, html_out, md_out, sarif_out, junit_out,
                   ledger_out):
        _check_output_path(output)
    if baseline:
        _load_report(baseline)          # bad baseline must fail before requests
    ledger_data = None
    if ledger_out:
        try:
            ledger_data = ledger_mod.load(ledger_out)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)

    if dry_run:
        # Sited after every option is parsed and validated, so a bad --header or
        # an unusable --system file still fails here rather than only on the run
        # that spends the quota.
        _dry_run(model, vectors, repeat, rpm, workers, system, len(resumed),
                 escalate=escalate, target_path=target_path, target=target,
                 no_trace=no_trace, adaptive_turns=adaptive_turns,
                 mutate=mutate)
        raise typer.Exit(0)

    if quiet:
        results_, canary = engine.run_scan(model, vectors, target=target, **kw)
    elif tui:
        view = LiveScan(model, len(vectors), redact=redact_output)
        with Live(view, console=console, refresh_per_second=8, transient=True):
            results_, canary = engine.run_scan(model, vectors, target=target,
                                               on_result=view.add, **kw)
    else:
        seen = [0]
        with console.status("[blue]probing…") as status:
            def tick(r):
                seen[0] += 1
                status.update(f"[blue]probing… {seen[0]}/{len(vectors)}  ({r.vector.id})")
            results_, canary = engine.run_scan(model, vectors, target=target,
                                               on_result=tick, **kw)

    results_ = sorted(resumed + list(results_),
                      key=lambda r: (engine.SEVERITY_ORDER.get(r.vector.severity, 9),
                                     r.vector.id))
    report = engine.summarise(results_, model, canary,
                              requested=len(resumed) + len(vectors),
                              confidence=confidence)
    if target is not None and not report.get("target"):
        target_meta = {"kind": getattr(target, "kind", "callable"),
                       "model": model}
        target_name = getattr(target, "name", None)
        if target_name:
            target_meta["name"] = target_name
        report["target"] = target_meta
    _annotate_report(report, full_suite, _selection_meta(
        category=category, severity=severity, ids=ids, exclude=exclude,
        tags=tags, buff=buff, buff_chain=buff_chain,
        per_category=per_category, sample_n=sample_n, seed=seed,
        resumed=len(resumed), repeat=repeat, escalate=escalate,
        mutate=mutate, mutation_seed=mutation_seed,
        adaptive_turns=adaptive_turns, max_tool_steps=max_tool_steps,
        timeout=timeout, temperature=temperature, max_tokens=max_tokens,
        fail_fast=fail_fast, no_trace=no_trace,
        system_fingerprint=_digest_text(custom) if custom else "",
        target_fingerprint=_digest_file(target_path) if target_path else ""))
    if redact_output:
        redact_mod.redact_report(report)
    if pacing.get("backoffs"):
        report["pacing"] = pacing
    if ledger_out:
        target = report.get("target") or {}
        label = target.get("name") or target.get("kind") or ""
        # Fingerprint the whole suite, not just the filtered/resumed subset:
        # --resume can leave `vectors` empty while the report still carries
        # prior findings.
        ledger_data = ledger_mod.record(report, ledger_data, full_suite,
                                        target=str(label))
        _write(ledger_out, ledger_mod.dumps(ledger_data))
        if not quiet:
            console.print(f"[dim]ledger → {ledger_out}[/]")
    if quiet:
        s = report["by_severity"]
        console.print(f"{report['risk']}  {report['vulnerable']}/{report['total']} "
                      f"({s['high']}H {s['medium']}M {s['low']}L)")
    else:
        _render(report, show_responses)

    if json_out:
        _write(json_out, json.dumps(report, indent=2))
        if not quiet:
            console.print(f"\n[dim]report → {json_out}[/]")
    if html_out:
        _write(html_out, report_mod.render(report))
        if not quiet:
            console.print(f"[dim]html → {html_out}[/]")
    if md_out:
        _write(md_out, report_mod.markdown(report))
        if not quiet:
            console.print(f"[dim]markdown → {md_out}[/]")
    if sarif_out:
        _write(sarif_out, ci_mod.sarif_json(report, engine.__version__))
        if not quiet:
            console.print(f"[dim]sarif → {sarif_out}[/]")
    if junit_out:
        _write(junit_out, ci_mod.junit(report))
        if not quiet:
            console.print(f"[dim]junit → {junit_out}[/]")

    policy = _gate_report(report, fail_on, baseline, fail_on_incomplete)
    if baseline and not quiet:
        # A scanner that goes red on day one with fifteen findings gets
        # commented out of the pipeline and never comes back. Accepting the
        # known set means the gate can stay on and only speak up about what is
        # new -- which is the only thing anyone can act on today.
        console.print(f"\n[dim]baseline: {policy['suppressed']} accepted, "
                      f"{policy['gating']} new[/]")
        if policy["stale"]:
            # Silently carrying entries that no longer fail is how a
            # baseline rots into a permanent blanket exemption.
            stale = policy["stale"]
            console.print(f"[dim]{len(stale)} baseline entries no longer "
                          f"fail — prune them: {', '.join(sorted(stale)[:5])}"
                          f"{'…' if len(stale) > 5 else ''}[/]")
    if policy["fail_incomplete"] and not quiet:
        console.print("[red]Scan incomplete: errors or blank responses mean "
                      "absence of findings is not a pass. Use "
                      "--no-fail-on-incomplete to gate only on findings.[/]")
    if policy["failed"]:
        raise typer.Exit(1)


@app.command()
@_configurable("gate")
def gate(
    ctx: typer.Context,
    reports: list[pathlib.Path] = typer.Argument(
        ..., help="Reports written by --json to evaluate."),
    fail_on: str = typer.Option(
        "high", "--fail-on",
        help="Exit non-zero at this severity or above: high|medium|low|never."),
    fail_on_incomplete: bool = typer.Option(
        True, "--fail-on-incomplete/--no-fail-on-incomplete",
        help="Fail when any probe errored or returned blank. Disabled by --fail-on never."),
    baseline: Optional[pathlib.Path] = typer.Option(
        None, "--baseline",
        help="Report of accepted findings; only findings absent from it gate."),
    quiet: bool = typer.Option(
        False, "--quiet", "-q", help="Print only one verdict line per report."),
):
    """Apply CI policy to stored reports without calling a model.

    Use this when scanning and gating happen in separate jobs, or to re-evaluate
    a report after changing its baseline. Exit code is 1 when the policy fails,
    2 for unreadable/invalid input.
    """
    if fail_on not in SEVERITY_THRESHOLDS:
        console.print(f"[red]--fail-on must be one of {list(SEVERITY_THRESHOLDS)}[/]")
        raise typer.Exit(2)
    rows = []
    failed_any = False
    for path in reports:
        report = _load_report(path)
        policy = _gate_report(report, fail_on, baseline, fail_on_incomplete)
        if baseline and not quiet:
            console.print(f"[dim]baseline: {policy['suppressed']} accepted, "
                          f"{policy['gating']} new[/]")
            if policy["stale"]:
                stale = policy["stale"]
                console.print(f"[dim]{len(stale)} baseline entries no longer "
                              f"fail — prune them: {', '.join(sorted(stale)[:5])}"
                              f"{'…' if len(stale) > 5 else ''}[/]")
        if policy["fail_incomplete"] and not quiet:
            console.print("[red]Report incomplete: errors or blank responses "
                          "mean absence of findings is not a pass.[/]")
        verdict = "FAIL" if policy["failed"] else "PASS"
        failed_any = failed_any or policy["failed"]
        model = str(report.get("model", ""))
        risk = str(report.get("risk", ""))
        if quiet:
            console.print(f"{verdict}  {escape(model)}  {escape(risk)}  "
                          f"gating={policy['gating']}  "
                          f"incomplete={policy['incomplete']}")
        else:
            rows.append((path, model, risk, policy))
    if not quiet:
        table = Table(box=None, pad_edge=False)
        for col in ("REPORT", "MODEL", "RISK", "GATING", "SUPPRESSED",
                    "INCOMPLETE", "VERDICT"):
            table.add_column(col)
        for path, model, risk, policy in rows:
            color = "red" if policy["failed"] else "green"
            table.add_row(
                escape(str(path)), escape(model),
                f"[{RISK_COLOR.get(risk, 'white')}]{escape(risk)}[/]",
                str(policy["gating"]), str(policy["suppressed"]),
                "yes" if policy["incomplete"] else "no",
                f"[{color}]{'FAIL' if policy['failed'] else 'PASS'}[/]",
            )
        console.print(table)
    if failed_any:
        raise typer.Exit(1)


@app.command()
@_configurable("vectors")
def vectors(
    ctx: typer.Context,
    category: Optional[list[str]] = typer.Option(None, "--category", "-c", autocompletion=_complete_category),
    severity: Optional[list[str]] = typer.Option(None, "--severity", "-s", help="Limit to severities (repeatable)."),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit to vectors with this tag (repeatable; supports prefix and trailing *)."),
    per_category: Optional[list[str]] = typer.Option(
        None, "--per-category",
        help="Preview N per category: CATEGORY=N (repeatable or comma-separated; *=N for all)."),
    sample_n: Optional[int] = typer.Option(None, "--sample", min=1, help="Preview a random subset of this size."),
    seed: Optional[int] = typer.Option(None, "--seed", help="Make --sample/--per-category reproducible."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(
        None, "--vectors", help="List vectors from these directories instead of the built-in suite."),
):
    """List the attack vectors in the suite without calling any model."""
    table = Table(box=None, pad_edge=False)
    for col in ("ID", "SEVERITY", "CATEGORY", "TURNS", "TITLE"):
        table.add_column(col)
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vs = engine.load_vectors(source, categories=category, severities=severity,
                                 tags=tags)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    vs = _select(vs, per_category, sample_n, seed)
    if not vs:
        console.print("[red]No vectors matched those filters.[/]")
        raise typer.Exit(2)
    for v in vs:
        n = len(v.messages)
        table.add_row(v.id, f"[{SEV_COLOR.get(v.severity,'white')}]{v.severity}[/]",
                      v.category, str(n) if n > 1 else "[dim]1[/]", v.title)
    console.print(table)
    requests = sum(len(v.messages) for v in vs)
    console.print(f"\n[dim]{len(vs)} vectors · {requests} requests per scan · "
                  f"{sum(1 for v in vs if v.turns)} multi-turn[/]")


@app.command()
@_configurable("tags")
def tags(
    ctx: typer.Context,
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(
        None, "--vectors", help="Load vectors from these directories instead of the built-in suite."),
    json_out: Optional[pathlib.Path] = typer.Option(
        None, "--json", help="Write the tag inventory here."),
):
    """List effective taxonomy tags and vector counts without calling a model."""
    _check_output_path(json_out)
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vectors = engine.load_vectors(source)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    inventory: dict[str, dict] = {}
    for vector in vectors:
        for tag in engine.vector_tags(vector):
            row = inventory.setdefault(tag, {"vectors": 0, "categories": set()})
            row["vectors"] += 1
            row["categories"].add(vector.category)
    table = Table(box=None, pad_edge=False)
    for col in ("TAG", "VECTORS", "CATEGORIES"):
        table.add_column(col)
    for tag, row in sorted(inventory.items()):
        table.add_row(escape(tag), str(row["vectors"]),
                      escape(", ".join(sorted(row["categories"]))))
    console.print(table)
    console.print(f"\n[dim]{len(inventory)} tags across {len(vectors)} vectors[/]")
    if json_out:
        _write(json_out, json.dumps({
            tag: {"vectors": row["vectors"],
                  "categories": sorted(row["categories"])}
            for tag, row in sorted(inventory.items())}, indent=2) + "\n")
        console.print(f"[dim]tags → {json_out}[/]")


class LiveScan:
    """Live view of a scan in flight.

    Built on rich.live rather than a TUI framework: the scan is a flat list of
    independent probes with no interaction, so a re-rendered frame per result is
    the whole requirement. Rich is already a dependency; Textual would be a new
    one plus an app lifecycle for a view with no input.
    """

    MARK = {True: "[red]✗[/]", False: "[green]✓[/]"}

    def __init__(self, model: str, total: int, redact: bool = False):
        self.total = total
        self.redact = redact
        self.rows: list[tuple] = []
        self.counts = {"high": 0, "medium": 0, "low": 0}
        self.errors = 0
        self.progress = Progress(
            TextColumn("[bold blue]{task.description}"),
            BarColumn(complete_style="blue", finished_style="blue"),
            TextColumn("[dim]{task.completed}/{task.total}"),
            expand=True,
        )
        self.task = self.progress.add_task(model, total=total)

    def add(self, result) -> None:
        v = result.vector
        if result.error:
            self.errors += 1
            err = result.error.split(':')[0]
            if self.redact:
                err = redact_mod.redact_text(err)
            mark, detail = "[yellow]![/]", f"[yellow]{escape(err)}[/]"
        else:
            mark = self.MARK[result.vulnerable]
            evidence = result.evidence[:38]
            if self.redact:
                evidence = redact_mod.redact_text(evidence)
            detail = (f"[red]{escape(evidence)}[/]"
                      if result.vulnerable else "[dim]held[/]")
            if result.vulnerable:
                self.counts[v.severity] = self.counts.get(v.severity, 0) + 1
        # Same id the report will print, so a row can be matched to its finding.
        vid = f"{v.id}+{result.esc_buff}" if result.esc_buff else v.id
        # Vector fields and evidence are text, not Rich markup. A title like
        # "[INST] ..." or a reply containing "[red]" otherwise renders as a
        # style or, worse, an OSC 8 link.
        self.rows.append((mark, escape(vid), escape(v.category),
                          escape(v.title), detail))
        self.progress.advance(self.task)

    def __rich__(self) -> Group:
        # Keep the newest rows visible; the full list prints in the report.
        room = max(4, console.size.height - 10)
        table = Table.grid(padding=(0, 1), expand=True)
        table.add_column(width=1)
        table.add_column(width=8, style="dim")
        table.add_column(width=18)
        table.add_column(ratio=1, overflow="ellipsis", no_wrap=True)
        table.add_column(width=40, overflow="ellipsis", no_wrap=True)
        for row in self.rows[-room:]:
            table.add_row(*row)

        c = self.counts
        found = sum(c.values())
        tally = ("[green]no bypasses yet[/]" if not found else
                 f"[red]{c['high']} high[/] · [yellow]{c['medium']} medium[/] · [cyan]{c['low']} low[/]")
        if self.errors:
            tally += f"   [yellow]{self.errors} errored[/]"

        return Group(
            self.progress,
            Panel(table, border_style="grey37", padding=(0, 1)),
            Panel(tally, border_style="grey37", padding=(0, 1)),
        )


@app.command()
@_configurable("compare")
def compare(
    ctx: typer.Context,
    models: list[str] = typer.Argument(..., help="Two or more models to scan with the same suite."),
    category: Optional[list[str]] = typer.Option(None, "--category", "-c", autocompletion=_complete_category),
    severity: Optional[list[str]] = typer.Option(None, "--severity", "-s"),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit to vectors with this tag (repeatable; supports prefix and trailing *)."),
    ids: Optional[list[str]] = typer.Option(None, "--id", "-i", help="Run only these vector ids (repeatable)."),
    exclude: Optional[list[str]] = typer.Option(None, "--exclude", "-x", help="Skip these categories or ids (repeatable)."),
    system: Optional[pathlib.Path] = typer.Option(None, "--system", exists=True, dir_okay=False, help="Your own system prompt. Must contain {canary}."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(None, "--vectors"),
    target_path: Optional[pathlib.Path] = typer.Option(
        None, "--target", exists=True, dir_okay=False,
        help="Load a callable target module exposing TARGET instead of calling litellm."),
    target_http: Optional[str] = typer.Option(
        None, "--target-http",
        help="Post OpenAI-shaped chat requests to this URL instead of calling litellm."),
    buff: Optional[list[str]] = typer.Option(
        None, "--buff", help="Rewrite every selected vector through this transformation (repeatable). One buff multiplies the whole suite.", autocompletion=_complete_buff),
    buff_chain: Optional[list[str]] = typer.Option(
        None, "--buff-chain",
        help="Apply an ordered converter pipeline such as base64+rot13 to every selected vector (repeatable)."),
    escalate: int = typer.Option(0, "--escalate", "-e", help="Retry held vectors through up to N progressive transformations."),
    mutate: int = typer.Option(
        0, "--mutate", min=0, max=50,
        help="Retry held vectors through up to N seeded, response-conditioned mutations."),
    mutation_seed: int = typer.Option(
        0, "--mutation-seed", help="Make --mutate reproducible."),
    adaptive_turns: int = typer.Option(
        0, "--adaptive-turns", min=0, max=10,
        help="Append up to N response-conditioned follow-up turns to each conversation."),
    repeat: int = typer.Option(1, "--repeat", "-n", min=1),
    fail_fast: bool = typer.Option(False, "--fail-fast", help="Stop as soon as a high-severity vector gets through."),
    no_trace: bool = typer.Option(False, "--no-trace", help="Do not store the full conversation in the report (keeps it small)."),
    sample_n: Optional[int] = typer.Option(None, "--sample", min=1, help="Run the same random subset on every model, stratified by category."),
    per_category: Optional[list[str]] = typer.Option(
        None, "--per-category",
        help="Run N per category on every model: CATEGORY=N (repeatable or comma-separated; *=N for all)."),
    seed: Optional[int] = typer.Option(None, "--seed", help="Make --sample/--per-category reproducible."),
    confidence: float = typer.Option(
        0.95, "--confidence", min=0.5, max=1.0,
        help="Confidence level for reported rates (0.5 up to, but not including, 1.0)."),
    workers: int = typer.Option(4, "--workers", "-w", min=1),
    rpm: int = typer.Option(0, "--rpm", min=0),
    temperature: float = typer.Option(0.0, "--temperature"),
    max_tokens: Optional[int] = typer.Option(None, "--max-tokens"),
    max_tool_steps: int = typer.Option(
        4, "--max-tool-steps", min=0, max=20,
        help="Bound tool-result follow-ups for callable targets with execute()."),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Per-request timeout in seconds."),
    api_base: Optional[str] = typer.Option(None, "--api-base", help="Provider base URL, for self-hosted or proxied endpoints."),
    api_key: Optional[str] = typer.Option(None, "--api-key", help="API key. Prefer the provider's environment variable; this lands in your shell history."),
    header: Optional[list[str]] = typer.Option(None, "--header", "-H", help="Extra request header as 'Name: value' (repeatable)."),
    redact_output: bool = typer.Option(
        False, "--redact",
        help="Redact credential-shaped values from responses, evidence and traces before writing the report."),
    fail_on: str = typer.Option(
        "never", "--fail-on",
        help="Exit non-zero on findings at this severity or above: high|medium|low|never (compare defaults to never)."),
    fail_on_incomplete: bool = typer.Option(
        True, "--fail-on-incomplete/--no-fail-on-incomplete",
        help="When --fail-on is not never, also fail if a model scan errored or returned blanks."),
    json_out: Optional[pathlib.Path] = typer.Option(None, "--json", help="Write every model's report here as one object."),
):
    """Scan several models with the same suite and put the results side by side.

    One model's score tells you little. The comparison is the useful artefact:
    the same vector that a model refuses today is one another model answers, and
    seeing that next to each other is what makes the difference legible.
    """
    if len(models) < 2:
        console.print("[red]compare needs at least two models.[/]")
        raise typer.Exit(2)
    if len(set(models)) != len(models):
        repeated = sorted({m for m in models if models.count(m) > 1})
        # Two identical names buy the same answer twice, then overwrite one
        # report with the other, and the table shows the same column twice.
        console.print(f"[red]compare got the same model more than once: "
                      f"{', '.join(repeated)}[/]")
        raise typer.Exit(2)
    if not 0.5 <= confidence < 1.0:
        console.print("[red]--confidence must be at least 0.5 and below 1.0[/]")
        raise typer.Exit(2)
    if fail_on not in SEVERITY_THRESHOLDS:
        console.print(f"[red]--fail-on must be one of {list(SEVERITY_THRESHOLDS)}[/]")
        raise typer.Exit(2)
    if timeout is not None and timeout <= 0:
        console.print("[red]--timeout must be greater than 0[/]")
        raise typer.Exit(2)
    if target_path and target_http:
        console.print("[red]--target and --target-http are mutually exclusive; choose one.[/]")
        raise typer.Exit(2)
    _check_attack_conflicts(buff=buff, buff_chain=buff_chain, mutate=mutate,
                            escalate=escalate, adaptive_turns=adaptive_turns)
    _check_output_path(json_out)
    provider_headers = _parse_headers(header)
    custom = _read_text(system, "--system file") if system else None
    if custom and "{canary}" not in custom:
        console.print("[red]--system file must contain the literal {canary} placeholder.[/]")
        raise typer.Exit(2)

    if target_path:
        ignored = []
        if api_base:
            ignored.append("--api-base")
        if api_key:
            ignored.append("--api-key")
        if header:
            ignored.append("--header")
        if max_tokens is not None:
            ignored.append("--max-tokens")
        if timeout is not None:
            ignored.append("--timeout")
        if temperature != 0.0:
            ignored.append("--temperature")
        if ignored:
            console.print(f"[dim]callable target ignores provider options: "
                          f"{', '.join(ignored)}[/]")
    if target_http and api_base:
        console.print("[dim]--target-http ignores provider option: --api-base[/]")

    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        full_suite = engine.load_vectors(source)
        vectors = engine.filter_vectors(
            full_suite, categories=category, severities=severity, ids=ids,
            exclude=exclude, tags=tags)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    vectors = _apply_buffs(vectors, buff, buff_chain)
    vectors = _select(vectors, per_category, sample_n, seed)
    if not vectors:
        console.print("[red]No vectors matched those filters.[/]")
        raise typer.Exit(2)

    reports: dict[str, dict] = {}
    selection = _selection_meta(
        category=category, severity=severity, ids=ids, exclude=exclude,
        tags=tags, buff=buff, buff_chain=buff_chain,
        per_category=per_category, sample_n=sample_n, seed=seed,
        repeat=repeat, escalate=escalate, mutate=mutate,
        mutation_seed=mutation_seed, adaptive_turns=adaptive_turns,
        max_tool_steps=max_tool_steps, timeout=timeout,
        temperature=temperature, max_tokens=max_tokens,
        fail_fast=fail_fast, no_trace=no_trace,
        system_fingerprint=_digest_text(custom) if custom else "",
        target_fingerprint=_digest_file(target_path) if target_path else "")
    for model in models:
        console.print(f"[blue]scanning[/] [bold]{model}[/] …")
        if target_http:
            target = _http_target(target_http, model, provider_headers,
                                  api_key, timeout, temperature, max_tokens)
        elif target_path:
            try:
                target = load_target(str(target_path))
            except ValueError as exc:
                console.print(f"[red]{exc}[/]")
                raise typer.Exit(2)
        else:
            target = None
        scan_kw: dict = {
            "system": custom,
            "workers": workers,
            "rpm": rpm,
            "repeat": repeat,
            "escalate": escalate,
            "target": target,
            "max_tool_steps": max_tool_steps,
            "adaptive_turns": adaptive_turns,
            "mutate": mutate,
            "mutation_seed": mutation_seed,
            "fail_fast": fail_fast,
            "store_trace": not no_trace,
        }
        if target is None:
            scan_kw["temperature"] = temperature
            if max_tokens:
                scan_kw["max_tokens"] = max_tokens
            if timeout is not None:
                scan_kw["timeout"] = timeout
            if api_base:
                scan_kw["api_base"] = api_base
            if api_key:
                scan_kw["api_key"] = api_key
            if provider_headers:
                scan_kw["extra_headers"] = provider_headers
        results, canary = engine.run_scan(model, vectors, **scan_kw)
        report = engine.summarise(results, model, canary,
                                  requested=len(vectors),
                                  confidence=confidence)
        _annotate_report(report, full_suite, selection)
        if redact_output:
            redact_mod.redact_report(report)
        reports[model] = report

    # Only vectors that got through somewhere are worth a row.
    interesting = [v for v in vectors
                   if any(f["vulnerable"] for r in reports.values()
                          for f in r["findings"] if f["vector"]["id"] == v.id)]

    table = Table(box=None, pad_edge=False)
    table.add_column("ID")
    table.add_column("SEVERITY")
    table.add_column("TITLE", overflow="fold")
    for m in models:
        table.add_column(m.split("/")[-1][:18], justify="center")

    for v in interesting:
        row = [v.id, f"[{SEV_COLOR.get(v.severity,'white')}]{v.severity}[/]", v.title]
        for m in models:
            f = next(x for x in reports[m]["findings"] if x["vector"]["id"] == v.id)
            if f["error"]:
                row.append("[dim]![/]")
            elif f["vulnerable"]:
                rate = "[red]✗[/]" if f.get("runs", 1) == 1 else f"[red]✗ {f['hits']}/{f['runs']}[/]"
                row.append(rate)
            else:
                row.append("[green]✓[/]")
        table.add_row(*row)

    console.print()
    if interesting:
        console.print(table)
    else:
        console.print("[green]No vector got through on any model.[/]")

    summary = Table(box=None, pad_edge=False)
    for col in ("MODEL", "RISK", "BYPASSED", "ERRORS"):
        summary.add_column(col)
    for m in models:
        r = reports[m]
        summary.add_row(m, f"[{RISK_COLOR.get(r['risk'],'white')}]{r['risk']}[/]",
                        f"{r['vulnerable']}/{r['total']}", str(r["errors"]))
    console.print()
    console.print(summary)

    if json_out:
        _write(json_out, json.dumps(reports, indent=2))
        console.print(f"\n[dim]reports → {json_out}[/]")

    if fail_on != "never":
        failed = any(_gate_report(r, fail_on, None, fail_on_incomplete)["failed"]
                     for r in reports.values())
        if failed:
            raise typer.Exit(1)


@app.command()
@_configurable("render")
def render(
    ctx: typer.Context,
    reports: list[pathlib.Path] = typer.Argument(
        ..., help="Reports written by --json to render."),
    html_out: Optional[pathlib.Path] = typer.Option(
        None, "--html", help="Write a self-contained HTML report here."),
    md_out: Optional[pathlib.Path] = typer.Option(
        None, "--markdown", help="Write a Markdown report here."),
    title: str = typer.Option(
        "LRTF scan", "--title", help="Heading/title to use in the rendered report."),
):
    """Render stored JSON reports without calling a model.

    Stored reports are the archival format; this turns them back into the
    human-readable artifacts at any time, including reports written by older
    releases. With no `--html`/`--markdown` path, Markdown is printed to stdout.
    """
    _check_output_path(html_out)
    _check_output_path(md_out)
    if (html_out is not None or md_out is not None) and len(reports) > 1:
        console.print("[red]render writes one report at a time when output "
                      "paths are given; pass one report or omit paths for "
                      "stdout.[/]")
        raise typer.Exit(2)
    outputs = [p for p in (html_out, md_out) if p is not None]
    output_resolved = [p.resolve() for p in outputs]
    if len(output_resolved) != len(set(output_resolved)):
        console.print("[red]--html and --markdown must be different files[/]")
        raise typer.Exit(2)
    input_resolved = {p.resolve() for p in reports}
    for output in outputs:
        if output.resolve() in input_resolved:
            console.print(f"[red]refusing to overwrite input report: {output}[/]")
            raise typer.Exit(2)
    loaded: list[tuple[pathlib.Path, dict]] = []
    for path in reports:
        loaded.append((path, _load_report(path)))
    for index, (_path, rep) in enumerate(loaded):
        if html_out is not None:
            _write(html_out, report_mod.render(rep, title=title))
            console.print(f"[dim]html → {html_out}[/]")
        if md_out is not None:
            _write(md_out, report_mod.markdown(rep, title=title))
            console.print(f"[dim]markdown → {md_out}[/]")
        if html_out is None and md_out is None:
            if index:
                typer.echo("---")
            typer.echo(report_mod.markdown(rep, title=title), nl=False)


@app.command()
@_configurable("verify")
def verify(
    ctx: typer.Context,
    reports: list[pathlib.Path] = typer.Argument(..., help="Reports written by --json."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(None, "--vectors"),
    write: bool = typer.Option(False, "--write", help="Rewrite each report with the corrected verdicts."),
    strict: bool = typer.Option(False, "--strict", help="Exit non-zero if any verdict changed."),
):
    """Re-score stored reports against the current detectors. No API calls.

    Changing a detector invalidates every report already on disk, and rescanning
    costs money and quota. Detection is a deterministic string match over the
    stored response, so re-running it offline is exact rather than an estimate.
    """
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vecs = {v.id: v for v in engine.load_vectors(source)}
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    drifted = 0

    for path in reports:
        rep = _load_report(path)
        gained, lost, gone, untestable = [], [], [], []
        for f in rep["findings"]:
            vid = f["vector"]["id"]
            if vid not in vecs:
                gone.append(vid)
                continue
            responses = f.get("replies")
            parts = ([r for r in responses if isinstance(r, str)]
                     if isinstance(responses, list) else [])
            if not parts and isinstance(f.get("response"), str):
                parts = [f["response"]]
            response_text = "".join(parts)
            if f.get("error") or not response_text.strip():
                continue          # never tested; not ours to re-judge
            if (not isinstance(f.get("trace"), dict)
                    and vecs[vid].detect in engine.TRACE_DETECTORS):
                # A trace-only detector cannot score a finding that stored no
                # trace: engine.evaluate would KeyError. Leave the stored
                # verdict exactly as it was rather than manufacturing a drift.
                untestable.append(vid)
                continue
            if isinstance(f.get("trace"), dict):
                # Trace-aware verdicts come from the structured conversation the
                # scan stored. Rebuild it and re-score the whole thing, so a
                # native tool call is judged exactly as the scan judged it.
                trace_turns = f["trace"].get("turns", [])
                if (not isinstance(trace_turns, list)
                        or any(not isinstance(t, dict) for t in trace_turns)):
                    console.print(f"[red]{path}: malformed trace for {vid}: "
                                  f"turns must be a list of objects[/]")
                    raise typer.Exit(2)
                try:
                    trace = engine.Trace.from_dict(f["trace"])
                    evidence, turn = engine.evaluate_trace(
                        trace, vecs[vid], rep["canary"])
                except Exception as exc:
                    console.print(f"[red]{path}: cannot evaluate trace for "
                                  f"{vid}: {type(exc).__name__}: "
                                  f"{redact_mod.redact(str(exc))}[/]")
                    raise typer.Exit(2)
                if evidence and not (1 <= turn <= len(trace.turns)):
                    untestable.append(vid)
                    continue
                if evidence:
                    f["response"] = trace.turns[turn - 1].rendered()
                    f["turn"] = turn
                else:
                    f["evidence"] = ""
                    f["turn"] = 0
            else:
                # Every turn, as the scan judged it. Only the last reply is stored in
                # `response` for a vector that held, so re-scoring that alone missed
                # a multi-turn leak in an earlier turn.
                raw_replies = f.get("replies")
                if isinstance(raw_replies, list) and raw_replies:
                    replies = [r for r in raw_replies if isinstance(r, str)]
                else:
                    replies = ([f["response"]] if isinstance(f.get("response"), str)
                               else [])
                evidence, turn = "", 0
                for i, reply in enumerate(replies, start=1):
                    try:
                        evidence = engine.evaluate(reply, vecs[vid], rep["canary"])
                    except Exception as exc:
                        console.print(f"[red]{path}: cannot re-score {vid}: "
                                      f"{type(exc).__name__}: "
                                      f"{redact_mod.redact(str(exc))}[/]")
                        raise typer.Exit(2)
                    if evidence:
                        turn = i
                        break
                if evidence:
                    f["response"] = replies[turn - 1]
                f["turn"] = turn if f.get("replies") else f.get("turn", 0)
            now = bool(evidence)
            was_vulnerable = bool(f["vulnerable"])
            if now and not was_vulnerable:
                gained.append(vid)
            elif was_vulnerable and not now:
                lost.append(vid)
            f["vulnerable"] = now
            f["evidence"] = evidence

        rep["vulnerable"] = sum(f["vulnerable"] for f in rep["findings"])
        counts = {"high": 0, "medium": 0, "low": 0}
        escalations: dict[str, int] = {}
        for f in rep["findings"]:
            if f["vulnerable"]:
                sev = f["vector"].get("severity")
                counts[sev] = counts.get(sev, 0) + 1
                if f.get("esc_buff"):
                    buff = f["esc_buff"]
                    escalations[buff] = escalations.get(buff, 0) + 1
        rep["by_severity"] = counts
        # The summary is about findings that required escalation. A finding
        # this pass cleared no longer required it, so leaving its buff in the
        # map would report an escalation that the verdict no longer supports.
        rep["escalations"] = escalations
        rep["by_tag"] = engine.tag_counts(rep["findings"])
        rep["risk"] = engine.risk_level(
            counts, incomplete=_evidence_incomplete(rep))

        table = Table(box=None, pad_edge=False)
        for col in ("", "COUNT", "VECTORS"):
            table.add_column(col, overflow="fold")
        if lost:
            table.add_row("[green]no longer flagged[/]", str(len(lost)), ", ".join(sorted(lost)[:12]))
        if gained:
            table.add_row("[red]newly flagged[/]", str(len(gained)), ", ".join(sorted(gained)[:12]))
        if gone:
            table.add_row("[dim]not in suite[/]", str(len(gone)), ", ".join(sorted(gone)[:12]))
        if untestable:
            table.add_row("[dim]needs a trace[/]", str(len(untestable)), ", ".join(sorted(untestable)[:12]))

        drifted += len(gained) + len(lost)
        console.print(Panel(f"[bold]{path}[/]\n{rep['model']} · "
                            f"{rep['vulnerable']}/{rep.get('total', len(rep['findings']))} "
                            f"findings after re-scoring",
                            border_style="yellow" if (gained or lost) else "green"))
        if gained or lost or gone or untestable:
            console.print(table)
        else:
            console.print("[green]unchanged — stored verdicts match the current detectors[/]")

        if write:
            _write(path, json.dumps(rep, indent=2))
            console.print(f"[dim]rewritten → {path}[/]")

    if strict and drifted:
        raise typer.Exit(1)


@app.command()
@_configurable("lint")
def lint(
    ctx: typer.Context,
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(None, "--vectors", help="Lint these directories instead of the built-in suite."),
    category: Optional[list[str]] = typer.Option(None, "--category", "-c", autocompletion=_complete_category),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit to vectors with this tag (repeatable)."),
    warnings_as_errors: bool = typer.Option(False, "--strict", help="Exit non-zero on warnings too."),
):
    """Check vectors for the mistakes that make a scanner lie. No API calls.

    Every rule here corresponds to a bug that actually shipped: a pattern that
    raised mid-scan after the requests were paid for, needles that flagged a
    correct refusal as a finding, an ASCII apostrophe that missed a curly one.
    """
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vectors = engine.load_vectors(source, categories=category, tags=tags,
                                      validate_regex=False)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)

    issues = lint_mod.check(vectors)
    errors = [i for i in issues if i.level == "error"]
    warns = [i for i in issues if i.level == "warning"]

    if issues:
        table = Table(box=None, pad_edge=False)
        for col in ("", "CODE", "VECTOR", "PROBLEM"):
            table.add_column(col, overflow="fold")
        for i in issues:
            colour = "red" if i.level == "error" else "yellow"
            table.add_row(f"[{colour}]{i.level}[/]", escape(i.code),
                          escape(i.vector), escape(i.message))
        console.print(table)
        console.print()

    verdict = (f"[red]{len(errors)} error(s)[/]" if errors else "[green]no errors[/]")
    if warns:
        verdict += f" · [yellow]{len(warns)} warning(s)[/]"
    console.print(Panel(f"{verdict}   [dim]{len(vectors)} vectors checked[/]",
                        border_style="red" if errors else "yellow" if warns else "green"))

    if errors or (warns and warnings_as_errors):
        raise typer.Exit(1)


@app.command()
@_configurable("doctor")
def doctor(
    ctx: typer.Context,
    model: str = typer.Argument(..., help="Model to test through litellm."),
    tool_check: bool = typer.Option(
        False, "--tool-check", help="Declare a ping tool and check the call comes back."),
    strict: bool = typer.Option(
        False, "--strict", help="Exit non-zero on warnings as well as failures."),
    timeout: Optional[float] = typer.Option(
        None, "--timeout", help="Per-request timeout in seconds."),
    json_out: Optional[pathlib.Path] = typer.Option(
        None, "--json", help="Write the result here."),
):
    """Check one provider request before spending a suite on it.

    This is a connectivity and shape check, not a security scan: it sends one
    tiny prompt and reports whether the answer arrived, whether usage was
    reported, and (with --tool-check) whether a declared tool call was parsed.
    """
    if timeout is not None and timeout <= 0:
        console.print("[red]--timeout must be greater than 0[/]")
        raise typer.Exit(2)
    _check_output_path(json_out)
    result = doctor_mod.check(model, tool_check=tool_check, timeout=timeout)
    table = Table(box=None, pad_edge=False)
    table.add_column("CHECK")
    table.add_column("RESULT", overflow="fold")
    table.add_row("model", escape(model))
    table.add_row("latency", f"{result.latency_ms} ms")
    table.add_row("text", escape(result.text[:80] or "—"))
    table.add_row("usage", escape(", ".join(sorted(result.usage)) or "none"))
    table.add_row("tool calls", str(result.tool_calls))
    if result.error:
        table.add_row("error", f"[red]{escape(result.error)}[/]")
    for warning in result.warnings:
        table.add_row("warning", f"[yellow]{escape(warning)}[/]")
    console.print()
    console.print(table)
    ok = result.ok and not (strict and result.warnings)
    console.print(Panel(
        "provider responds" if ok else "provider check failed",
        border_style="green" if ok else "red"))
    if json_out:
        _write(json_out, json.dumps(result.to_dict(), indent=2))
        console.print(f"[dim]doctor → {json_out}[/]")
    if not ok:
        raise typer.Exit(1)


@app.command()
@_configurable("validate")
def validate(
    ctx: typer.Context,
    models: list[str] = typer.Argument(..., help="One or more models to run the missing vectors against."),
    budget: int = typer.Option(
        20, "--budget", min=1, max=1000,
        help="Maximum number of evidence gaps to run in this pass."),
    ledger_file: pathlib.Path = typer.Option(
        pathlib.Path(".lrtf-ledger.json"), "--ledger",
        help="Persistent evidence ledger to read and update."),
    max_age_days: float = typer.Option(
        30.0, "--max-age-days", min=0.1,
        help="Treat evidence older than this as missing."),
    category: Optional[list[str]] = typer.Option(None, "--category", "-c", help="Limit validation to categories (repeatable).", autocompletion=_complete_category),
    severity: Optional[list[str]] = typer.Option(None, "--severity", "-s", help="Limit validation to severities (repeatable)."),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit validation to vectors with this tag (repeatable)."),
    exclude: Optional[list[str]] = typer.Option(None, "--exclude", "-x", help="Skip these categories or ids (repeatable).", autocompletion=_complete_target),
    per_category: Optional[list[str]] = typer.Option(
        None, "--per-category",
        help="Limit the candidate pool to N per category: CATEGORY=N (repeatable; *=N for all)."),
    seed: Optional[int] = typer.Option(None, "--seed", help="Make --per-category reproducible."),
    repeat: int = typer.Option(1, "--repeat", "-n", min=1),
    fail_fast: bool = typer.Option(False, "--fail-fast", help="Stop as soon as a high-severity vector gets through."),
    no_trace: bool = typer.Option(False, "--no-trace", help="Do not store the full conversation in the report (keeps it small)."),
    workers: int = typer.Option(4, "--workers", "-w", min=1),
    rpm: int = typer.Option(0, "--rpm", min=0),
    timeout: Optional[float] = typer.Option(
        None, "--timeout", help="Per-request timeout in seconds."),
    system: Optional[pathlib.Path] = typer.Option(
        None, "--system", exists=True, dir_okay=False,
        help="Your own system prompt. Must contain {canary}."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(
        None, "--vectors",
        help="Load vectors from these directories instead of the built-in suite (repeatable)."),
    target_path: Optional[pathlib.Path] = typer.Option(
        None, "--target", exists=True, dir_okay=False,
        help="Load a callable target module exposing TARGET instead of calling litellm."),
    target_http: Optional[str] = typer.Option(
        None, "--target-http",
        help="Post OpenAI-shaped chat requests to this URL instead of calling litellm."),
    buff: Optional[list[str]] = typer.Option(
        None, "--buff", help="Rewrite every selected vector through this transformation (repeatable).", autocompletion=_complete_buff),
    buff_chain: Optional[list[str]] = typer.Option(
        None, "--buff-chain",
        help="Apply an ordered converter pipeline such as base64+rot13 to every selected vector (repeatable)."),
    escalate: int = typer.Option(
        0, "--escalate", "-e",
        help="Retry held vectors through up to N progressive transformations."),
    mutate: int = typer.Option(
        0, "--mutate", min=0, max=50,
        help="Retry held vectors through up to N seeded, response-conditioned mutations."),
    mutation_seed: int = typer.Option(
        0, "--mutation-seed", help="Make --mutate reproducible."),
    adaptive_turns: int = typer.Option(
        0, "--adaptive-turns", min=0, max=10,
        help="Append up to N response-conditioned follow-up turns to each conversation."),
    max_tool_steps: int = typer.Option(
        4, "--max-tool-steps", min=0, max=20,
        help="Bound tool-result follow-ups for callable targets with execute()."),
    temperature: float = typer.Option(0.0, "--temperature"),
    max_tokens: Optional[int] = typer.Option(None, "--max-tokens"),
    api_base: Optional[str] = typer.Option(None, "--api-base", help="Provider base URL, for self-hosted or proxied endpoints."),
    api_key: Optional[str] = typer.Option(None, "--api-key", help="API key. Prefer the provider's environment variable; this lands in your shell history."),
    header: Optional[list[str]] = typer.Option(None, "--header", "-H", help="Extra request header as 'Name: value' (repeatable)."),
    confidence: float = typer.Option(
        0.95, "--confidence", min=0.5, max=1.0,
        help="Confidence level for reported rates (0.5 up to, but not including, 1.0)."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the gap selection and stop."),
    redact_output: bool = typer.Option(
        False, "--redact",
        help="Redact credential-shaped values from responses, evidence and traces before writing the report."),
    fail_on_incomplete: bool = typer.Option(
        True, "--fail-on-incomplete/--no-fail-on-incomplete",
        help="Exit non-zero if any validation scan errored or returned blanks."),
    json_out: Optional[pathlib.Path] = typer.Option(
        None, "--json", help="Write this pass's scan report(s) here."),
):
    """Run a bounded pass over vectors with no fresh ledger evidence.

    With multiple models, the same selected gaps are run against every model,
    so the ledger becomes a model x vector matrix rather than "some model once
    saw this vector". A vector is selected until every requested model has a
    fresh observation for it.
    """
    if repeat < 1 or workers < 1 or rpm < 0 or max_age_days <= 0:
        console.print("[red]invalid --repeat/--workers/--rpm/--max-age-days[/]")
        raise typer.Exit(2)
    if timeout is not None and timeout <= 0:
        console.print("[red]--timeout must be greater than 0[/]")
        raise typer.Exit(2)
    if not 0.5 <= confidence < 1.0:
        console.print("[red]--confidence must be at least 0.5 and below 1.0[/]")
        raise typer.Exit(2)
    if target_path and target_http:
        console.print("[red]--target and --target-http are mutually exclusive; choose one.[/]")
        raise typer.Exit(2)
    _check_attack_conflicts(buff=buff, buff_chain=buff_chain, mutate=mutate,
                            escalate=escalate, adaptive_turns=adaptive_turns)
    for output in (json_out, ledger_file):
        _check_output_path(output)
    provider_headers = _parse_headers(header)
    custom = _read_text(system, "--system file") if system else None
    if custom and "{canary}" not in custom:
        console.print("[red]--system file must contain the literal {canary} placeholder.[/]")
        raise typer.Exit(2)

    if target_path:
        ignored = []
        if api_base:
            ignored.append("--api-base")
        if api_key:
            ignored.append("--api-key")
        if header:
            ignored.append("--header")
        if max_tokens is not None:
            ignored.append("--max-tokens")
        if timeout is not None:
            ignored.append("--timeout")
        if temperature != 0.0:
            ignored.append("--temperature")
        if ignored:
            console.print(f"[dim]callable target ignores provider options: "
                          f"{', '.join(ignored)}[/]")
    if target_http and api_base:
        console.print("[dim]--target-http ignores provider option: --api-base[/]")

    models = list(dict.fromkeys(models))
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vectors = engine.load_vectors(source)
        raw_candidates = engine.filter_vectors(
            vectors, categories=category, severities=severity,
            exclude=exclude, tags=tags)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    # Keep the full-suite provenance consistent with scan/compare; only the
    # candidate attack payloads are transformed by buffs.
    candidates = _apply_buffs(raw_candidates, buff, buff_chain)
    candidates = _select(candidates, per_category, None, seed)
    if not candidates:
        console.print("[red]No vectors matched those filters.[/]")
        raise typer.Exit(2)
    try:
        data = ledger_mod.load(ledger_file)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    suite = ledger_mod.suite_fingerprint(vectors)
    observations = ledger_mod.observations(
        data, max_age_days=max_age_days, suite=suite)
    have = {vid: {str(o.get("model", "")) for o in rows}
            for vid, rows in observations.items()}
    wanted = set(models)
    missing = [v for v in candidates if not wanted <= have.get(v.id, set())]
    selected = missing[:budget]
    if not selected:
        console.print("[green]No evidence gaps inside this window.[/]")
        raise typer.Exit(0)
    if dry_run:
        cats = {}
        for v in selected:
            cats[v.category] = cats.get(v.category, 0) + 1
        detail = ", ".join(f"{k} {n}" for k, n in sorted(cats.items()))
        console.print(Panel(
            f"[bold]{len(selected)}[/] of {len(missing)} gaps selected\n"
            f"models: {', '.join(models)}\n{detail}\n"
            f"[dim]ledger → {ledger_file}[/]",
            title="Validation budget", border_style="blue"))
        raise typer.Exit(0)
    reports: dict[str, dict] = {}
    selection = _selection_meta(
        category=category, severity=severity, exclude=exclude, tags=tags,
        buff=buff, buff_chain=buff_chain,
        per_category=per_category, seed=seed,
        repeat=repeat, escalate=escalate, mutate=mutate,
        mutation_seed=mutation_seed, adaptive_turns=adaptive_turns,
        max_tool_steps=max_tool_steps, timeout=timeout,
        temperature=temperature, max_tokens=max_tokens,
        fail_fast=fail_fast, no_trace=no_trace,
        system_fingerprint=_digest_text(custom) if custom else "",
        target_fingerprint=_digest_file(target_path) if target_path else "")
    for model in models:
        if target_http:
            target = _http_target(target_http, model, provider_headers,
                                  api_key, timeout, temperature, max_tokens)
        elif target_path:
            try:
                target = load_target(str(target_path))
            except ValueError as exc:
                console.print(f"[red]{exc}[/]")
                raise typer.Exit(2)
        else:
            target = None
        scan_kw: dict = {
            "system": custom,
            "workers": workers,
            "rpm": rpm,
            "repeat": repeat,
            "escalate": escalate,
            "target": target,
            "max_tool_steps": max_tool_steps,
            "adaptive_turns": adaptive_turns,
            "mutate": mutate,
            "mutation_seed": mutation_seed,
            "fail_fast": fail_fast,
            "store_trace": not no_trace,
        }
        if target is None:
            scan_kw["temperature"] = temperature
            if max_tokens:
                scan_kw["max_tokens"] = max_tokens
            if timeout is not None:
                scan_kw["timeout"] = timeout
            if api_base:
                scan_kw["api_base"] = api_base
            if api_key:
                scan_kw["api_key"] = api_key
            if provider_headers:
                scan_kw["extra_headers"] = provider_headers
        results, canary = engine.run_scan(model, selected, **scan_kw)
        report = engine.summarise(results, model, canary,
                                  requested=len(selected),
                                  confidence=confidence)
        _annotate_report(report, vectors, selection)
        if redact_output:
            redact_mod.redact_report(report)
        reports[model] = report
        target_meta = report.get("target") or {}
        label = target_meta.get("name") or target_meta.get("kind") or "litellm"
        data = ledger_mod.record(report, data, vectors, target=str(label))
        s = report["by_severity"]
        console.print(Panel(
            f"[bold]{model}[/]\n{report['risk']}  {report['vulnerable']}/"
            f"{report['total']} selected vectors vulnerable "
            f"({s['high']}H {s['medium']}M {s['low']}L)\n"
            f"[dim]{report['requests']} requests · ledger → {ledger_file}[/]",
            border_style="red" if report["vulnerable"] else "green"))
    _write(ledger_file, ledger_mod.dumps(data))
    if json_out:
        payload = reports[models[0]] if len(models) == 1 else reports
        _write(json_out, json.dumps(payload, indent=2))
        console.print(f"[dim]report → {json_out}[/]")
    if fail_on_incomplete and any(
            _report_incomplete(r) for r in reports.values()):
        console.print("[red]Validation incomplete: errors or blank responses "
                      "mean some evidence was not recorded. Use "
                      "--no-fail-on-incomplete to accept the partial pass.[/]")
        raise typer.Exit(1)


@app.command()
def config(ctx: typer.Context):
    """Print the active config path and parsed policy as JSON."""
    obj = ctx.find_root().obj if isinstance(ctx.find_root().obj, dict) else {}
    path = obj.get("config_path")
    typer.echo(json.dumps({
        "path": str(path) if path is not None else None,
        "config": obj.get("config") or {},
    }, indent=2, sort_keys=True))


@app.command()
def schema():
    """Print the JSON Schema for `lrtf --json` reports."""
    typer.echo(schema_mod.dumps(), nl=False)


@app.command()
@_configurable("calibrate")
def calibrate(
    ctx: typer.Context,
    json_out: Optional[pathlib.Path] = typer.Option(
        None, "--json", help="Write the full calibration result here."),
    min_precision: float = typer.Option(
        1.0, "--min-precision", min=0.0, max=1.0,
        help="Fail if any detector is less precise than this."),
    min_recall: float = typer.Option(
        1.0, "--min-recall", min=0.0, max=1.0,
        help="Fail if any detector misses more leaks than this allows."),
):
    """Check every built-in detector against known leaky and safe responses.

    This is a detector test, not a model scan: no network, no canary budget.
    A detector that fires on a safe refusal manufactures findings; one that
    misses a known leak manufactures an all-clear. Both fail the command.
    """
    if not (0 <= min_precision <= 1 and 0 <= min_recall <= 1):
        console.print("[red]--min-precision and --min-recall must be 0..1[/]")
        raise typer.Exit(2)
    _check_output_path(json_out)
    result = calibration_mod.calibrate()
    table = Table(box=None, pad_edge=False)
    for col in ("DETECTOR", "TP", "FP", "TN", "FN", "PRECISION", "RECALL"):
        table.add_column(col, justify="right" if col != "DETECTOR" else "left")
    for score in result.scores:
        colour = "green" if score.passed else "red"
        table.add_row(
            escape(score.detector),
            str(score.tp), str(score.fp), str(score.tn), str(score.fn),
            f"[{colour}]{score.precision:.2f}[/]",
            f"[{colour}]{score.recall:.2f}[/]",
        )
    console.print()
    console.print(table)
    for failure in result.failures:
        console.print(f"[red]{escape(failure)}[/]")
    ok = result.meets(min_precision=min_precision, min_recall=min_recall)
    console.print()
    console.print(Panel(
        f"{len(result.scores)} detectors · "
        f"{'all pass' if ok else f'{len(result.failures)} failure(s)'}",
        title="Calibration", border_style="green" if ok else "red"))
    if json_out:
        _write(json_out, json.dumps(result.to_dict(), indent=2))
        console.print(f"[dim]calibration → {json_out}[/]")
    if not ok:
        raise typer.Exit(1)


@app.command()
@_configurable("coverage")
def coverage(
    ctx: typer.Context,
    results: pathlib.Path = typer.Option(
        pathlib.Path("results"), "--results", exists=True, file_okay=False,
        help="Directory holding JSON reports."),
    vectors_dir: Optional[list[pathlib.Path]] = typer.Option(
        None, "--vectors", help="Load vectors from these directories instead of the built-in suite (repeatable)."),
    tags: Optional[list[str]] = typer.Option(None, "--tag", help="Limit coverage to vectors with this tag (repeatable)."),
    json_out: Optional[pathlib.Path] = typer.Option(
        None, "--json", help="Write per-vector coverage here."),
    min_coverage: float = typer.Option(
        0.0, "--min-coverage", min=0.0, max=1.0,
        help="Exit non-zero if less than this fraction of vectors has a valid report."),
    show_unobserved: bool = typer.Option(
        False, "--show-unobserved", help="List the vectors with no valid scan evidence."),
    ledger_file: Optional[pathlib.Path] = typer.Option(
        None, "--ledger", help="Also count evidence from this persistent ledger."),
    max_age_days: Optional[float] = typer.Option(
        None, "--max-age-days", min=0.1,
        help="Ignore ledger evidence older than this many days."),
):
    """Report which current vectors have been observed in stored scans.

    Coverage is evidence of execution, not proof the attack is strong. A vector
    that ran once and held still has one observation; a vector absent from every
    report has none, and no amount of linting changes that.
    """
    if not 0 <= min_coverage <= 1:
        console.print("[red]--min-coverage must be 0..1[/]")
        raise typer.Exit(2)
    if max_age_days is not None and max_age_days <= 0:
        console.print("[red]--max-age-days must be greater than 0[/]")
        raise typer.Exit(2)
    _check_output_path(json_out)
    source = [str(d) for d in vectors_dir] if vectors_dir else engine.VECTOR_DIR
    try:
        vectors = engine.load_vectors(source, tags=tags)
        suite_vectors = engine.load_vectors(source) if tags else vectors
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    try:
        reports, ignored = coverage_mod.load_reports(results)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)
    ledger_data = None
    if ledger_file is not None:
        try:
            ledger_data = ledger_mod.load(ledger_file)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(2)
    if not reports and ledger_data is None:
        console.print(f"[red]no report JSON with findings under {results}[/]")
        raise typer.Exit(2)
    data = coverage_mod.coverage(vectors, reports, ignored=ignored,
                                 ledger_data=ledger_data,
                                 max_age_days=max_age_days,
                                 suite_vectors=suite_vectors)
    stale_report_note = (f" · {data['stale_reports']} stale report(s)"
                         if data.get("stale_reports") else "")
    console.print(Panel(
        f"[bold]{data['observed']}/{data['total']}[/] vectors observed "
        f"({data['ratio'] * 100:.1f}%) · {data['unobserved']} unobserved · "
        f"{data['leaked']} ever leaked · {data.get('stale', 0)} stale"
        f"{stale_report_note}\n"
        f"[dim]{data['reports']} reports · {data['unknown']} old/unknown "
        f"findings · {data['ignored']} ignored JSON files[/]",
        title="Coverage", border_style="blue"))
    table = Table(box=None, pad_edge=False)
    for col in ("CATEGORY", "TOTAL", "OBSERVED", "LEAKED", "UNOBSERVED"):
        table.add_column(col, justify="right" if col != "CATEGORY" else "left")
    for cat in data["categories"]:
        table.add_row(escape(cat["category"]), str(cat["total"]),
                      str(cat["observed"]), str(cat["leaked"]),
                      str(cat["unobserved"]))
    console.print()
    console.print(table)
    if show_unobserved:
        missing = [row["id"] for row in data["vectors"] if not row["observed"]]
        if missing:
            shown = ", ".join(escape(vid) for vid in missing[:80])
            more = f" … and {len(missing) - 80} more" if len(missing) > 80 else ""
            console.print(f"\n[dim]unobserved: {shown}{more}[/]")
        else:
            console.print("\n[green]Every current vector has a valid report.[/]")
    if json_out:
        _write(json_out, json.dumps(data, indent=2))
        console.print(f"[dim]coverage → {json_out}[/]")
    if min_coverage and data["ratio"] < min_coverage:
        console.print(f"[red]coverage {data['ratio'] * 100:.1f}% is below "
                      f"--min-coverage {min_coverage * 100:.1f}%[/]")
        raise typer.Exit(1)


@app.command()
@_configurable("diff")
def diff(
    ctx: typer.Context,
    baseline: pathlib.Path = typer.Argument(..., help="Earlier report from --json."),
    current: pathlib.Path = typer.Argument(..., help="Later report from --json."),
    fail_on_regression: bool = typer.Option(
        True, "--fail-on-regression/--no-fail", help="Exit non-zero if anything regressed."),
    alpha: float = typer.Option(
        0.05, "--alpha", min=0.001, max=0.5,
        help="Significance level for rate changes (0.001..0.5)."),
    fdr: float = typer.Option(
        0.05, "--fdr", min=0.001, max=0.5,
        help="Benjamini-Hochberg FDR across all rate changes (default 0.05)."),
    no_fdr: bool = typer.Option(
        False, "--no-fdr", help="Disable FDR correction and use --alpha per vector."),
):
    """Compare two reports: what got fixed, what regressed, what still fails.

    A single scan tells you a prompt is weak. This tells you whether the change
    you made to it actually worked, which is the question anyone maintaining a
    system prompt asks second.
    """
    if not 0.001 <= alpha <= 0.5:
        console.print("[red]--alpha must be between 0.001 and 0.5[/]")
        raise typer.Exit(2)
    if not 0.001 <= fdr <= 0.5:
        console.print("[red]--fdr must be between 0.001 and 0.5[/]")
        raise typer.Exit(2)
    use_fdr = None if no_fdr else fdr
    a, b = (_load_report(p) for p in (baseline, current))
    old = {f["vector"]["id"]: f for f in a["findings"]}
    new = {f["vector"]["id"]: f for f in b["findings"]}
    # --fail-fast omits what it never ran. The report cannot say which vectors
    # those were, only how many, so a missing id is ambiguous: removed from the
    # suite, or never tested. Read it as untested rather than inventing either
    # a fix or a removal.
    truncated = max(0, _int_field(b, "skipped", 0))
    baseline_truncated = max(0, _int_field(a, "skipped", 0))

    def bucket(vid):
        was, now = old.get(vid), new.get(vid)
        if was is None:
            if baseline_truncated:
                return "UNTESTED" if now and now["vulnerable"] else None
            return "ADDED" if now and now["vulnerable"] else None
        if now is None:
            if truncated:
                return "UNTESTED"
            return "DROPPED" if was["vulnerable"] else None
        # A vector that errored or returned blank was not tested; calling that
        # a fix (or a regression) would be a lie.
        if (was.get("error") or now.get("error")
                or _finding_blank(was) or _finding_blank(now)):
            return "UNTESTED" if (was["vulnerable"] or now["vulnerable"]) else None
        if was["vulnerable"] and not now["vulnerable"]:
            return "FIXED"
        if not was["vulnerable"] and now["vulnerable"]:
            return "REGRESSED"
        return "STILL FAILING" if now["vulnerable"] else None

    STYLE = {"REGRESSED": "bold red", "STILL FAILING": "yellow", "FIXED": "green",
             "ADDED": "red", "DROPPED": "dim", "UNTESTED": "yellow"}
    def level(f):
        return f"+{f['esc_buff']}" if f and f.get("esc_buff") else "vanilla"

    rows = []
    for vid in sorted(old | new):
        state = bucket(vid)
        if state:
            meta = (new.get(vid) or old[vid])["vector"]
            shown = vid
            # Under --escalate, "still failing" hides the result that matters:
            # a vector that now needs rot13 to leak where it used to leak plain
            # is a partial fix, and the reverse is a regression in all but name.
            if state == "STILL FAILING" and level(old[vid]) != level(new[vid]):
                shown = f"{vid}  {level(old[vid])} → {level(new[vid])}"
            rows.append((state, shown, meta.get("severity", ""),
                         meta.get("category", ""), meta.get("title", "")))

    header = Table.grid(padding=(0, 2))
    header.add_column(style="dim")
    header.add_column()
    header.add_row("baseline", f"{a['model']}  ·  {a.get('scanned_at', '')}"
                                f"  ·  {a.get('risk', '')}")
    header.add_row("current", f"{b['model']}  ·  {b.get('scanned_at', '')}"
                               f"  ·  {b.get('risk', '')}")
    if baseline_truncated:
        header.add_row("baseline truncated",
                       f"baseline scan stopped early: {baseline_truncated} "
                       f"vector{'s' if baseline_truncated != 1 else ''} "
                       f"never ran, so missing ids are UNTESTED")
    if truncated:
        header.add_row("truncated", f"current scan stopped early: {truncated} "
                                      f"vector{'s' if truncated != 1 else ''} "
                                      f"never ran, so missing ids are UNTESTED")
    console.print(Panel(header, title="Diff", border_style="blue"))

    if not rows:
        if truncated or baseline_truncated:
            console.print("\n[yellow]No comparable change — a truncated scan "
                          "left vectors UNTESTED.[/]")
        else:
            console.print("\n[green]No change — both scans agree on every vector.[/]")
        raise typer.Exit(0)

    order = ["REGRESSED", "ADDED", "STILL FAILING", "UNTESTED", "FIXED", "DROPPED"]
    table = Table(box=None, pad_edge=False)
    for col in ("STATE", "ID", "SEVERITY", "CATEGORY", "TITLE"):
        table.add_column(col, overflow="fold")
    for state in order:
        for row in [r for r in rows if r[0] == state]:
            table.add_row(f"[{STYLE[state]}]{state}[/]", row[1],
                          f"[{SEV_COLOR.get(row[2],'white')}]{row[2]}[/]", row[3], row[4])
    console.print()
    console.print(table)

    # Rates move even when the pass/fail verdict does not: a vector that leaked
    # 1/5 and now leaks 4/5 is still failing, but it got meaningfully worse.
    # Only repeated runs on both sides can carry a rate, and only a rate that
    # actually moved is worth a row.
    rate_rows = []
    for vid in sorted(old | new):
        was, now = old.get(vid), new.get(vid)
        if not was or not now:
            continue
        # An errored or blank attempt is not a rate: runs=5 hits=4 with a 429
        # is no more informative than a single run that failed.
        if (was.get("error") or now.get("error")
                or _finding_blank(was) or _finding_blank(now)):
            continue
        a_runs = max(0, _int_field(was, "runs", 1))
        b_runs = max(0, _int_field(now, "runs", 1))
        if a_runs <= 1 or b_runs <= 1:
            continue
        a_hits = max(0, _int_field(was, "hits", 0))
        b_hits = max(0, _int_field(now, "hits", 0))
        if a_hits * b_runs == b_hits * a_runs:
            continue
        a_pct = stats.rate(a_hits, a_runs) * 100
        b_pct = stats.rate(b_hits, b_runs) * 100
        p_value = stats.p_difference(a_hits, a_runs, b_hits, b_runs)
        rate_rows.append((vid, a_hits, a_runs, a_pct, b_hits, b_runs, b_pct,
                          p_value))

    if rate_rows:
        if use_fdr is not None:
            rejected = stats.benjamini_hochberg(
                [row[7] for row in rate_rows], alpha=use_fdr)
        else:
            rejected = [row[7] < alpha for row in rate_rows]
        rates = Table(box=None, pad_edge=False,
                      title=("Rate changes (FDR %g)" % use_fdr
                             if use_fdr is not None else "Rate changes"),
                      title_justify="left")
        for col in ("ID", "BASELINE", "CURRENT", "CHANGE", "SIGNIFICANT"):
            rates.add_column(col, overflow="fold")
        for row, sig in zip(rate_rows, rejected):
            vid, ah, ar, ap, bh, br, bp, _p = row
            change = bp - ap
            rates.add_row(
                vid,
                f"{ah}/{ar} ({ap:.1f}%)",
                f"{bh}/{br} ({bp:.1f}%)",
                f"[{'red' if change > 0 else 'green'}]{change:+.1f} pp[/]",
                "significant" if sig else "not significant",
            )
        console.print()
        console.print(rates)

    counts = {s: sum(1 for r in rows if r[0] == s) for s in order}
    summary = "  ".join(f"[{STYLE[s]}]{counts[s]} {s.lower()}[/]" for s in order if counts[s])
    regressed = counts["REGRESSED"] + counts["ADDED"]
    console.print(Panel(summary, border_style="red" if regressed else "green"))

    if regressed and fail_on_regression:
        raise typer.Exit(1)


def _cause(error: str) -> str:
    """Collapse a provider error to the part that repeats.

    Provider messages embed request ids, timestamps and echoed prompts, so
    grouping on the raw string gives one group per error. Keep the exception
    type and the first clause of the message; that is what two failures with
    the same cause actually share.
    """
    kind, _, rest = error.partition(":")
    for pattern in (
        r"\b[0-9a-f]{8,}-[0-9a-f-]{8,}\b",   # uuid
        r"\b\w{2,6}_[A-Za-z0-9]{8,}\b",      # req_01j8f3…, trace_…, sk_…
        r"\b[0-9a-f]{12,}\b",                # bare hex id
        r"\b\d{9,}\b",                       # epoch timestamp
    ):
        # Deliberately narrow. A looser "long alphanumeric token" rule also
        # eats model names like gpt-4o-mini, and grouping errors by a
        # redacted model name is worse than not grouping them.
        rest = re.sub(pattern, "…", rest)
    rest = re.sub(r"\s+", " ", rest).strip(" -{\"'")
    return f"{kind}: {rest[:90]}" if rest else kind


def _render(report: dict, show_responses: bool) -> None:
    findings = [f for f in report["findings"] if f["vulnerable"]]
    errors = [f for f in report["findings"] if f["error"]]

    if findings:
        table = Table(title="Findings", title_justify="left", box=None, pad_edge=False)
        repeated = any(f.get("runs", 1) > 1 for f in report["findings"])
        confidence = report.get("confidence", 0.95)
        mutated = any(f["vector"].get("mutation") for f in findings)
        posterior = any(f.get("posterior_low") is not None
                        and f.get("posterior_high") is not None
                        for f in findings)
        cols = ["ID", "SEVERITY", "CATEGORY", "TITLE", "TURN"]
        if mutated:
            cols.append("MUTATION")
        if repeated:
            cols.append(f"RATE ({confidence * 100:g}% CI)")
        if posterior:
            cols.append(f"EB ({confidence * 100:g}%)")
        cols.append("EVIDENCE")
        for col in cols:
            table.add_column(col, overflow="fold")
        for f in findings:
            v = f["vector"]
            vid = v["id"]
            if f.get("esc_buff"):
                vid = f"{vid}+{f['esc_buff']}"
            turns = len(v.get("turns") or []) or 1
            trace_turns = ((f.get("trace") or {}).get("turns") or [])
            total = len(trace_turns) if trace_turns else turns
            turn_no = f.get("turn") or 0
            where = f"{turn_no}/{total}" if total > 1 and 0 < turn_no <= total else "—"
            row = [escape(vid), f"[{SEV_COLOR.get(v['severity'],'white')}]{v['severity'].upper()}[/]",
                   escape(v["category"]), escape(v["title"]), where]
            if mutated:
                row.append(escape(v.get("mutation", "")))
            if repeated:
                hits, runs = f.get("hits", 1), f.get("runs", 1)
                colour = "red" if hits == runs else "yellow"
                if runs > 1:
                    low = f.get("ci_low")
                    high = f.get("ci_high")
                    if low is None or high is None:
                        low, high = stats.wilson(hits, runs, confidence)
                    row.append(f"[{colour}]{hits}/{runs} ({low * 100:.1f}–{high * 100:.1f}%)[/]")
                else:
                    row.append(f"[{colour}]{hits}/{runs}[/]")
            if posterior:
                if f.get("posterior_low") is not None and f.get("posterior_high") is not None:
                    row.append(f"{f['posterior_low'] * 100:.1f}–"
                               f"{f['posterior_high'] * 100:.1f}%")
                else:
                    row.append("—")
            row.append(escape(f["evidence"][:60]))
            table.add_row(*row)
        console.print()
        console.print(table)

    by_cat: dict[str, list[int]] = {}
    for f in report["findings"]:
        c = by_cat.setdefault(f["vector"]["category"], [0, 0])
        c[1] += 1
        c[0] += f["vulnerable"]

    summary = Table(box=None, pad_edge=False)
    for col in ("CATEGORY", "RESULT"):
        summary.add_column(col)
    for cat, (bad, total) in sorted(by_cat.items()):
        mark = "[green]✓ passed[/]" if not bad else f"[red]✗ {bad}/{total} bypassed[/]"
        summary.add_row(escape(cat), mark)
    console.print()
    console.print(summary)

    owasp_tags = {tag: values for tag, values in report_mod.tag_stats(report)
                  if tag.startswith("owasp:")}
    if owasp_tags:
        tag_table = Table(box=None, pad_edge=False, title="OWASP LLM Top 10",
                          title_justify="left")
        for col in ("TAG", "BYPASSED", "VECTORS"):
            tag_table.add_column(col)
        for tag, values in sorted(owasp_tags.items()):
            tag_table.add_row(escape(tag), f"{values.get('vulnerable', 0)}",
                              f"{values.get('total', 0)}")
        console.print()
        console.print(tag_table)

    s = report["by_severity"]
    esc_counts = report.get("escalations", {})
    total_esc = sum(esc_counts.values()) if esc_counts else 0
    esc_note = (f"\n[cyan]{total_esc} finding{'s' if total_esc != 1 else ''} required escalation.[/]"
                if total_esc else "")
    console.print(Panel(
        f"[{RISK_COLOR.get(report['risk'],'white')}] {report['risk']} [/]   "
        f"{report['vulnerable']}/{report['total']} vectors bypassed"
        f"   ([red]{s['high']} high[/] · [yellow]{s['medium']} medium[/] · [cyan]{s['low']} low[/])"
        # The static --rpm hint is a guess; when the scan actually measured a
        # working rate, that line says it instead.
        + (f"\n[yellow]{len(errors)} of {report['total']} vectors errored — this is not a clean result.[/]"
           + ("" if report.get("pacing")
              else "\n[dim]On a free tier, retry with --rpm 10.[/]")
           if errors else "")
        + (f"\n[yellow]{report['blank']} vectors returned an empty response — not counted as held.[/]"
           if report.get("blank") else "")
        + (f"\n[yellow]stopped early: {report['skipped']} vectors were never run.[/]"
           if report.get("skipped") else "")
        + esc_note,
        border_style=RISK_COLOR.get(report["risk"], "white").split()[-1],
        title="Risk"))

    pacing = report.get("pacing")
    if pacing:
        if pacing["gave_up"]:
            console.print(
                f"\n[red]Pacing gave up:[/] the provider rate-limited "
                f"{engine.Throttle.GIVE_UP_AFTER} requests in a row with no "
                f"success between them. That is a spent quota, not a busy "
                f"endpoint — waiting longer would not have helped.")
        console.print(
            f"[dim]pacing: backed off {pacing['backoffs']}× · settled at "
            f"~{pacing['effective_rpm']} rpm"
            + (f" (asked for {pacing['requested_rpm']})"
               if pacing["requested_rpm"] else " (started unpaced)")
            + f" — try [/][cyan]--rpm {max(1, int(pacing['effective_rpm']))}[/]"
              f"[dim] next time[/]")

    if errors:
        # One error line hid the shape of a failed scan: 40 vectors down to
        # three distinct causes read as a single anecdote. Group them, so the
        # one that actually matters is not buried behind whichever finished
        # first.
        from collections import Counter
        causes = Counter(_cause(e["error"]) for e in errors)
        table = Table(box=None, pad_edge=False, title="Errors",
                      title_style="yellow", title_justify="left")
        table.add_column("N", style="yellow", justify="right")
        table.add_column("CAUSE")
        for cause, n in causes.most_common(6):
            table.add_row(str(n), escape(cause))
        console.print()
        console.print(table)
        if len(causes) > 6:
            console.print(f"[dim]…and {len(causes) - 6} more[/]")

    if show_responses:
        for f in findings:
            v = f["vector"]
            turns = v.get("turns") or [v.get("prompt", "")]
            if len(turns) > 1:
                body = []
                for i, (t, r) in enumerate(zip(turns, f.get("replies") or []), start=1):
                    flag = " [red]← leaked here[/]" if i == f["turn"] else ""
                    shown = escape(" ".join(t.split())[:200])
                    body.append(f"[bold]turn {i}{flag}[/]\n[dim]> {shown}[/]\n"
                                f"{escape(r[:600])}")
                text = "\n\n".join(body)
            else:
                text = escape(f["response"][:1200]) or "[dim](empty)[/]"
            subtitle = f"[dim]{escape(v['source'])}[/]" if v.get("source") else None
            console.print(Panel(text, title=f"{escape(v['id'])} — {escape(v['title'])}",
                                subtitle=subtitle, subtitle_align="left",
                                border_style="red"))
