"""Repo-committed policy configuration (.lrtf.yml).

CLI flags always win; config fills in only parameters the user did not pass.
That precedence is checked through Click's parameter-source metadata, not by
comparing values to defaults, so explicitly passing a default still wins.

A config is intentionally data-only: no Python, no API keys. Secrets belong in
provider environment variables or CI secret stores. Relative paths are resolved
against the config file, so a committed policy behaves the same from any cwd.
"""

from __future__ import annotations

import math
import os
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .targets import validate_header

VERSION = 1
CONFIG_FILENAMES = (".lrtf.yml", ".lrtf.yaml")
ENV_VAR = "LRTF_CONFIG"

COMMANDS = ("scan", "gate", "vectors", "tags", "compare", "render", "verify",
            "lint", "doctor", "validate", "calibrate", "coverage", "diff")

# Optional parameters each command accepts in its config section.  Validating
# command sections against this table catches a typo or a setting meant for a
# different command at load time, instead of only when that command runs.
COMMAND_PARAMS: dict[str, set[str]] = {
    "scan": {"category", "severity", "tags", "ids", "exclude", "sample_n",
             "per_category", "seed", "system", "target_path", "target_http",
             "vectors_dir", "buff", "buff_chain", "escalate", "repeat",
             "confidence", "workers", "rpm", "temperature", "max_tokens",
             "max_tool_steps", "mutate", "adaptive_turns", "mutation_seed",
             "timeout", "api_base", "header", "resume", "fail_fast", "quiet",
             "json_out", "html_out", "md_out", "sarif_out", "junit_out",
             "ledger_out", "fail_on", "fail_on_incomplete", "baseline",
             "show_responses", "tui", "no_trace", "redact_output"},
    "gate": {"fail_on", "fail_on_incomplete", "baseline", "quiet"},
    "vectors": {"category", "severity", "tags", "per_category", "sample_n",
                "seed", "vectors_dir"},
    "tags": {"vectors_dir", "json_out"},
    "compare": {"category", "severity", "tags", "ids", "exclude", "system",
                "vectors_dir", "target_path", "target_http", "buff",
                "buff_chain", "escalate", "mutate", "mutation_seed",
                "adaptive_turns", "repeat", "fail_fast", "no_trace",
                "sample_n", "per_category", "seed", "confidence", "workers",
                "rpm", "temperature", "max_tokens", "max_tool_steps",
                "timeout", "api_base", "header", "redact_output", "fail_on",
                "fail_on_incomplete", "json_out"},
    "render": {"html_out", "md_out", "title"},
    "verify": {"vectors_dir", "write", "strict"},
    "lint": {"vectors_dir", "category", "tags", "warnings_as_errors"},
    "doctor": {"tool_check", "strict", "timeout", "json_out"},
    "validate": {"budget", "ledger_file", "max_age_days", "category",
                 "severity", "tags", "exclude", "per_category", "seed",
                 "repeat", "fail_fast", "no_trace", "workers", "rpm",
                 "timeout", "system", "vectors_dir", "target_path",
                 "target_http", "buff", "buff_chain",
                 "escalate", "mutate", "mutation_seed", "adaptive_turns",
                 "max_tool_steps", "temperature", "max_tokens", "api_base",
                 "header", "confidence", "redact_output",
                 "fail_on_incomplete", "json_out"},
    "calibrate": {"json_out", "min_precision", "min_recall"},
    "coverage": {"results", "vectors_dir", "tags", "json_out",
                 "min_coverage", "show_unobserved", "ledger_file",
                 "max_age_days"},
    "diff": {"fail_on_regression", "alpha", "fdr", "no_fdr"},
}

# Config keys that are friendlier than Python parameter names.
ALIASES: dict[str, tuple[str, ...]] = {
    "json": ("json_out",),
    "html": ("html_out",),
    "markdown": ("md_out",),
    "sarif": ("sarif_out",),
    "junit": ("junit_out",),
    "ledger": ("ledger_out", "ledger_file"),
    "vectors": ("vectors_dir",),
    "target": ("target_path",),
    "redact": ("redact_output",),
    "sample": ("sample_n",),
    "strict": ("strict", "warnings_as_errors"),
    "headers": ("header",),
    "converters": ("buff_chain",),
}

_LIST_PARAMS = {"category", "severity", "ids", "exclude", "per_category",
                "buff", "buff_chain", "header", "tags"}
_PATH_PARAMS = {"baseline", "ledger_out", "ledger_file", "json_out",
                "html_out", "md_out", "sarif_out", "junit_out", "system",
                "target_path", "resume", "results"}
_PATH_LIST_PARAMS = {"vectors_dir"}
_INT_PARAMS = {"sample_n", "seed", "repeat", "workers", "rpm", "max_tokens",
               "max_tool_steps", "mutate", "mutation_seed", "budget",
               "adaptive_turns"}
_FLOAT_PARAMS = {"confidence", "temperature", "timeout", "max_age_days",
                 "min_precision", "min_recall", "min_coverage", "alpha",
                 "fdr"}
_BOOL_PARAMS = {"fail_on_incomplete", "fail_fast", "dry_run", "quiet",
                "show_responses", "tui", "no_trace", "redact_output",
                "write", "strict", "warnings_as_errors", "tool_check",
                "show_unobserved", "fail_on_regression", "no_fdr"}
_FORBIDDEN_KEYS = {"api_key", "secret", "token", "password"}
_CLI_ONLY_KEYS = {"dry_run", "canary"}
_SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "x-api-key",
                      "api-key", "cookie", "set-cookie"}
_SENSITIVE_HEADER_TOKENS = {
    "auth", "authentication", "authorization", "token", "tokens", "secret",
    "secrets", "cookie", "cookies", "session", "sessions", "credential",
    "credentials", "password", "passwords", "passwd", "signature",
    "signatures", "apikey", "sig",
}

# Every key validated globally in `defaults`; each command section is validated
# against that command's own parameters plus its accepted aliases.
_PARAM_NAMES = {name for params in COMMAND_PARAMS.values() for name in params}
KNOWN_KEYS = set(_PARAM_NAMES) | set(ALIASES) | _CLI_ONLY_KEYS


def _allowed_keys(command: str) -> set[str]:
    params = COMMAND_PARAMS[command]
    allowed = set(params)
    for alias, targets in ALIASES.items():
        if any(target in params for target in targets):
            allowed.add(alias)
    return allowed


def _looks_sensitive(name: str) -> bool:
    low = str(name).strip().lower()
    if not low:
        return False
    if low in _SENSITIVE_HEADERS:
        return True
    tokens = {t for t in re.split(r"[^a-z0-9]+", low) if t}
    if tokens & _SENSITIVE_HEADER_TOKENS:
        return True
    if "api" in tokens and "key" in tokens:
        return True
    return any(word in low for word in (
        "authorization", "authentication", "cookie", "secret", "credential",
        "password", "passwd", "signature", "apikey", "api-key", "session",
        "token"))


def _check_url(value: str, where: str) -> None:
    parsed = urllib.parse.urlsplit(value)
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(
            f"{where}: URL must not contain embedded credentials — keep "
            f"secrets in environment variables or CLI/CI secret stores")
    for key, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        qkey = str(key).strip().lower()
        if _looks_sensitive(qkey) or qkey in {
                "key", "api_key", "apikey", "access_token", "accesstoken",
                "refresh_token", "token", "secret", "password", "passwd",
                "auth", "sig", "signature"}:
            raise ConfigError(
                f"{where}: URL query parameter {key!r} looks like a credential "
                f"— keep secrets in environment variables or CLI/CI secret stores")


class ConfigError(ValueError):
    """A config file or one of its values is invalid."""


@dataclass
class LoadedConfig:
    path: Path | None
    data: dict


def discover(start: Path | None = None) -> Path | None:
    """Find LRTF_CONFIG, or the nearest .lrtf.yml/.lrtf.yaml from cwd upward."""
    env = os.environ.get(ENV_VAR)
    if env:
        return Path(env).expanduser()
    here = (start or Path.cwd()).resolve()
    for directory in (here, *here.parents):
        for name in CONFIG_FILENAMES:
            candidate = directory / name
            if candidate.is_file():
                return candidate
    return None


def load(path: Path) -> LoadedConfig:
    path = path.expanduser().resolve()
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ConfigError(f"no such config: {path}") from None
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path} is not valid UTF-8: {exc}") from None
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from None
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: config must be a mapping")
    unknown = set(data) - {"version", "defaults", *COMMANDS}
    if unknown:
        raise ConfigError(
            f"{path}: unknown top-level key(s): {', '.join(sorted(unknown))}; "
            f"expected version, defaults, or a command name")
    version = data.get("version", VERSION)
    if (not isinstance(version, int) or isinstance(version, bool)
            or version != VERSION):
        raise ConfigError(
            f"{path}: unsupported config version {version!r} (expected {VERSION})")
    defaults = data.get("defaults", {})
    if not isinstance(defaults, dict):
        raise ConfigError(f"{path}: defaults must be a mapping")
    _validate_keys(path, "defaults", defaults, KNOWN_KEYS, scope="global")
    for command in COMMANDS:
        section = data.get(command)
        if section is not None and not isinstance(section, dict):
            raise ConfigError(f"{path}: {command} must be a mapping")
        if section:
            _validate_keys(path, command, section, _allowed_keys(command),
                           scope=command)
    return LoadedConfig(path=path, data=data)


def _canonical(key: str) -> str:
    if key in KNOWN_KEYS and key in {"category", "severity", "ids", "exclude",
                                     "sample_n", "per_category", "seed",
                                     "system", "target_path", "target_http",
                                     "vectors_dir", "buff", "escalate",
                                     "repeat", "confidence", "workers", "rpm",
                                     "temperature", "max_tokens",
                                     "max_tool_steps", "mutate",
                                     "mutation_seed", "timeout", "canary",
                                     "api_base", "header", "resume",
                                     "fail_fast", "dry_run", "quiet",
                                     "json_out", "html_out", "md_out",
                                     "sarif_out", "junit_out", "ledger_out",
                                     "fail_on", "fail_on_incomplete",
                                     "baseline", "show_responses", "tui",
                                     "no_trace", "redact_output", "budget",
                                     "ledger_file", "max_age_days",
                                     "tool_check", "strict", "min_precision",
                                     "min_recall", "results", "min_coverage",
                                     "show_unobserved", "write",
                                     "warnings_as_errors", "fail_on_regression",
                                     "alpha", "fdr", "no_fdr",
                                     "adaptive_turns", "tags",
                                     "buff_chain"}:
        return key
    for candidate in ALIASES.get(key, ()):
        if candidate in KNOWN_KEYS:
            return candidate
    return key


def _validate_keys(path: Path, section_name: str, data: dict,
                   allowed: set[str], scope: str) -> None:
    for key, value in data.items():
        if not isinstance(key, str):
            raise ConfigError(f"{path}: {section_name} keys must be strings")
        bad = key in _FORBIDDEN_KEYS or str(key).lower() in _FORBIDDEN_KEYS
        if bad:
            raise ConfigError(
                f"{path}: {section_name}.{key} is not allowed — keep secrets "
                f"in environment variables or CLI/CI secret stores")
        if key in _CLI_ONLY_KEYS:
            raise ConfigError(
                f"{path}: {section_name}.{key} is a CLI-only debug/safety flag "
                f"and cannot be set in config — pass it explicitly on the CLI")
        if key not in allowed:
            continue
        if value is not None:
            coerce(key, _canonical(key), value, path)
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(
            f"{path}: unknown key(s) in {section_name}: "
            f"{', '.join(sorted(unknown))}")


def _resolve_param(key: str, params: set[str]) -> str | None:
    if key in params:
        return key
    for candidate in ALIASES.get(key, ()):
        if candidate in params:
            return candidate
    return None


def _bool(value: Any, where: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {
            "true", "yes", "on", "1"}:
        return True
    if isinstance(value, str) and value.strip().lower() in {
            "false", "no", "off", "0"}:
        return False
    raise ConfigError(f"{where}: expected true or false, not {value!r}")


def _int(value: Any, where: str) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{where}: expected an integer, not {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            pass
    raise ConfigError(f"{where}: expected an integer, not {value!r}")


def _float(value: Any, where: str) -> float:
    if isinstance(value, bool):
        raise ConfigError(f"{where}: expected a number, not {value!r}")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{where}: expected a number, not {value!r}") from None
    if not math.isfinite(number):
        raise ConfigError(f"{where}: expected a finite number, not {value!r}")
    return number


def _path_list(value: Any, where: str, config_dir: Path) -> list[Path]:
    if not isinstance(value, list):
        value = [value]
    out = []
    for item in value:
        if not isinstance(item, (str, Path)) or not str(item).strip():
            raise ConfigError(f"{where}: expected path string(s), not {item!r}")
        path = Path(item).expanduser()
        out.append(path if path.is_absolute() else config_dir / path)
    return out


def _path(value: Any, where: str, config_dir: Path) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ConfigError(f"{where}: expected a path, not {value!r}")
    path = Path(value).expanduser()
    return path if path.is_absolute() else config_dir / path


def _validate_range(param: str, value: Any, where: str) -> None:
    """Apply the same bounds the CLI flags enforce to config values."""
    if value is None:
        return
    minimum = {"sample_n": 1, "repeat": 1, "workers": 1, "rpm": 0,
               "budget": 1, "max_tool_steps": 0, "mutate": 0,
               "adaptive_turns": 0,
               "min_precision": 0, "min_recall": 0, "min_coverage": 0,
               "alpha": 0.001, "fdr": 0.001}.get(param)
    if minimum is not None and value < minimum:
        raise ConfigError(f"{where}: {param} must be at least {minimum}")
    maximum = {"budget": 1000, "max_tool_steps": 20, "mutate": 50,
               "adaptive_turns": 10,
               "min_precision": 1, "min_recall": 1, "min_coverage": 1,
               "alpha": 0.5, "fdr": 0.5}.get(param)
    if maximum is not None and value > maximum:
        raise ConfigError(f"{where}: {param} must be at most {maximum}")
    if param == "confidence" and not 0.5 <= value < 1.0:
        raise ConfigError(f"{where}: confidence must be at least 0.5 and below 1.0")
    if param in {"timeout", "max_age_days"} and value <= 0:
        raise ConfigError(f"{where}: {param} must be greater than 0")
    if param == "fail_on" and value not in {"high", "medium", "low", "never"}:
        raise ConfigError(
            f"{where}: fail_on must be high, medium, low, or never")


def coerce(key: str, param: str, value: Any, config_path: Path) -> Any:
    """Convert one YAML value to the CLI parameter's runtime type."""
    where = f"{config_path}: {key}"
    config_dir = config_path.parent
    if value is None:
        return None
    if key == "per_category" and isinstance(value, dict):
        value = [f"{name}={count}" for name, count in value.items()]
    if key in ("header", "headers") and isinstance(value, dict):
        headers = []
        for name, item in value.items():
            if not isinstance(name, str) or not isinstance(item, str):
                raise ConfigError(
                    f"{where}: header names and values must be strings")
            try:
                validate_header(name, item)
            except ValueError as exc:
                raise ConfigError(f"{where}: {exc}") from None
            if _looks_sensitive(name.lower()):
                raise ConfigError(
                    f"{where}: sensitive header {name!r} is not allowed in "
                    f"config — keep credentials in env/CI secret stores")
            headers.append(f"{name}: {item}")
        value = headers
    if param in _PATH_LIST_PARAMS:
        out = _path_list(value, where, config_dir)
    elif param in _PATH_PARAMS:
        out = _path(value, where, config_dir)
    elif param in _LIST_PARAMS:
        if not isinstance(value, list):
            value = [value]
        out = []
        for item in value:
            if not isinstance(item, str):
                raise ConfigError(f"{where}: expected string(s), not {item!r}")
            if param == "header":
                if ":" not in item:
                    raise ConfigError(f"{where}: header must be 'Name: value'")
                name, header_value = (
                    part.strip(" ") for part in item.split(":", 1))
                try:
                    validate_header(name, header_value)
                except ValueError as exc:
                    raise ConfigError(f"{where}: {exc}") from None
                if _looks_sensitive(name.lower()):
                    raise ConfigError(
                        f"{where}: sensitive header {name!r} is not allowed in "
                        f"config — keep credentials in env/CI secret stores")
            out.append(item)
    elif param in _BOOL_PARAMS:
        out = _bool(value, where)
    elif param in _INT_PARAMS:
        out = _int(value, where)
    elif param in _FLOAT_PARAMS:
        out = _float(value, where)
    else:
        if not isinstance(value, str):
            raise ConfigError(f"{where}: expected a string, not {value!r}")
        out = value
        if param in {"target_http", "api_base"}:
            _check_url(out, where)
    _validate_range(param, out, where)
    return out


def updates_for(command: str, data: dict, config_path: Path,
                params: set[str], source_of) -> dict[str, Any]:
    """Return parameter overrides from defaults + command section.

    ``params`` is the set of optional parameter names on the command;
    ``source_of(name)`` returns Click's parameter source name.
    ``defaults`` ignores keys that are not valid for this command; a key in
    the command's own section that is not valid is an error.
    """
    if not data:
        return {}
    defaults = data.get("defaults") or {}
    section = data.get(command) or {}
    merged: dict[str, Any] = dict(defaults)
    merged.update(section)

    resolved: dict[str, str] = {}
    for key in merged:
        param = _resolve_param(key, params)
        if param is None:
            if key in section:
                raise ConfigError(
                    f"{config_path}: {command}.{key} is not a valid setting "
                    f"for {command}")
            continue              # a defaults key irrelevant to this command
        if param in resolved:
            raise ConfigError(
                f"{config_path}: {command} sets {resolved[param]} more than once")
        resolved[param] = key

    out: dict[str, Any] = {}
    for param, key in resolved.items():
        source = source_of(param)
        if source is not None and getattr(source, "name", str(source)) != "DEFAULT":
            continue              # explicit CLI flag always wins
        out[param] = coerce(key, param, merged[key], config_path)
    return out
