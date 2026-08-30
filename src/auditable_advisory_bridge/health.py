from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 3
DEFAULT_TARGET_MODEL = "gpt-5.6-sol"
HEALTH_STATES = frozenset({"pass", "degraded", "blocked", "unknown"})
ISSUE_CODES = frozenset(
    {
        "MODEL_MISMATCH",
        "APP_SERVER_VERSION_MISMATCH",
        "NMEM_INDEX_NOT_READY",
        "CHATGPT_AUTH_UNVERIFIED",
        "SESSION_LOCKED",
        "SESSION_CORRUPT",
        "SOURCE_BLOCKED",
        "RETURN_NOT_FOUND",
        "STATE_MIGRATION_CONFLICT",
    }
)

_GOOD_STATES = {
    "available",
    "connected",
    "healthy",
    "ok",
    "pass",
    "passed",
    "reachable",
    "ready",
    "running",
    "success",
    "succeeded",
    "true",
    "verified",
}
_BAD_STATES = {
    "blocked",
    "disconnected",
    "down",
    "error",
    "failed",
    "failure",
    "not_ready",
    "offline",
    "timeout",
    "timed_out",
    "unavailable",
    "unhealthy",
    "unreachable",
    "false",
}
_TERM_NOISE = re.compile(r"(?i)(?:TERM(?: environment variable)?(?: is)?(?: not set|=dumb)|terminal type dumb)")
_VERSION = re.compile(r"(?<!\d)(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9_.-]+)?)(?!\d)")
_MODEL_KEYS = {
    "active_model",
    "current_model",
    "default_model",
    "model",
    "selected_model",
}


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Normalized result returned by a health probe runner."""

    command: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str = ""
    duration_ms: int = 0


Runner = Callable[[tuple[str, ...], float], CommandResult | subprocess.CompletedProcess[str] | Mapping[str, Any]]


@dataclass(slots=True)
class _Probe:
    name: str
    command: tuple[str, ...]
    timeout: float
    attempts: int
    result: CommandResult
    term_only_failure: bool = False

    @property
    def succeeded(self) -> bool:
        return self.result.returncode == 0 and not self.result.timed_out

    @property
    def usable(self) -> bool:
        return self.succeeded or (self.term_only_failure and _parse_json(self.result.stdout) is not None)


def subprocess_runner(command: tuple[str, ...], timeout: float) -> CommandResult:
    """Run one bounded, read-only probe without raising on command failure."""

    started = time.monotonic()
    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            check=False,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout or ""
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr or ""
        return CommandResult(
            command=command,
            returncode=None,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
            error=f"probe timed out after {timeout:g}s",
            duration_ms=round((time.monotonic() - started) * 1000),
        )
    except OSError as exc:
        return CommandResult(
            command=command,
            returncode=None,
            error=f"{type(exc).__name__}: {exc}",
            duration_ms=round((time.monotonic() - started) * 1000),
        )
    return CommandResult(
        command=command,
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
        duration_ms=round((time.monotonic() - started) * 1000),
    )


def _normalize_result(command: tuple[str, ...], value: Any) -> CommandResult:
    if isinstance(value, CommandResult):
        return value
    if isinstance(value, subprocess.CompletedProcess):
        return CommandResult(
            command=command,
            returncode=value.returncode,
            stdout=str(value.stdout or ""),
            stderr=str(value.stderr or ""),
        )
    if isinstance(value, Mapping):
        return CommandResult(
            command=command,
            returncode=value.get("returncode"),
            stdout=str(value.get("stdout") or ""),
            stderr=str(value.get("stderr") or ""),
            timed_out=bool(value.get("timed_out", False)),
            error=str(value.get("error") or ""),
            duration_ms=int(value.get("duration_ms") or 0),
        )
    raise TypeError(f"runner returned unsupported result: {type(value).__name__}")


def _is_term_only_failure(result: CommandResult) -> bool:
    if result.returncode == 0 or result.timed_out or result.error:
        return False
    payload = _parse_json(result.stdout)
    if isinstance(payload, Mapping):
        checks = payload.get("checks")
        if isinstance(checks, Mapping):
            failures: list[tuple[str, Mapping[str, Any]]] = []
            for check_id, value in checks.items():
                if not isinstance(value, Mapping):
                    continue
                if str(value.get("status", "")).strip().lower() in {
                    "blocked",
                    "error",
                    "fail",
                    "failed",
                }:
                    failures.append((str(check_id), value))
            if failures and all(check_id.startswith("terminal.") for check_id, _ in failures):
                failure_text = json.dumps(failures, ensure_ascii=False)
                if _TERM_NOISE.search(failure_text):
                    return True

    combined = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    if not combined or not _TERM_NOISE.search(combined):
        return False
    remainder = _TERM_NOISE.sub("", combined)
    remainder = re.sub(r"[\s:;,.()\[\]_-]+", "", remainder)
    return not remainder


def _run_probe(
    name: str,
    command: Sequence[str],
    *,
    runner: Runner,
    timeout: float,
    retries: int,
) -> _Probe:
    normalized_command = tuple(command)
    last = CommandResult(normalized_command, None, error="probe did not run")
    attempts = 0
    term_only = False
    for attempt in range(retries + 1):
        attempts = attempt + 1
        try:
            last = _normalize_result(normalized_command, runner(normalized_command, timeout))
        except subprocess.TimeoutExpired as exc:
            last = CommandResult(
                normalized_command,
                None,
                stdout=str(exc.stdout or ""),
                stderr=str(exc.stderr or ""),
                timed_out=True,
                error=f"probe timed out after {timeout:g}s",
            )
        except OSError as exc:
            last = CommandResult(normalized_command, None, error=f"{type(exc).__name__}: {exc}")
        if last.returncode == 0 and not last.timed_out:
            break
        term_only = _is_term_only_failure(last)
        if term_only:
            break
    return _Probe(name, normalized_command, timeout, attempts, last, term_only)


def _parse_json(text: str) -> Any | None:
    try:
        return json.loads(text, strict=False)
    except (json.JSONDecodeError, TypeError):
        return None


def _walk(value: Any, path: tuple[str, ...] = ()) -> Sequence[tuple[tuple[str, ...], Any]]:
    rows: list[tuple[tuple[str, ...], Any]] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_path = (*path, str(key).lower())
            rows.append((child_path, child))
            rows.extend(_walk(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = (*path, str(index))
            rows.append((child_path, child))
            rows.extend(_walk(child, child_path))
    return rows


def _state(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, Mapping):
        for key in ("reachable", "ready", "authenticated", "healthy", "connected", "status", "state"):
            if key in value:
                parsed = _state(value[key])
                if parsed is not None:
                    return parsed
        return None
    if value is None:
        return None
    normalized = re.sub(r"[\s-]+", "_", str(value).strip().lower())
    if normalized in _GOOD_STATES:
        return True
    if normalized in _BAD_STATES:
        return False
    return None


def _find_value(data: Any, keys: set[str]) -> Any | None:
    for path, value in _walk(data):
        if path and path[-1] in keys and not isinstance(value, (Mapping, list)):
            return value
    return None


def _find_model(data: Any) -> str | None:
    value = _find_value(data, _MODEL_KEYS)
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    return candidate if candidate and len(candidate) < 128 else None


def _find_version(text: str, data: Any | None = None) -> str | None:
    if data is not None:
        value = _find_value(data, {"cli_version", "version", "app_server_version"})
        if value is not None:
            match = _VERSION.search(str(value))
            if match:
                return match.group(1)
    match = _VERSION.search(text)
    return match.group(1) if match else None


def _transport_state(data: Any, transport: str) -> bool | None:
    states: list[bool] = []
    for path, value in _walk(data):
        joined = ".".join(path)
        if transport == "websocket":
            matches = "websocket" in joined or "responses_ws" in joined
        else:
            matches = ("http" in joined or "provider_reachability" in joined) and "websocket" not in joined
        if not matches or isinstance(value, (Mapping, list)):
            continue
        parsed = _state(value)
        if parsed is not None:
            states.append(parsed)
    if True in states:
        return True
    if False in states:
        return False
    return None


def _authenticated(data: Any) -> bool | None:
    value = _find_value(data, {"authenticated", "authentication_status", "auth_status"})
    parsed = _state(value)
    if parsed is not None:
        return parsed
    if isinstance(data, Mapping):
        checks = data.get("checks")
        auth = checks.get("auth.credentials") if isinstance(checks, Mapping) else None
        if isinstance(auth, Mapping):
            return _state(auth.get("status"))
    return None


def _configured_model(environment: Mapping[str, str]) -> str | None:
    codex_home = Path(environment.get("CODEX_HOME") or Path.home() / ".codex")
    config_path = codex_home / "config.toml"
    try:
        payload = tomllib.loads(config_path.read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    model = payload.get("model") if isinstance(payload, Mapping) else None
    return str(model).strip() if model else None


def _probe_summary(probe: _Probe, *, full: bool) -> dict[str, Any]:
    if probe.usable:
        status = "pass"
    elif probe.term_only_failure:
        status = "unknown"
    else:
        status = "blocked"
    summary: dict[str, Any] = {
        "status": status,
        "command": list(probe.command),
        "attempts": probe.attempts,
        "timeout_seconds": probe.timeout,
        "returncode": probe.result.returncode,
        "timed_out": probe.result.timed_out,
    }
    if full:
        parsed = _parse_json(probe.result.stdout)
        summary.update(
            {
                "duration_ms": probe.result.duration_ms,
                "stdout_bytes": len(probe.result.stdout.encode(errors="replace")),
                "stderr_bytes": len(probe.result.stderr.encode(errors="replace")),
                "parsed_json": parsed is not None,
                "error": probe.result.error or None,
                "term_only_failure": probe.term_only_failure,
            }
        )
    return summary


def _issue(
    code: str,
    severity: str,
    component: str,
    message: str,
    remediation: str,
    evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "component": component,
        "message": message,
        "remediation": remediation,
        "evidence": dict(evidence or {}),
    }


def _probe_failure_issue(probe: _Probe, *, code: str, component: str) -> dict[str, Any] | None:
    if probe.succeeded or probe.term_only_failure:
        return None
    return _issue(
        code,
        "error",
        component,
        f"Required probe failed: {' '.join(probe.command)}",
        "Run the command directly and resolve its timeout, availability, or non-zero exit.",
        {
            "returncode": probe.result.returncode,
            "timed_out": probe.result.timed_out,
            "attempts": probe.attempts,
            "error": probe.result.error or None,
        },
    )


def _route(
    status: str,
    *,
    installed: bool | None,
    configured: bool | None,
    reachable: bool | None,
    authenticated: bool | None,
    round_trip_verified: bool | None,
    checks: Mapping[str, Any],
) -> dict[str, Any]:
    if status not in HEALTH_STATES:
        raise ValueError(f"invalid health state: {status}")
    return {
        "status": status,
        "installed": installed,
        "configured": configured,
        "reachable": reachable,
        "authenticated": authenticated,
        "round_trip_verified": round_trip_verified,
        "checks": dict(checks),
    }


def collect_health(
    *,
    mode: str = "status",
    required_routes: Sequence[str] = (),
    runner: Runner | None = None,
    target_model: str = DEFAULT_TARGET_MODEL,
    expected_app_server_version: str | None = None,
    environ: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Collect fast status or full doctor data without mutating external state.

    ``status`` probes only the local core unless an optional route is explicitly
    required. ``doctor`` probes the core and all optional routes and permits
    three retries (four total attempts) for transient read-probe failures.
    """

    if mode not in {"status", "doctor"}:
        raise ValueError("mode must be 'status' or 'doctor'")
    runner = runner or subprocess_runner
    live_environment = environ is None
    environment = dict(os.environ if live_environment else environ)
    full = mode == "doctor"
    requirements = {str(route).strip().lower().replace("-", "_") for route in required_routes}
    supported_requirements = {"core", "advisory", "transport", "relay"}
    unsupported = requirements - supported_requirements
    if unsupported:
        raise ValueError(f"unsupported required route: {sorted(unsupported)[0]}")
    probe_relay = full or "relay" in requirements
    probe_transport = full or "transport" in requirements
    retries = 3 if full else 0
    default_timeout = 5.0 if full else 2.0

    specs: list[tuple[str, tuple[str, ...], float, int]] = [
        ("codex_cli_version", ("codex", "--version"), default_timeout, retries),
        (
            "app_server_version",
            ("codex", "app-server", "daemon", "version"),
            default_timeout,
            retries,
        ),
    ]
    if probe_relay:
        specs.append(("nmem_status", ("nmem", "--json", "status"), 8.0 if full else 3.0, retries))
    if probe_transport:
        specs.append(
            (
                "source_transport_status",
                ("advisory-bridge", "transport", "status"),
                8.0 if full else 3.0,
                retries,
            )
        )
    if full:
        specs.append(("codex_doctor", ("codex", "doctor", "--json"), 30.0, 1))

    probes = {
        name: _run_probe(
            name,
            command,
            runner=runner,
            timeout=timeout,
            retries=probe_retries,
        )
        for name, command, timeout, probe_retries in specs
    }
    issues: list[dict[str, Any]] = []

    cli_probe = probes["codex_cli_version"]
    app_probe = probes["app_server_version"]
    doctor_probe = probes.get("codex_doctor")
    doctor_data = _parse_json(doctor_probe.result.stdout) if doctor_probe and doctor_probe.usable else None
    cli_data = _parse_json(cli_probe.result.stdout) if cli_probe.succeeded else None
    app_data = _parse_json(app_probe.result.stdout) if app_probe.succeeded else None
    cli_version = _find_version(cli_probe.result.stdout, cli_data) if cli_probe.succeeded else None
    app_version = _find_version(app_probe.result.stdout, app_data) if app_probe.succeeded else None
    observed_model = _find_model(doctor_data)
    if observed_model is None:
        observed_model = environment.get("CODEX_MODEL") or environment.get("OPENAI_MODEL")
    if observed_model is None and live_environment:
        observed_model = _configured_model(environment)
    expected_version = expected_app_server_version or cli_version

    core_status = "pass"
    cli_failure = _probe_failure_issue(cli_probe, code="CODEX_CLI_UNAVAILABLE", component="core")
    if cli_failure:
        issues.append(cli_failure)
        core_status = "blocked"
    app_failure = _probe_failure_issue(
        app_probe,
        code="APP_SERVER_VERSION_UNVERIFIED",
        component="core",
    )
    if app_failure:
        app_failure["severity"] = "warning"
        issues.append(app_failure)
        if core_status != "blocked":
            core_status = "degraded"
    if expected_version and app_version and expected_version != app_version:
        issues.append(
            _issue(
                "APP_SERVER_VERSION_MISMATCH",
                "error",
                "core",
                f"Codex CLI {expected_version} and app-server {app_version} do not match.",
                "Restart or upgrade the managed app-server until its version matches the CLI.",
                {"cli_version": expected_version, "app_server_version": app_version},
            )
        )
        core_status = "blocked"
    if observed_model and observed_model != target_model:
        issues.append(
            _issue(
                "MODEL_MISMATCH",
                "error",
                "core",
                f"Observed model {observed_model} does not match target {target_model}.",
                "Set the sole default Codex model to the target model and rerun doctor.",
                {"target_model": target_model, "observed_model": observed_model},
            )
        )
        core_status = "blocked"

    http_state: bool | None = None
    websocket_state: bool | None = None
    codex_authenticated: bool | None = None
    if full and doctor_probe:
        if not doctor_probe.usable:
            doctor_failure = _probe_failure_issue(
                doctor_probe,
                code="CODEX_DOCTOR_FAILED",
                component="core",
            )
            if doctor_failure:
                issues.append(doctor_failure)
                core_status = "blocked"
            elif doctor_probe.term_only_failure and core_status == "pass":
                core_status = "unknown"
        else:
            http_state = _transport_state(doctor_data, "http")
            websocket_state = _transport_state(doctor_data, "websocket")
            codex_authenticated = _authenticated(doctor_data)
            if http_state is False and websocket_state is True:
                issues.append(
                    _issue(
                        "HTTP_TRANSPORT_DEGRADED",
                        "warning",
                        "core.network",
                        "HTTP transport failed while Responses WebSocket remained healthy.",
                        "Keep the working WebSocket path and investigate HTTP reachability separately.",
                        {"http": False, "responses_websocket": True},
                    )
                )
                if core_status == "pass":
                    core_status = "degraded"
            elif http_state is False and websocket_state is False:
                issues.append(
                    _issue(
                        "CODEX_NETWORK_UNREACHABLE",
                        "error",
                        "core.network",
                        "Both HTTP and Responses WebSocket transports failed.",
                        "Restore at least one Codex transport and rerun doctor.",
                        {"http": False, "responses_websocket": False},
                    )
                )
                core_status = "blocked"
            elif http_state is False:
                issues.append(
                    _issue(
                        "HTTP_TRANSPORT_UNAVAILABLE",
                        "warning",
                        "core.network",
                        "HTTP transport failed and WebSocket state could not be verified.",
                        "Verify the Responses WebSocket path before treating Codex as offline.",
                        {"http": False, "responses_websocket": websocket_state},
                    )
                )
                if core_status == "pass":
                    core_status = "degraded"
            if codex_authenticated is False:
                issues.append(
                    _issue(
                        "CODEX_AUTH_UNAVAILABLE",
                        "error",
                        "core.auth",
                        "Codex authentication is explicitly unavailable.",
                        "Restore Codex authentication and rerun doctor without recording credentials.",
                    )
                )
                core_status = "blocked"

    core = _route(
        core_status,
        installed=cli_probe.succeeded,
        configured=observed_model is not None,
        reachable=(http_state is True or websocket_state is True) if full else cli_probe.succeeded,
        authenticated=codex_authenticated,
        round_trip_verified=websocket_state if full else None,
        checks={
            name: _probe_summary(probe, full=full)
            for name, probe in probes.items()
            if name in {"codex_cli_version", "app_server_version", "codex_doctor"}
        },
    )

    if probe_relay:
        nmem_probe = probes["nmem_status"]
        nmem_data = _parse_json(nmem_probe.result.stdout) if nmem_probe.succeeded else None
        nmem_top = _state(nmem_data.get("status")) if isinstance(nmem_data, Mapping) else None
        search_status = None
        action_required = None
        if isinstance(nmem_data, Mapping):
            search = nmem_data.get("search_index")
            if isinstance(search, Mapping):
                search_status = _state(search.get("status"))
                action_required = search.get("action_required")
            if search_status is None:
                database_status = _state(nmem_data.get("database"))
                embedding = nmem_data.get("embedding")
                embedding_degraded = (
                    embedding.get("degraded") if isinstance(embedding, Mapping) else None
                )
                if database_status is True and embedding_degraded is False:
                    search_status = True
                elif database_status is False or embedding_degraded is True:
                    search_status = False
            if action_required is None:
                action_required = nmem_data.get("action_required")
        action_blocks = bool(action_required) and str(action_required).strip().lower() not in {
            "false",
            "none",
            "no",
            "null",
        }
        if not nmem_probe.succeeded:
            relay_status = "blocked" if not nmem_probe.term_only_failure else "unknown"
            if not nmem_probe.term_only_failure:
                issue = _probe_failure_issue(
                    nmem_probe,
                    code="NMEM_UNREACHABLE",
                    component="routes.relay",
                )
                if issue:
                    issues.append(issue)
        elif nmem_top is False:
            relay_status = "blocked"
            issues.append(
                _issue(
                    "NMEM_UNREACHABLE",
                    "error",
                    "routes.relay",
                    "Nowledge Mem reported an unhealthy top-level status.",
                    "Repair nmem availability before using Relay.",
                )
            )
        elif search_status is False or action_blocks:
            relay_status = "blocked"
            issues.append(
                _issue(
                    "NMEM_INDEX_NOT_READY",
                    "error",
                    "routes.relay",
                    "Nowledge Mem is available but its search index is not ready.",
                    "Follow nmem action_required guidance or rebuild the index, then rerun health.",
                    {"search_index_ready": search_status, "action_required": action_required},
                )
            )
        elif nmem_top is True and search_status is True:
            relay_status = "pass"
        else:
            relay_status = "unknown"
        relay = _route(
            relay_status,
            installed=nmem_probe.result.returncode is not None,
            configured=nmem_probe.succeeded,
            reachable=nmem_top,
            authenticated=None,
            round_trip_verified=None,
            checks={"nmem_status": _probe_summary(nmem_probe, full=full)},
        )
    else:
        relay_status = "unknown"
        relay = _route(
            "unknown",
            installed=None,
            configured=None,
            reachable=None,
            authenticated=None,
            round_trip_verified=None,
            checks={},
        )

    if full or "advisory" in requirements:
        issues.append(
            _issue(
                "CHATGPT_AUTH_UNVERIFIED",
                "info",
                "routes.advisory",
                "ChatGPT advisory authentication is not verified by local Codex health probes.",
                "Complete a non-disruptive authenticated Advisory round trip before claiming route readiness.",
            )
        )
    advisory = _route(
        "unknown",
        installed=True,
        configured=None,
        reachable=None,
        authenticated=None,
        round_trip_verified=None,
        checks={},
    )

    if probe_transport:
        transport_probe = probes["source_transport_status"]
        transport_data = _parse_json(transport_probe.result.stdout) if transport_probe.usable else None
        if not transport_probe.usable or not isinstance(transport_data, Mapping):
            transport_status = "blocked"
            issue = _probe_failure_issue(
                transport_probe,
                code="SOURCE_TRANSPORT_STATUS_FAILED",
                component="routes.transport",
            )
            if issue:
                issues.append(issue)
            installed = configured = reachable = authenticated = None
        else:
            observed_transport_status = str(transport_data.get("status", "unknown"))
            vendor_data = transport_data.get("vendored_source")
            installed = (
                vendor_data.get("status") == "pass" if isinstance(vendor_data, Mapping) else None
            )
            configured = bool(transport_data.get("private_config_present"))
            reachable = isinstance(transport_data.get("running_health"), Mapping)
            authenticated = bool(transport_data.get("login_verified"))
            if observed_transport_status == "blocked":
                transport_status = "blocked"
                issues.append(
                    _issue(
                        "SOURCE_TRANSPORT_BLOCKED",
                        "error",
                        "routes.transport",
                        "The pinned source transport reported an integrity or private-runtime blocker.",
                        "Run advisory-bridge transport status and repair the exact reported issue.",
                        {"issues": transport_data.get("issues", [])},
                    )
                )
            elif observed_transport_status == "running" and reachable and authenticated:
                transport_status = "pass"
            else:
                transport_status = "unknown"
        transport_route = _route(
            transport_status,
            installed=installed,
            configured=configured,
            reachable=reachable,
            authenticated=authenticated,
            round_trip_verified=None,
            checks={"source_transport_status": _probe_summary(transport_probe, full=full)},
        )
    else:
        transport_status = "unknown"
        transport_route = _route(
            "unknown",
            installed=None,
            configured=None,
            reachable=None,
            authenticated=None,
            round_trip_verified=None,
            checks={},
        )

    if core_status == "blocked":
        overall = "blocked"
    elif core_status == "unknown":
        overall = "unknown"
    elif core_status == "degraded":
        overall = "degraded"
    elif full:
        overall = "degraded" if "blocked" in {relay_status, transport_status} else "pass"
    else:
        selected_statuses = [
            route_status
            for route, route_status in {
                "advisory": "unknown",
                "transport": transport_status,
                "relay": relay_status,
            }.items()
            if route in requirements
        ]
        if any(status in {"blocked", "degraded"} for status in selected_statuses):
            overall = "degraded"
        elif any(status == "unknown" for status in selected_statuses):
            overall = "unknown"
        else:
            overall = "pass"

    generated_at = now or datetime.now(UTC)
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=UTC)
    generated_at = generated_at.astimezone(UTC)
    selected_route_statuses = [
        {"advisory": "unknown", "transport": transport_status, "relay": relay_status}[route]
        for route in sorted(requirements - {"core"})
    ]
    if not selected_route_statuses:
        selected_route_ready: bool | None = None
    elif all(status == "pass" for status in selected_route_statuses):
        selected_route_ready = True
    elif any(status in {"blocked", "degraded"} for status in selected_route_statuses):
        selected_route_ready = False
    else:
        selected_route_ready = None
    core_release_ready = core_status in {"pass", "degraded"}
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "mode": mode,
        "target_model": target_model,
        "observed_model": observed_model,
        "overall": overall,
        "core_release_ready": core_release_ready,
        "selected_route_ready": selected_route_ready,
        "single_session_completion_verified": False,
        "release_ready": core_release_ready,
        "release_ready_scope": "deprecated_alias_for_core_release_ready",
        "core": core,
        "routes": {
            "advisory": advisory,
            "transport": transport_route,
            "relay": relay,
        },
        "issues": issues,
    }


def exit_code(report: Mapping[str, Any], require: str | None = None) -> int:
    """Map health state to the CLI contract: 0 pass, 1 degraded/pending, 2 blocked."""

    core = report.get("core")
    core_status = core.get("status") if isinstance(core, Mapping) else "unknown"
    if core_status == "blocked":
        return 2
    if require:
        normalized = require.strip().lower().replace("-", "_")
        if normalized in {"core", "local"}:
            selected = core
        else:
            routes = report.get("routes")
            selected = routes.get(normalized) if isinstance(routes, Mapping) else None
        if not isinstance(selected, Mapping):
            return 2
        state = selected.get("status", "unknown")
    else:
        state = report.get("overall", "unknown")
    if state == "pass":
        return 0
    if state == "blocked":
        return 2
    return 1
