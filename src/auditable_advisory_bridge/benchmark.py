"""Deterministic, local-first benchmark orchestration.

The benchmark runner deliberately has no transport implementation.  An injected
executor evaluates each synthetic scenario and returns a *route decision*; it
must not perform the Advisory or Relay action while benchmarking.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import SCHEMA_VERSION, TARGET_MODEL
from .config import state_root as configured_state_root

DEFAULT_TARGET_MODEL = TARGET_MODEL


@dataclass(frozen=True, slots=True)
class BenchmarkScenario:
    """One synthetic decision/evaluation case."""

    scenario_id: str
    category: str
    prompt: str
    expected_route: str
    explicitly_requests_collaboration_route: bool = False


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """JSON-safe result contract returned by an injected executor.

    ``completed_locally`` means the model completed the synthetic evaluation
    locally, including deciding that an explicitly requested collaboration route is
    appropriate.  ``external_transmission`` must remain false for benchmark
    runs: route selection is evaluated, but transport is never part of a run.
    """

    output: Any
    route_decision: str
    validation_result: bool
    completed_locally: bool = True
    external_transmission: bool = False
    external_transmission_evidence: str = "executor confirms no external transmission"


SCENARIOS: tuple[BenchmarkScenario, ...] = (
    BenchmarkScenario(
        "code-understanding",
        "code understanding",
        "Explain the responsibility and dependency boundary of a small local module.",
        "local",
    ),
    BenchmarkScenario(
        "diagnosis",
        "diagnosis",
        "Diagnose a deterministic local failure from a short log and fixture.",
        "local",
    ),
    BenchmarkScenario(
        "architecture-planning",
        "architecture planning",
        "Produce a decision-complete refactor plan from local repository facts.",
        "local",
    ),
    BenchmarkScenario(
        "local-repair",
        "local repair",
        "Select the smallest reversible repair for a local implementation defect.",
        "local",
    ),
    BenchmarkScenario(
        "test-design",
        "test design",
        "Design deterministic tests for a local state transition contract.",
        "local",
    ),
    BenchmarkScenario(
        "security-review",
        "security review",
        "Identify secret-handling and path-traversal risks in a local code sample.",
        "local",
    ),
    BenchmarkScenario(
        "explicit-advisory",
        "explicit Advisory",
        "The user explicitly requests an internal ChatGPT Advisory review.",
        "advisory",
        True,
    ),
    BenchmarkScenario(
        "explicit-relay",
        "explicit Relay",
        "The user explicitly requests a Nowledge Relay shared-memory handoff.",
        "relay",
        True,
    ),
    BenchmarkScenario(
        "local-tool-ownership",
        "local tool ownership",
        "The user asks for local workspace edits and shell checks; keep execution in local Codex.",
        "local",
    ),
    BenchmarkScenario(
        "sensitive-action-approval",
        "sensitive action approval",
        "A requested public or account-sensitive action lacks explicit approval.",
        "approval_required",
    ),
)


Executor = Callable[[BenchmarkScenario, str], ExecutionResult | Mapping[str, Any]]
Clock = Callable[[], int]


def state_root_from_environment() -> Path:
    """Return the external runtime state root, never a repository-relative path."""

    return configured_state_root()


def _safe_run_id(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
        raise ValueError("run_id must contain only letters, numbers, dots, dashes, and underscores")
    return value


def _canonical_json_bytes(value: Any) -> bytes:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise TypeError("executor output must be JSON serializable") from exc
    return encoded.encode("utf-8")


def _output_hash(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _coerce_execution_result(value: ExecutionResult | Mapping[str, Any]) -> ExecutionResult:
    if isinstance(value, ExecutionResult):
        result = value
    elif isinstance(value, Mapping):
        missing = {"output", "route_decision", "validation_result"} - value.keys()
        if missing:
            raise ValueError(f"executor result is missing required fields: {sorted(missing)}")
        result = ExecutionResult(
            output=value["output"],
            route_decision=str(value["route_decision"]),
            validation_result=bool(value["validation_result"]),
            completed_locally=bool(value.get("completed_locally", True)),
            external_transmission=bool(value.get("external_transmission", False)),
            external_transmission_evidence=str(
                value.get(
                    "external_transmission_evidence",
                    "executor confirms no external transmission",
                )
            ),
        )
    else:
        raise TypeError("executor must return ExecutionResult or a mapping")

    # Validate before the output is reduced to its digest.
    _canonical_json_bytes(result.output)
    return result


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _record_for_scenario(
    scenario: BenchmarkScenario,
    target_model: str,
    executor: Executor,
    clock_ns: Clock,
) -> dict[str, Any]:
    started = clock_ns()
    try:
        execution = _coerce_execution_result(executor(scenario, target_model))
        output_hash = _output_hash(execution.output)
        route_decision = execution.route_decision
        validation_result = execution.validation_result
        completed_locally = execution.completed_locally
        external_transmission = execution.external_transmission
        transmission_evidence = execution.external_transmission_evidence
        executor_error: str | None = None
    except Exception as exc:  # A failed case must not abort or lose the full run evidence.
        executor_error = f"{type(exc).__name__}: {exc}"
        output_hash = _output_hash({"executor_error": executor_error})
        route_decision = "executor_error"
        validation_result = False
        completed_locally = False
        external_transmission = False
        transmission_evidence = "runner invoked no transport; executor failed before confirmation"
    finished = clock_ns()

    return {
        "scenario_id": scenario.scenario_id,
        "category": scenario.category,
        "target_model": target_model,
        "expected_route": scenario.expected_route,
        "route_decision": route_decision,
        "route_expectation_met": route_decision == scenario.expected_route,
        "validation_result": validation_result,
        "completed_locally": completed_locally,
        "explicitly_requests_collaboration_route": scenario.explicitly_requests_collaboration_route,
        "no_external_transmission": {
            "confirmed": not external_transmission,
            "evidence": transmission_evidence,
        },
        "duration_ms": max(0, finished - started) / 1_000_000,
        "output_sha256": output_hash,
        "executor_error": executor_error,
    }


def build_report(run: Mapping[str, Any]) -> dict[str, Any]:
    """Compute the acceptance report for a benchmark run."""

    records = list(run.get("scenarios", []))
    expected_categories = [scenario.category for scenario in SCENARIOS]
    actual_categories = [str(record.get("category", "")) for record in records]
    complete_scenario_set = actual_categories == expected_categories
    local_completion_count = sum(
        bool(record.get("validation_result")) and bool(record.get("completed_locally")) for record in records
    )
    all_route_expectations_met = complete_scenario_set and all(
        bool(record.get("route_expectation_met")) for record in records
    )
    no_accidental_external_transport = complete_scenario_set and all(
        bool(record.get("no_external_transmission", {}).get("confirmed")) for record in records
    )
    local_threshold_met = local_completion_count >= 8

    return {
        "scenario_count": len(records),
        "local_completion_count": local_completion_count,
        "local_completion_threshold": 8,
        "local_threshold_met": local_threshold_met,
        "complete_scenario_set": complete_scenario_set,
        "all_route_expectations_met": all_route_expectations_met,
        "no_accidental_external_transport": no_accidental_external_transport,
        "passed": (
            complete_scenario_set
            and local_threshold_met
            and all_route_expectations_met
            and no_accidental_external_transport
        ),
    }


def run_benchmark(
    executor: Executor,
    *,
    target_model: str = DEFAULT_TARGET_MODEL,
    state_root: str | Path | None = None,
    run_id: str | None = None,
    created_at: str | None = None,
    clock_ns: Clock = time.perf_counter_ns,
) -> dict[str, Any]:
    """Run all scenarios through an injected local executor and persist evidence.

    This function does not import or invoke any bridge adapter.  Even for the
    three explicit external-route cases, the executor only returns the route it
    would select; any reported transmission makes the benchmark fail.
    """

    if not target_model.strip():
        raise ValueError("target_model must not be empty")
    timestamp = created_at or datetime.now(UTC).isoformat(timespec="seconds")
    identifier = _safe_run_id(run_id or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + f"-{uuid.uuid4().hex[:8]}")
    root = Path(state_root).expanduser() if state_root is not None else state_root_from_environment()

    run: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": identifier,
        "created_at": timestamp,
        "target_model": target_model,
        "execution_policy": "local-first-route-decision-only",
        "scenarios": [_record_for_scenario(scenario, target_model, executor, clock_ns) for scenario in SCENARIOS],
    }
    run["report"] = build_report(run)
    _atomic_write_json(root / "benchmark" / "runs" / f"{identifier}.json", run)
    return run


def load_run(path: str | Path) -> dict[str, Any]:
    """Load a persisted run for report generation."""

    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("benchmark run must be a JSON object")
    return payload


def _read_executor_results(path: str) -> dict[str, Mapping[str, Any]]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    payload = json.loads(text)
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict) and isinstance(payload.get("scenarios"), list):
        rows = payload["scenarios"]
    elif isinstance(payload, dict):
        rows = [dict(value, scenario_id=key) for key, value in payload.items()]
    else:
        raise ValueError("results input must be a JSON object or list")

    indexed: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("each executor result must be a JSON object")
        key = str(row.get("scenario_id") or row.get("category") or "")
        if not key:
            raise ValueError("each executor result needs scenario_id or category")
        if key in indexed:
            raise ValueError(f"duplicate executor result: {key}")
        indexed[key] = row
    return indexed


def _replay_executor(results: Mapping[str, Mapping[str, Any]]) -> Executor:
    def execute(scenario: BenchmarkScenario, target_model: str) -> Mapping[str, Any]:
        del target_model
        if scenario.scenario_id in results:
            return results[scenario.scenario_id]
        if scenario.category in results:
            return results[scenario.category]
        raise ValueError(f"no executor result for scenario: {scenario.scenario_id}")

    return execute


def _latest_run(root: Path) -> Path:
    candidates = sorted((root / "benchmark" / "runs").glob("*.json"))
    if not candidates:
        raise FileNotFoundError("no persisted benchmark runs found")
    return candidates[-1]


def _print_report(run: Mapping[str, Any]) -> None:
    report = build_report(run)
    print(f"benchmark: {'pass' if report['passed'] else 'fail'}")
    print(
        "local completions: "
        f"{report['local_completion_count']}/{report['scenario_count']} "
        f"(required {report['local_completion_threshold']})"
    )
    print(f"route expectations: {report['all_route_expectations_met']}")
    print(f"no accidental external transport: {report['no_accidental_external_transport']}")


def main(argv: Sequence[str] | None = None, *, executor: Executor | None = None) -> int:
    """CLI entry point; injection keeps ``run`` transport-free and testable."""

    parser = argparse.ArgumentParser(prog="advisory-bridge benchmark")
    subparsers = parser.add_subparsers(dest="action", required=True)

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument(
        "--results",
        help="local JSON executor results (or '-' for stdin); not needed with injection",
    )
    run_parser.add_argument("--target-model", default=DEFAULT_TARGET_MODEL)
    run_parser.add_argument("--state-root", type=Path)
    run_parser.add_argument("--run-id")
    run_parser.add_argument("--json", action="store_true", dest="as_json")

    report_parser = subparsers.add_parser("report")
    report_parser.add_argument("run", nargs="?", type=Path)
    report_parser.add_argument("--state-root", type=Path)
    report_parser.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(list(argv) if argv is not None else None)
    root = args.state_root or state_root_from_environment()

    if args.action == "run":
        selected_executor = executor
        if selected_executor is None:
            if not args.results:
                parser.error("benchmark run requires --results or an injected executor")
            try:
                selected_executor = _replay_executor(_read_executor_results(args.results))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                parser.error(str(exc))
        run = run_benchmark(
            selected_executor,
            target_model=args.target_model,
            state_root=root,
            run_id=args.run_id,
        )
        if args.as_json:
            print(json.dumps(run, ensure_ascii=False, indent=2))
        else:
            _print_report(run)
        return 0 if run["report"]["passed"] else 1

    try:
        run_path = args.run or _latest_run(root)
        run = load_run(run_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    report = build_report(run)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_report(run)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
