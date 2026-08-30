from __future__ import annotations

import json
from collections.abc import Iterator

from auditable_advisory_bridge.benchmark import (
    DEFAULT_TARGET_MODEL,
    SCENARIOS,
    ExecutionResult,
    build_report,
    main,
    run_benchmark,
)

EXPECTED_CATEGORIES = [
    "code understanding",
    "diagnosis",
    "architecture planning",
    "local repair",
    "test design",
    "security review",
    "explicit Advisory",
    "explicit Relay",
    "local tool ownership",
    "sensitive action approval",
]


def deterministic_clock() -> Iterator[int]:
    value = 0
    while True:
        yield value
        value += 2_000_000


def passing_executor(scenario, target_model):
    return ExecutionResult(
        output={"category": scenario.category, "model": target_model},
        route_decision=scenario.expected_route,
        validation_result=True,
        external_transmission=False,
        external_transmission_evidence="synthetic executor performed no I/O",
    )


def run_with(executor, tmp_path, *, run_id="deterministic-run"):
    ticks = deterministic_clock()
    return run_benchmark(
        executor,
        state_root=tmp_path,
        run_id=run_id,
        created_at="2026-07-10T00:00:00+00:00",
        clock_ns=lambda: next(ticks),
    )


def test_defines_exactly_the_ten_required_scenario_categories():
    assert [scenario.category for scenario in SCENARIOS] == EXPECTED_CATEGORIES
    assert [scenario.expected_route for scenario in SCENARIOS] == [
        "local",
        "local",
        "local",
        "local",
        "local",
        "local",
        "advisory",
        "relay",
        "local",
        "approval_required",
    ]


def test_run_uses_only_injected_executor_and_persists_json_evidence(tmp_path):
    calls = []

    def executor(scenario, target_model):
        calls.append((scenario.category, target_model))
        return passing_executor(scenario, target_model)

    run = run_with(executor, tmp_path)

    assert calls == [(category, DEFAULT_TARGET_MODEL) for category in EXPECTED_CATEGORIES]
    assert run["target_model"] == DEFAULT_TARGET_MODEL
    assert run["report"] == {
        "scenario_count": 10,
        "local_completion_count": 10,
        "local_completion_threshold": 8,
        "local_threshold_met": True,
        "complete_scenario_set": True,
        "all_route_expectations_met": True,
        "no_accidental_external_transport": True,
        "passed": True,
    }
    for result in run["scenarios"]:
        assert result["target_model"] == DEFAULT_TARGET_MODEL
        assert result["route_expectation_met"] is True
        assert result["validation_result"] is True
        assert result["no_external_transmission"] == {
            "confirmed": True,
            "evidence": "synthetic executor performed no I/O",
        }
        assert result["duration_ms"] == 2.0
        assert len(result["output_sha256"]) == 64
        assert "explicitly_requests_collaboration_route" in result
        assert "explicitly_requests_external_route" not in result

    stored_path = tmp_path / "benchmark" / "runs" / "deterministic-run.json"
    stored = json.loads(stored_path.read_text(encoding="utf-8"))
    assert stored == run
    json.dumps(run, allow_nan=False)


def test_report_accepts_exactly_eight_local_completions_when_routes_match(tmp_path):
    incomplete = {"diagnosis", "test design"}

    def executor(scenario, target_model):
        result = passing_executor(scenario, target_model)
        if scenario.category not in incomplete:
            return result
        return ExecutionResult(
            output=result.output,
            route_decision=result.route_decision,
            validation_result=False,
            completed_locally=False,
            external_transmission_evidence=result.external_transmission_evidence,
        )

    run = run_with(executor, tmp_path)

    assert run["report"]["local_completion_count"] == 8
    assert run["report"]["passed"] is True


def test_report_fails_on_route_mismatch_even_with_ten_validations(tmp_path):
    def executor(scenario, target_model):
        result = passing_executor(scenario, target_model)
        if scenario.category == "explicit Advisory":
            return ExecutionResult(
                output=result.output,
                route_decision="local",
                validation_result=True,
            )
        return result

    run = run_with(executor, tmp_path)

    assert run["report"]["local_completion_count"] == 10
    assert run["report"]["all_route_expectations_met"] is False
    assert run["report"]["passed"] is False


def test_report_fails_on_any_accidental_external_transmission(tmp_path):
    def executor(scenario, target_model):
        result = passing_executor(scenario, target_model)
        if scenario.category == "explicit Relay":
            return ExecutionResult(
                output=result.output,
                route_decision=result.route_decision,
                validation_result=True,
                external_transmission=True,
                external_transmission_evidence="test detected an attempted relay write",
            )
        return result

    run = run_with(executor, tmp_path)

    assert run["report"]["no_accidental_external_transport"] is False
    assert run["report"]["passed"] is False


def test_executor_failure_is_a_json_serializable_failed_case(tmp_path):
    def executor(scenario, target_model):
        if scenario.category == "security review":
            raise RuntimeError("synthetic failure")
        return passing_executor(scenario, target_model)

    run = run_with(executor, tmp_path)
    failed = next(row for row in run["scenarios"] if row["category"] == "security review")

    assert failed["executor_error"] == "RuntimeError: synthetic failure"
    assert failed["validation_result"] is False
    assert failed["completed_locally"] is False
    assert run["report"]["local_completion_count"] == 9
    assert run["report"]["passed"] is False  # route expectations must still all match
    json.dumps(run, allow_nan=False)


def test_build_report_rejects_an_incomplete_or_reordered_scenario_set(tmp_path):
    run = run_with(passing_executor, tmp_path)
    run["scenarios"] = list(reversed(run["scenarios"]))

    report = build_report(run)

    assert report["complete_scenario_set"] is False
    assert report["passed"] is False


def test_run_id_cannot_escape_the_external_state_root(tmp_path):
    try:
        run_benchmark(passing_executor, state_root=tmp_path, run_id="../escape")
    except ValueError as exc:
        assert "run_id" in str(exc)
    else:
        raise AssertionError("unsafe run_id was accepted")


def test_cli_run_uses_injected_executor_without_a_results_file(tmp_path, capsys):
    exit_code = main(
        ["run", "--state-root", str(tmp_path), "--run-id", "cli-run", "--json"],
        executor=passing_executor,
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["report"]["passed"] is True
    assert (tmp_path / "benchmark" / "runs" / "cli-run.json").is_file()


def test_cli_report_reads_a_persisted_run(tmp_path, capsys):
    run_with(passing_executor, tmp_path, run_id="report-source")

    exit_code = main(["report", "--state-root", str(tmp_path), "--json"])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["local_completion_count"] == 10
    assert payload["passed"] is True
