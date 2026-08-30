from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime

import pytest

from auditable_advisory_bridge.health import CommandResult, collect_health, exit_code

NOW = datetime(2026, 7, 10, 1, 23, 45, tzinfo=UTC)


class FakeRunner:
    def __init__(self, responses: dict[tuple[str, ...], list[dict[str, object]] | dict[str, object]]):
        self.responses = {
            command: list(value) if isinstance(value, list) else [value] for command, value in responses.items()
        }
        self.calls: list[tuple[tuple[str, ...], float]] = []
        self.counts: Counter[tuple[str, ...]] = Counter()

    def __call__(self, command: tuple[str, ...], timeout: float) -> CommandResult:
        self.calls.append((command, timeout))
        index = self.counts[command]
        self.counts[command] += 1
        values = self.responses[command]
        value = values[min(index, len(values) - 1)]
        return CommandResult(
            command=command,
            returncode=value.get("returncode", 0),
            stdout=str(value.get("stdout", "")),
            stderr=str(value.get("stderr", "")),
            timed_out=bool(value.get("timed_out", False)),
            error=str(value.get("error", "")),
        )


def response(stdout: object = "", *, returncode: int = 0, stderr: str = "") -> dict[str, object]:
    if not isinstance(stdout, str):
        stdout = json.dumps(stdout)
    return {"returncode": returncode, "stdout": stdout, "stderr": stderr}


def healthy_responses() -> dict[tuple[str, ...], dict[str, object]]:
    return {
        ("codex", "--version"): response("codex-cli 0.144.1"),
        ("codex", "app-server", "daemon", "version"): response("app-server 0.144.1"),
        ("nmem", "--json", "status"): response({"status": "ok", "search_index": {"status": "ready"}}),
        ("advisory-bridge", "transport", "status"): response(
            {
                "status": "not_prepared",
                "vendored_source": {"status": "pass"},
                "private_config_present": False,
                "login_verified": False,
                "running_health": None,
                "issues": [],
            }
        ),
        ("codex", "doctor", "--json"): response(
            {
                "model": "gpt-5.6-sol",
                "authenticated": True,
                "network": {
                    "http": {"status": "ok"},
                    "responses_websocket": {"status": "ok"},
                },
            }
        ),
    }


def codes(report: dict[str, object]) -> set[str]:
    return {str(issue["code"]) for issue in report["issues"]}  # type: ignore[index]


def test_default_status_probes_only_local_core() -> None:
    runner = FakeRunner(healthy_responses())

    report = collect_health(mode="status", runner=runner, environ={}, now=NOW)

    commands = [command for command, _ in runner.calls]
    assert commands == [
        ("codex", "--version"),
        ("codex", "app-server", "daemon", "version"),
    ]
    assert report["schema_version"] == 3
    assert report["generated_at"] == "2026-07-10T01:23:45Z"
    assert report["target_model"] == "gpt-5.6-sol"
    assert report["observed_model"] is None
    assert report["core"]["status"] == "pass"
    assert report["routes"]["advisory"]["status"] == "unknown"
    assert report["routes"]["transport"]["status"] == "unknown"
    assert report["routes"]["relay"]["status"] == "unknown"
    assert set(report["routes"]) == {"advisory", "transport", "relay"}
    assert report["issues"] == []
    assert report["overall"] == "pass"
    assert report["core_release_ready"] is True
    assert report["selected_route_ready"] is None
    assert report["single_session_completion_verified"] is False
    assert report["release_ready_scope"] == "deprecated_alias_for_core_release_ready"
    assert all(count == 1 for count in runner.counts.values())


def test_relay_requirement_does_not_probe_plugins_or_mcp() -> None:
    runner = FakeRunner(healthy_responses())

    report = collect_health(
        mode="status",
        required_routes=("relay",),
        runner=runner,
        environ={},
        now=NOW,
    )

    commands = [command for command, _ in runner.calls]
    assert ("nmem", "--json", "status") in commands
    assert ("codex", "plugin", "list", "--json") not in commands
    assert ("codex", "mcp", "list", "--json") not in commands
    assert report["routes"]["relay"]["status"] == "pass"
    assert report["selected_route_ready"] is True
    assert set(report["routes"]) == {"advisory", "transport", "relay"}
    assert report["overall"] == "pass"


def test_relay_accepts_current_nmem_database_embedding_status_shape() -> None:
    responses = healthy_responses()
    responses[("nmem", "--json", "status")] = response(
        {
            "status": "ok",
            "database": True,
            "embedding": {"mode": "local-gguf", "degraded": False},
        }
    )
    report = collect_health(
        mode="status",
        required_routes=("relay",),
        runner=FakeRunner(responses),
        environ={},
        now=NOW,
    )
    assert report["routes"]["relay"]["status"] == "pass"
    assert report["selected_route_ready"] is True


def test_doctor_retries_heavy_probe_once_then_succeeds() -> None:
    responses = healthy_responses()
    failure = response(returncode=1, stderr="temporary transport failure")
    responses[("codex", "doctor", "--json")] = [
        failure,
        responses[("codex", "doctor", "--json")],
    ]
    runner = FakeRunner(responses)

    report = collect_health(mode="doctor", runner=runner, environ={}, now=NOW)

    assert runner.counts[("codex", "doctor", "--json")] == 2
    check = report["core"]["checks"]["codex_doctor"]
    assert check["status"] == "pass"
    assert check["attempts"] == 2
    assert check["parsed_json"] is True


def test_advisory_health_message_uses_internal_collaboration_classification() -> None:
    report = collect_health(mode="doctor", runner=FakeRunner(healthy_responses()), environ={}, now=NOW)
    advisory_issue = next(issue for issue in report["issues"] if issue["code"] == "CHATGPT_AUTH_UNVERIFIED")

    assert advisory_issue["message"] == (
        "ChatGPT advisory authentication is not verified by local Codex health probes."
    )
    assert "External ChatGPT" not in advisory_issue["message"]


def test_model_and_app_server_mismatches_block_release() -> None:
    responses = healthy_responses()
    responses[("codex", "app-server", "daemon", "version")] = response("app-server 0.143.0")
    responses[("codex", "doctor", "--json")] = response(
        {
            "model": "gpt-5.5",
            "authenticated": True,
            "network": {"http": "ok", "responses_websocket": "ok"},
        }
    )

    report = collect_health(mode="doctor", runner=FakeRunner(responses), environ={}, now=NOW)

    assert report["core"]["status"] == "blocked"
    assert report["overall"] == "blocked"
    assert report["release_ready"] is False
    assert {"MODEL_MISMATCH", "APP_SERVER_VERSION_MISMATCH"} <= codes(report)
    assert exit_code(report) == 2


def test_http_failure_with_working_websocket_is_degraded_not_offline() -> None:
    responses = healthy_responses()
    responses[("codex", "doctor", "--json")] = response(
        {
            "model": "gpt-5.6-sol",
            "authenticated": True,
            "network": {
                "http": {"status": "timeout"},
                "responses_websocket": {"status": "connected"},
            },
        }
    )

    report = collect_health(mode="doctor", runner=FakeRunner(responses), environ={}, now=NOW)

    assert report["core"]["status"] == "degraded"
    assert report["core"]["reachable"] is True
    assert report["overall"] == "degraded"
    assert "HTTP_TRANSPORT_DEGRADED" in codes(report)
    assert "CODEX_NETWORK_UNREACHABLE" not in codes(report)
    assert exit_code(report) == 1


def test_nmem_index_failure_blocks_only_relay() -> None:
    responses = healthy_responses()
    responses[("nmem", "--json", "status")] = response(
        {
            "status": "ok",
            "search_index": {
                "status": "not_ready",
                "action_required": "run nmem --json models reindex",
            },
        }
    )

    report = collect_health(mode="doctor", runner=FakeRunner(responses), environ={}, now=NOW)

    assert report["core"]["status"] == "pass"
    assert report["routes"]["relay"]["status"] == "blocked"
    assert report["overall"] == "degraded"
    assert report["release_ready"] is True
    assert "NMEM_INDEX_NOT_READY" in codes(report)
    assert exit_code(report) == 1
    assert exit_code(report, "relay") == 2
    assert exit_code(report, "core") == 0


def test_removed_devspace_requirement_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported required route: devspace"):
        collect_health(
            mode="status",
            required_routes=("devspace",),
            runner=FakeRunner(healthy_responses()),
            environ={},
            now=NOW,
        )


def test_required_source_transport_reports_running_authentication_without_claiming_round_trip() -> None:
    responses = healthy_responses()
    responses[("advisory-bridge", "transport", "status")] = response(
        {
            "status": "running",
            "vendored_source": {"status": "pass"},
            "private_config_present": True,
            "login_verified": True,
            "running_health": {
                "service": "codex-chatgpt-web",
                "version": "4.0.5",
                "mode": "browser-only",
            },
            "issues": [],
        }
    )
    report = collect_health(
        mode="status",
        required_routes=("transport",),
        runner=FakeRunner(responses),
        environ={},
        now=NOW,
    )
    route = report["routes"]["transport"]
    assert route["status"] == "pass"
    assert route["authenticated"] is True
    assert route["round_trip_verified"] is None
    assert report["selected_route_ready"] is True


def test_term_dumb_noise_is_not_reported_as_project_failure() -> None:
    responses = healthy_responses()
    responses[("codex", "doctor", "--json")] = response(
        returncode=1,
        stderr="TERM environment variable is not set: TERM=dumb",
    )

    report = collect_health(
        mode="doctor",
        runner=FakeRunner(responses),
        environ={"TERM": "dumb"},
        now=NOW,
    )

    assert report["core"]["status"] == "unknown"
    assert "CODEX_DOCTOR_FAILED" not in codes(report)
    assert report["core"]["checks"]["codex_doctor"]["term_only_failure"] is True
    assert exit_code(report) == 1


def test_term_dumb_json_failure_remains_usable() -> None:
    responses = healthy_responses()
    responses[("codex", "doctor", "--json")] = response(
        {
            "overallStatus": "fail",
            "checks": {
                "config.load": {
                    "status": "ok",
                    "details": {"model": "gpt-5.6-sol"},
                },
                "auth.credentials": {"status": "ok"},
                "network.provider_reachability": {"status": "ok"},
                "network.websocket_reachability": {"status": "ok"},
                "terminal.env": {"status": "fail", "summary": "TERM=dumb"},
            },
        },
        returncode=1,
    )

    report = collect_health(
        mode="doctor",
        runner=FakeRunner(responses),
        environ={"TERM": "dumb"},
        now=NOW,
    )

    assert report["core"]["status"] == "pass"
    assert report["core"]["authenticated"] is True
    assert report["core"]["reachable"] is True
    assert report["core"]["checks"]["codex_doctor"]["term_only_failure"] is True


def test_unknown_required_route_and_invalid_requirement_exit_codes() -> None:
    report = collect_health(
        mode="status",
        runner=FakeRunner(healthy_responses()),
        environ={},
        now=NOW,
    )

    assert report["overall"] == "pass"
    assert exit_code(report) == 0
    assert exit_code(report, "advisory") == 1
    assert exit_code(report, "does-not-exist") == 2
