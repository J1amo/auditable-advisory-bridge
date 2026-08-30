from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditable_advisory_bridge import transport, vendor
from auditable_advisory_bridge.state import BridgeError

UPSTREAM = "https://github.com/miuuyy/codex-chatgpt-web.git"
COMMIT = "1" * 40
TREE = "2" * 40


def make_vendor(tmp_path: Path) -> tuple[Path, Path, dict]:
    source = tmp_path / "vendor-source"
    (source / "src").mkdir(parents=True)
    (source / "src/cli.ts").write_text("console.log('test');\n", encoding="utf-8")
    (source / "package.json").write_text(
        json.dumps({"name": "codex-chatgpt-web", "version": "4.0.5", "license": "MIT"}) + "\n",
        encoding="utf-8",
    )
    lock = vendor.build_lock(
        source,
        source_repository=UPSTREAM,
        source_commit=COMMIT,
        source_tree=TREE,
        source_version="4.0.5",
        license_name="MIT",
    )
    lock_path = tmp_path / "vendor-lock.json"
    vendor.write_lock(lock_path, lock)
    return source, lock_path, lock


def fake_bun(tmp_path: Path) -> Path:
    bun = tmp_path / "bun"
    bun.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bun.chmod(0o755)
    return bun


def configure(monkeypatch, tmp_path: Path) -> tuple[Path, Path, dict, Path]:
    source, lock_path, lock = make_vendor(tmp_path)
    runtime = tmp_path / "private-runtime"
    monkeypatch.setattr(transport, "vendor_paths", lambda: (source, lock_path))
    monkeypatch.setattr(transport, "adapter_root", lambda: runtime)
    return source, lock_path, lock, runtime


def test_vendor_lock_detects_exact_bytes_modes_and_unexpected_files(tmp_path) -> None:
    source, _lock_path, lock = make_vendor(tmp_path)
    assert vendor.verify_snapshot(source, lock)["status"] == "pass"
    (source / "src/cli.ts").write_text("tampered\n", encoding="utf-8")
    report = vendor.verify_snapshot(source, lock)
    assert report["status"] == "blocked"
    assert {issue["code"] for issue in report["issues"]} == {"VENDOR_FILE_MISMATCH"}
    (source / "unexpected.txt").write_text("extra\n", encoding="utf-8")
    report = vendor.verify_snapshot(source, lock)
    assert "VENDOR_UNEXPECTED_FILE" in {issue["code"] for issue in report["issues"]}


def test_prepare_materializes_only_private_source_without_executing_dependencies(
    monkeypatch, tmp_path
) -> None:
    _source, _lock_path, lock, runtime = configure(monkeypatch, tmp_path)
    result, exit_status = transport.prepare(
        execute_third_party_code=False,
        bun_value=str(fake_bun(tmp_path)),
    )
    assert exit_status == 0
    assert result["status"] == "source_materialized"
    assert result["third_party_code_executed"] is False
    assert result["app_installed"] is False
    assert result["global_codex_config_modified"] is False
    release = Path(result["release"])
    assert vendor.verify_snapshot(release, lock)["status"] == "pass"
    config_path = Path(result["config"])
    config = json.loads(config_path.read_text(encoding="utf-8"))
    assert config["mode"] == "browser-only"
    assert config["host"] == "127.0.0.1"
    assert "tunnel" not in config
    assert str(runtime) in config["storageStatePath"]
    assert config_path.stat().st_mode & 0o777 == 0o600


def test_prepare_executes_only_root_frozen_production_install_with_scripts_disabled(
    monkeypatch, tmp_path
) -> None:
    _source, _lock_path, _lock, _runtime = configure(monkeypatch, tmp_path)
    bun = fake_bun(tmp_path)
    seen = {}

    def fake_run(command, *, cwd, env):
        seen.update({"command": command, "cwd": cwd, "env": env})
        (cwd / "node_modules").mkdir()

        class Completed:
            stdout = "installed"
            stderr = ""

        return Completed()

    monkeypatch.setattr(transport, "_run_checked", fake_run)
    monkeypatch.setattr(transport, "_verify_bun_version", lambda _bun: "1.4.0")
    result, exit_status = transport.prepare(
        execute_third_party_code=True,
        bun_value=str(bun),
    )
    assert exit_status == 0
    assert result["status"] == "prepared"
    assert seen["command"] == [
        str(bun),
        "install",
        "--frozen-lockfile",
        "--production",
        "--ignore-scripts",
    ]
    assert seen["cwd"] == Path(result["release"])
    assert seen["env"]["CODEX_CHATGPT_WEB_HOME"].startswith(str(tmp_path))
    assert seen["env"]["CODEX_HOME"].startswith(str(tmp_path))


def test_start_requires_explicit_third_party_execution_ack(monkeypatch, tmp_path) -> None:
    configure(monkeypatch, tmp_path)
    with pytest.raises(BridgeError, match="--execute-third-party-code") as caught:
        transport.start(execute_third_party_code=False)
    assert caught.value.code == "TRANSPORT_EXECUTION_ACK_REQUIRED"


def test_login_waits_for_human_without_generic_command_timeout(monkeypatch, tmp_path) -> None:
    _source, _lock_path, _lock, _runtime = configure(monkeypatch, tmp_path)
    bun = fake_bun(tmp_path)
    prepared, _status = transport.prepare(execute_third_party_code=False, bun_value=str(bun))
    release = Path(prepared["release"])
    (release / "node_modules").mkdir()
    layout = transport._layout()
    marker = {
        "version": 1,
        "authenticated": True,
        "verifiedAt": "2026-08-30T00:00:00Z",
        "solAvailable": True,
        "proAvailable": True,
    }
    layout["login_marker"].parent.mkdir(parents=True, exist_ok=True)
    layout["login_marker"].write_text(json.dumps(marker), encoding="utf-8")
    seen = {}

    def fake_run(command, *, cwd, env, timeout=600):
        seen.update({"command": command, "cwd": cwd, "env": env, "timeout": timeout})

        class Completed:
            stdout = "login verified"
            stderr = ""

        return Completed()

    monkeypatch.setattr(transport, "_run_checked", fake_run)
    monkeypatch.setattr(transport, "_verify_bun_version", lambda _bun: "1.4.0")
    monkeypatch.setattr(transport, "_health", lambda _config: None)
    result, exit_status = transport.login(
        execute_third_party_code=True,
        acknowledged_unofficial=True,
    )
    assert exit_status == 0
    assert result["status"] == "login_verified"
    assert seen["timeout"] is None
    assert result["delayed_interface_recovery_used"] is False


def test_login_recovers_when_authenticated_controls_load_after_upstream_timeout(
    monkeypatch, tmp_path
) -> None:
    _source, _lock_path, _lock, _runtime = configure(monkeypatch, tmp_path)
    bun = fake_bun(tmp_path)
    prepared, _status = transport.prepare(execute_third_party_code=False, bun_value=str(bun))
    release = Path(prepared["release"])
    (release / "node_modules").mkdir()
    layout = transport._layout()
    transport._login_profile(layout).mkdir(parents=True)
    marker = {
        "version": 1,
        "authenticated": True,
        "verifiedAt": "2026-08-30T00:00:00Z",
        "solAvailable": True,
        "proAvailable": True,
    }
    seen = []

    def fake_run(command, *, cwd, env, timeout=600):
        seen.append({"command": command, "cwd": cwd, "env": env, "timeout": timeout})
        if len(seen) == 1:
            raise BridgeError("TRANSPORT_COMMAND_FAILED", "composer was not visible before the upstream timeout")
        layout["login_marker"].parent.mkdir(parents=True, exist_ok=True)
        layout["login_marker"].write_text(json.dumps(marker), encoding="utf-8")

        class Completed:
            stdout = '{"status":"login_recovered"}'
            stderr = ""

        return Completed()

    monkeypatch.setattr(transport, "_run_checked", fake_run)
    monkeypatch.setattr(transport, "_verify_bun_version", lambda _bun: "1.4.0")
    monkeypatch.setattr(transport, "_health", lambda _config: None)
    result, exit_status = transport.login(
        execute_third_party_code=True,
        acknowledged_unofficial=True,
    )
    assert exit_status == 0
    assert result["status"] == "login_verified"
    assert result["delayed_interface_recovery_used"] is True
    assert seen[0]["timeout"] is None
    assert seen[1]["command"] == [str(bun), "--eval", transport.LOGIN_RECOVERY_SCRIPT]
    assert seen[1]["cwd"] == release
    assert seen[1]["timeout"] == transport.LOGIN_RECOVERY_TIMEOUT_SECONDS


def test_login_does_not_mask_failure_without_a_preserved_profile(monkeypatch, tmp_path) -> None:
    _source, _lock_path, _lock, _runtime = configure(monkeypatch, tmp_path)
    bun = fake_bun(tmp_path)
    prepared, _status = transport.prepare(execute_third_party_code=False, bun_value=str(bun))
    release = Path(prepared["release"])
    (release / "node_modules").mkdir()
    calls = 0

    def fake_run(command, *, cwd, env, timeout=600):
        nonlocal calls
        calls += 1
        raise BridgeError("TRANSPORT_COMMAND_FAILED", "login command failed before creating a profile")

    monkeypatch.setattr(transport, "_run_checked", fake_run)
    monkeypatch.setattr(transport, "_verify_bun_version", lambda _bun: "1.4.0")
    monkeypatch.setattr(transport, "_health", lambda _config: None)
    with pytest.raises(BridgeError, match="before creating a profile") as caught:
        transport.login(
            execute_third_party_code=True,
            acknowledged_unofficial=True,
        )
    assert caught.value.code == "TRANSPORT_COMMAND_FAILED"
    assert calls == 1


def test_invoke_requires_verified_pro_and_preserves_exact_api_bytes(monkeypatch, tmp_path) -> None:
    _source, _lock_path, _lock, runtime = configure(monkeypatch, tmp_path)
    bun = fake_bun(tmp_path)
    prepared, _status = transport.prepare(execute_third_party_code=False, bun_value=str(bun))
    layout = transport._layout()
    marker = {
        "version": 1,
        "authenticated": True,
        "verifiedAt": "2026-08-30T00:00:00Z",
        "solAvailable": True,
        "proAvailable": True,
    }
    layout["login_marker"].parent.mkdir(parents=True, exist_ok=True)
    layout["login_marker"].write_text(json.dumps(marker), encoding="utf-8")
    config = json.loads(Path(prepared["config"]).read_text(encoding="utf-8"))
    config["solAvailable"] = True
    config["proAvailable"] = True
    Path(prepared["config"]).write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(
        transport,
        "_health",
        lambda _config: {
            "service": "codex-chatgpt-web",
            "version": "4.0.5",
            "mode": "browser-only",
            "pid": 321,
            "port": 17841,
        },
    )
    api_payload = {
        "id": "resp_1",
        "status": "completed",
        "model": "chatgpt-web/pro",
        "output": [
            {
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{"type": "output_text", "text": "Exact answer"}],
            }
        ],
    }
    exact = b'{"id":"resp_1","status":"completed","model":"chatgpt-web/pro","output":[]}'
    seen = {}

    def fake_request(url, *, method="GET", payload=None, headers=None, timeout=5.0):
        seen.update({"url": url, "method": method, "payload": payload, "timeout": timeout})
        return dict(api_payload), exact

    monkeypatch.setattr(transport, "_request_json", fake_request)
    image_bytes = b"\x89PNG\r\n\x1a\nimage"
    result = transport.invoke_response(
        prompt="Review this",
        model="chatgpt-web/pro",
        thread_id="thread_bridge_test",
        turn_id="turn_bridge_test",
        images=[{"data": image_bytes, "media_type": "image/png", "detail": "high"}],
        timeout=42,
    )
    assert result["response_bytes"] == exact
    assert result["response_text"] == "Exact answer\n"
    assert result["response_id"] == "resp_1"
    assert seen["url"] == "http://127.0.0.1:17841/v1/responses"
    assert seen["method"] == "POST"
    assert seen["payload"]["model"] == "chatgpt-web/pro"
    assert seen["payload"]["stream"] is False
    assert seen["payload"]["metadata"] == {
        "thread_id": "thread_bridge_test",
        "turn_id": "turn_bridge_test",
    }
    assert json.loads(seen["payload"]["client_metadata"]["x-codex-turn-metadata"]) == {
        "thread_id": "thread_bridge_test",
        "turn_id": "turn_bridge_test",
        "request_kind": "turn",
        "sandbox": "none",
    }
    assert seen["payload"]["prompt_cache_key"] == "thread_bridge_test"
    request_message = seen["payload"]["input"][0]
    assert request_message["id"] == "msg_turn_bridge_test"
    assert request_message["internal_chat_message_metadata_passthrough"] == {
        "turn_id": "turn_bridge_test"
    }
    assert request_message["content"][0] == {"type": "input_text", "text": "Review this"}
    assert request_message["content"][1]["type"] == "input_image"
    assert request_message["content"][1]["detail"] == "high"
    assert request_message["content"][1]["image_url"].startswith("data:image/png;base64,")
    assert runtime == transport.adapter_root()


def test_invoke_rejects_missing_native_turn_identity(monkeypatch, tmp_path) -> None:
    configure(monkeypatch, tmp_path)
    with pytest.raises(BridgeError) as caught:
        transport.invoke_response(
            prompt="Review this",
            model="chatgpt-web/pro",
            thread_id="",
            turn_id="",
        )
    assert caught.value.code == "TRANSPORT_REQUEST_INVALID"
