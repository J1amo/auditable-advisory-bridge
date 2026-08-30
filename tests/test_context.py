from __future__ import annotations

import hashlib
import json
from pathlib import Path

from auditable_advisory_bridge import advisory, context
from auditable_advisory_bridge.state import BridgeError


def configure_roots(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    advisory_root = tmp_path / "advisory"
    monkeypatch.setattr(advisory, "BRIDGE_ROOT", advisory_root)
    monkeypatch.setattr(advisory, "SESSIONS", advisory_root / "sessions")
    monkeypatch.setattr(advisory, "GENERATED", advisory_root / "generated")
    monkeypatch.setattr(advisory, "DISPATCH", advisory_root / "dispatch")
    monkeypatch.setattr(advisory, "OUT_JSON", advisory_root / "generated/current.json")
    monkeypatch.setattr(advisory, "OUT_MD", advisory_root / "dispatch/current.md")
    monkeypatch.setattr(advisory, "README", advisory_root / "README.md")
    context_root = tmp_path / "context-runtime"
    monkeypatch.setattr(context, "CONTEXT_ROOT", context_root)
    return advisory_root, context_root


def base_spec(project_root: Path, *, nowledge_mode: str = "optional") -> dict:
    return {
        "schema_version": 1,
        "task_id": "bridge-context-test",
        "objective": "Review the combined Bridge and memory architecture.",
        "question": "Which parts are safe to adopt?",
        "project_root": str(project_root),
        "project_map": {
            "path": "project-map.json",
            "version": "map-v1",
            "reason": "Locate current project truth.",
            "required": True,
        },
        "local_sources": [
            {
                "path": "architecture.md",
                "reason": "Current local architecture is canonical.",
                "map_reference": "architecture",
                "required": True,
            }
        ],
        "nowledge": {
            "mode": nowledge_mode,
            "space_id": "default",
            "source_visibility": "PUBLIC",
            "disclosure_approval_ref": "",
            "queries": [
                {
                    "query": "bridge nowledge responsibility separation",
                    "root": "/memories",
                    "limit": 2,
                    "reason": "Recover the durable historical decision.",
                }
            ],
        },
        "advisory": {
            "model": "chatgpt-web/pro",
            "reasoning_effort": "unknown",
            "require_model_match": True,
            "transport": {
                "adapter": "codex-chatgpt-web",
                "mode": "browser-only",
                "model": "chatgpt-web/pro",
                "protocol": "compatibility-v1",
            },
            "writeback": {"policy": "reviewed_candidates", "space_id": "default"},
        },
    }


def write_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "project-map.json").write_text(
        json.dumps({"version": "map-v1", "files": ["architecture.md"]}) + "\n",
        encoding="utf-8",
    )
    (project / "architecture.md").write_text("Local architecture is current truth.\n", encoding="utf-8")
    return project


def install_fake_nowledge(monkeypatch) -> None:
    def fake(command: list[str]) -> dict:
        if "recall" in command:
            return {
                "paths": [
                    {
                        "path": "/memories/by-id/decision.memory.md",
                        "excerpt": "Bridge handles communication; Nowledge stores history.",
                        "score": 0.99,
                    }
                ]
            }
        if "cat" in command:
            return {
                "path": command[-1],
                "body": "# Historical decision\n\nBridge handles communication; Nowledge stores history.",
            }
        raise AssertionError(command)

    monkeypatch.setattr(context, "run_nmem_json", fake)


def prepare(monkeypatch, tmp_path: Path, capsys, *, nowledge_mode: str = "optional") -> dict:
    configure_roots(monkeypatch, tmp_path)
    install_fake_nowledge(monkeypatch)
    project = write_project(tmp_path)
    spec_path = tmp_path / "context-spec.json"
    spec_path.write_text(json.dumps(base_spec(project, nowledge_mode=nowledge_mode)), encoding="utf-8")
    assert context.main(["prepare", "--spec", str(spec_path)]) == 0
    return json.loads(capsys.readouterr().out)


def test_prepare_freezes_map_local_files_nowledge_and_native_dispatch(monkeypatch, tmp_path, capsys) -> None:
    result = prepare(monkeypatch, tmp_path, capsys)
    assert result["status"] == "packet_ready"
    assert result["nowledge_status"] == "available"
    assert result["transport_model"] == "chatgpt-web/pro"
    assert result["transport_installation_and_authentication_verified"] is False

    selection_document = json.loads(Path(result["context_selection"]).read_text(encoding="utf-8"))
    selection = selection_document["selection"]
    assert selection_document["selection_identity_sha256"] == result[
        "context_selection_identity_sha256"
    ]
    assert selection["selection_policy"]["nowledge_is_transport_prerequisite"] is False
    assert selection["selection_policy"]["local_files_are_current_truth"] is True
    assert selection["project"]["local_sources"][0]["project_relative_path"] == "architecture.md"
    assert selection["nowledge"]["selected"][0]["path"].startswith("/memories/by-id/")

    dispatch = json.loads(Path(result["dispatch"]).read_text(encoding="utf-8"))
    assert dispatch["transport"] == {
        "kind": "codex_native_subagent",
        "entrypoint": "native-child",
        "adapter": "codex-chatgpt-web",
        "mode": "browser-only",
        "model": "chatgpt-web/pro",
        "protocol": "compatibility-v1",
    }
    assert dispatch["input"]["prompt_sha256"] == result["prompt_sha256"]
    exported = Path(result["prompt"]).read_text(encoding="utf-8")
    assert "Local architecture is current truth." in exported
    assert "Bridge handles communication; Nowledge stores history." in exported
    assert "Do not write to Nowledge" in exported

    manifest = json.loads(
        (advisory.SESSIONS / result["session_id"] / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["context_orchestration"]["dispatch_sha256"] == result["dispatch_sha256"]
    assert manifest["provenance"]["transport"] == "native_subagent_packet_ready"
    doctor = advisory.advisory_session_doctor(result["session_id"])
    assert doctor["overall"] == "pending"
    assert doctor["issues"] == []


def test_same_inputs_produce_same_context_selection_identity(monkeypatch, tmp_path, capsys) -> None:
    configure_roots(monkeypatch, tmp_path)
    install_fake_nowledge(monkeypatch)
    project = write_project(tmp_path)
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(base_spec(project)), encoding="utf-8")
    assert context.main(["prepare", "--spec", str(spec)]) == 0
    first = json.loads(capsys.readouterr().out)
    assert context.main(["prepare", "--spec", str(spec)]) == 0
    second = json.loads(capsys.readouterr().out)
    assert first["session_id"] != second["session_id"]
    assert first["context_selection_identity_sha256"] == second[
        "context_selection_identity_sha256"
    ]
    assert Path(first["context_selection"]) == Path(second["context_selection"])


def test_optional_nowledge_failure_is_a_visible_gap_not_transport_blocker(
    monkeypatch, tmp_path, capsys
) -> None:
    configure_roots(monkeypatch, tmp_path)
    project = write_project(tmp_path)
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(base_spec(project)), encoding="utf-8")

    def unavailable(_command: list[str]) -> dict:
        raise BridgeError("NOWLEDGE_UNAVAILABLE", "offline")

    monkeypatch.setattr(context, "run_nmem_json", unavailable)
    assert context.main(["prepare", "--spec", str(spec)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["nowledge_status"] == "unavailable"
    selection = json.loads(Path(result["context_selection"]).read_text())["selection"]
    assert selection["nowledge"]["gaps"][0]["code"] == "NOWLEDGE_UNAVAILABLE"
    assert Path(result["dispatch"]).is_file()


def test_required_nowledge_failure_blocks_before_advisory_dispatch(monkeypatch, tmp_path, capsys) -> None:
    advisory_root, _context_root = configure_roots(monkeypatch, tmp_path)
    project = write_project(tmp_path)
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(base_spec(project, nowledge_mode="required")), encoding="utf-8")

    def unavailable(_command: list[str]) -> dict:
        raise BridgeError("NOWLEDGE_UNAVAILABLE", "offline")

    monkeypatch.setattr(context, "run_nmem_json", unavailable)
    assert context.main(["prepare", "--spec", str(spec)]) == 2
    error = json.loads(capsys.readouterr().err)["error"]
    assert error["code"] == "NOWLEDGE_REQUIRED_MISSING"
    assert not (advisory_root / "sessions").exists()


def test_nonpublic_nowledge_requires_disclosure_reference(monkeypatch, tmp_path, capsys) -> None:
    configure_roots(monkeypatch, tmp_path)
    project = write_project(tmp_path)
    spec_payload = base_spec(project)
    spec_payload["nowledge"]["source_visibility"] = "INTERNAL"
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(spec_payload), encoding="utf-8")
    assert context.main(["prepare", "--spec", str(spec)]) == 2
    error = json.loads(capsys.readouterr().err)["error"]
    assert error["code"] == "DISCLOSURE_APPROVAL_REQUIRED"


def test_nonpublic_image_requires_its_own_disclosure_reference(monkeypatch, tmp_path, capsys) -> None:
    configure_roots(monkeypatch, tmp_path)
    project = write_project(tmp_path)
    (project / "private.png").write_bytes(b"\x89PNG\r\n\x1a\nprivate")
    spec_payload = base_spec(project, nowledge_mode="off")
    spec_payload["local_images"] = [
        {
            "path": "private.png",
            "reason": "Review a private image.",
            "required": True,
            "source_visibility": "INTERNAL",
            "disclosure_approval_ref": "",
        }
    ]
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(spec_payload), encoding="utf-8")
    assert context.main(["prepare", "--spec", str(spec)]) == 2
    error = json.loads(capsys.readouterr().err)["error"]
    assert error["code"] == "DISCLOSURE_APPROVAL_REQUIRED"


def test_native_response_metadata_is_validated_and_bound_to_advisory_attempt(
    monkeypatch, tmp_path, capsys
) -> None:
    prepared = prepare(monkeypatch, tmp_path, capsys)
    dispatch = json.loads(Path(prepared["dispatch"]).read_text(encoding="utf-8"))
    response_path = Path(dispatch["output_contract"]["response_path"])
    response_path.write_text("Native ChatGPT child response.\n", encoding="utf-8")
    metadata_path = Path(dispatch["output_contract"]["metadata_path"])
    metadata = {
        "schema_version": 1,
        "transport": "codex_native_subagent",
        "adapter": "codex-chatgpt-web",
        "transport_mode": "browser-only",
        "protocol": "compatibility-v1",
        "observed_model": "chatgpt-web/pro",
        "actual_model_tier": "Pro",
        "tier_selection_verified": True,
        "model_evidence_description": "Codex runtime reported the selected routed model.",
        "codex_child_thread_id": "child-thread-1",
        "codex_child_turn_id": "child-turn-1",
        "dispatch_sha256": prepared["dispatch_sha256"],
        "prompt_sha256": dispatch["input"]["prompt_sha256"],
        "response_sha256": hashlib.sha256(response_path.read_bytes()).hexdigest(),
    }
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    assert (
        context.main(
            [
                "record-native-response",
                "--session-id",
                prepared["session_id"],
                "--response-file",
                str(response_path),
                "--metadata-file",
                str(metadata_path),
            ]
        )
        == 0
    )
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["status"] == "awaiting_review"
    assert recorded["identity_namespace"] == "codex_native_child"
    receipt = json.loads(Path(recorded["response_receipt"]).read_text(encoding="utf-8"))
    assert receipt["model_identity_source"] == "api_metadata"
    assert receipt["conversation_id"] == "codex-child:child-thread-1"
    assert receipt["response_message_id"] == "codex-turn:child-turn-1"
    assert receipt["response_sha256"] == metadata["response_sha256"]


def test_native_response_hash_mismatch_fails_before_creating_attempt(monkeypatch, tmp_path, capsys) -> None:
    prepared = prepare(monkeypatch, tmp_path, capsys)
    dispatch = json.loads(Path(prepared["dispatch"]).read_text(encoding="utf-8"))
    response_path = Path(dispatch["output_contract"]["response_path"])
    response_path.write_text("Native answer.\n", encoding="utf-8")
    metadata_path = Path(dispatch["output_contract"]["metadata_path"])
    metadata_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "transport": "codex_native_subagent",
                "adapter": "codex-chatgpt-web",
                "transport_mode": "browser-only",
                "protocol": "compatibility-v1",
                "observed_model": "chatgpt-web/pro",
                "actual_model_tier": "Pro",
                "tier_selection_verified": True,
                "model_evidence_description": "runtime model metadata",
                "codex_child_thread_id": "thread",
                "codex_child_turn_id": "turn",
                "dispatch_sha256": prepared["dispatch_sha256"],
                "prompt_sha256": dispatch["input"]["prompt_sha256"],
                "response_sha256": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    assert (
        context.main(
            [
                "record-native-response",
                "--session-id",
                prepared["session_id"],
                "--response-file",
                str(response_path),
                "--metadata-file",
                str(metadata_path),
            ]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().err)["error"]
    assert error["code"] == "NATIVE_METADATA_MISMATCH"
    manifest = json.loads(
        (advisory.SESSIONS / prepared["session_id"] / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["rounds"][0]["attempts"] == []


def test_context_doctor_detects_tampered_native_dispatch(monkeypatch, tmp_path, capsys) -> None:
    prepared = prepare(monkeypatch, tmp_path, capsys)
    Path(prepared["dispatch"]).write_text("{}\n", encoding="utf-8")
    doctor = advisory.advisory_session_doctor(prepared["session_id"])
    assert doctor["overall"] == "blocked"
    assert "NATIVE_DISPATCH_MISMATCH" in {issue["code"] for issue in doctor["issues"]}


def test_managed_source_dispatch_runs_and_records_exact_responses_metadata(
    monkeypatch, tmp_path, capsys
) -> None:
    from auditable_advisory_bridge import transport

    configure_roots(monkeypatch, tmp_path)
    install_fake_nowledge(monkeypatch)
    project = write_project(tmp_path)
    image_bytes = (
        b"\x89PNG\r\n\x1a\n"
        b"\x00\x00\x00\rIHDR"
        b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00"
    )
    (project / "diagram.png").write_bytes(image_bytes)
    spec_payload = base_spec(project)
    spec_payload["advisory"]["transport"]["entrypoint"] = "managed-source"
    spec_payload["local_images"] = [
        {
            "path": "diagram.png",
            "reason": "Review the current public architecture diagram.",
            "map_reference": "diagram",
            "required": True,
            "source_visibility": "PUBLIC",
            "disclosure_approval_ref": "",
            "detail": "high",
        }
    ]
    spec = tmp_path / "context-spec.json"
    spec.write_text(json.dumps(spec_payload), encoding="utf-8")
    assert context.main(["prepare", "--spec", str(spec)]) == 0
    prepared = json.loads(capsys.readouterr().out)
    dispatch = json.loads(Path(prepared["dispatch"]).read_text(encoding="utf-8"))
    assert dispatch["transport"]["kind"] == "source_managed_responses"
    assert dispatch["transport"]["entrypoint"] == "managed-source"
    assert dispatch["output_contract"]["record_command"][2] == "run-source-response"
    assert dispatch["input"]["images"][0]["sha256"] == hashlib.sha256(image_bytes).hexdigest()

    login_marker = tmp_path / "login-marker.json"
    login_marker.write_text(
        json.dumps(
            {
                "version": 1,
                "authenticated": True,
                "verifiedAt": "2026-08-30T00:00:00Z",
                "solAvailable": True,
                "proAvailable": True,
            }
        ),
        encoding="utf-8",
    )
    raw_payload = {
        "id": "resp_source_1",
        "status": "completed",
        "model": "chatgpt-web/pro",
        "output": [
            {
                "type": "message",
                "id": "msg_source_1",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{"type": "output_text", "text": "Source-managed ChatGPT response."}],
            }
        ],
    }
    raw_bytes = json.dumps(raw_payload, separators=(",", ":")).encode("utf-8")
    invoke_calls = 0

    def fake_invoke_response(
        *,
        prompt: str,
        model: str,
        thread_id: str,
        turn_id: str,
        images: list[dict],
        timeout: float,
    ) -> dict:
        nonlocal invoke_calls
        invoke_calls += 1
        assert "Local architecture is current truth." in prompt
        assert model == "chatgpt-web/pro"
        assert thread_id.startswith("thread_bridge_")
        assert turn_id.startswith("turn_bridge_")
        assert images == [
            {
                "data": image_bytes,
                "media_type": "image/png",
                "detail": "high",
                "sha256": hashlib.sha256(image_bytes).hexdigest(),
            }
        ]
        assert timeout == 42
        return {
            "response": raw_payload,
            "response_bytes": raw_bytes,
            "response_text": "Source-managed ChatGPT response.\n",
            "response_id": "resp_source_1",
            "response_message_id": "msg_source_1",
            "source_thread_id": thread_id,
            "source_turn_id": turn_id,
            "observed_model": "chatgpt-web/pro",
            "actual_model_tier": "Pro",
            "tier_selection_verified": True,
            "health": {
                "service": "codex-chatgpt-web",
                "version": "4.0.5",
                "mode": "browser-only",
                "pid": 123,
                "port": 17841,
            },
            "login_marker": json.loads(login_marker.read_text()),
            "login_marker_path": str(login_marker),
        }

    monkeypatch.setattr(transport, "invoke_response", fake_invoke_response)
    real_record_response = advisory.record_response
    record_calls = 0

    def flaky_record_response(args):
        nonlocal record_calls
        record_calls += 1
        if record_calls == 1:
            raise BridgeError("TEST_RECORD_INTERRUPTED", "simulate a crash before Advisory recording")
        return real_record_response(args)

    monkeypatch.setattr(advisory, "record_response", flaky_record_response)
    assert (
        context.main(
            [
                "run-source-response",
                "--session-id",
                prepared["session_id"],
                "--timeout",
                "42",
            ]
        )
        == 2
    )
    first_error = json.loads(capsys.readouterr().err)["error"]
    assert first_error["code"] == "TEST_RECORD_INTERRUPTED"
    transaction_path = Path(dispatch["output_contract"]["transaction_path"])
    captured_transaction = json.loads(transaction_path.read_text(encoding="utf-8"))
    assert captured_transaction["status"] == "captured"
    assert captured_transaction["source_thread_id"].startswith("thread_bridge_")
    assert captured_transaction["source_turn_id"].startswith("turn_bridge_")
    assert (
        context.main(
            [
                "run-source-response",
                "--session-id",
                prepared["session_id"],
                "--timeout",
                "42",
            ]
        )
        == 0
    )
    assert invoke_calls == 1
    assert record_calls == 2
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["status"] == "awaiting_review"
    assert recorded["identity_namespace"] == "bridge_source_responses"
    assert Path(recorded["raw_api_response"]).read_bytes() == raw_bytes
    receipt = json.loads(Path(recorded["response_receipt"]).read_text(encoding="utf-8"))
    assert receipt["advisory_observed_model"] == "chatgpt-web/pro"
    assert receipt["conversation_id"].startswith("bridge-source-session:")
    assert receipt["response_message_id"] == "responses:resp_source_1:msg_source_1"
    manifest = json.loads(
        (advisory.SESSIONS / prepared["session_id"] / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["provenance"]["transport"] == "source_managed_response_captured"
    assert json.loads(transaction_path.read_text(encoding="utf-8"))["status"] == "recorded"
