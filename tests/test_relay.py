from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from auditable_advisory_bridge import relay
from auditable_advisory_bridge.state import BridgeError


def configure_root(monkeypatch, tmp_path: Path) -> Path:
    root = tmp_path / "relay"
    monkeypatch.setattr(relay, "RELAY_ROOT", root)
    monkeypatch.setattr(relay, "SESSIONS_DIR", root / "sessions")
    return root


def test_relay_dry_run_and_direct_prompt(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    assert (
        relay.main(
            [
                "new",
                "--task-id",
                "TEST_TASK",
                "--title",
                "Test task",
                "--objective",
                "Verify relay state",
                "--dry-run",
            ]
        )
        == 0
    )
    state = json.loads(capsys.readouterr().out)
    assert state["schema_version"] == 3
    assert state["route"] == "relay"
    assert state["status"] == "packet_ready"
    assert Path(state["request_receipt_path"]).is_file()
    assert relay.main(["prompt", "--task-id", "TEST_TASK", "--direct"]) == 0
    prompt = capsys.readouterr().out
    assert "RETURN_KEY: CHATGPT_RETURN_TEST_TASK" in prompt
    assert (root / "sessions/TEST_TASK/chatgpt-direct-prompt.md").is_file()

    assert (
        relay.main(
            [
                "new",
                "--task-id",
                "TEST_TASK",
                "--title",
                "Test task",
                "--objective",
                "Verify relay state",
                "--dry-run",
            ]
        )
        == 0
    )
    duplicate = json.loads(capsys.readouterr().out)
    assert duplicate["duplicate_creation_suppressed"] is True

    with pytest.raises(BridgeError) as captured:
        relay.main(
            [
                "new",
                "--task-id",
                "TEST_TASK",
                "--title",
                "Duplicate task",
                "--objective",
                "Must not overwrite",
                "--dry-run",
            ]
        )
    assert captured.value.code == "OPERATION_IDEMPOTENCY_CONFLICT"


def test_relay_write_failure_persists_blocked_state(monkeypatch, tmp_path: Path) -> None:
    root = configure_root(monkeypatch, tmp_path)

    def fail_write(*_args, **_kwargs):
        raise BridgeError("NMEM_COMMAND_FAILED", "write failed", retryable=False)

    monkeypatch.setattr(relay, "run_nmem", fail_write)
    with pytest.raises(BridgeError) as captured:
        relay.main(
            [
                "new",
                "--task-id",
                "WRITE_FAIL",
                "--title",
                "Write failure",
                "--objective",
                "Persist failure state",
            ]
        )
    assert captured.value.code == "NMEM_COMMAND_FAILED"
    session = json.loads((root / "sessions/WRITE_FAIL/session.json").read_text())
    assert session["status"] == "blocked"
    assert session["error"]["code"] == "NMEM_COMMAND_FAILED"


def test_relay_check_marks_complete(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "RETURN_TASK",
            "--title",
            "Return task",
            "--objective",
            "Verify return",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    monkeypatch.setattr(
        relay,
        "run_nmem",
        lambda *_args, **_kwargs: {
            "total": 1,
            "memories": [
                {
                    "id": "return-id",
                    "title": "CHATGPT_RETURN_RETURN_TASK",
                    "content": "RETURN_KEY: CHATGPT_RETURN_RETURN_TASK\n",
                }
            ],
        },
    )
    assert relay.main(["check", "--task-id", "RETURN_TASK"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["found"] is True
    assert result["verified"] is True
    assert Path(result["collaboration_receipt"]).is_file()
    session = json.loads((root / "sessions/RETURN_TASK/session.json").read_text())
    assert session["status"] == "complete"

    assert relay.main(["doctor", "--task-id", "RETURN_TASK"]) == 0
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["overall"] == "pass"
    assert doctor["return_transaction_complete"] is True

    assert relay.main(["check", "--task-id", "RETURN_TASK"]) == 0
    duplicate = json.loads(capsys.readouterr().out)
    assert duplicate["duplicate_suppressed"] is True
    session = json.loads((root / "sessions/RETURN_TASK/session.json").read_text())
    assert len(session["return_attempts"]) == 1

    receipt_path = Path(result["collaboration_receipt"])
    receipt = json.loads(receipt_path.read_text())
    manifest_path = Path(receipt["route_details"]["attempt_manifest_path"])
    manifest = json.loads(manifest_path.read_text())
    fabricated_hash = hashlib.sha256(b"fabricated Relay attempt").hexdigest()
    manifest["attempts"][0]["receipt_sha256"] = fabricated_hash
    manifest["chain_head_sha256"] = fabricated_hash
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    manifest_path.with_name(f"{manifest_path.name}.sha256").write_text(
        f"{hashlib.sha256(manifest_path.read_bytes()).hexdigest()}  {manifest_path.name}\n",
        encoding="utf-8",
    )
    receipt["attempt_manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    receipt["attempt_manifest_bytes"] = len(manifest_path.read_bytes())
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    receipt_path.with_name(f"{receipt_path.name}.sha256").write_text(
        f"{hashlib.sha256(receipt_path.read_bytes()).hexdigest()}  {receipt_path.name}\n",
        encoding="utf-8",
    )
    assert relay.main(["doctor", "--task-id", "RETURN_TASK"]) == 2
    tamper_doctor = json.loads(capsys.readouterr().out)
    assert "ATTEMPT_MANIFEST_CONTENT_MISMATCH" in {issue["code"] for issue in tamper_doctor["issues"]}

    with pytest.raises(BridgeError) as captured:
        relay.main(["check", "--task-id", "RETURN_TASK"])
    assert captured.value.code == "ATTEMPT_MANIFEST_CONTENT_MISMATCH"


def test_relay_doctor_binds_final_response_bytes_to_selected_attempt(monkeypatch, tmp_path: Path, capsys) -> None:
    configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "FINAL_BYTES",
            "--title",
            "Final response bytes",
            "--objective",
            "Bind final identity to the selected attempt",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    monkeypatch.setattr(
        relay,
        "run_nmem",
        lambda *_args, **_kwargs: {
            "total": 1,
            "memories": [
                {
                    "id": "return-id",
                    "title": "CHATGPT_RETURN_FINAL_BYTES",
                    "content": "RETURN_KEY: CHATGPT_RETURN_FINAL_BYTES\n",
                }
            ],
        },
    )
    assert relay.main(["check", "--task-id", "FINAL_BYTES"]) == 0
    result = json.loads(capsys.readouterr().out)
    receipt_path = Path(result["collaboration_receipt"])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    receipt["response_bytes"] += 1
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    receipt_path.with_name(f"{receipt_path.name}.sha256").write_text(
        f"{hashlib.sha256(receipt_path.read_bytes()).hexdigest()}  {receipt_path.name}\n",
        encoding="utf-8",
    )

    assert relay.main(["doctor", "--task-id", "FINAL_BYTES"]) == 2
    doctor = json.loads(capsys.readouterr().out)
    assert "SELECTED_ATTEMPT_IDENTITY_MISMATCH" in {issue["code"] for issue in doctor["issues"]}


def test_exact_return_ignores_task_contract() -> None:
    payload = {
        "memories": [
            {
                "id": "task",
                "title": "CHATGPT_TASK_X",
                "content": "RETURN_KEY: CHATGPT_RETURN_X\nCHATGPT_RETURN_CONTRACT:",
            },
            {
                "id": "return",
                "title": "CHATGPT_RETURN_X",
                "content": "RETURN_KEY: CHATGPT_RETURN_X",
            },
        ]
    }
    assert [item["id"] for item in relay.exact_return_matches(payload, "CHATGPT_RETURN_X")] == ["return"]


def test_relay_ambiguous_return_is_blocked_with_failure_receipt(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "AMBIGUOUS",
            "--title",
            "Ambiguous",
            "--objective",
            "Reject duplicate exact returns",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    monkeypatch.setattr(
        relay,
        "run_nmem",
        lambda *_args, **_kwargs: {
            "total": 2,
            "memories": [
                {
                    "id": "first",
                    "title": "CHATGPT_RETURN_AMBIGUOUS",
                    "content": "RETURN_KEY: CHATGPT_RETURN_AMBIGUOUS\nfirst",
                },
                {
                    "id": "second",
                    "title": "CHATGPT_RETURN_AMBIGUOUS",
                    "content": "RETURN_KEY: CHATGPT_RETURN_AMBIGUOUS\nsecond",
                },
            ],
        },
    )
    assert relay.main(["check", "--task-id", "AMBIGUOUS"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["ambiguous"] is True
    state = json.loads((root / "sessions/AMBIGUOUS/session.json").read_text())
    assert state["status"] == "blocked"
    failure = Path(state["error"]["failure_receipt_path"])
    assert failure.is_file()
    assert failure.with_name(f"{failure.name}.sha256").is_file()


def test_relay_doctor_detects_tampered_return_content(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "TAMPER",
            "--title",
            "Tamper",
            "--objective",
            "Detect tampering",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    monkeypatch.setattr(
        relay,
        "run_nmem",
        lambda *_args, **_kwargs: {
            "total": 1,
            "memories": [
                {
                    "id": "return",
                    "title": "CHATGPT_RETURN_TAMPER",
                    "content": "RETURN_KEY: CHATGPT_RETURN_TAMPER\nanswer\n",
                }
            ],
        },
    )
    assert relay.main(["check", "--task-id", "TAMPER"]) == 0
    capsys.readouterr()
    state = json.loads((root / "sessions/TAMPER/session.json").read_text())
    response_receipt = json.loads(Path(state["return_attempts"][0]["response_identity_receipt_path"]).read_text())
    Path(response_receipt["route_details"]["return_content_path"]).write_text("tampered\n", encoding="utf-8")

    assert relay.main(["doctor", "--task-id", "TAMPER"]) == 2
    doctor = json.loads(capsys.readouterr().out)
    assert "RETURN_CONTENT_HASH_MISMATCH" in {issue["code"] for issue in doctor["issues"]}


def test_import_return_is_idempotent_before_any_second_nmem_write(monkeypatch, tmp_path: Path, capsys) -> None:
    configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "IMPORT",
            "--title",
            "Import",
            "--objective",
            "Import a direct response once",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    calls: list[list[str]] = []

    def fake_nmem(args, stdin=None):
        calls.append(list(args))
        if "search" in args:
            return {"total": 0, "memories": []}
        return {"id": "imported-memory"}

    monkeypatch.setattr(relay, "run_nmem", fake_nmem)
    response = tmp_path / "response.md"
    response.write_text("Direct ChatGPT answer\n", encoding="utf-8")
    command = ["import-return", "--task-id", "IMPORT", "--from-file", str(response)]
    assert relay.main(command) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["duplicate_write_suppressed"] is False
    assert len(calls) == 2

    assert relay.main(command) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["duplicate_write_suppressed"] is True
    assert second["duplicate_receipt_suppressed"] is True
    assert len(calls) == 2


def test_required_model_relay_retry_preserves_blocked_attempt(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    relay.main(
        [
            "new",
            "--task-id",
            "MODEL",
            "--title",
            "Model",
            "--objective",
            "Verify model identity",
            "--advisory-model",
            "Pro",
            "--require-model-match",
            "--dry-run",
        ]
    )
    capsys.readouterr()
    monkeypatch.setattr(
        relay,
        "run_nmem",
        lambda *_args, **_kwargs: {
            "total": 1,
            "memories": [
                {
                    "id": "model-return",
                    "title": "CHATGPT_RETURN_MODEL",
                    "content": "RETURN_KEY: CHATGPT_RETURN_MODEL\nanswer\n",
                }
            ],
        },
    )
    assert relay.main(["check", "--task-id", "MODEL"]) == 2
    blocked = json.loads(capsys.readouterr().out)
    assert blocked["identity_errors"]

    evidence = tmp_path / "model.txt"
    evidence.write_text("Observed Pro\n", encoding="utf-8")
    assert (
        relay.main(
            [
                "check",
                "--task-id",
                "MODEL",
                "--observed-model",
                "Pro",
                "--model-identity-source",
                "manual_visual_confirmation",
                "--model-identity-evidence",
                str(evidence),
                "--conversation-id",
                "conversation",
                "--response-message-id",
                "message",
            ]
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["verified"] is True
    state = json.loads((root / "sessions/MODEL/session.json").read_text())
    assert [row["sequence"] for row in state["return_attempts"]] == [1, 2]
    assert relay.main(["doctor", "--task-id", "MODEL"]) == 0
