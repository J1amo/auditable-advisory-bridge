from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from auditable_advisory_bridge import advisory
from auditable_advisory_bridge.state import BridgeError


def configure_root(monkeypatch, tmp_path: Path) -> Path:
    root = tmp_path / "advisory"
    monkeypatch.setattr(advisory, "BRIDGE_ROOT", root)
    monkeypatch.setattr(advisory, "SESSIONS", root / "sessions")
    monkeypatch.setattr(advisory, "GENERATED", root / "generated")
    monkeypatch.setattr(advisory, "DISPATCH", root / "dispatch")
    monkeypatch.setattr(advisory, "OUT_JSON", root / "generated/current.json")
    monkeypatch.setattr(advisory, "OUT_MD", root / "dispatch/current.md")
    monkeypatch.setattr(advisory, "README", root / "README.md")
    return root


def test_legacy_decision_recommendation_name_is_read_compatible() -> None:
    decision = advisory.normalized_decision(
        {
            "disposition": "accepted",
            "accepted_for_execution": ["Review locally; this is not authorization."],
        }
    )
    assert decision["recommended_for_local_execution_review"] == [
        "Review locally; this is not authorization."
    ]


def test_persisted_decision_requires_reproducible_input_identity() -> None:
    decision_input = advisory.normalized_decision(
        {
            "disposition": "accepted",
            "recommended_for_local_execution_review": ["Review locally."],
            "needs_local_verification": ["Run tests."],
            "user_acceptance_required": True,
        }
    )
    evidence_by_role = {
        role: {"path": "", "sha256": "", "bytes": 0}
        for role in advisory.DECISION_EVIDENCE_ROLES
    }
    decision_input_sha = advisory.sha256_bytes(
        advisory.canonical_json_bytes(
            {
                **decision_input,
                "evidence_sha256_by_role": {
                    role: row["sha256"] for role, row in evidence_by_role.items()
                },
            }
        )
    )
    persisted = {
        "schema_version": advisory.SCHEMA_VERSION,
        "session_id": "session-1",
        "round": 1,
        "attempt_sequence": 1,
        **decision_input,
        "evidence_by_role": evidence_by_role,
        "user_acceptance_evidence_path": "",
        "user_acceptance_evidence_sha256": "",
        "decision_input_sha256": decision_input_sha,
        "decided_at": "2026-08-29T00:00:00Z",
    }
    assert advisory.validate_persisted_decision(persisted) == decision_input

    persisted["rationale"] = "tampered after the decision input was frozen"
    with pytest.raises(BridgeError) as captured:
        advisory.validate_persisted_decision(persisted)
    assert captured.value.code == "ADVISORY_DECISION_INPUT_MISMATCH"


def test_advisory_v3_lifecycle_and_session_doctor(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    source = tmp_path / "source.md"
    source.write_text("# Safe source\n", encoding="utf-8")
    assert (
        advisory.main(
            [
                "new",
                "--slug",
                "lifecycle",
                "--objective",
                "review architecture",
                "--source",
                str(source),
                "--advisory-model",
                "Pro",
                "--reasoning-effort",
                "high",
                "--require-model-match",
            ]
        )
        == 0
    )
    created = json.loads(capsys.readouterr().out)
    session_id = created["session_id"]
    manifest_path = root / "sessions" / session_id / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    assert manifest["schema_version"] == 3
    assert manifest["route"] == "advisory"
    assert manifest["model_target"] == "gpt-5.6-sol"
    assert manifest["local_executor_model"] == "gpt-5.6-sol"
    assert manifest["advisory_requested_model"] == "Pro"
    assert manifest["require_model_match"] is True
    assert manifest["status"] == "packet_ready"
    request_receipt = root / "sessions" / session_id / manifest["rounds"][0]["request_receipt"]
    assert request_receipt.is_file()
    assert request_receipt.with_name(f"{request_receipt.name}.sha256").is_file()

    assert advisory.main(["export-message", "--session-id", session_id]) == 0
    exported = json.loads(capsys.readouterr().out)
    export_path = Path(exported["export"])
    assert export_path.is_file()
    export_text = export_path.read_text(encoding="utf-8")
    assert "You are an internal AI advisory collaborator." in export_text
    assert "You are an external advisory model." not in export_text

    response = tmp_path / "answer.md"
    response.write_text("Full advisory answer\n", encoding="utf-8")
    identity_evidence = tmp_path / "model-evidence.txt"
    identity_evidence.write_text("Observed Pro in the conversation model control.\n", encoding="utf-8")
    record_args = [
        "record-response",
        "--session-id",
        session_id,
        "--from-file",
        str(response),
        "--observed-model",
        "Pro",
        "--model-identity-source",
        "manual_visual_confirmation",
        "--model-identity-evidence",
        str(identity_evidence),
        "--conversation-id",
        "conversation-1",
        "--response-message-id",
        "message-1",
    ]
    assert advisory.main(record_args) == 0
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["status"] == "awaiting_review"
    assert recorded["attempt_sequence"] == 1
    assert Path(recorded["intake"]).is_file()
    assert Path(recorded["response_receipt"]).is_file()

    with pytest.raises(SystemExit, match="must be reviewed"):
        advisory.main(["audit", "--complete-session", session_id])

    decision = tmp_path / "decision.json"
    decision.write_text(
        json.dumps(
            {
                "disposition": "accepted",
                "recommended_for_local_execution_review": ["Use the reviewed architecture locally."],
                "rejected": [],
                "needs_local_verification": ["Run the repository tests."],
                "needs_next_round": [],
                "rationale": "The response is useful advisory evidence.",
                "local_verification_status": "pending",
                "local_execution_status": "not_started",
                "execution_authorized": False,
                "user_acceptance_required": True,
                "user_visible_target_status": "not_started",
            }
        ),
        encoding="utf-8",
    )
    assert advisory.main(["decide", "--session-id", session_id, "--from-file", str(decision)]) == 0
    decided = json.loads(capsys.readouterr().out)
    assert decided["status"] == "reviewed"
    assert advisory.main(["audit", "--complete-session", session_id]) == 0
    completed = json.loads(capsys.readouterr().out)
    assert completed["status"] == "complete"
    assert completed["bridge_review_status"] == "accepted"
    assert completed["local_execution_status"] == "not_started"
    assert completed["user_visible_target_status"] == "not_started"
    manifest = json.loads(manifest_path.read_text())
    assert manifest["status"] == "complete"
    assert manifest["rounds"][0]["status"] == "complete"
    receipt_path = Path(completed["collaboration_receipt"])
    receipt = json.loads(receipt_path.read_text())
    assert receipt["advisory_requested_model"] == "Pro"
    assert receipt["advisory_observed_model"] == "Pro"
    assert receipt["conversation_id"] == "conversation-1"
    assert receipt["response_message_id"] == "message-1"

    assert advisory.main(["doctor", "--session-id", session_id]) == 0
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["overall"] == "pass"
    assert doctor["session_complete"] is True

    assert advisory.main(record_args) == 0
    duplicate = json.loads(capsys.readouterr().out)
    assert duplicate["duplicate_suppressed"] is True
    manifest = json.loads(manifest_path.read_text())
    assert len(manifest["rounds"][0]["attempts"]) == 1

    assert advisory.main(["audit"]) == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit["overall_status"] == "pass"

    attempt_manifest_path = root / "sessions" / session_id / receipt["route_details"]["attempt_manifest_path"]
    attempt_manifest = json.loads(attempt_manifest_path.read_text())
    fabricated_hash = hashlib.sha256(b"fabricated attempt receipt").hexdigest()
    attempt_manifest["attempts"][0]["receipt_sha256"] = fabricated_hash
    attempt_manifest["chain_head_sha256"] = fabricated_hash
    attempt_manifest_path.write_text(json.dumps(attempt_manifest, indent=2) + "\n", encoding="utf-8")
    attempt_manifest_path.with_name(f"{attempt_manifest_path.name}.sha256").write_text(
        f"{hashlib.sha256(attempt_manifest_path.read_bytes()).hexdigest()}  {attempt_manifest_path.name}\n",
        encoding="utf-8",
    )
    receipt["attempt_manifest_sha256"] = hashlib.sha256(attempt_manifest_path.read_bytes()).hexdigest()
    receipt["attempt_manifest_bytes"] = len(attempt_manifest_path.read_bytes())
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    receipt_path.with_name(f"{receipt_path.name}.sha256").write_text(
        f"{hashlib.sha256(receipt_path.read_bytes()).hexdigest()}  {receipt_path.name}\n",
        encoding="utf-8",
    )
    assert advisory.main(["doctor", "--session-id", session_id]) == 2
    tamper_doctor = json.loads(capsys.readouterr().out)
    assert "ATTEMPT_MANIFEST_CONTENT_MISMATCH" in {issue["code"] for issue in tamper_doctor["issues"]}
    with pytest.raises(BridgeError) as captured:
        advisory.main(record_args)
    assert captured.value.code == "FINAL_RECEIPT_BUNDLE_INVALID"


def test_advisory_blocks_tampered_snapshot(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    source = tmp_path / "source.md"
    source.write_text("before\n", encoding="utf-8")
    advisory.main(["new", "--objective", "review", "--source", str(source)])
    created = json.loads(capsys.readouterr().out)
    session = root / "sessions" / created["session_id"]
    manifest = json.loads((session / "manifest.json").read_text())
    stored = session / manifest["source_files"][0]["stored_path"]
    stored.write_text("tampered\n", encoding="utf-8")
    try:
        advisory.main(["export-message", "--session-id", created["session_id"]])
    except SystemExit as exc:
        assert "before export" in str(exc)
    else:
        raise AssertionError("tampered source export should fail")


@pytest.mark.parametrize(
    "source_bytes",
    [
        b"payload",
        b"payload\n",
        b"payload\n\n",
        b"payload\n\n\n",
        b"payload\r\n\r\n",
        b"payload with ``` inside\n\n",
    ],
)
def test_export_preserves_snapshot_bytes(monkeypatch, tmp_path: Path, capsys, source_bytes: bytes) -> None:
    root = configure_root(monkeypatch, tmp_path)
    source = tmp_path / "source.md"
    source.write_bytes(source_bytes)
    assert advisory.main(["new", "--objective", "review", "--source", str(source)]) == 0
    created = json.loads(capsys.readouterr().out)
    session = root / "sessions" / created["session_id"]
    manifest = json.loads((session / "manifest.json").read_text())
    row = manifest["source_files"][0]

    assert advisory.main(["export-message", "--session-id", created["session_id"]]) == 0
    exported = json.loads(capsys.readouterr().out)
    packet = Path(exported["export"]).read_bytes()

    section = f"## `{row['stored_path']}`\n\n".encode()
    section_start = packet.index(section)
    metadata = f"Snapshot bytes: {len(source_bytes)}; SHA-256: {hashlib.sha256(source_bytes).hexdigest()}".encode()
    assert metadata in packet[section_start:]

    stored_text = source_bytes.decode("utf-8")
    fence = advisory.markdown_fence_for(stored_text)
    opening = f"{fence}md\n".encode()
    payload_start = packet.index(opening, section_start) + len(opening)
    payload = packet[payload_start : payload_start + len(source_bytes)]
    assert payload == source_bytes
    assert len(payload) == row["bytes"]
    assert hashlib.sha256(payload).hexdigest() == row["sha256"]

    after_payload = packet[payload_start + len(source_bytes) :]
    expected_framing = b"" if source_bytes.endswith(b"\n") else b"\n"
    assert after_payload.startswith(expected_framing + fence.encode() + b"\n\n")


def test_required_model_block_preserves_attempt_before_corrected_capture(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    assert (
        advisory.main(
            [
                "new",
                "--objective",
                "review",
                "--advisory-model",
                "Pro",
                "--require-model-match",
            ]
        )
        == 0
    )
    session_id = json.loads(capsys.readouterr().out)["session_id"]
    response = tmp_path / "response.md"
    response.write_text("first response\n", encoding="utf-8")
    assert (
        advisory.main(["record-response", "--session-id", session_id, "--from-file", str(response)]) == 2
    )
    blocked = json.loads(capsys.readouterr().out)
    assert blocked["attempt_sequence"] == 1
    assert blocked["status"] == "blocked"
    first_path = Path(blocked["response"])
    assert first_path.read_bytes() == b"first response\n"

    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Pro observed\n", encoding="utf-8")
    response.write_text("corrected response\n", encoding="utf-8")
    assert (
        advisory.main(
            [
                "record-response",
                "--session-id",
                session_id,
                "--from-file",
                str(response),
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
    corrected = json.loads(capsys.readouterr().out)
    assert corrected["attempt_sequence"] == 2
    assert first_path.read_bytes() == b"first response\n"
    manifest = json.loads((root / "sessions" / session_id / "manifest.json").read_text())
    assert [row["sequence"] for row in manifest["rounds"][0]["attempts"]] == [1, 2]


def test_advisory_doctor_detects_tampered_response(monkeypatch, tmp_path: Path, capsys) -> None:
    configure_root(monkeypatch, tmp_path)
    advisory.main(["new", "--objective", "review"])
    session_id = json.loads(capsys.readouterr().out)["session_id"]
    response = tmp_path / "response.md"
    response.write_text("original\n", encoding="utf-8")
    assert advisory.main(["record-response", "--session-id", session_id, "--from-file", str(response)]) == 0
    recorded = json.loads(capsys.readouterr().out)
    Path(recorded["response"]).write_text("tampered\n", encoding="utf-8")

    assert advisory.main(["doctor", "--session-id", session_id]) == 2
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["overall"] == "blocked"
    assert "RESPONSE_HASH_MISMATCH" in {issue["code"] for issue in doctor["issues"]}


def test_legacy_v2_session_remains_readable_and_completable(monkeypatch, tmp_path: Path, capsys) -> None:
    root = configure_root(monkeypatch, tmp_path)
    session_id = "legacy-v2"
    directory = root / "sessions" / session_id
    (directory / "prompts").mkdir(parents=True)
    (directory / "responses").mkdir()
    (directory / "intake").mkdir()
    (directory / "prompts/round-01.md").write_text("prompt\n", encoding="utf-8")
    (directory / "responses/round-01.md").write_text("response\n", encoding="utf-8")
    (directory / "intake/round-01.md").write_text(
        "Status: `awaiting_review`\n\n- reviewed; no action\n",
        encoding="utf-8",
    )
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "session_id": session_id,
                "status": "awaiting_review",
                "objective": "legacy",
                "current_round": 1,
                "source_files": [],
                "rounds": [
                    {
                        "round": 1,
                        "status": "awaiting_review",
                        "prompt": "prompts/round-01.md",
                        "response": "responses/round-01.md",
                        "intake": "intake/round-01.md",
                        "source_files": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert advisory.main(["doctor", "--session-id", session_id]) == 1
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["compatibility"] == "legacy_v2"
    assert doctor["session_complete"] is False
    assert advisory.main(["audit", "--complete-session", session_id]) == 0
    completed = json.loads(capsys.readouterr().out)
    assert completed["schema_version"] == 2
    assert json.loads((directory / "manifest.json").read_text())["status"] == "complete"
