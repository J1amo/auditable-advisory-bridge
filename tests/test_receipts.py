from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from auditable_advisory_bridge.config import validate_private_state_root
from auditable_advisory_bridge.receipts import (
    JSON_SCHEMA_DOCUMENT,
    JSON_SCHEMA_SHA256,
    LEGACY_RECEIPT_FIELDS,
    build_attempt_manifest,
    build_evidence_entry,
    build_evidence_manifest,
    build_receipt,
    bundle_identity,
    canonical_json_bytes,
    read_verified_receipt,
    sha256_bytes,
    validate_attempt_manifest,
    validate_evidence_manifest,
    validate_operation_reuse,
    validate_receipt,
    verify_receipt_bundle,
    write_identity_manifest,
    write_receipt,
)
from auditable_advisory_bridge.state import BridgeError


def base_receipt(**overrides):
    response = b"response\n"
    values = {
        "operation_id": "operation-1",
        "route": "advisory",
        "scope_id": "session-1:round-1",
        "input_sha256": sha256_bytes(b"input"),
        "input_bytes": 5,
        "prompt_sha256": sha256_bytes(b"prompt"),
        "prompt_bytes": 6,
        "local_executor_model": "gpt-5.6-sol",
        "advisory_requested_model": "Pro",
        "advisory_observed_model": "Pro",
        "model_identity_source": "manual_visual_confirmation",
        "model_identity_evidence_sha256": sha256_bytes(b"model evidence"),
        "conversation_id": "conversation-1",
        "response_message_id": "message-1",
        "response_sha256": sha256_bytes(response),
        "response_bytes": len(response),
        "disposition": "accepted",
        "bridge_review_status": "accepted",
        "local_verification_status": "pending",
        "local_execution_status": "not_started",
        "receipt_kind": "attempt",
        "exchange_status": "awaiting_review",
        "assurance_profile": "required_model_match",
        "evidence_manifest_sha256": sha256_bytes(b"evidence manifest"),
        "evidence_manifest_bytes": len(b"evidence manifest"),
        "attempt_sequence": 1,
        "route_details": {
            "session_id": "session-1",
            "round": 1,
            "source_count": 1,
            "response_path": "attempts/0001/raw_response.md",
            "model_identity_evidence_path": "attempts/0001/model_identity.txt",
            "unverified_observed_model_claim": "Pro",
            "unverified_model_identity_source_claim": "manual_visual_confirmation",
            "identity_errors": [],
            "evidence_manifest_path": "attempts/0001/evidence_manifest.json",
        },
    }
    route_detail_overrides = overrides.pop("route_details", None)
    if route_detail_overrides is not None:
        values["route_details"].update(route_detail_overrides)
    values.update(overrides)
    return build_receipt(**values)


def request_receipt_arguments(**overrides):
    values = {
        "operation_id": "advisory:session-1:round-01",
        "route": "advisory",
        "scope_id": "session-1:round-01",
        "input_sha256": sha256_bytes(b"input"),
        "input_bytes": len(b"input"),
        "prompt_sha256": sha256_bytes(b"prompt"),
        "prompt_bytes": len(b"prompt"),
        "local_executor_model": "gpt-5.6-sol",
        "advisory_requested_model": "Pro",
        "reasoning_effort": "high",
        "receipt_kind": "request",
        "exchange_status": "packet_ready",
        "assurance_profile": "required_model_match",
        "local_execution_status": "not_authorized",
        "route_details": {"session_id": "session-1", "round": 1, "source_count": 1},
    }
    values.update(overrides)
    return values


def advisory_final_receipt():
    decision = b"decision"
    attempt_manifest = b"attempt manifest"
    return base_receipt(
        receipt_kind="final",
        exchange_status="complete",
        decision_sha256=sha256_bytes(decision),
        decision_bytes=len(decision),
        attempt_manifest_sha256=sha256_bytes(attempt_manifest),
        attempt_manifest_bytes=len(attempt_manifest),
        attempt_count=1,
        route_details={
            "decision_path": "decision.json",
            "decision_input_sha256": sha256_bytes(b"decision input"),
            "user_acceptance_evidence_path": "",
            "attempt_manifest_path": "attempt_manifest.json",
        },
    )


def relay_final_receipt():
    response = b"relay response\n"
    attempt_manifest = b"attempt manifest"
    evidence_manifest = b"evidence manifest"
    return build_receipt(
        operation_id="relay:task-1:return-1",
        route="relay",
        scope_id="task-1:return-1",
        input_sha256=sha256_bytes(b"relay input"),
        input_bytes=len(b"relay input"),
        prompt_sha256=sha256_bytes(b"relay prompt"),
        prompt_bytes=len(b"relay prompt"),
        local_executor_model="gpt-5.6-sol",
        advisory_requested_model="Pro",
        advisory_observed_model="Pro",
        model_identity_source="manual_visual_confirmation",
        model_identity_evidence_sha256=sha256_bytes(b"model evidence"),
        conversation_id="conversation-1",
        response_message_id="message-1",
        response_sha256=sha256_bytes(response),
        response_bytes=len(response),
        disposition="accepted",
        bridge_review_status="accepted",
        local_verification_status="pending",
        receipt_kind="final",
        exchange_status="complete",
        assurance_profile="standard",
        evidence_manifest_sha256=sha256_bytes(evidence_manifest),
        evidence_manifest_bytes=len(evidence_manifest),
        attempt_sequence=1,
        attempt_manifest_sha256=sha256_bytes(attempt_manifest),
        attempt_manifest_bytes=len(attempt_manifest),
        attempt_count=1,
        route_details={
            "task_id": "task-1",
            "return_key": "return-1",
            "origin": "relay",
            "return_memory_id": "memory-1",
            "return_title": "Relay return",
            "raw_response_sha256": sha256_bytes(response),
            "return_capture_path": "return-capture.json",
            "return_content_path": "return-content.md",
            "model_identity_evidence_path": "model-identity.json",
            "unverified_observed_model_claim": "Pro",
            "unverified_model_identity_source_claim": "manual_visual_confirmation",
            "identity_errors": [],
            "evidence_manifest_path": "evidence_manifest.json",
            "attempt_manifest_path": "attempt_manifest.json",
        },
    )


def assert_schema_and_runtime_reject(receipt) -> None:
    with pytest.raises(ValidationError):
        Draft202012Validator(JSON_SCHEMA_DOCUMENT).validate(receipt)
    with pytest.raises(BridgeError) as captured:
        validate_receipt(receipt)
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"


def test_bundle_identity_binds_labels_boundaries_and_bytes() -> None:
    first = bundle_identity([("a", b"bc"), ("d", b"e")])
    second = bundle_identity([("ab", b"c"), ("d", b"e")])
    assert first != second
    assert first[1] == 3


def test_receipt_is_closed_and_required_model_needs_evidence() -> None:
    receipt = base_receipt()
    validate_receipt(receipt, require_response=True, require_model_match=True)

    with pytest.raises(BridgeError, match="evidence") as captured:
        base_receipt(model_identity_evidence_sha256="")
    assert captured.value.code == "MODEL_IDENTITY_EVIDENCE_MISSING"

    receipt["invented_field"] = True
    with pytest.raises(BridgeError, match="extra") as captured:
        validate_receipt(receipt)
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"


def test_detached_receipt_hash_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "receipt.json"
    receipt = base_receipt()
    write_receipt(path, receipt, require_response=True)
    assert read_verified_receipt(path, require_response=True) == receipt

    path.write_text(path.read_text().replace('"accepted"', '"rejected"', 1), encoding="utf-8")
    with pytest.raises(BridgeError, match="detached hash") as captured:
        read_verified_receipt(path)
    assert captured.value.code == "RECEIPT_HASH_MISMATCH"


def test_private_state_root_cannot_resolve_inside_repository(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    outside = tmp_path / "runtime"
    assert validate_private_state_root(outside, project_root=repository) == outside.resolve()
    with pytest.raises(BridgeError, match="cannot be stored inside") as captured:
        validate_private_state_root(repository / "runtime", project_root=repository)
    assert captured.value.code == "STATE_ROOT_INSIDE_REPOSITORY"


def test_packaged_json_schema_matches_runtime_contract() -> None:
    schema_path = (
        Path(__file__).parents[1]
        / "src"
        / "auditable_advisory_bridge"
        / "schemas"
        / "collaboration-receipt-v3.1.schema.json"
    )
    packaged = json.loads(schema_path.read_text(encoding="utf-8"))
    assert packaged == JSON_SCHEMA_DOCUMENT
    assert sha256_bytes(canonical_json_bytes(packaged)) == JSON_SCHEMA_SHA256


def test_json_schema_executes_positive_and_negative_contract_examples() -> None:
    validator = Draft202012Validator(JSON_SCHEMA_DOCUMENT)
    validator.check_schema(JSON_SCHEMA_DOCUMENT)
    validator.validate(base_receipt())

    wrong_integer = base_receipt()
    wrong_integer["input_bytes"] = False
    with pytest.raises(ValidationError):
        validator.validate(wrong_integer)

    wrong_route_hash = base_receipt()
    wrong_route_hash["route_details"]["decision_input_sha256"] = "not-a-hash"
    with pytest.raises(ValidationError):
        validator.validate(wrong_route_hash)

    missing_stage_field = base_receipt()
    del missing_stage_field["route_details"]["response_path"]
    with pytest.raises(ValidationError):
        validator.validate(missing_stage_field)

    complete_attempt = base_receipt()
    complete_attempt["exchange_status"] = "complete"
    with pytest.raises(ValidationError):
        validator.validate(complete_attempt)

    missing_required_model_identity = base_receipt()
    missing_required_model_identity["conversation_id"] = "unknown"
    with pytest.raises(ValidationError):
        validator.validate(missing_required_model_identity)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("conversation_id", "conversation-before-response"),
        ("response_message_id", "message-before-response"),
        ("response_bytes", 1),
        ("attempt_count", 1),
        ("previous_attempt_receipt_sha256", sha256_bytes(b"unexpected prior attempt")),
    ],
)
def test_request_stage_rules_have_schema_runtime_parity(field: str, value) -> None:
    receipt = build_receipt(**request_receipt_arguments())
    receipt[field] = value
    assert_schema_and_runtime_reject(receipt)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("decision_bytes", 1),
        ("attempt_manifest_bytes", 1),
        ("attempt_count", 1),
    ],
)
def test_attempt_stage_rules_have_schema_runtime_parity(field: str, value: int) -> None:
    receipt = base_receipt()
    receipt[field] = value
    assert_schema_and_runtime_reject(receipt)


@pytest.mark.parametrize(
    "receipt_factory",
    [
        pytest.param(lambda: base_receipt(assurance_profile="standard"), id="standard-attempt"),
        pytest.param(
            lambda: base_receipt(
                advisory_observed_model="gpt-5.6-terra",
                exchange_status="blocked",
                bridge_review_status="blocked",
                disposition="rejected",
                route_details={"unverified_observed_model_claim": "gpt-5.6-terra"},
            ),
            id="blocked-required-model-attempt",
        ),
        pytest.param(advisory_final_receipt, id="advisory-final"),
        pytest.param(relay_final_receipt, id="relay-final"),
    ],
)
@pytest.mark.parametrize(
    ("field", "value"),
    [("response_sha256", ""), ("response_bytes", 0)],
)
def test_response_bearing_stage_rules_have_schema_runtime_parity(receipt_factory, field: str, value) -> None:
    receipt = receipt_factory()
    receipt[field] = value
    assert_schema_and_runtime_reject(receipt)


def test_route_kind_exchange_status_matrix_has_schema_runtime_parity() -> None:
    request = build_receipt(**request_receipt_arguments())
    request["exchange_status"] = "reviewed"
    assert_schema_and_runtime_reject(request)

    attempt = base_receipt()
    attempt["exchange_status"] = "reviewed"
    assert_schema_and_runtime_reject(attempt)


def test_route_details_are_closed_and_typed() -> None:
    with pytest.raises(BridgeError, match="wrong type") as captured:
        base_receipt(route_details={"round": "one"})
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"

    with pytest.raises(BridgeError, match="unknown advisory") as captured:
        base_receipt(route_details={"invented": True})
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"

    missing_required = base_receipt()
    del missing_required["route_details"]["round"]
    with pytest.raises(BridgeError, match="missing required") as captured:
        validate_receipt(missing_required)
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"


def test_operation_attempt_and_execution_states_fail_closed() -> None:
    receipt = base_receipt()
    receipt["operation_frozen_identity_sha256"] = sha256_bytes(b"other operation")
    with pytest.raises(BridgeError) as captured:
        validate_receipt(receipt)
    assert captured.value.code == "OPERATION_IDENTITY_MISMATCH"

    with pytest.raises(BridgeError) as captured:
        base_receipt(attempt_sequence=2)
    assert captured.value.code == "ATTEMPT_CHAIN_INVALID"

    with pytest.raises(BridgeError, match="exchange_status") as captured:
        base_receipt(exchange_status="complete")
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"

    invalid_integer = base_receipt()
    invalid_integer["input_bytes"] = False
    with pytest.raises(BridgeError, match="non-negative integer") as captured:
        validate_receipt(invalid_integer)
    assert captured.value.code == "RECEIPT_SCHEMA_INVALID"

    with pytest.raises(BridgeError) as captured:
        base_receipt(
            execution_authorized=True,
            local_execution_status="not_authorized",
        )
    assert captured.value.code == "UNAUTHORIZED_EXECUTION_STATE"

    with pytest.raises(BridgeError) as captured:
        base_receipt(local_execution_status="verified", execution_authorized=False)
    assert captured.value.code == "UNAUTHORIZED_EXECUTION_STATE"

    with pytest.raises(BridgeError) as captured:
        base_receipt(user_visible_target_status="accepted")
    assert captured.value.code == "USER_ACCEPTANCE_EVIDENCE_MISSING"

    accepted_target = base_receipt(
        user_visible_target_status="accepted",
        user_visible_target_id="target-1",
        user_visible_target_sha256=sha256_bytes(b"target"),
        user_acceptance_evidence_sha256=sha256_bytes(b"acceptance"),
    )
    accepted_target["user_visible_target_id"] = ""
    with pytest.raises(BridgeError) as captured:
        validate_receipt(accepted_target)
    assert captured.value.code == "USER_ACCEPTANCE_EVIDENCE_MISSING"

    with pytest.raises(BridgeError) as captured:
        base_receipt(conversation_id="unknown")
    assert captured.value.code == "ADVISORY_MESSAGE_IDENTITY_MISSING"


def test_evidence_cannot_be_replayed_for_another_operation() -> None:
    entry = build_evidence_entry(
        evidence_role="model_identity",
        data=b"evidence",
        media_type="text/plain",
        source_type="manual_visual_confirmation",
        operation_id="another-operation",
        attempt_id="another-operation:attempt-0001",
        subject_kind="response",
        subject_sha256=sha256_bytes(b"response\n"),
        subject_id="conversation-1:message-1",
    )
    manifest = build_evidence_manifest(
        operation_id="another-operation",
        attempt_id="another-operation:attempt-0001",
        entries=[entry],
    )
    with pytest.raises(BridgeError) as captured:
        validate_evidence_manifest(manifest, receipt=base_receipt())
    assert captured.value.code == "EVIDENCE_SUBJECT_MISMATCH"

    wrong_source_entry = build_evidence_entry(
        evidence_role="model_identity",
        data=b"model evidence",
        media_type="text/plain",
        source_type="screenshot",
        operation_id="operation-1",
        attempt_id="operation-1:attempt-0001",
        subject_kind="response",
        subject_sha256=sha256_bytes(b"response\n"),
        subject_id="conversation-1:message-1",
    )
    wrong_source_manifest = build_evidence_manifest(
        operation_id="operation-1",
        attempt_id="operation-1:attempt-0001",
        entries=[wrong_source_entry],
    )
    with pytest.raises(BridgeError) as captured:
        validate_evidence_manifest(wrong_source_manifest, receipt=base_receipt())
    assert captured.value.code == "EVIDENCE_SUBJECT_MISMATCH"


def test_operation_idempotency_is_reproducible_and_conflicts_fail_closed() -> None:
    with pytest.raises(BridgeError) as captured:
        base_receipt(idempotency_key=sha256_bytes(b"caller supplied"))
    assert captured.value.code == "OPERATION_IDEMPOTENCY_KEY_MISMATCH"

    request_arguments = request_receipt_arguments()
    existing = build_receipt(**request_arguments)
    validate_operation_reuse(existing, dict(existing))
    changed = build_receipt(
        **{
            **request_arguments,
            "prompt_sha256": sha256_bytes(b"different prompt"),
            "prompt_bytes": len(b"different prompt"),
        }
    )
    with pytest.raises(BridgeError) as captured:
        validate_operation_reuse(existing, changed)
    assert captured.value.code == "OPERATION_IDEMPOTENCY_CONFLICT"


@pytest.mark.parametrize(
    "changes",
    [
        {"assurance_profile": "standard"},
        {"local_executor_model": "gpt-5.6-terra"},
        {"input_bytes": len(b"input") + 1},
        {"route_details": {"session_id": "session-1", "round": 1, "source_count": 2}},
    ],
)
def test_operation_reuse_rejects_changed_policy_executor_size_or_route_keys(changes) -> None:
    request_arguments = request_receipt_arguments()
    existing = build_receipt(**request_arguments)
    candidate = build_receipt(**{**request_arguments, **changes})
    with pytest.raises(BridgeError) as captured:
        validate_operation_reuse(existing, candidate)
    assert captured.value.code == "OPERATION_IDEMPOTENCY_CONFLICT"


def test_local_execution_evidence_must_bind_the_exact_target() -> None:
    decision_bytes = b"decision"
    final_receipt = base_receipt(
        receipt_kind="final",
        exchange_status="complete",
        decision_sha256=sha256_bytes(decision_bytes),
        decision_bytes=len(decision_bytes),
        attempt_manifest_sha256=sha256_bytes(b"attempt manifest"),
        attempt_manifest_bytes=len(b"attempt manifest"),
        attempt_count=1,
        local_execution_status="verified",
        execution_authorized=True,
        user_visible_target_status="candidate",
        user_visible_target_id="target-1",
        user_visible_target_sha256=sha256_bytes(b"target"),
        route_details={
            "decision_path": "decision.json",
            "decision_input_sha256": sha256_bytes(b"decision input"),
            "user_acceptance_evidence_path": "",
            "evidence_manifest_path": "evidence_manifest.json",
            "attempt_manifest_path": "attempt_manifest.json",
        },
    )
    entries = [
        build_evidence_entry(
            evidence_role="model_identity",
            data=b"model evidence",
            media_type="text/plain",
            source_type="manual_visual_confirmation",
            operation_id=final_receipt["operation_id"],
            attempt_id=final_receipt["attempt_id"],
            subject_kind="response",
            subject_sha256=final_receipt["response_sha256"],
            subject_id="conversation-1:message-1",
        ),
        build_evidence_entry(
            evidence_role="decision",
            data=decision_bytes,
            media_type="application/json",
            source_type="codex_structured_decision",
            operation_id=final_receipt["operation_id"],
            attempt_id=final_receipt["attempt_id"],
            subject_kind="decision",
            subject_sha256=final_receipt["decision_sha256"],
            subject_id="decision.json",
        ),
        build_evidence_entry(
            evidence_role="execution_authorization",
            data=b"authorization",
            media_type="text/plain",
            source_type="user_or_local_evidence",
            operation_id=final_receipt["operation_id"],
            attempt_id=final_receipt["attempt_id"],
            subject_kind="decision",
            subject_sha256=final_receipt["decision_sha256"],
            subject_id="decision.json",
        ),
        build_evidence_entry(
            evidence_role="local_execution",
            data=b"execution evidence",
            media_type="text/plain",
            source_type="user_or_local_evidence",
            operation_id=final_receipt["operation_id"],
            attempt_id=final_receipt["attempt_id"],
            subject_kind="response",
            subject_sha256=final_receipt["response_sha256"],
            subject_id="conversation-1:message-1",
        ),
    ]
    manifest = build_evidence_manifest(
        operation_id=final_receipt["operation_id"],
        attempt_id=final_receipt["attempt_id"],
        entries=entries,
    )
    with pytest.raises(BridgeError) as captured:
        validate_evidence_manifest(manifest, receipt=final_receipt)
    assert captured.value.code == "LOCAL_EXECUTION_EVIDENCE_MISSING"

    wrong_subject_entry = build_evidence_entry(
        evidence_role="model_identity",
        data=b"model evidence",
        media_type="text/plain",
        source_type="manual_visual_confirmation",
        operation_id="operation-1",
        attempt_id="operation-1:attempt-0001",
        subject_kind="response",
        subject_sha256=sha256_bytes(b"another response"),
        subject_id="conversation-1:message-1",
    )
    wrong_subject_manifest = build_evidence_manifest(
        operation_id="operation-1",
        attempt_id="operation-1:attempt-0001",
        entries=[wrong_subject_entry],
    )
    with pytest.raises(BridgeError) as captured:
        validate_evidence_manifest(wrong_subject_manifest, receipt=base_receipt())
    assert captured.value.code == "EVIDENCE_SUBJECT_MISMATCH"


def test_attempt_manifest_detects_deletion_and_reordering() -> None:
    first_hash = sha256_bytes(b"attempt one")
    second_hash = sha256_bytes(b"attempt two")
    manifest = build_attempt_manifest(
        operation_id="operation-1",
        selected_attempt_id="operation-1:attempt-0002",
        receipts=[
            {
                "attempt_id": "operation-1:attempt-0001",
                "attempt_sequence": 1,
                "receipt_sha256": first_hash,
                "previous_attempt_receipt_sha256": "",
                "exchange_status": "blocked",
            },
            {
                "attempt_id": "operation-1:attempt-0002",
                "attempt_sequence": 2,
                "receipt_sha256": second_hash,
                "previous_attempt_receipt_sha256": first_hash,
                "exchange_status": "awaiting_review",
            },
        ],
    )
    reordered = json.loads(json.dumps(manifest))
    reordered["attempts"].reverse()
    with pytest.raises(BridgeError) as captured:
        validate_attempt_manifest(reordered)
    assert captured.value.code == "ATTEMPT_MANIFEST_INVALID"

    deleted = json.loads(json.dumps(manifest))
    deleted["attempts"].pop(0)
    with pytest.raises(BridgeError) as captured:
        validate_attempt_manifest(deleted)
    assert captured.value.code == "ATTEMPT_MANIFEST_INVALID"


def test_final_bundle_verifier_binds_decision_selected_attempt_and_manifests(tmp_path: Path) -> None:
    decision_path = tmp_path / "decision.json"
    decision_path.write_text('{"disposition":"accepted"}\n', encoding="utf-8")
    decision_bytes = decision_path.read_bytes()
    attempt_id = "operation-1:attempt-0001"
    evidence = build_evidence_manifest(
        operation_id="operation-1",
        attempt_id=attempt_id,
        entries=[
            build_evidence_entry(
                evidence_role="model_identity",
                data=b"model evidence",
                media_type="text/plain",
                source_type="manual_visual_confirmation",
                operation_id="operation-1",
                attempt_id=attempt_id,
                subject_kind="response",
                subject_sha256=sha256_bytes(b"response\n"),
                subject_id="conversation-1:message-1",
            ),
            build_evidence_entry(
                evidence_role="decision",
                data=decision_bytes,
                media_type="application/json",
                source_type="codex_structured_decision",
                operation_id="operation-1",
                attempt_id=attempt_id,
                subject_kind="decision",
                subject_sha256=sha256_bytes(decision_bytes),
                subject_id="decision.json",
            ),
        ],
    )
    evidence_path = tmp_path / "evidence_manifest.json"
    evidence_sha, evidence_bytes = write_identity_manifest(evidence_path, evidence)
    attempt_receipt_sha = sha256_bytes(b"attempt receipt")
    actual_attempts = [
        {
            "attempt_id": attempt_id,
            "attempt_sequence": 1,
            "receipt_sha256": attempt_receipt_sha,
            "previous_attempt_receipt_sha256": "",
            "exchange_status": "awaiting_review",
            "response_sha256": sha256_bytes(b"response\n"),
            "response_bytes": len(b"response\n"),
            "advisory_observed_model": "Pro",
            "conversation_id": "conversation-1",
            "response_message_id": "message-1",
        }
    ]
    attempt_manifest = build_attempt_manifest(
        operation_id="operation-1",
        receipts=actual_attempts,
        selected_attempt_id=attempt_id,
    )
    attempt_manifest_path = tmp_path / "attempt_manifest.json"
    attempt_manifest_sha, attempt_manifest_bytes = write_identity_manifest(
        attempt_manifest_path,
        attempt_manifest,
    )
    final_receipt = base_receipt(
        receipt_kind="final",
        exchange_status="complete",
        decision_sha256=sha256_bytes(decision_bytes),
        decision_bytes=len(decision_bytes),
        evidence_manifest_sha256=evidence_sha,
        evidence_manifest_bytes=evidence_bytes,
        attempt_manifest_sha256=attempt_manifest_sha,
        attempt_manifest_bytes=attempt_manifest_bytes,
        attempt_count=1,
        route_details={
            "decision_path": str(decision_path),
            "decision_input_sha256": sha256_bytes(b"decision input"),
            "user_acceptance_evidence_path": "",
            "evidence_manifest_path": str(evidence_path),
            "attempt_manifest_path": str(attempt_manifest_path),
        },
    )

    result = verify_receipt_bundle(
        final_receipt,
        decision_path=decision_path,
        evidence_manifest_path=evidence_path,
        attempt_manifest_path=attempt_manifest_path,
        actual_attempts=actual_attempts,
    )
    assert result["bundle_verified"] is True

    with pytest.raises(BridgeError) as captured:
        verify_receipt_bundle(
            final_receipt,
            decision_path=decision_path,
            evidence_manifest_path=None,
            attempt_manifest_path=attempt_manifest_path,
            actual_attempts=actual_attempts,
        )
    assert captured.value.code == "EVIDENCE_MANIFEST_MISSING"

    replaced_attempt = [{**actual_attempts[0], "response_sha256": sha256_bytes(b"replacement")}]
    with pytest.raises(BridgeError) as captured:
        verify_receipt_bundle(
            final_receipt,
            decision_path=decision_path,
            evidence_manifest_path=evidence_path,
            attempt_manifest_path=attempt_manifest_path,
            actual_attempts=replaced_attempt,
        )
    assert captured.value.code == "SELECTED_ATTEMPT_IDENTITY_MISMATCH"

    missing_attempt_identity = [dict(actual_attempts[0])]
    del missing_attempt_identity[0]["response_bytes"]
    with pytest.raises(BridgeError) as captured:
        verify_receipt_bundle(
            final_receipt,
            decision_path=decision_path,
            evidence_manifest_path=evidence_path,
            attempt_manifest_path=attempt_manifest_path,
            actual_attempts=missing_attempt_identity,
        )
    assert captured.value.code == "ATTEMPT_HISTORY_INVALID"

    with pytest.raises(BridgeError) as captured:
        verify_receipt_bundle(
            final_receipt,
            decision_path=decision_path,
            evidence_manifest_path=evidence_path,
            attempt_manifest_path=attempt_manifest_path,
            actual_attempts=[],
        )
    assert captured.value.code == "ATTEMPT_MANIFEST_CONTENT_MISMATCH"

    decision_path.write_text('{"disposition":"rejected"}\n', encoding="utf-8")
    with pytest.raises(BridgeError) as captured:
        verify_receipt_bundle(
            final_receipt,
            decision_path=decision_path,
            evidence_manifest_path=evidence_path,
            attempt_manifest_path=attempt_manifest_path,
            actual_attempts=actual_attempts,
        )
    assert captured.value.code == "ADVISORY_DECISION_IDENTITY_MISMATCH"


def test_legacy_v30_receipt_remains_readable() -> None:
    current = base_receipt()
    legacy = {field: current[field] for field in LEGACY_RECEIPT_FIELDS if field != "status"}
    legacy["status"] = "awaiting_review"
    validate_receipt(legacy, require_response=True, require_model_match=True)
