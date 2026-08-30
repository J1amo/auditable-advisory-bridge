"""Create and validate a synthetic collaboration attempt without external services."""

from __future__ import annotations

import json

from auditable_advisory_bridge.receipts import (
    build_receipt,
    canonical_json_bytes,
    sha256_bytes,
    validate_receipt,
)


def build_demo_receipt() -> dict[str, object]:
    frozen_input = b"synthetic local context\n"
    frozen_prompt = b"review the synthetic change\n"
    response = b"the advisory review accepts the design for local verification\n"
    evidence_manifest = b"synthetic evidence manifest\n"

    return build_receipt(
        operation_id="demo:advisory:round-01",
        route="advisory",
        scope_id="demo-session:round-01",
        input_sha256=sha256_bytes(frozen_input),
        input_bytes=len(frozen_input),
        prompt_sha256=sha256_bytes(frozen_prompt),
        prompt_bytes=len(frozen_prompt),
        local_executor_model="local-executor",
        advisory_requested_model="Pro",
        advisory_observed_model="Pro",
        reasoning_effort="high",
        model_identity_source="manual_visual_confirmation",
        model_identity_evidence_sha256=sha256_bytes(b"synthetic model evidence\n"),
        conversation_id="demo-conversation",
        response_message_id="demo-message",
        response_sha256=sha256_bytes(response),
        response_bytes=len(response),
        disposition="accepted",
        bridge_review_status="accepted",
        local_verification_status="pending",
        local_execution_status="not_authorized",
        execution_authorized=False,
        user_acceptance_required=True,
        user_visible_target_status="candidate",
        receipt_kind="attempt",
        exchange_status="awaiting_review",
        assurance_profile="required_model_match",
        attempt_sequence=1,
        evidence_manifest_sha256=sha256_bytes(evidence_manifest),
        evidence_manifest_bytes=len(evidence_manifest),
        route_details={
            "session_id": "demo-session",
            "round": 1,
            "source_count": 1,
            "response_path": "attempts/0001/raw_response.md",
            "model_identity_evidence_path": "attempts/0001/model_identity.txt",
            "unverified_observed_model_claim": "Pro",
            "unverified_model_identity_source_claim": "manual_visual_confirmation",
            "identity_errors": [],
            "evidence_manifest_path": "attempts/0001/evidence_manifest.json",
        },
        created_at="2026-01-01T00:00:00+00:00",
    )


def main() -> int:
    receipt = build_demo_receipt()
    validate_receipt(receipt, require_response=True, require_model_match=True)
    summary = {
        "receipt_sha256": sha256_bytes(canonical_json_bytes(receipt)),
        "bridge_review_status": receipt["bridge_review_status"],
        "local_verification_status": receipt["local_verification_status"],
        "local_execution_status": receipt["local_execution_status"],
        "user_visible_target_status": receipt["user_visible_target_status"],
        "lesson": "accepted advice is not local execution or user acceptance",
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
