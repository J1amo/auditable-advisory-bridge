from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .state import BridgeError, atomic_write_text, read_json, utc_now, write_json

RECEIPT_SCHEMA_VERSION = 3
RECEIPT_CONTRACT_VERSION = "3.1"
VALIDATOR_VERSION = "auditable-advisory-bridge/0.1.0"
UNKNOWN_IDENTITY = "unknown"

ROUTES = frozenset({"advisory", "relay", "nmem"})
RECEIPT_KINDS = frozenset({"request", "attempt", "final"})
RECEIPT_LIFECYCLE_STATUSES = frozenset({"finalized"})
EXCHANGE_STATUSES = frozenset(
    {
        "packet_ready",
        "awaiting_external",
        "awaiting_review",
        "reviewed",
        "complete",
        "blocked",
    }
)
DISPOSITIONS = frozenset(
    {
        "pending",
        "accepted",
        "rejected",
        "mixed",
        "needs_local_verification",
        "needs_next_round",
        "accepted_for_persistence",
    }
)
BRIDGE_REVIEW_STATUSES = frozenset(
    {
        "not_started",
        "awaiting_external",
        "awaiting_review",
        "accepted",
        "rejected",
        "mixed",
        "needs_local_verification",
        "needs_next_round",
        "verified",
        "blocked",
    }
)
LOCAL_VERIFICATION_STATUSES = frozenset({"not_started", "pending", "passed", "failed", "not_applicable"})
LOCAL_EXECUTION_STATUSES = frozenset(
    {"not_started", "not_authorized", "pending", "verified", "failed", "not_applicable"}
)
USER_VISIBLE_TARGET_STATUSES = frozenset(
    {"not_started", "in_progress", "candidate", "accepted", "blocked", "not_applicable"}
)
MODEL_IDENTITY_SOURCES = frozenset(
    {"unknown", "browser_dom", "screenshot", "manual_visual_confirmation", "api_metadata", "not_applicable"}
)
ASSURANCE_PROFILES = frozenset({"standard", "required_model_match"})

ROUTE_DETAIL_FIELDS = {
    "advisory": frozenset(
        {
            "session_id",
            "round",
            "source_count",
            "response_path",
            "model_identity_evidence_path",
            "unverified_observed_model_claim",
            "unverified_model_identity_source_claim",
            "identity_errors",
            "decision_path",
            "decision_input_sha256",
            "user_acceptance_evidence_path",
            "evidence_manifest_path",
            "attempt_manifest_path",
        }
    ),
    "relay": frozenset(
        {
            "task_id",
            "return_key",
            "origin",
            "return_memory_id",
            "return_title",
            "raw_response_sha256",
            "return_capture_path",
            "return_content_path",
            "model_identity_evidence_path",
            "unverified_observed_model_claim",
            "unverified_model_identity_source_claim",
            "identity_errors",
            "evidence_manifest_path",
            "attempt_manifest_path",
        }
    ),
    "nmem": frozenset(
        {
            "authorization_scope",
            "space_id",
            "asset_count",
            "source_visibility_counts",
            "exact_retrieval_all_equal",
            "capture_identity_sha256",
            "rejected_prewrite_attempts",
            "write_subject_path",
            "evidence_manifest_path",
            "attempt_manifest_path",
        }
    ),
}

ROUTE_DETAIL_SCHEMAS: dict[str, dict[str, Any]] = {
    "advisory": {
        "session_id": {"type": "string"},
        "round": {"type": "integer", "minimum": 1},
        "source_count": {"type": "integer", "minimum": 0},
        "response_path": {"type": "string"},
        "model_identity_evidence_path": {"type": "string"},
        "unverified_observed_model_claim": {"type": "string"},
        "unverified_model_identity_source_claim": {"type": "string"},
        "identity_errors": {"type": "array", "items": {"type": "string"}},
        "decision_path": {"type": "string"},
        "decision_input_sha256": {"type": "string", "pattern": "^(|[0-9a-f]{64})$"},
        "user_acceptance_evidence_path": {"type": "string"},
        "evidence_manifest_path": {"type": "string"},
        "attempt_manifest_path": {"type": "string"},
    },
    "relay": {
        "task_id": {"type": "string"},
        "return_key": {"type": "string"},
        "origin": {"type": "string"},
        "return_memory_id": {"type": "string"},
        "return_title": {"type": "string"},
        "raw_response_sha256": {"type": "string", "pattern": "^(|[0-9a-f]{64})$"},
        "return_capture_path": {"type": "string"},
        "return_content_path": {"type": "string"},
        "model_identity_evidence_path": {"type": "string"},
        "unverified_observed_model_claim": {"type": "string"},
        "unverified_model_identity_source_claim": {"type": "string"},
        "identity_errors": {"type": "array", "items": {"type": "string"}},
        "evidence_manifest_path": {"type": "string"},
        "attempt_manifest_path": {"type": "string"},
    },
    "nmem": {
        "authorization_scope": {"type": "string"},
        "space_id": {"type": "string"},
        "asset_count": {"type": "integer", "minimum": 0},
        "source_visibility_counts": {
            "type": "object",
            "additionalProperties": {"type": "integer", "minimum": 0},
        },
        "exact_retrieval_all_equal": {"type": "boolean"},
        "capture_identity_sha256": {"type": "string", "pattern": "^(|[0-9a-f]{64})$"},
        "rejected_prewrite_attempts": {"type": "integer", "minimum": 0},
        "write_subject_path": {"type": "string"},
        "evidence_manifest_path": {"type": "string"},
        "attempt_manifest_path": {"type": "string"},
    },
}

ROUTE_KIND_REQUIRED_DETAILS = {
    ("advisory", "request"): frozenset({"session_id", "round", "source_count"}),
    ("advisory", "attempt"): frozenset(
        {
            "session_id",
            "round",
            "source_count",
            "response_path",
            "model_identity_evidence_path",
            "unverified_observed_model_claim",
            "unverified_model_identity_source_claim",
            "identity_errors",
            "evidence_manifest_path",
        }
    ),
    ("advisory", "final"): ROUTE_DETAIL_FIELDS["advisory"],
    ("relay", "request"): frozenset({"task_id", "return_key"}),
    ("relay", "attempt"): frozenset(
        {
            "task_id",
            "return_key",
            "origin",
            "return_memory_id",
            "return_title",
            "raw_response_sha256",
            "return_capture_path",
            "return_content_path",
            "model_identity_evidence_path",
            "unverified_observed_model_claim",
            "unverified_model_identity_source_claim",
            "identity_errors",
            "evidence_manifest_path",
        }
    ),
    ("relay", "final"): ROUTE_DETAIL_FIELDS["relay"],
    ("nmem", "final"): ROUTE_DETAIL_FIELDS["nmem"],
}
SUPPORTED_ROUTE_KINDS = frozenset(ROUTE_KIND_REQUIRED_DETAILS)

ROUTE_KIND_EXCHANGE_STATUSES: dict[tuple[str, str], frozenset[str]] = {
    ("advisory", "request"): frozenset({"packet_ready", "blocked"}),
    ("relay", "request"): frozenset({"packet_ready", "awaiting_external"}),
    ("advisory", "attempt"): frozenset({"awaiting_review", "blocked"}),
    ("relay", "attempt"): frozenset({"awaiting_review", "blocked"}),
    ("advisory", "final"): frozenset({"complete"}),
    ("relay", "final"): frozenset({"complete"}),
    ("nmem", "final"): frozenset({"complete"}),
}

RECEIPT_KIND_FIELD_RULES: dict[str, dict[str, Any]] = {
    "request": {
        "const": {
            "attempt_sequence": 0,
            "previous_attempt_receipt_sha256": "",
            "advisory_observed_model": UNKNOWN_IDENTITY,
            "model_identity_source": UNKNOWN_IDENTITY,
            "model_identity_evidence_sha256": "",
            "conversation_id": UNKNOWN_IDENTITY,
            "response_message_id": UNKNOWN_IDENTITY,
            "response_sha256": "",
            "response_bytes": 0,
            "decision_sha256": "",
            "decision_bytes": 0,
            "evidence_manifest_sha256": "",
            "evidence_manifest_bytes": 0,
            "attempt_manifest_sha256": "",
            "attempt_manifest_bytes": 0,
            "attempt_count": 0,
        }
    },
    "attempt": {
        "const": {
            "decision_sha256": "",
            "decision_bytes": 0,
            "attempt_manifest_sha256": "",
            "attempt_manifest_bytes": 0,
            "attempt_count": 0,
        },
        "minimum": {"response_bytes": 1},
        "nonempty_hashes": ("response_sha256",),
    },
    "final": {
        "const": {"exchange_status": "complete"},
        "minimum": {"response_bytes": 1, "attempt_manifest_bytes": 1, "attempt_count": 1},
        "nonempty_hashes": ("response_sha256", "attempt_manifest_sha256"),
    },
}

FROZEN_ROUTE_DETAIL_FIELDS: dict[str, tuple[str, ...]] = {
    "advisory": tuple(sorted(ROUTE_KIND_REQUIRED_DETAILS[("advisory", "request")])),
    "relay": tuple(sorted(ROUTE_KIND_REQUIRED_DETAILS[("relay", "request")])),
    "nmem": (),
}

OPERATION_FROZEN_FIELDS = (
    "route",
    "scope_id",
    "input_sha256",
    "input_bytes",
    "prompt_sha256",
    "prompt_bytes",
    "local_executor_model",
    "advisory_requested_model",
    "reasoning_effort",
    "assurance_profile",
    "assurance_policy_sha256",
)

LEGACY_RECEIPT_FIELDS = frozenset(
    {
        "schema_version",
        "operation_id",
        "route",
        "scope_id",
        "attempt_id",
        "attempt_sequence",
        "idempotency_key",
        "input_sha256",
        "input_bytes",
        "prompt_sha256",
        "prompt_bytes",
        "local_executor_model",
        "advisory_requested_model",
        "advisory_observed_model",
        "reasoning_effort",
        "model_identity_source",
        "model_identity_evidence_sha256",
        "conversation_id",
        "response_message_id",
        "response_sha256",
        "response_bytes",
        "disposition",
        "bridge_review_status",
        "local_verification_status",
        "local_execution_status",
        "execution_authorized",
        "user_acceptance_required",
        "user_visible_target_status",
        "user_acceptance_evidence_sha256",
        "status",
        "route_details",
        "created_at",
    }
)

RECEIPT_FIELDS = frozenset(
    {
        "schema_version",
        "receipt_contract_version",
        "receipt_kind",
        "receipt_lifecycle_status",
        "exchange_status",
        "validator_version",
        "contract_sha256",
        "json_schema_sha256",
        "operation_id",
        "route",
        "scope_id",
        "attempt_id",
        "attempt_sequence",
        "previous_attempt_receipt_sha256",
        "operation_frozen_identity_sha256",
        "attempt_request_identity_sha256",
        "idempotency_key",
        "input_sha256",
        "input_bytes",
        "prompt_sha256",
        "prompt_bytes",
        "local_executor_model",
        "advisory_requested_model",
        "advisory_observed_model",
        "reasoning_effort",
        "model_identity_source",
        "model_identity_evidence_sha256",
        "conversation_id",
        "response_message_id",
        "response_sha256",
        "response_bytes",
        "disposition",
        "bridge_review_status",
        "local_verification_status",
        "local_execution_status",
        "execution_authorized",
        "user_acceptance_required",
        "user_visible_target_status",
        "user_visible_target_id",
        "user_visible_target_sha256",
        "user_acceptance_evidence_sha256",
        "assurance_profile",
        "assurance_policy_sha256",
        "decision_sha256",
        "decision_bytes",
        "evidence_manifest_sha256",
        "evidence_manifest_bytes",
        "attempt_manifest_sha256",
        "attempt_manifest_bytes",
        "attempt_count",
        "route_details",
        "created_at",
    }
)

EVIDENCE_ROLES = frozenset(
    {
        "model_identity",
        "decision",
        "local_verification",
        "execution_authorization",
        "local_execution",
        "user_acceptance",
        "nmem_exact_readback",
    }
)
EVIDENCE_SUBJECT_KINDS = frozenset({"response", "decision", "user_visible_target", "nmem_write"})
EVIDENCE_ENTRY_FIELDS = frozenset(
    {
        "evidence_role",
        "sha256",
        "byte_count",
        "media_type",
        "source_type",
        "operation_id",
        "attempt_id",
        "subject_kind",
        "subject_sha256",
        "subject_id",
        "created_at",
    }
)
EVIDENCE_MANIFEST_FIELDS = frozenset({"schema_version", "operation_id", "attempt_id", "entries", "created_at"})
ATTEMPT_ENTRY_FIELDS = frozenset(
    {"attempt_id", "attempt_sequence", "receipt_sha256", "previous_attempt_receipt_sha256", "exchange_status"}
)
ATTEMPT_MANIFEST_FIELDS = frozenset(
    {
        "schema_version",
        "operation_id",
        "selected_attempt_id",
        "attempt_count",
        "attempts",
        "chain_head_sha256",
        "created_at",
    }
)

_SHA256 = frozenset("0123456789abcdef")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def bundle_identity(parts: Iterable[tuple[str, bytes]]) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    for label, data in parts:
        encoded_label = label.encode("utf-8")
        digest.update(len(encoded_label).to_bytes(8, "big"))
        digest.update(encoded_label)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
        total += len(data)
    return digest.hexdigest(), total


def stable_idempotency_key(*values: str) -> str:
    return sha256_bytes(canonical_json_bytes(list(values)))


def validate_operation_reuse(
    existing_receipt: Mapping[str, Any],
    candidate_receipt: Mapping[str, Any],
) -> None:
    """Accept an exact operation replay and reject reuse with changed frozen identity."""

    validate_receipt(existing_receipt)
    validate_receipt(candidate_receipt)
    if existing_receipt.get("receipt_kind") != "request" or candidate_receipt.get("receipt_kind") != "request":
        raise BridgeError(
            "OPERATION_IDEMPOTENCY_CONFLICT",
            "operation reuse comparison requires request receipts",
        )
    existing_projection = _operation_reuse_projection(existing_receipt)
    candidate_projection = _operation_reuse_projection(candidate_receipt)
    if existing_projection != candidate_projection:
        mismatches = [
            field for field in existing_projection if existing_projection[field] != candidate_projection[field]
        ]
        raise BridgeError(
            "OPERATION_IDEMPOTENCY_CONFLICT",
            f"operation scope was reused with different frozen identity fields: {mismatches}",
        )


def _identity(value: str | None) -> str:
    normalized = str(value or "").strip()
    return normalized or UNKNOWN_IDENTITY


def _policy_sha256(profile: str) -> str:
    policy = {
        "profile": profile,
        "required_model_match": profile == "required_model_match",
        "conversation_and_message_identity_required": profile == "required_model_match",
        "receipt_contract_version": RECEIPT_CONTRACT_VERSION,
    }
    return sha256_bytes(canonical_json_bytes(policy))


def _operation_frozen_projection(receipt: Mapping[str, Any]) -> dict[str, Any]:
    route = str(receipt.get("route", ""))
    route_details_value = receipt.get("route_details", {})
    route_details = route_details_value if isinstance(route_details_value, Mapping) else {}
    return {
        **{field: receipt.get(field) for field in OPERATION_FROZEN_FIELDS},
        "route_details": {field: route_details.get(field) for field in FROZEN_ROUTE_DETAIL_FIELDS.get(route, ())},
    }


def _operation_reuse_projection(receipt: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "operation_id": receipt.get("operation_id"),
        "idempotency_key": receipt.get("idempotency_key"),
        "operation_frozen_identity_sha256": receipt.get("operation_frozen_identity_sha256"),
        "frozen_request": _operation_frozen_projection(receipt),
    }


CONTRACT_DESCRIPTOR = {
    "receipt_contract_version": RECEIPT_CONTRACT_VERSION,
    "receipt_fields": sorted(RECEIPT_FIELDS),
    "route_detail_fields": {route: sorted(fields) for route, fields in sorted(ROUTE_DETAIL_FIELDS.items())},
    "route_detail_schemas": ROUTE_DETAIL_SCHEMAS,
    "route_kind_required_details": {
        f"{route}:{kind}": sorted(fields) for (route, kind), fields in sorted(ROUTE_KIND_REQUIRED_DETAILS.items())
    },
    "route_kind_exchange_statuses": {
        f"{route}:{kind}": sorted(statuses) for (route, kind), statuses in sorted(ROUTE_KIND_EXCHANGE_STATUSES.items())
    },
    "receipt_kind_field_rules": RECEIPT_KIND_FIELD_RULES,
    "operation_frozen_fields": list(OPERATION_FROZEN_FIELDS),
    "frozen_route_detail_fields": {route: list(fields) for route, fields in sorted(FROZEN_ROUTE_DETAIL_FIELDS.items())},
    "receipt_kinds": sorted(RECEIPT_KINDS),
    "exchange_statuses": sorted(EXCHANGE_STATUSES),
    "dispositions": sorted(DISPOSITIONS),
    "state_rule": "independent states are not freely combinable; validate_receipt enforces forbidden combinations",
    "integrity_model": "recomputable checksums detect corruption and uncoordinated edits, not an authorized writer",
}
CONTRACT_SHA256 = sha256_bytes(canonical_json_bytes(CONTRACT_DESCRIPTOR))


def receipt_json_schema() -> dict[str, Any]:
    string_fields = RECEIPT_FIELDS - {
        "schema_version",
        "attempt_sequence",
        "input_bytes",
        "prompt_bytes",
        "response_bytes",
        "execution_authorized",
        "user_acceptance_required",
        "decision_bytes",
        "evidence_manifest_bytes",
        "attempt_count",
        "attempt_manifest_bytes",
        "route_details",
    }
    properties: dict[str, Any] = {field: {"type": "string"} for field in string_fields}
    required_hashes = {
        "input_sha256",
        "prompt_sha256",
        "idempotency_key",
        "contract_sha256",
        "json_schema_sha256",
        "operation_frozen_identity_sha256",
        "attempt_request_identity_sha256",
        "assurance_policy_sha256",
    }
    optional_hashes = {
        "model_identity_evidence_sha256",
        "response_sha256",
        "user_acceptance_evidence_sha256",
        "user_visible_target_sha256",
        "previous_attempt_receipt_sha256",
        "decision_sha256",
        "evidence_manifest_sha256",
        "attempt_manifest_sha256",
    }
    for field in required_hashes:
        properties[field] = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    for field in optional_hashes:
        properties[field] = {"type": "string", "pattern": "^(|[0-9a-f]{64})$"}
    properties.update(
        {
            "schema_version": {"const": RECEIPT_SCHEMA_VERSION},
            "receipt_contract_version": {"const": RECEIPT_CONTRACT_VERSION},
            "receipt_kind": {"enum": sorted(RECEIPT_KINDS)},
            "receipt_lifecycle_status": {"enum": sorted(RECEIPT_LIFECYCLE_STATUSES)},
            "exchange_status": {"enum": sorted(EXCHANGE_STATUSES)},
            "route": {"enum": sorted(ROUTES)},
            "disposition": {"enum": sorted(DISPOSITIONS)},
            "bridge_review_status": {"enum": sorted(BRIDGE_REVIEW_STATUSES)},
            "local_verification_status": {"enum": sorted(LOCAL_VERIFICATION_STATUSES)},
            "local_execution_status": {"enum": sorted(LOCAL_EXECUTION_STATUSES)},
            "user_visible_target_status": {"enum": sorted(USER_VISIBLE_TARGET_STATUSES)},
            "model_identity_source": {"enum": sorted(MODEL_IDENTITY_SOURCES)},
            "assurance_profile": {"enum": sorted(ASSURANCE_PROFILES)},
            "attempt_sequence": {"type": "integer", "minimum": 0},
            "input_bytes": {"type": "integer", "minimum": 0},
            "prompt_bytes": {"type": "integer", "minimum": 0},
            "response_bytes": {"type": "integer", "minimum": 0},
            "decision_bytes": {"type": "integer", "minimum": 0},
            "evidence_manifest_bytes": {"type": "integer", "minimum": 0},
            "attempt_count": {"type": "integer", "minimum": 0},
            "attempt_manifest_bytes": {"type": "integer", "minimum": 0},
            "execution_authorized": {"type": "boolean"},
            "user_acceptance_required": {"type": "boolean"},
            "route_details": {"type": "object"},
        }
    )
    route_conditions = []
    for route, fields in sorted(ROUTE_DETAIL_FIELDS.items()):
        route_conditions.append(
            {
                "if": {"properties": {"route": {"const": route}}, "required": ["route"]},
                "then": {
                    "properties": {
                        "route_details": {
                            "type": "object",
                            "properties": {field: ROUTE_DETAIL_SCHEMAS[route][field] for field in sorted(fields)},
                            "additionalProperties": False,
                        }
                    }
                },
            }
        )
    route_kind_conditions = []
    for (route, kind), fields in sorted(ROUTE_KIND_REQUIRED_DETAILS.items()):
        route_kind_conditions.append(
            {
                "if": {
                    "properties": {"route": {"const": route}, "receipt_kind": {"const": kind}},
                    "required": ["route", "receipt_kind"],
                },
                "then": {
                    "properties": {
                        "exchange_status": {"enum": sorted(ROUTE_KIND_EXCHANGE_STATUSES[(route, kind)])},
                        "route_details": {"required": sorted(fields)},
                    }
                },
            }
        )
    kind_field_conditions = []
    for kind, rules in sorted(RECEIPT_KIND_FIELD_RULES.items()):
        kind_properties = {field: {"const": value} for field, value in rules.get("const", {}).items()}
        kind_properties.update({field: {"minimum": minimum} for field, minimum in rules.get("minimum", {}).items()})
        kind_properties.update({field: {"pattern": "^[0-9a-f]{64}$"} for field in rules.get("nonempty_hashes", ())})
        kind_field_conditions.append(
            {
                "if": {
                    "properties": {"receipt_kind": {"const": kind}},
                    "required": ["receipt_kind"],
                },
                "then": {"properties": kind_properties},
            }
        )
    forbidden_combinations = [
        {
            "if": {
                "properties": {"receipt_kind": {"const": "attempt"}, "attempt_sequence": {"minimum": 2}},
                "required": ["receipt_kind", "attempt_sequence"],
            },
            "then": {"properties": {"previous_attempt_receipt_sha256": {"pattern": "^[0-9a-f]{64}$"}}},
        },
        {
            "if": {
                "properties": {"receipt_kind": {"enum": ["attempt", "final"]}},
                "required": ["receipt_kind"],
            },
            "then": {"properties": {"attempt_sequence": {"minimum": 1}}},
        },
        {
            "if": {"properties": {"local_verification_status": {"const": "passed"}}},
            "then": {"properties": {"evidence_manifest_sha256": {"pattern": "^[0-9a-f]{64}$"}}},
        },
        {
            "if": {"properties": {"execution_authorized": {"const": True}}},
            "then": {"properties": {"evidence_manifest_sha256": {"pattern": "^[0-9a-f]{64}$"}}},
        },
        {
            "if": {"properties": {"local_execution_status": {"const": "not_authorized"}}},
            "then": {"properties": {"execution_authorized": {"const": False}}},
        },
        {
            "if": {"properties": {"local_execution_status": {"const": "verified"}}},
            "then": {
                "properties": {
                    "execution_authorized": {"const": True},
                    "evidence_manifest_sha256": {"pattern": "^[0-9a-f]{64}$"},
                }
            },
        },
        {
            "if": {"properties": {"user_visible_target_status": {"const": "accepted"}}},
            "then": {
                "properties": {
                    "user_visible_target_id": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "user_visible_target_sha256": {"pattern": "^[0-9a-f]{64}$"},
                    "user_acceptance_evidence_sha256": {"pattern": "^[0-9a-f]{64}$"},
                    "evidence_manifest_sha256": {"pattern": "^[0-9a-f]{64}$"},
                }
            },
        },
        {
            "if": {
                "properties": {
                    "route": {"const": "advisory"},
                    "receipt_kind": {"const": "final"},
                },
                "required": ["route", "receipt_kind"],
            },
            "then": {
                "properties": {
                    "decision_sha256": {"pattern": "^[0-9a-f]{64}$"},
                    "decision_bytes": {"minimum": 1},
                    "route_details": {
                        "properties": {
                            "decision_input_sha256": {"pattern": "^[0-9a-f]{64}$"},
                        }
                    },
                }
            },
        },
        {
            "if": {
                "properties": {
                    "route": {"const": "nmem"},
                    "receipt_kind": {"const": "final"},
                },
                "required": ["route", "receipt_kind"],
            },
            "then": {
                "properties": {
                    "route_details": {
                        "properties": {
                            "capture_identity_sha256": {"pattern": "^[0-9a-f]{64}$"},
                        }
                    }
                }
            },
        },
        {
            "if": {
                "properties": {
                    "assurance_profile": {"const": "required_model_match"},
                    "receipt_kind": {"enum": ["attempt", "final"]},
                    "exchange_status": {"not": {"const": "blocked"}},
                },
                "required": ["assurance_profile", "receipt_kind", "exchange_status"],
            },
            "then": {
                "properties": {
                    "advisory_requested_model": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "advisory_observed_model": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "conversation_id": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "response_message_id": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "model_identity_evidence_sha256": {"pattern": "^[0-9a-f]{64}$"},
                }
            },
        },
        {
            "if": {
                "properties": {
                    "route": {"const": "advisory"},
                    "local_execution_status": {"const": "verified"},
                },
                "required": ["route", "local_execution_status"],
            },
            "then": {
                "properties": {
                    "user_visible_target_id": {"not": {"enum": ["", UNKNOWN_IDENTITY]}},
                    "user_visible_target_sha256": {"pattern": "^[0-9a-f]{64}$"},
                }
            },
        },
        {
            "if": {"properties": {"exchange_status": {"const": "complete"}}},
            "then": {
                "properties": {
                    "receipt_kind": {"const": "final"},
                    "disposition": {"not": {"const": "pending"}},
                }
            },
        },
        {
            "if": {"properties": {"route": {"const": "nmem"}}, "required": ["route"]},
            "then": {"properties": {"receipt_kind": {"const": "final"}}},
        },
    ]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://openai.local/auditable-advisory-bridge/collaboration-receipt-v3.1.schema.json",
        "title": "Auditable Advisory Bridge collaboration receipt V3.1",
        "type": "object",
        "required": sorted(RECEIPT_FIELDS),
        "properties": properties,
        "allOf": route_conditions + route_kind_conditions + kind_field_conditions + forbidden_combinations,
        "additionalProperties": False,
    }


JSON_SCHEMA_DOCUMENT = receipt_json_schema()
JSON_SCHEMA_SHA256 = sha256_bytes(canonical_json_bytes(JSON_SCHEMA_DOCUMENT))


def build_receipt(
    *,
    operation_id: str,
    route: str,
    scope_id: str,
    input_sha256: str,
    input_bytes: int,
    prompt_sha256: str,
    prompt_bytes: int,
    local_executor_model: str,
    advisory_requested_model: str = UNKNOWN_IDENTITY,
    advisory_observed_model: str = UNKNOWN_IDENTITY,
    reasoning_effort: str = UNKNOWN_IDENTITY,
    model_identity_source: str = UNKNOWN_IDENTITY,
    model_identity_evidence_sha256: str = "",
    conversation_id: str = UNKNOWN_IDENTITY,
    response_message_id: str = UNKNOWN_IDENTITY,
    response_sha256: str = "",
    response_bytes: int = 0,
    disposition: str = "pending",
    bridge_review_status: str = "not_started",
    local_verification_status: str = "not_started",
    local_execution_status: str = "not_started",
    execution_authorized: bool = False,
    user_acceptance_required: bool = False,
    user_visible_target_status: str = "not_started",
    user_acceptance_evidence_sha256: str = "",
    receipt_kind: str = "request",
    exchange_status: str = "packet_ready",
    assurance_profile: str = "standard",
    attempt_sequence: int = 0,
    attempt_id: str = "",
    previous_attempt_receipt_sha256: str = "",
    idempotency_key: str = "",
    decision_sha256: str = "",
    decision_bytes: int = 0,
    evidence_manifest_sha256: str = "",
    evidence_manifest_bytes: int = 0,
    attempt_manifest_sha256: str = "",
    attempt_manifest_bytes: int = 0,
    attempt_count: int = 0,
    user_visible_target_id: str = UNKNOWN_IDENTITY,
    user_visible_target_sha256: str = "",
    route_details: Mapping[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    normalized_attempt_id = attempt_id or f"{operation_id}:attempt-{attempt_sequence:04d}"
    normalized_route_details = dict(route_details or {})
    assurance_policy_sha256 = _policy_sha256(assurance_profile)
    frozen_values = {
        "route": route,
        "scope_id": scope_id,
        "input_sha256": input_sha256,
        "input_bytes": input_bytes,
        "prompt_sha256": prompt_sha256,
        "prompt_bytes": prompt_bytes,
        "local_executor_model": _identity(local_executor_model),
        "advisory_requested_model": _identity(advisory_requested_model),
        "reasoning_effort": _identity(reasoning_effort),
        "assurance_profile": assurance_profile,
        "assurance_policy_sha256": assurance_policy_sha256,
        "route_details": normalized_route_details,
    }
    frozen_identity = sha256_bytes(canonical_json_bytes(_operation_frozen_projection(frozen_values)))
    attempt_identity = stable_idempotency_key(
        frozen_identity,
        normalized_attempt_id,
        str(attempt_sequence),
    )
    receipt = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "receipt_contract_version": RECEIPT_CONTRACT_VERSION,
        "receipt_kind": receipt_kind,
        "receipt_lifecycle_status": "finalized",
        "exchange_status": exchange_status,
        "validator_version": VALIDATOR_VERSION,
        "contract_sha256": CONTRACT_SHA256,
        "json_schema_sha256": JSON_SCHEMA_SHA256,
        "operation_id": operation_id,
        "route": route,
        "scope_id": scope_id,
        "attempt_id": normalized_attempt_id,
        "attempt_sequence": attempt_sequence,
        "previous_attempt_receipt_sha256": previous_attempt_receipt_sha256,
        "operation_frozen_identity_sha256": frozen_identity,
        "attempt_request_identity_sha256": attempt_identity,
        "idempotency_key": idempotency_key or stable_idempotency_key(route, scope_id, input_sha256),
        "input_sha256": input_sha256,
        "input_bytes": input_bytes,
        "prompt_sha256": prompt_sha256,
        "prompt_bytes": prompt_bytes,
        "local_executor_model": _identity(local_executor_model),
        "advisory_requested_model": _identity(advisory_requested_model),
        "advisory_observed_model": _identity(advisory_observed_model),
        "reasoning_effort": _identity(reasoning_effort),
        "model_identity_source": _identity(model_identity_source),
        "model_identity_evidence_sha256": model_identity_evidence_sha256,
        "conversation_id": _identity(conversation_id),
        "response_message_id": _identity(response_message_id),
        "response_sha256": response_sha256,
        "response_bytes": response_bytes,
        "disposition": disposition,
        "bridge_review_status": bridge_review_status,
        "local_verification_status": local_verification_status,
        "local_execution_status": local_execution_status,
        "execution_authorized": execution_authorized,
        "user_acceptance_required": user_acceptance_required,
        "user_visible_target_status": user_visible_target_status,
        "user_visible_target_id": _identity(user_visible_target_id),
        "user_visible_target_sha256": user_visible_target_sha256,
        "user_acceptance_evidence_sha256": user_acceptance_evidence_sha256,
        "assurance_profile": assurance_profile,
        "assurance_policy_sha256": assurance_policy_sha256,
        "decision_sha256": decision_sha256,
        "decision_bytes": decision_bytes,
        "evidence_manifest_sha256": evidence_manifest_sha256,
        "evidence_manifest_bytes": evidence_manifest_bytes,
        "attempt_manifest_sha256": attempt_manifest_sha256,
        "attempt_manifest_bytes": attempt_manifest_bytes,
        "attempt_count": attempt_count,
        "route_details": normalized_route_details,
        "created_at": created_at or utc_now(),
    }
    validate_receipt(receipt)
    return receipt


def _valid_hash(value: Any, *, allow_empty: bool) -> bool:
    if value == "" and allow_empty:
        return True
    return isinstance(value, str) and len(value) == 64 and set(value) <= _SHA256


def _validate_receipt_kind_fields(receipt: Mapping[str, Any]) -> None:
    kind = str(receipt.get("receipt_kind", ""))
    rules = RECEIPT_KIND_FIELD_RULES[kind]
    for field, expected in rules.get("const", {}).items():
        if receipt.get(field) != expected:
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{kind} receipt {field} must equal {expected!r}",
            )
    for field, minimum in rules.get("minimum", {}).items():
        if int(receipt.get(field, 0)) < int(minimum):
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{kind} receipt {field} must be at least {minimum}",
            )
    for field in rules.get("nonempty_hashes", ()):
        if not _valid_hash(receipt.get(field), allow_empty=False):
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{kind} receipt {field} must be a non-empty SHA-256",
            )


def _validate_legacy_receipt(receipt: Mapping[str, Any], *, require_response: bool, require_model_match: bool) -> None:
    keys = set(receipt)
    missing = sorted(LEGACY_RECEIPT_FIELDS - keys)
    extra = sorted(keys - LEGACY_RECEIPT_FIELDS)
    if missing or extra:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"legacy V3.0 receipt fields differ; missing={missing}, extra={extra}",
        )
    if receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION or receipt.get("route") not in ROUTES:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "legacy receipt schema or route is invalid")
    if receipt.get("status") not in EXCHANGE_STATUSES:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", f"invalid legacy receipt status: {receipt.get('status')}")
    for field in ("input_sha256", "prompt_sha256", "idempotency_key"):
        if not _valid_hash(receipt.get(field), allow_empty=False):
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"legacy receipt {field} is invalid")
    for field in ("model_identity_evidence_sha256", "response_sha256", "user_acceptance_evidence_sha256"):
        if not _valid_hash(receipt.get(field), allow_empty=True):
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"legacy receipt {field} is invalid")
    observed = receipt.get("advisory_observed_model")
    if observed != UNKNOWN_IDENTITY and (
        receipt.get("model_identity_source") in {UNKNOWN_IDENTITY, "not_applicable"}
        or not receipt.get("model_identity_evidence_sha256")
    ):
        raise BridgeError("MODEL_IDENTITY_EVIDENCE_MISSING", "legacy observed model lacks evidence")
    if require_model_match and (
        receipt.get("advisory_requested_model") == UNKNOWN_IDENTITY
        or observed != receipt.get("advisory_requested_model")
    ):
        raise BridgeError("ADVISORY_MODEL_MISMATCH", "legacy required advisory model does not match")
    if require_response and (not receipt.get("response_sha256") or int(receipt.get("response_bytes", 0)) <= 0):
        raise BridgeError("RESPONSE_IDENTITY_MISSING", "legacy completed receipt lacks response identity")


def validate_receipt(
    receipt: Mapping[str, Any], *, require_response: bool = False, require_model_match: bool = False
) -> None:
    if "receipt_contract_version" not in receipt:
        _validate_legacy_receipt(
            receipt,
            require_response=require_response,
            require_model_match=require_model_match,
        )
        return
    keys = set(receipt)
    missing = sorted(RECEIPT_FIELDS - keys)
    extra = sorted(keys - RECEIPT_FIELDS)
    if missing or extra:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"receipt fields differ from the V3.1 contract; missing={missing}, extra={extra}",
        )
    if (
        receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION
        or receipt.get("receipt_contract_version") != RECEIPT_CONTRACT_VERSION
    ):
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "receipt schema_version/contract version is invalid")
    if receipt.get("route") not in ROUTES:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", f"unsupported receipt route: {receipt.get('route')}")
    if (
        receipt.get("validator_version") != VALIDATOR_VERSION
        or receipt.get("contract_sha256") != CONTRACT_SHA256
        or receipt.get("json_schema_sha256") != JSON_SCHEMA_SHA256
    ):
        raise BridgeError("RECEIPT_CONTRACT_IDENTITY_MISMATCH", "receipt validator or contract identity differs")
    for field in (
        "operation_id",
        "scope_id",
        "attempt_id",
        "idempotency_key",
        "local_executor_model",
        "validator_version",
        "created_at",
    ):
        if not isinstance(receipt.get(field), str) or not str(receipt[field]).strip():
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"receipt {field} must be non-empty text")
    for field in (
        "attempt_sequence",
        "input_bytes",
        "prompt_bytes",
        "response_bytes",
        "decision_bytes",
        "evidence_manifest_bytes",
        "attempt_count",
        "attempt_manifest_bytes",
    ):
        if not isinstance(receipt.get(field), int) or isinstance(receipt[field], bool) or int(receipt[field]) < 0:
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"receipt {field} must be a non-negative integer")
    for field in (
        "input_sha256",
        "prompt_sha256",
        "idempotency_key",
        "contract_sha256",
        "json_schema_sha256",
        "operation_frozen_identity_sha256",
        "attempt_request_identity_sha256",
        "assurance_policy_sha256",
    ):
        if not _valid_hash(receipt.get(field), allow_empty=False):
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"receipt {field} must be a lowercase SHA-256")
    for field in (
        "model_identity_evidence_sha256",
        "response_sha256",
        "user_acceptance_evidence_sha256",
        "user_visible_target_sha256",
        "previous_attempt_receipt_sha256",
        "decision_sha256",
        "evidence_manifest_sha256",
        "attempt_manifest_sha256",
    ):
        if not _valid_hash(receipt.get(field), allow_empty=True):
            raise BridgeError("RECEIPT_SCHEMA_INVALID", f"receipt {field} must be empty or a lowercase SHA-256")
    if receipt.get("receipt_kind") not in RECEIPT_KINDS:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", f"invalid receipt_kind: {receipt.get('receipt_kind')}")
    route_kind = (str(receipt.get("route")), str(receipt.get("receipt_kind")))
    if route_kind not in SUPPORTED_ROUTE_KINDS:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"unsupported route/receipt_kind combination: {route_kind[0]}/{route_kind[1]}",
        )
    if receipt.get("receipt_kind") in {"attempt", "final"} and int(receipt["attempt_sequence"]) < 1:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "attempt and final receipts require a positive attempt sequence")
    if receipt.get("receipt_lifecycle_status") not in RECEIPT_LIFECYCLE_STATUSES:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "persisted receipt must be finalized")
    if receipt.get("exchange_status") not in EXCHANGE_STATUSES:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", f"invalid exchange_status: {receipt.get('exchange_status')}")
    if receipt.get("exchange_status") not in ROUTE_KIND_EXCHANGE_STATUSES[route_kind]:
        allowed = sorted(ROUTE_KIND_EXCHANGE_STATUSES[route_kind])
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"{route_kind[0]}/{route_kind[1]} exchange_status must be one of {allowed}",
        )
    _validate_receipt_kind_fields(receipt)
    if receipt.get("disposition") not in DISPOSITIONS:
        raise BridgeError("RECEIPT_SCHEMA_INVALID", f"invalid receipt disposition: {receipt.get('disposition')}")
    if receipt.get("bridge_review_status") not in BRIDGE_REVIEW_STATUSES:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID", f"invalid bridge_review_status: {receipt.get('bridge_review_status')}"
        )
    if receipt.get("local_verification_status") not in LOCAL_VERIFICATION_STATUSES:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"invalid local_verification_status: {receipt.get('local_verification_status')}",
        )
    if receipt.get("local_execution_status") not in LOCAL_EXECUTION_STATUSES:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID", f"invalid local_execution_status: {receipt.get('local_execution_status')}"
        )
    if receipt.get("user_visible_target_status") not in USER_VISIBLE_TARGET_STATUSES:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"invalid user_visible_target_status: {receipt.get('user_visible_target_status')}",
        )
    if receipt.get("model_identity_source") not in MODEL_IDENTITY_SOURCES:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID", f"invalid model_identity_source: {receipt.get('model_identity_source')}"
        )
    if not isinstance(receipt.get("route_details"), Mapping):
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "receipt route_details must be an object")
    route_detail_extras = sorted(set(receipt["route_details"]) - ROUTE_DETAIL_FIELDS[str(receipt["route"])])
    if route_detail_extras:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"unknown {receipt['route']} route_details fields: {route_detail_extras}",
        )
    missing_route_details = sorted(ROUTE_KIND_REQUIRED_DETAILS[route_kind] - set(receipt["route_details"]))
    if missing_route_details:
        raise BridgeError(
            "RECEIPT_SCHEMA_INVALID",
            f"{route_kind[0]}/{route_kind[1]} route_details missing required fields: {missing_route_details}",
        )
    route_schema = ROUTE_DETAIL_SCHEMAS[str(receipt["route"])]
    for field, value in receipt["route_details"].items():
        field_schema = route_schema[field]
        expected_type = field_schema["type"]
        valid_type = {
            "string": isinstance(value, str),
            "boolean": isinstance(value, bool),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "array": isinstance(value, list) and all(isinstance(item, str) for item in value),
            "object": isinstance(value, Mapping)
            and all(isinstance(item, int) and not isinstance(item, bool) and item >= 0 for item in value.values()),
        }[expected_type]
        if not valid_type or (expected_type == "integer" and int(value) < int(field_schema.get("minimum", 0))):
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{receipt['route']} route_details.{field} has the wrong type or range",
            )
    for field in ("decision_input_sha256", "raw_response_sha256", "capture_identity_sha256"):
        value = receipt["route_details"].get(field)
        if value not in (None, "") and not _valid_hash(value, allow_empty=False):
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{receipt['route']} route_details.{field} must be empty or a SHA-256",
            )
    if not isinstance(receipt.get("execution_authorized"), bool) or not isinstance(
        receipt.get("user_acceptance_required"), bool
    ):
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "receipt authorization fields must be booleans")
    observed_model = receipt.get("advisory_observed_model")
    if observed_model != UNKNOWN_IDENTITY and (
        receipt.get("model_identity_source") in {UNKNOWN_IDENTITY, "not_applicable"}
        or not receipt.get("model_identity_evidence_sha256")
    ):
        raise BridgeError(
            "MODEL_IDENTITY_EVIDENCE_MISSING",
            "an observed advisory model requires an identity source and evidence SHA-256",
        )
    if observed_model != UNKNOWN_IDENTITY and not receipt.get("evidence_manifest_sha256"):
        raise BridgeError(
            "MODEL_IDENTITY_EVIDENCE_MISSING",
            "an observed advisory model requires an object-bound evidence manifest",
        )
    assurance_profile = receipt.get("assurance_profile")
    if assurance_profile not in ASSURANCE_PROFILES or receipt.get("assurance_policy_sha256") != _policy_sha256(
        str(assurance_profile)
    ):
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "assurance profile or policy identity is invalid")
    # A request receipt freezes the required assurance policy before an external
    # response exists, so its observed model is intentionally still unknown.
    # Enforce the selected-model match on captured attempts and final receipts.
    model_match_required = require_model_match or (
        assurance_profile == "required_model_match" and receipt.get("receipt_kind") != "request"
    )
    if model_match_required:
        requested = receipt.get("advisory_requested_model")
        records_failed_assurance_attempt = (
            receipt.get("receipt_kind") == "attempt"
            and receipt.get("exchange_status") == "blocked"
            and receipt.get("bridge_review_status") == "blocked"
            and not require_model_match
        )
        if (requested == UNKNOWN_IDENTITY or observed_model != requested) and not records_failed_assurance_attempt:
            raise BridgeError(
                "ADVISORY_MODEL_MISMATCH",
                f"required advisory model {requested!r} does not match observed model {observed_model!r}",
            )
        if not records_failed_assurance_attempt and UNKNOWN_IDENTITY in {
            _identity(str(receipt.get("conversation_id", ""))),
            _identity(str(receipt.get("response_message_id", ""))),
        }:
            raise BridgeError(
                "ADVISORY_MESSAGE_IDENTITY_MISSING",
                "required-model attempts and final receipts require conversation and response-message IDs",
            )
    if require_response and (not receipt.get("response_sha256") or int(receipt.get("response_bytes", 0)) <= 0):
        raise BridgeError("RESPONSE_IDENTITY_MISSING", "a completed receipt requires non-empty response identity")
    if receipt.get("receipt_kind") in {"attempt", "final"} and (
        not receipt.get("response_sha256") or int(receipt.get("response_bytes", 0)) <= 0
    ):
        raise BridgeError("RESPONSE_IDENTITY_MISSING", "attempt and final receipts require response identity")
    if receipt.get("exchange_status") == "complete" and receipt.get("disposition") == "pending":
        raise BridgeError("RECEIPT_SCHEMA_INVALID", "a completed receipt cannot retain a pending disposition")
    if (
        receipt.get("receipt_kind") == "attempt"
        and int(receipt["attempt_sequence"]) > 1
        and not receipt.get("previous_attempt_receipt_sha256")
    ):
        raise BridgeError("ATTEMPT_CHAIN_INVALID", "attempts after sequence one require the previous receipt hash")
    expected_frozen_identity = sha256_bytes(canonical_json_bytes(_operation_frozen_projection(receipt)))
    expected_attempt_identity = stable_idempotency_key(
        expected_frozen_identity,
        str(receipt["attempt_id"]),
        str(receipt["attempt_sequence"]),
    )
    if receipt.get("operation_frozen_identity_sha256") != expected_frozen_identity:
        raise BridgeError("OPERATION_IDENTITY_MISMATCH", "operation frozen identity is not reproducible")
    expected_idempotency_key = stable_idempotency_key(
        str(receipt["route"]),
        str(receipt["scope_id"]),
        str(receipt["input_sha256"]),
    )
    if receipt.get("idempotency_key") != expected_idempotency_key:
        raise BridgeError(
            "OPERATION_IDEMPOTENCY_KEY_MISMATCH",
            "operation idempotency key is not reproducible from the frozen operation scope",
        )
    if receipt.get("attempt_request_identity_sha256") != expected_attempt_identity:
        raise BridgeError("ATTEMPT_IDENTITY_MISMATCH", "attempt request identity is not reproducible")
    for hash_field, bytes_field in (
        ("decision_sha256", "decision_bytes"),
        ("evidence_manifest_sha256", "evidence_manifest_bytes"),
        ("attempt_manifest_sha256", "attempt_manifest_bytes"),
    ):
        if bool(receipt.get(hash_field)) != (int(receipt.get(bytes_field, 0)) > 0):
            raise BridgeError(
                "RECEIPT_SCHEMA_INVALID",
                f"{hash_field} and {bytes_field} must either both be present or both be absent",
            )
    if (
        receipt.get("route") == "advisory"
        and receipt.get("receipt_kind") == "final"
        and (not receipt.get("decision_sha256") or int(receipt.get("decision_bytes", 0)) < 1)
    ):
        raise BridgeError("ADVISORY_DECISION_IDENTITY_MISSING", "final Advisory receipt requires decision identity")
    if receipt.get("local_execution_status") == "verified" and not receipt.get("execution_authorized"):
        raise BridgeError("UNAUTHORIZED_EXECUTION_STATE", "verified local execution requires external authorization")
    if receipt.get("local_execution_status") == "not_authorized" and receipt.get("execution_authorized"):
        raise BridgeError(
            "UNAUTHORIZED_EXECUTION_STATE",
            "an externally authorized operation cannot retain local_execution_status not_authorized",
        )
    if receipt.get("execution_authorized") and not receipt.get("evidence_manifest_sha256"):
        raise BridgeError("EXECUTION_AUTHORIZATION_EVIDENCE_MISSING", "execution authorization requires evidence")
    if receipt.get("local_verification_status") == "passed" and not receipt.get("evidence_manifest_sha256"):
        raise BridgeError("LOCAL_VERIFICATION_EVIDENCE_MISSING", "passed local verification requires evidence")
    if receipt.get("local_execution_status") == "verified" and not receipt.get("evidence_manifest_sha256"):
        raise BridgeError("LOCAL_EXECUTION_EVIDENCE_MISSING", "verified local execution requires evidence")
    if (
        receipt.get("route") == "advisory"
        and receipt.get("local_execution_status") == "verified"
        and (
            _identity(str(receipt.get("user_visible_target_id", ""))) == UNKNOWN_IDENTITY
            or not receipt.get("user_visible_target_sha256")
        )
    ):
        raise BridgeError(
            "LOCAL_EXECUTION_TARGET_IDENTITY_MISSING",
            "verified Advisory execution requires the exact user-visible target identity",
        )
    if receipt.get("user_visible_target_status") == "accepted" and (
        _identity(str(receipt.get("user_visible_target_id", ""))) == UNKNOWN_IDENTITY
        or not receipt.get("user_visible_target_sha256")
        or not receipt.get("user_acceptance_evidence_sha256")
        or not receipt.get("evidence_manifest_sha256")
    ):
        raise BridgeError(
            "USER_ACCEPTANCE_EVIDENCE_MISSING",
            "accepted user-visible target requires target identity plus bound acceptance evidence",
        )
    if (
        receipt.get("route") == "advisory"
        and receipt.get("receipt_kind") == "final"
        and not _valid_hash(
            receipt.get("route_details", {}).get("decision_input_sha256"),
            allow_empty=False,
        )
    ):
        raise BridgeError(
            "ADVISORY_DECISION_INPUT_MISMATCH",
            "final Advisory receipt requires a non-empty decision input SHA-256",
        )
    if (
        receipt.get("route") == "nmem"
        and receipt.get("receipt_kind") == "final"
        and not _valid_hash(
            receipt.get("route_details", {}).get("capture_identity_sha256"),
            allow_empty=False,
        )
    ):
        raise BridgeError(
            "NMEM_CAPTURE_IDENTITY_MISSING",
            "final NMem receipt requires a non-empty capture identity SHA-256",
        )


def build_evidence_entry(
    *,
    evidence_role: str,
    data: bytes,
    media_type: str,
    source_type: str,
    operation_id: str,
    attempt_id: str,
    subject_kind: str,
    subject_sha256: str,
    subject_id: str,
    created_at: str | None = None,
) -> dict[str, Any]:
    entry = {
        "evidence_role": evidence_role,
        "sha256": sha256_bytes(data),
        "byte_count": len(data),
        "media_type": media_type,
        "source_type": source_type,
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "subject_kind": subject_kind,
        "subject_sha256": subject_sha256,
        "subject_id": subject_id,
        "created_at": created_at or utc_now(),
    }
    validate_evidence_entry(entry)
    return entry


def validate_evidence_entry(entry: Mapping[str, Any]) -> None:
    missing = sorted(EVIDENCE_ENTRY_FIELDS - set(entry))
    extra = sorted(set(entry) - EVIDENCE_ENTRY_FIELDS)
    if missing or extra:
        raise BridgeError("EVIDENCE_SCHEMA_INVALID", f"evidence fields differ; missing={missing}, extra={extra}")
    if entry.get("evidence_role") not in EVIDENCE_ROLES:
        raise BridgeError("EVIDENCE_SCHEMA_INVALID", f"unsupported evidence role: {entry.get('evidence_role')}")
    if entry.get("subject_kind") not in EVIDENCE_SUBJECT_KINDS:
        raise BridgeError("EVIDENCE_SCHEMA_INVALID", f"unsupported evidence subject: {entry.get('subject_kind')}")
    for field in ("media_type", "source_type", "operation_id", "attempt_id", "subject_id", "created_at"):
        if not isinstance(entry.get(field), str) or not str(entry[field]).strip():
            raise BridgeError("EVIDENCE_SCHEMA_INVALID", f"evidence {field} must be non-empty text")
    for field in ("sha256", "subject_sha256"):
        if not _valid_hash(entry.get(field), allow_empty=False):
            raise BridgeError("EVIDENCE_SCHEMA_INVALID", f"evidence {field} must be a SHA-256")
    if not isinstance(entry.get("byte_count"), int) or int(entry["byte_count"]) < 1:
        raise BridgeError("EVIDENCE_SCHEMA_INVALID", "evidence byte_count must be positive")


def build_evidence_manifest(
    *, operation_id: str, attempt_id: str, entries: Iterable[Mapping[str, Any]]
) -> dict[str, Any]:
    normalized = [dict(entry) for entry in entries]
    manifest = {
        "schema_version": 1,
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "entries": normalized,
        "created_at": utc_now(),
    }
    validate_evidence_manifest(manifest)
    return manifest


def validate_evidence_manifest(manifest: Mapping[str, Any], *, receipt: Mapping[str, Any] | None = None) -> None:
    missing = sorted(EVIDENCE_MANIFEST_FIELDS - set(manifest))
    extra = sorted(set(manifest) - EVIDENCE_MANIFEST_FIELDS)
    if missing or extra:
        raise BridgeError(
            "EVIDENCE_SCHEMA_INVALID",
            f"evidence manifest fields differ; missing={missing}, extra={extra}",
        )
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("entries"), list):
        raise BridgeError("EVIDENCE_SCHEMA_INVALID", "evidence manifest version or entries are invalid")
    for entry in manifest["entries"]:
        if not isinstance(entry, Mapping):
            raise BridgeError("EVIDENCE_SCHEMA_INVALID", "evidence entry must be an object")
        validate_evidence_entry(entry)
        if entry.get("operation_id") != manifest.get("operation_id") or entry.get("attempt_id") != manifest.get(
            "attempt_id"
        ):
            raise BridgeError("EVIDENCE_SUBJECT_MISMATCH", "evidence entry is bound to a different operation")
    if receipt is not None:
        if manifest.get("operation_id") != receipt.get("operation_id") or manifest.get("attempt_id") != receipt.get(
            "attempt_id"
        ):
            raise BridgeError("EVIDENCE_SUBJECT_MISMATCH", "evidence manifest is bound to another receipt")
        roles = {entry["evidence_role"] for entry in manifest["entries"]}
        entries_by_role = {
            role: [entry for entry in manifest["entries"] if entry["evidence_role"] == role] for role in roles
        }
        if receipt.get("advisory_observed_model") != UNKNOWN_IDENTITY and "model_identity" not in roles:
            raise BridgeError("MODEL_IDENTITY_EVIDENCE_MISSING", "model identity evidence entry is missing")
        if receipt.get("advisory_observed_model") != UNKNOWN_IDENTITY and not any(
            entry.get("subject_kind") == "response"
            and entry.get("subject_sha256") == receipt.get("response_sha256")
            and entry.get("subject_id") == f"{receipt.get('conversation_id')}:{receipt.get('response_message_id')}"
            and entry.get("sha256") == receipt.get("model_identity_evidence_sha256")
            and entry.get("source_type") == receipt.get("model_identity_source")
            for entry in entries_by_role.get("model_identity", [])
        ):
            raise BridgeError(
                "EVIDENCE_SUBJECT_MISMATCH",
                "model identity evidence is not bound to this response and message identity",
            )
        if (
            receipt.get("route") == "advisory"
            and receipt.get("receipt_kind") == "final"
            and not any(
                entry.get("subject_kind") == "decision"
                and entry.get("subject_sha256") == receipt.get("decision_sha256")
                and entry.get("sha256") == receipt.get("decision_sha256")
                for entry in entries_by_role.get("decision", [])
            )
        ):
            raise BridgeError(
                "ADVISORY_DECISION_EVIDENCE_MISSING",
                "Advisory decision evidence is not bound to the final decision bytes",
            )
        if receipt.get("local_verification_status") == "passed":
            verification_entries = entries_by_role.get("local_verification", [])
            if receipt.get("route") == "nmem":
                valid_verification = any(entry.get("subject_kind") == "nmem_write" for entry in verification_entries)
            else:
                valid_verification = any(
                    entry.get("subject_kind") == "response"
                    and entry.get("subject_sha256") == receipt.get("response_sha256")
                    and entry.get("subject_id")
                    == f"{receipt.get('conversation_id')}:{receipt.get('response_message_id')}"
                    for entry in verification_entries
                )
            if not valid_verification:
                raise BridgeError(
                    "LOCAL_VERIFICATION_EVIDENCE_MISSING",
                    "local verification evidence is not bound to the exact verified subject",
                )
        if receipt.get("execution_authorized"):
            authorization_entries = entries_by_role.get("execution_authorization", [])
            if receipt.get("route") == "nmem":
                valid_authorization = any(entry.get("subject_kind") == "nmem_write" for entry in authorization_entries)
            else:
                valid_authorization = any(
                    entry.get("subject_kind") == "decision"
                    and entry.get("subject_sha256") == receipt.get("decision_sha256")
                    and entry.get("subject_id") == receipt.get("route_details", {}).get("decision_path")
                    for entry in authorization_entries
                )
            if not valid_authorization:
                raise BridgeError(
                    "EXECUTION_AUTHORIZATION_EVIDENCE_MISSING",
                    "authorization evidence is not bound to the exact authorization subject",
                )
        if receipt.get("local_execution_status") == "verified":
            execution_entries = entries_by_role.get("local_execution", [])
            if receipt.get("route") == "nmem":
                valid_execution = any(entry.get("subject_kind") == "nmem_write" for entry in execution_entries)
            else:
                valid_execution = any(
                    entry.get("subject_kind") == "user_visible_target"
                    and entry.get("subject_sha256") == receipt.get("user_visible_target_sha256")
                    and entry.get("subject_id") == receipt.get("user_visible_target_id")
                    for entry in execution_entries
                )
            if not valid_execution:
                raise BridgeError(
                    "LOCAL_EXECUTION_EVIDENCE_MISSING",
                    "local execution evidence is not bound to the exact executed target",
                )
        if receipt.get("user_visible_target_status") == "accepted" and "user_acceptance" not in roles:
            raise BridgeError("USER_ACCEPTANCE_EVIDENCE_MISSING", "user acceptance evidence entry is missing")
        if receipt.get("user_visible_target_status") == "accepted" and not any(
            entry.get("subject_kind") == "user_visible_target"
            and entry.get("subject_id") == receipt.get("user_visible_target_id")
            and entry.get("subject_sha256") == receipt.get("user_visible_target_sha256")
            and entry.get("sha256") == receipt.get("user_acceptance_evidence_sha256")
            for entry in entries_by_role.get("user_acceptance", [])
        ):
            raise BridgeError(
                "EVIDENCE_SUBJECT_MISMATCH",
                "user acceptance evidence is not bound to the accepted target identity",
            )
        if (
            receipt.get("route") == "nmem"
            and receipt.get("local_verification_status") == "passed"
            and ("nmem_exact_readback" not in roles)
        ):
            raise BridgeError("NMEM_EXACT_READBACK_EVIDENCE_MISSING", "NMem exact-readback evidence entry is missing")
        if receipt.get("route") == "nmem":
            subjects = {
                (entry.get("subject_kind"), entry.get("subject_id"), entry.get("subject_sha256"))
                for entry in manifest["entries"]
            }
            expected_subject_id = f"{receipt.get('route_details', {}).get('space_id')}:{receipt.get('scope_id')}"
            if len(subjects) != 1 or next(iter(subjects))[:2] != ("nmem_write", expected_subject_id):
                raise BridgeError(
                    "EVIDENCE_SUBJECT_MISMATCH",
                    "NMem evidence entries are not bound to one exact Space/bundle write subject",
                )


def build_attempt_manifest(
    *, operation_id: str, receipts: Iterable[Mapping[str, Any]], selected_attempt_id: str
) -> dict[str, Any]:
    rows = sorted((dict(receipt) for receipt in receipts), key=lambda row: int(row["attempt_sequence"]))
    attempts = [
        {
            "attempt_id": str(row["attempt_id"]),
            "attempt_sequence": int(row["attempt_sequence"]),
            "receipt_sha256": str(row["receipt_sha256"]),
            "previous_attempt_receipt_sha256": str(row.get("previous_attempt_receipt_sha256", "")),
            "exchange_status": str(row["exchange_status"]),
        }
        for row in rows
    ]
    manifest = {
        "schema_version": 1,
        "operation_id": operation_id,
        "selected_attempt_id": selected_attempt_id,
        "attempt_count": len(attempts),
        "attempts": attempts,
        "chain_head_sha256": attempts[-1]["receipt_sha256"] if attempts else "",
        "created_at": utc_now(),
    }
    validate_attempt_manifest(manifest)
    return manifest


def validate_attempt_manifest(manifest: Mapping[str, Any], *, receipt: Mapping[str, Any] | None = None) -> None:
    missing = sorted(ATTEMPT_MANIFEST_FIELDS - set(manifest))
    extra = sorted(set(manifest) - ATTEMPT_MANIFEST_FIELDS)
    if missing or extra:
        raise BridgeError(
            "ATTEMPT_MANIFEST_INVALID",
            f"attempt manifest fields differ; missing={missing}, extra={extra}",
        )
    attempts = manifest.get("attempts")
    if manifest.get("schema_version") != 1 or not isinstance(attempts, list) or not attempts:
        raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt manifest must contain at least one attempt")
    if manifest.get("attempt_count") != len(attempts):
        raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt_count differs from attempts")
    previous_hash = ""
    seen_ids: set[str] = set()
    for expected_sequence, row in enumerate(attempts, start=1):
        if not isinstance(row, Mapping) or set(row) != ATTEMPT_ENTRY_FIELDS:
            raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt manifest entry fields are invalid")
        if row.get("attempt_sequence") != expected_sequence or row.get("attempt_id") in seen_ids:
            raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt sequence or identity is invalid")
        if row.get("previous_attempt_receipt_sha256") != previous_hash:
            raise BridgeError("ATTEMPT_CHAIN_INVALID", "attempt receipt hash chain is discontinuous")
        if not _valid_hash(row.get("receipt_sha256"), allow_empty=False):
            raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt receipt hash is invalid")
        if row.get("exchange_status") not in EXCHANGE_STATUSES:
            raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt exchange status is invalid")
        previous_hash = str(row["receipt_sha256"])
        seen_ids.add(str(row["attempt_id"]))
    if manifest.get("chain_head_sha256") != previous_hash or manifest.get("selected_attempt_id") not in seen_ids:
        raise BridgeError("ATTEMPT_CHAIN_INVALID", "attempt chain head or selected attempt is invalid")
    if receipt is not None and (
        manifest.get("operation_id") != receipt.get("operation_id")
        or manifest.get("selected_attempt_id") != receipt.get("attempt_id")
        or manifest.get("attempt_count") != receipt.get("attempt_count")
    ):
        raise BridgeError("ATTEMPT_MANIFEST_INVALID", "attempt manifest is bound to another final receipt")


def write_identity_manifest(path: Path, manifest: Mapping[str, Any]) -> tuple[str, int]:
    write_json(path, dict(manifest))
    atomic_write_text(detached_hash_path(path), f"{sha256_bytes(path.read_bytes())}  {path.name}\n")
    data = path.read_bytes()
    return sha256_bytes(data), len(data)


def detached_hash_path(receipt_path: Path) -> Path:
    return receipt_path.with_name(f"{receipt_path.name}.sha256")


def write_receipt(path: Path, receipt: Mapping[str, Any], *, require_response: bool = False) -> Path:
    validate_receipt(receipt, require_response=require_response)
    write_json(path, dict(receipt))
    detached = detached_hash_path(path)
    atomic_write_text(detached, f"{sha256_bytes(path.read_bytes())}  {path.name}\n")
    return detached


def verify_detached_hash(path: Path) -> bool:
    detached = detached_hash_path(path)
    if not path.is_file() or not detached.is_file():
        return False
    try:
        values = detached.read_text(encoding="utf-8").strip().split()
    except OSError:
        return False
    return values == [sha256_bytes(path.read_bytes()), path.name]


def read_verified_receipt(
    path: Path, *, require_response: bool = False, require_model_match: bool = False
) -> dict[str, Any]:
    if not verify_detached_hash(path):
        raise BridgeError("RECEIPT_HASH_MISMATCH", f"receipt or detached hash is missing or wrong: {path}")
    receipt = read_json(path)
    validate_receipt(receipt, require_response=require_response, require_model_match=require_model_match)
    return receipt


def _read_bound_manifest(
    path: Path | None,
    *,
    receipt: Mapping[str, Any],
    hash_field: str,
    bytes_field: str,
    missing_code: str,
    mismatch_code: str,
) -> dict[str, Any]:
    if path is None:
        raise BridgeError(missing_code, f"{hash_field} requires a referenced identity manifest")
    if not verify_detached_hash(path):
        raise BridgeError(mismatch_code, f"identity manifest checksum differs: {path}")
    data = path.read_bytes()
    if sha256_bytes(data) != receipt.get(hash_field) or len(data) != receipt.get(bytes_field):
        raise BridgeError(mismatch_code, f"identity manifest bytes differ: {path}")
    return read_json(path)


def verify_receipt_bundle(
    receipt: Mapping[str, Any],
    *,
    decision_path: Path | None = None,
    evidence_manifest_path: Path | None = None,
    attempt_manifest_path: Path | None = None,
    actual_attempts: Iterable[Mapping[str, Any]] | None = None,
    decision_validator: Callable[[Mapping[str, Any]], Any] | None = None,
    require_model_match: bool = False,
) -> dict[str, Any]:
    """Verify V3.1 receipt-linked bytes, manifests, and actual attempt history.

    ``read_verified_receipt`` verifies only the closed receipt envelope and its
    detached checksum. A final-completion or idempotent-reuse path must call this
    function (normally through its route doctor) before treating the whole
    collaboration bundle as verified.
    """

    validate_receipt(
        receipt,
        require_response=receipt.get("receipt_kind") in {"attempt", "final"},
        require_model_match=require_model_match,
    )
    if receipt.get("receipt_contract_version") != RECEIPT_CONTRACT_VERSION:
        return {"bundle_verified": False, "compatibility": "legacy_v3.0"}

    result: dict[str, Any] = {"bundle_verified": True, "compatibility": "v3.1"}
    if receipt.get("decision_sha256"):
        if decision_path is None:
            raise BridgeError(
                "ADVISORY_DECISION_IDENTITY_MISSING",
                "decision identity requires the referenced decision bytes",
            )
        decision_bytes = decision_path.read_bytes()
        if sha256_bytes(decision_bytes) != receipt.get("decision_sha256") or len(decision_bytes) != receipt.get(
            "decision_bytes"
        ):
            raise BridgeError(
                "ADVISORY_DECISION_IDENTITY_MISMATCH",
                "referenced decision bytes differ from the final receipt",
            )
        decision = read_json(decision_path)
        if not isinstance(decision, Mapping):
            raise BridgeError("DECISION_SCHEMA_INVALID", "referenced decision must be a JSON object")
        if decision_validator is not None:
            decision_validator(decision)
        result["decision"] = decision

    if receipt.get("evidence_manifest_sha256"):
        evidence_manifest = _read_bound_manifest(
            evidence_manifest_path,
            receipt=receipt,
            hash_field="evidence_manifest_sha256",
            bytes_field="evidence_manifest_bytes",
            missing_code="EVIDENCE_MANIFEST_MISSING",
            mismatch_code="EVIDENCE_MANIFEST_HASH_MISMATCH",
        )
        validate_evidence_manifest(evidence_manifest, receipt=receipt)
        result["evidence_manifest"] = evidence_manifest

    if receipt.get("receipt_kind") == "final":
        attempt_manifest = _read_bound_manifest(
            attempt_manifest_path,
            receipt=receipt,
            hash_field="attempt_manifest_sha256",
            bytes_field="attempt_manifest_bytes",
            missing_code="ATTEMPT_MANIFEST_MISSING",
            mismatch_code="ATTEMPT_MANIFEST_HASH_MISMATCH",
        )
        validate_attempt_manifest(attempt_manifest, receipt=receipt)
        if actual_attempts is None:
            raise BridgeError(
                "ATTEMPT_HISTORY_MISSING",
                "final bundle verification requires the actual ordered attempt receipts",
            )
        actual_rows = [dict(row) for row in actual_attempts]
        normalized_actual = [
            {
                "attempt_id": str(row["attempt_id"]),
                "attempt_sequence": int(row["attempt_sequence"]),
                "receipt_sha256": str(row["receipt_sha256"]),
                "previous_attempt_receipt_sha256": str(row.get("previous_attempt_receipt_sha256", "")),
                "exchange_status": str(row["exchange_status"]),
            }
            for row in actual_rows
        ]
        if attempt_manifest.get("attempts") != normalized_actual:
            raise BridgeError(
                "ATTEMPT_MANIFEST_CONTENT_MISMATCH",
                "attempt manifest does not commit the actual ordered attempt receipts",
            )
        selected_attempt = next(
            (row for row in actual_rows if str(row["attempt_id"]) == str(attempt_manifest["selected_attempt_id"])),
            None,
        )
        if selected_attempt is None:
            raise BridgeError(
                "ATTEMPT_MANIFEST_CONTENT_MISMATCH",
                "selected attempt is absent from the actual attempt receipts",
            )
        selected_identity_fields = (
            "response_sha256",
            "response_bytes",
            "advisory_observed_model",
            "conversation_id",
            "response_message_id",
        )
        missing_identity_fields = [field for field in selected_identity_fields if field not in selected_attempt]
        if missing_identity_fields:
            raise BridgeError(
                "ATTEMPT_HISTORY_INVALID",
                f"selected attempt lacks final identity fields: {missing_identity_fields}",
            )
        for field in selected_identity_fields:
            if selected_attempt[field] != receipt.get(field):
                raise BridgeError(
                    "SELECTED_ATTEMPT_IDENTITY_MISMATCH",
                    f"final receipt {field} differs from the selected attempt",
                )
        result["attempt_manifest"] = attempt_manifest
    return result


def append_event(path: Path, event: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"recorded_at": utc_now(), **dict(event)}
    data = canonical_json_bytes(payload) + b"\n"
    with path.open("ab") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
