"""Opt-in ChatGPT-thread to Nowledge asset ingestion.

The authenticated browser remains outside this module. This module prepares a
request, durably records the returned bytes, validates an explicit asset bundle,
writes stable Nowledge memories, and verifies exact retrieval. It never reads
browser cookies, starts automatically, or creates governance configuration.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import unicodedata
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .config import TARGET_MODEL, state_root, validate_private_state_root
from .receipts import (
    build_attempt_manifest,
    build_evidence_entry,
    build_evidence_manifest,
    build_receipt,
    stable_idempotency_key,
    validate_attempt_manifest,
    validate_evidence_manifest,
    validate_receipt,
    write_identity_manifest,
)
from .state import BridgeError, atomic_write_bytes, read_json, utc_now, write_json

DEFAULT_STATE_ROOT = state_root() / "nmem"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
NORMALIZATION_VERSION = "nmem-content-v1-rstrip-final-newline"
BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$")
ASSET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,255}$")
START_MARKER = "NMEM_ASSET_BUNDLE"
END_MARKER = "NMEM_ASSET_BUNDLE_END"
MEMORY_NAMESPACE = uuid.UUID("8c26761f-e9b8-5f0e-8172-217f94bbaf05")
UNIT_TYPES = {
    "ANTI_PATTERN": "learning",
    "BOUNDARY": "decision",
    "CONTEXT": "context",
    "DECISION": "decision",
    "EVENT": "event",
    "FACT": "fact",
    "HYPOTHESIS": "context",
    "LEARNING": "learning",
    "LESSON": "learning",
    "OPEN_QUESTION": "context",
    "PLAN": "plan",
    "PREFERENCE": "preference",
    "PROCEDURE": "procedure",
    "RULE": "procedure",
}
ASSET_STATUSES = {"DRAFT", "ACTIVE", "FROZEN", "SUPERSEDED"}
ASSET_REQUIRED_FIELDS = {
    "asset_id",
    "type",
    "status",
    "review_state",
    "title",
    "statement",
    "scope",
    "source",
    "source_visibility",
}
ASSET_OPTIONAL_FIELDS = {
    "disclosure_approval_ref",
    "source_turn_id",
    "source_message_id",
    "relations",
    "related_files",
    "last_verified_at",
}
SOURCE_VISIBILITIES = {"PUBLIC", "PRIVATE", "UNPUBLISHED", "INTERNAL"}
DISCLOSURE_REQUIRED_VISIBILITIES = {"PRIVATE", "UNPUBLISHED", "INTERNAL"}
CAPTURE_RECEIPT_NAME = "capture_identity_receipt.json"
ATTEMPTS_DIR_NAME = "attempts"
REJECTED_PREWRITE_RECEIPT_NAME = "rejected_prewrite_receipt.json"
IMPORT_RECEIPT_NAME = "import_receipt.json"
LEGACY_RECEIPT_NAME = "vertical_slice_receipt.json"


class NmemError(RuntimeError):
    def __init__(self, code: str, message: str, *, exit_code: int = 2) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def normalize_chatgpt_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    if parsed.scheme != "https" or parsed.hostname not in {"chatgpt.com", "www.chatgpt.com"}:
        raise NmemError("INVALID_CHATGPT_URL", "URL must be an https://chatgpt.com URL")
    path = re.sub(r"/+", "/", parsed.path).rstrip("/") or "/"
    return urlunsplit(("https", "chatgpt.com", path, "", ""))


def private_thread_id(value: str) -> str:
    path = [part for part in urlsplit(normalize_chatgpt_url(value)).path.split("/") if part]
    is_root_thread = len(path) == 2 and path[0] == "c"
    is_project_thread = len(path) >= 4 and path[0] == "g" and path[-2] == "c"
    if not (is_root_thread or is_project_thread) or not path[-1]:
        raise NmemError(
            "TARGET_THREAD_NOT_PRIVATE",
            "target_thread_url must identify an authenticated private ChatGPT root "
            "or project /c/<conversation-id> thread",
            exit_code=3,
        )
    return path[-1]


def source_identity_kind(value: str) -> str:
    path = [part for part in urlsplit(normalize_chatgpt_url(value)).path.split("/") if part]
    if path and path[0] == "share":
        return "SHARE_PROVENANCE"
    if len(path) >= 2 and path[-2] == "c":
        return "PRIVATE_THREAD_PROVENANCE"
    return "CHATGPT_PROVENANCE_URL"


def session_dir(root: Path, bundle_id: str) -> Path:
    if not BUNDLE_ID_RE.fullmatch(bundle_id):
        raise NmemError("INVALID_BUNDLE_ID", "bundle ID format is invalid")
    try:
        private_root = validate_private_state_root(root)
    except BridgeError as exc:
        raise NmemError(exc.code, str(exc), exit_code=3) from exc
    return private_root / bundle_id


def attempt_dir(directory: Path, sequence: int) -> Path:
    if sequence < 1:
        raise NmemError("ATTEMPT_SEQUENCE_INVALID", "attempt sequence must be positive")
    return directory / ATTEMPTS_DIR_NAME / f"{sequence:04d}"


def active_capture_receipt_path(directory: Path, state: dict[str, Any]) -> Path:
    configured = state.get("active_capture_receipt_path")
    path = Path(str(configured)).resolve() if configured else (directory / CAPTURE_RECEIPT_NAME).resolve()
    try:
        path.relative_to(directory.resolve())
    except ValueError as exc:
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture receipt path is outside the session") from exc
    return path


def active_raw_capture_path(directory: Path, state: dict[str, Any]) -> Path:
    configured = state.get("active_raw_capture_path")
    if not configured:
        raise NmemError(
            "CAPTURE_RESUME_IDENTITY_MISSING",
            "active raw capture path is missing from the durable state",
            exit_code=6,
        )
    path = Path(str(configured)).resolve()
    try:
        path.relative_to(directory.resolve())
    except ValueError as exc:
        raise NmemError(
            "CAPTURE_RESUME_IDENTITY_MISMATCH",
            "active raw capture path is outside the session",
            exit_code=6,
        ) from exc
    if path.name != "raw_capture.md":
        raise NmemError(
            "CAPTURE_RESUME_IDENTITY_MISMATCH",
            "active raw capture path has an invalid name",
            exit_code=6,
        )
    return path


def capture_attempt_sequence(state: dict[str, Any], receipt: dict[str, Any] | None = None) -> int:
    value = state.get("active_attempt_sequence") or state.get("attempt_count")
    if value is None and receipt is not None:
        value = receipt.get("attempt_sequence")
    return int(value or 1)


def rejected_prewrite_receipts(directory: Path) -> list[dict[str, Any]]:
    receipts: list[dict[str, Any]] = []
    attempts_root = directory / ATTEMPTS_DIR_NAME
    if not attempts_root.is_dir():
        return receipts
    for path in sorted(attempts_root.glob(f"*/{REJECTED_PREWRITE_RECEIPT_NAME}")):
        if not verify_detached_hash(path):
            raise NmemError(
                "DETACHED_RECEIPT_HASH_MISMATCH",
                f"rejected prewrite receipt hash is missing or wrong: {path}",
                exit_code=6,
            )
        receipt = read_json(path)
        if receipt.get("parse_status") != "REJECTED" or receipt.get("nowledge_write_performed") is not False:
            raise NmemError("PREWRITE_REJECTION_RECEIPT_INVALID", f"invalid rejected prewrite receipt: {path}")
        receipts.append(receipt)
    return receipts


def append_event(directory: Path, event: dict[str, Any]) -> None:
    path = directory / "events.jsonl"
    line = canonical_json({"at": utc_now(), **event}) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def validate_single_line_text(value: Any, field: str, *, code: str, index: int | None = None) -> str:
    prefix = f"asset {index} " if index is not None else ""
    if not isinstance(value, str) or not value.strip():
        raise NmemError(code, f"{prefix}{field} must be a non-empty string")
    if any(
        character in {"\n", "\r", "\u0085", "\u2028", "\u2029"}
        or unicodedata.category(character) == "Cc"
        for character in value
    ):
        raise NmemError(code, f"{prefix}{field} must be a single line without control characters")
    return value


def validate_multiline_text(value: Any, field: str, *, code: str, index: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NmemError(code, f"asset {index} {field} must be a non-empty string")
    if any(
        unicodedata.category(character) == "Cc" and character not in {"\t", "\n", "\r"}
        for character in value
    ):
        raise NmemError(code, f"asset {index} {field} contains an invalid control character")
    return value


def validate_asset(asset: Any, index: int, *, code: str) -> dict[str, Any]:
    if not isinstance(asset, dict):
        raise NmemError(code, f"asset {index} must be an object")
    missing = sorted(ASSET_REQUIRED_FIELDS - set(asset))
    if missing:
        raise NmemError(code, f"asset {index} missing fields: {missing}")
    unknown = sorted(set(asset) - ASSET_REQUIRED_FIELDS - ASSET_OPTIONAL_FIELDS)
    if unknown:
        raise NmemError("UNKNOWN_ASSET_FIELD", f"asset {index} has unknown fields: {unknown}")
    asset_id = validate_single_line_text(asset["asset_id"], "asset_id", code=code, index=index)
    if not ASSET_ID_RE.fullmatch(asset_id):
        raise NmemError(code, f"asset {index} asset_id format is invalid")
    asset_type = validate_single_line_text(asset["type"], "type", code=code, index=index).upper()
    if asset_type not in UNIT_TYPES:
        raise NmemError(code, f"asset {index} has unsupported type: {asset['type']}")
    status = validate_single_line_text(asset["status"], "status", code=code, index=index).upper()
    if status not in ASSET_STATUSES:
        raise NmemError(code, f"asset {index} has unsupported status: {asset['status']}")
    validate_single_line_text(asset["review_state"], "review_state", code=code, index=index)
    validate_single_line_text(asset["title"], "title", code=code, index=index)
    validate_multiline_text(asset["statement"], "statement", code=code, index=index)
    validate_multiline_text(asset["scope"], "scope", code=code, index=index)
    source = asset["source"]
    if isinstance(source, str):
        validate_single_line_text(source, "source", code=code, index=index)
    elif isinstance(source, (dict, list)):
        if not source:
            raise NmemError(code, f"asset {index} source must not be empty")
    else:
        raise NmemError(code, f"asset {index} source must be text, object, or list")
    source_visibility = validate_single_line_text(
        asset["source_visibility"], "source_visibility", code=code, index=index
    ).upper()
    if source_visibility not in SOURCE_VISIBILITIES:
        raise NmemError(
            code,
            f"asset {index} has unsupported source_visibility: {asset['source_visibility']}",
        )
    disclosure_approval_ref = asset.get("disclosure_approval_ref")
    if source_visibility in DISCLOSURE_REQUIRED_VISIBILITIES and disclosure_approval_ref in (None, ""):
        raise NmemError(
            "DISCLOSURE_APPROVAL_REQUIRED",
            f"asset {index} {source_visibility.lower()} source requires disclosure_approval_ref",
            exit_code=3,
        )
    if disclosure_approval_ref is not None:
        validate_single_line_text(
            disclosure_approval_ref,
            "disclosure_approval_ref",
            code=code,
            index=index,
        )
    relations = asset.get("relations", [])
    if not isinstance(relations, list) or any(not isinstance(row, dict) for row in relations):
        raise NmemError(code, f"asset {index} relations must be a list of objects")
    related_files = asset.get("related_files", [])
    if not isinstance(related_files, list) or any(not isinstance(row, str) or not row for row in related_files):
        raise NmemError(code, f"asset {index} related_files must be a list of non-empty strings")
    for field in ("source_turn_id", "source_message_id", "last_verified_at"):
        if field in asset:
            validate_single_line_text(asset[field], field, code=code, index=index)
    return asset


def read_spec(path: Path) -> tuple[bytes, dict[str, Any], list[dict[str, Any]]]:
    try:
        raw = path.read_bytes()
        spec = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise NmemError("INVALID_REQUEST_SPEC", str(exc)) from exc
    if not isinstance(spec, dict):
        raise NmemError("INVALID_REQUEST_SPEC", "request spec must be a JSON object")
    assets = spec.get("assets")
    if assets is None and isinstance(spec.get("asset"), dict):
        assets = [spec["asset"]]
    if not isinstance(assets, list) or not assets:
        raise NmemError("INVALID_REQUEST_SPEC", "asset mode requires a non-empty asset or assets list")
    for index, asset in enumerate(assets):
        validate_asset(asset, index, code="INVALID_REQUEST_SPEC")
    return raw, spec, assets


def idempotency_key(*, source_url: str, bundle_id: str) -> str:
    fields = [normalize_chatgpt_url(source_url), bundle_id]
    return sha256_bytes(("\n".join(fields) + "\n").encode())


def build_request(state: dict[str, Any], assets: list[dict[str, Any]]) -> str:
    requested = {
        "schema_version": 1,
        "bundle_id": state["bundle_id"],
        "idempotency_key": state["idempotency_key"],
        "mode": "asset",
        "decision": "ACCEPT",
        "assets": assets,
    }
    return (
        "This is an explicit Bridge-to-Nowledge asset request, not a new architecture discussion.\n"
        f"SOURCE_CONVERSATION_URL (provenance only): {state['source_conversation_url']}\n"
        f"TARGET_THREAD_URL (authenticated writable thread): {state['target_thread_url']}\n"
        f"TARGET_THREAD_ID: {state['target_thread_id']}\n"
        f"TARGET_BRANCH_ANCHOR_MESSAGE_ID: {state['target_branch_anchor_message_id']}\n\n"
        "Return exactly one JSON object between the two markers.\n"
        f"{START_MARKER}\n{json.dumps(requested, ensure_ascii=False, indent=2, sort_keys=True)}\n{END_MARKER}\n"
    )


def parse_bundle(text: str) -> dict[str, Any]:
    pattern = re.compile(rf"(?ms)^\s*{START_MARKER}\s*$\n(.*?)\n^\s*{END_MARKER}\s*$")
    matches = pattern.findall(text)
    if len(matches) != 1:
        raise NmemError("BUNDLE_MARKER_INVALID", f"expected one explicit bundle, found {len(matches)}")
    body = matches[0].strip()
    if body.startswith("```"):
        lines = body.splitlines()
        if len(lines) < 3 or not lines[-1].strip().startswith("```"):
            raise NmemError("BUNDLE_JSON_INVALID", "unterminated fenced JSON block")
        body = "\n".join(lines[1:-1]).strip()
    try:
        bundle = json.loads(body)
    except json.JSONDecodeError as exc:
        raise NmemError("BUNDLE_JSON_INVALID", str(exc)) from exc
    if not isinstance(bundle, dict):
        raise NmemError("BUNDLE_JSON_INVALID", "bundle must be a JSON object")
    return bundle


def validate_bundle(bundle: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
    expected = {
        "schema_version": 1,
        "bundle_id": state["bundle_id"],
        "idempotency_key": state["idempotency_key"],
        "mode": state["mode"],
    }
    for key, value in expected.items():
        if bundle.get(key) != value:
            raise NmemError("BUNDLE_IDENTITY_MISMATCH", f"bundle {key} mismatch", exit_code=3)
    if bundle.get("decision") != "ACCEPT":
        reason = str(bundle.get("rejection_reason") or "supervisor rejected bundle")
        raise NmemError("BUNDLE_REJECTED", reason, exit_code=4)
    assets = bundle.get("assets")
    if not isinstance(assets, list) or not assets:
        raise NmemError("BUNDLE_JSON_INVALID", "accepted bundle must contain assets")
    for index, asset in enumerate(assets):
        validate_asset(asset, index, code="BUNDLE_JSON_INVALID")
    ids = [str(asset["asset_id"]) for asset in assets]
    if len(set(ids)) != len(ids):
        raise NmemError("BUNDLE_ASSET_DUPLICATE", "bundle asset IDs are missing or not unique")
    spec_bytes, _request_bytes = frozen_request_identity(state)
    try:
        request_spec = json.loads(spec_bytes)
    except json.JSONDecodeError as exc:
        raise NmemError(
            "FROZEN_INPUT_INVALID",
            "frozen request spec is no longer valid JSON",
            exit_code=6,
        ) from exc
    requested_assets = request_spec.get("assets")
    if requested_assets is None and isinstance(request_spec.get("asset"), dict):
        requested_assets = [request_spec["asset"]]
    if not isinstance(requested_assets, list) or canonical_json(assets) != canonical_json(requested_assets):
        raise NmemError(
            "BUNDLE_ASSET_IDENTITY_MISMATCH",
            "accepted response assets differ from the frozen request spec",
            exit_code=3,
        )
    return assets


def stable_memory_id(asset_id: str) -> str:
    return str(uuid.uuid5(MEMORY_NAMESPACE, f"nowledge-asset:{asset_id}"))


def render_durable_value(value: Any) -> str:
    return value.strip() if isinstance(value, str) else canonical_json(value)


def canonical_asset_content(asset: dict[str, Any]) -> str:
    lines = [
        f"ASSET_ID: {asset['asset_id']}",
        f"TYPE: {str(asset['type']).upper()}",
        f"STATUS: {str(asset['status']).upper()}",
        f"REVIEW_STATE: {asset['review_state']}",
        f"TITLE: {asset['title']}",
        "",
        "STATEMENT:",
        str(asset["statement"]).strip(),
        "",
        "SCOPE:",
        str(asset["scope"]).strip(),
        "",
        "SOURCE:",
        render_durable_value(asset["source"]),
        f"SOURCE_VISIBILITY: {str(asset['source_visibility']).upper()}",
    ]
    if asset.get("disclosure_approval_ref"):
        lines.append(f"DISCLOSURE_APPROVAL_REF: {asset['disclosure_approval_ref']}")
    for field, label in (("source_turn_id", "SOURCE_TURN_ID"), ("source_message_id", "SOURCE_MESSAGE_ID")):
        if asset.get(field):
            lines.append(f"{label}: {asset[field]}")
    if asset.get("last_verified_at"):
        lines.append(f"LAST_VERIFIED_AT: {asset['last_verified_at']}")
    if asset.get("relations"):
        lines.append(f"RELATIONS_JSON: {canonical_json(asset['relations'])}")
    if asset.get("related_files"):
        lines.append(f"RELATED_FILES_JSON: {canonical_json(asset['related_files'])}")
    # Nowledge canonicalizes a final newline away. Hash and compare the exact
    # no-final-newline representation that the API can preserve.
    return "\n".join(lines).rstrip("\n")


def run_json(command: list[str], *, stdin: str | None = None) -> dict[str, Any]:
    completed = subprocess.run(command, input=stdin, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode != 0:
        raise NmemError("NMEM_COMMAND_FAILED", f"{' '.join(command)}: {completed.stderr.strip()}", exit_code=5)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise NmemError("NMEM_JSON_INVALID", f"{' '.join(command)} returned non-JSON") from exc
    if not isinstance(payload, dict):
        raise NmemError("NMEM_JSON_INVALID", "nmem response must be a JSON object")
    return payload


def find_memory(payload: Any, memory_id: str) -> dict[str, Any] | None:
    if isinstance(payload, dict):
        if str(payload.get("id") or payload.get("memory_id") or "") == memory_id and "content" in payload:
            return payload
        for value in payload.values():
            found = find_memory(value, memory_id)
            if found is not None:
                return found
    elif isinstance(payload, list):
        for value in payload:
            found = find_memory(value, memory_id)
            if found is not None:
                return found
    return None


def show_optional(nmem_bin: str, memory_id: str, space_id: str) -> dict[str, Any] | None:
    command = [nmem_bin, "--json", "memories", "show", memory_id, "--space-id", space_id]
    completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    if completed.returncode != 0:
        message = f"{completed.stdout}\n{completed.stderr}".lower()
        if "not found" in message or "404" in message:
            return None
        raise NmemError("NMEM_COMMAND_FAILED", f"{' '.join(command)}: {message.strip()}", exit_code=5)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise NmemError("NMEM_JSON_INVALID", f"{' '.join(command)} returned non-JSON") from exc
    if not isinstance(payload, dict):
        raise NmemError("NMEM_JSON_INVALID", "nmem response must be a JSON object")
    return find_memory(payload, memory_id)


def detached_hash_path(receipt_path: Path) -> Path:
    return receipt_path.with_name(f"{receipt_path.name}.sha256")


def write_detached_hash(path: Path) -> Path:
    output = detached_hash_path(path)
    atomic_write_bytes(output, f"{sha256_bytes(path.read_bytes())}  {path.name}\n".encode())
    return output


def verify_detached_hash(path: Path) -> bool:
    detached = detached_hash_path(path)
    if not detached.is_file():
        return False
    return detached.read_text(encoding="utf-8").strip().split() == [sha256_bytes(path.read_bytes()), path.name]


def existing_final_receipt_path(directory: Path) -> Path | None:
    paths = [directory / name for name in (IMPORT_RECEIPT_NAME, LEGACY_RECEIPT_NAME)]
    existing = [path for path in paths if path.exists()]
    if len(existing) > 1:
        raise NmemError("FINAL_RECEIPT_CONFLICT", "multiple final receipt files exist", exit_code=6)
    return existing[0] if existing else None


def frozen_request_identity(state: dict[str, Any]) -> tuple[bytes, bytes]:
    spec_path = Path(str(state.get("request_spec_path") or "")).expanduser().resolve()
    request_path = Path(str(state.get("request_path") or "")).expanduser().resolve()
    try:
        spec_bytes = spec_path.read_bytes()
        request_bytes = request_path.read_bytes()
    except OSError as exc:
        raise NmemError("FROZEN_INPUT_MISSING", str(exc), exit_code=6) from exc
    expected = {
        "request_spec_sha256": sha256_bytes(spec_bytes),
        "request_sha256": sha256_bytes(request_bytes),
    }
    if state.get("request_spec_sha256") != expected["request_spec_sha256"]:
        raise NmemError("FROZEN_INPUT_HASH_MISMATCH", "request spec bytes changed after preparation", exit_code=6)
    if state.get("request_sha256") not in (None, expected["request_sha256"]):
        raise NmemError("FROZEN_INPUT_HASH_MISMATCH", "request prompt bytes changed after preparation", exit_code=6)
    if state.get("request_spec_bytes") not in (None, len(spec_bytes)) or state.get("request_bytes") not in (
        None,
        len(request_bytes),
    ):
        raise NmemError("FROZEN_INPUT_SIZE_MISMATCH", "frozen input byte count changed", exit_code=6)
    return spec_bytes, request_bytes


def validate_embedded_collaboration_receipt(
    receipt: dict[str, Any],
    *,
    directory: Path,
    state: dict[str, Any],
    capture_receipt: dict[str, Any],
    raw_sha: str,
) -> None:
    embedded = receipt.get("collaboration_receipt")
    if embedded is None:
        return
    if not isinstance(embedded, dict):
        raise NmemError("FINAL_RECEIPT_IDENTITY_MISMATCH", "collaboration receipt must be an object", exit_code=6)
    try:
        validate_receipt(embedded, require_response=True)
    except BridgeError as exc:
        raise NmemError(exc.code, str(exc), exit_code=6) from exc
    expected = {
        "operation_id": f"nmem:{state['bundle_id']}",
        "route": "nmem",
        "scope_id": state["bundle_id"],
        "idempotency_key": stable_idempotency_key(
            "nmem",
            state["bundle_id"],
            state["request_spec_sha256"],
        ),
        "input_sha256": state["request_spec_sha256"],
        "conversation_id": capture_receipt["conversation_id"],
        "response_message_id": capture_receipt["response_message_id"],
        "response_sha256": raw_sha,
        "disposition": "accepted_for_persistence",
        "local_verification_status": "passed",
    }
    if embedded.get("receipt_contract_version"):
        expected.update({"receipt_kind": "final", "exchange_status": "complete"})
    else:
        expected["status"] = "complete"
    mismatched = [key for key, value in expected.items() if embedded.get(key) != value]
    if mismatched:
        raise NmemError(
            "FINAL_RECEIPT_IDENTITY_MISMATCH",
            f"embedded collaboration receipt differs from durable identity: {mismatched}",
            exit_code=6,
        )
    if embedded.get("receipt_contract_version") != "3.1":
        return
    route_details = embedded.get("route_details", {})
    try:
        evidence_path = Path(str(route_details.get("evidence_manifest_path", ""))).resolve()
        attempt_path = Path(str(route_details.get("attempt_manifest_path", ""))).resolve()
        subject_path = Path(str(route_details.get("write_subject_path", ""))).resolve()
        evidence_path.relative_to(directory.resolve())
        attempt_path.relative_to(directory.resolve())
        subject_path.relative_to(directory.resolve())
    except (ValueError, OSError) as exc:
        raise NmemError(
            "COLLABORATION_MANIFEST_PATH_INVALID",
            "collaboration identity manifests must remain inside the NMem session",
            exit_code=6,
        ) from exc
    for manifest_path, hash_field, bytes_field in (
        (evidence_path, "evidence_manifest_sha256", "evidence_manifest_bytes"),
        (attempt_path, "attempt_manifest_sha256", "attempt_manifest_bytes"),
    ):
        if not verify_detached_hash(manifest_path):
            raise NmemError(
                "COLLABORATION_MANIFEST_HASH_MISMATCH",
                f"identity manifest checksum differs: {manifest_path}",
                exit_code=6,
            )
        data = manifest_path.read_bytes()
        if sha256_bytes(data) != embedded.get(hash_field) or len(data) != embedded.get(bytes_field):
            raise NmemError(
                "COLLABORATION_MANIFEST_HASH_MISMATCH",
                f"identity manifest bytes differ: {manifest_path}",
                exit_code=6,
            )
    evidence_manifest = read_json(evidence_path)
    attempt_manifest = read_json(attempt_path)
    try:
        validate_evidence_manifest(evidence_manifest, receipt=embedded)
        validate_attempt_manifest(attempt_manifest, receipt=embedded)
    except BridgeError as exc:
        raise NmemError(exc.code, str(exc), exit_code=6) from exc
    evidence_roles = {
        (str(entry["evidence_role"]), str(entry["sha256"])) for entry in evidence_manifest["entries"]
    }
    if not verify_detached_hash(subject_path):
        raise NmemError(
            "COLLABORATION_SUBJECT_HASH_MISMATCH",
            "NMem write-subject checksum differs",
            exit_code=6,
        )
    subject_bytes = subject_path.read_bytes()
    subject_sha = sha256_bytes(subject_bytes)
    subject = read_json(subject_path)
    expected_subject = {
        "operation_id": embedded["operation_id"],
        "attempt_id": embedded["attempt_id"],
        "bundle_id": embedded["scope_id"],
        "space_id": route_details.get("space_id"),
        "response_sha256": embedded["response_sha256"],
    }
    if any(subject.get(key) != value for key, value in expected_subject.items()) or any(
        entry.get("subject_sha256") != subject_sha for entry in evidence_manifest["entries"]
    ):
        raise NmemError(
            "COLLABORATION_SUBJECT_IDENTITY_MISMATCH",
            "NMem evidence is not bound to the durable write-subject bytes",
            exit_code=6,
        )
    exact_bytes = Path(str(receipt["exact_retrieval_path"])).read_bytes()
    writes_bytes = Path(str(receipt["write_results_path"])).read_bytes()
    spec_bytes, _request_bytes = frozen_request_identity(state)
    required_evidence = {
        ("nmem_exact_readback", sha256_bytes(exact_bytes)),
        ("local_verification", sha256_bytes(exact_bytes)),
        ("execution_authorization", sha256_bytes(spec_bytes)),
        ("local_execution", sha256_bytes(writes_bytes)),
    }
    if not required_evidence.issubset(evidence_roles):
        raise NmemError(
            "COLLABORATION_EVIDENCE_MISMATCH",
            "NMem verification, authorization, or write evidence is missing or bound to other bytes",
            exit_code=6,
        )
    rejected_sequences = {int(row["attempt_sequence"]) for row in rejected_prewrite_receipts(directory)}
    actual_attempts: list[dict[str, Any]] = []
    previous_sha = ""
    for sequence in range(1, int(embedded["attempt_count"]) + 1):
        sequence_path = (
            directory / CAPTURE_RECEIPT_NAME
            if sequence == 1
            else attempt_dir(directory, sequence) / CAPTURE_RECEIPT_NAME
        )
        if not sequence_path.is_file() or not verify_detached_hash(sequence_path):
            raise NmemError(
                "CAPTURE_RECEIPT_HASH_MISMATCH",
                f"capture attempt receipt is missing or invalid: {sequence_path}",
                exit_code=6,
            )
        sequence_receipt = read_json(sequence_path)
        sequence_sha = sha256_bytes(sequence_path.read_bytes())
        actual_attempts.append(
            {
                "attempt_id": sequence_receipt["attempt_id"],
                "attempt_sequence": sequence,
                "receipt_sha256": sequence_sha,
                "previous_attempt_receipt_sha256": previous_sha,
                "exchange_status": "blocked" if sequence in rejected_sequences else "complete",
            }
        )
        previous_sha = sequence_sha
    if attempt_manifest.get("attempts") != actual_attempts:
        raise NmemError(
            "ATTEMPT_MANIFEST_CONTENT_MISMATCH",
            "NMem attempt manifest does not commit the complete capture history",
            exit_code=6,
        )


def prepare(args: argparse.Namespace) -> int:
    source_url = normalize_chatgpt_url(args.source_conversation_url)
    target_url = normalize_chatgpt_url(args.target_thread_url)
    space_id = validate_single_line_text(args.space_id, "space_id", code="INVALID_SPACE_ID")
    target_id = private_thread_id(target_url)
    if target_id != args.target_thread_id:
        raise NmemError("TARGET_THREAD_IDENTITY_MISMATCH", "target URL and target thread ID differ", exit_code=3)
    branch_anchor = args.target_branch_anchor_message_id.strip()
    if not branch_anchor:
        raise NmemError("TARGET_BRANCH_ANCHOR_MISSING", "target branch anchor message ID is required", exit_code=3)
    spec_path = Path(args.request_spec).expanduser().resolve()
    spec_bytes, _spec, assets = read_spec(spec_path)
    spec_sha = sha256_bytes(spec_bytes)
    key = idempotency_key(source_url=source_url, bundle_id=args.bundle_id)
    directory = session_dir(Path(args.state_root), args.bundle_id)
    state_path = directory / "state.json"
    directory.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if state_path.exists():
            state = read_json(state_path)
            identity_fields = {
                "idempotency_key": key,
                "request_spec_sha256": spec_sha,
                "source_conversation_url": source_url,
                "target_thread_url": target_url,
                "target_thread_id": target_id,
                "target_branch_anchor_message_id": branch_anchor,
                "space_id": space_id,
            }
            if any(state.get(field) != value for field, value in identity_fields.items()):
                raise NmemError("IDEMPOTENCY_CONFLICT", "existing bundle state has different identities/spec")
            print(json.dumps({**state, "duplicate_preparation_suppressed": True}, ensure_ascii=False, indent=2))
            return 0
        frozen_spec_path = directory / "request_spec.json"
        atomic_write_bytes(frozen_spec_path, spec_bytes)
        state = {
            "schema_version": 3,
            "status": "AWAITING_BROWSER_CAPTURE",
            "bundle_id": args.bundle_id,
            "mode": "asset",
            "source_conversation_url": source_url,
            "source_identity_kind": source_identity_kind(source_url),
            "target_thread_url": target_url,
            "target_thread_id": target_id,
            "target_branch_anchor_message_id": branch_anchor,
            "space_id": space_id,
            "idempotency_key": key,
            "request_spec_source_path": str(spec_path),
            "request_spec_path": str(frozen_spec_path),
            "request_spec_sha256": spec_sha,
            "request_spec_bytes": len(spec_bytes),
            "normalization_version": NORMALIZATION_VERSION,
            "created_at": utc_now(),
            "updated_at": utc_now(),
            "auto_start": False,
        }
        request_path = directory / "request.md"
        request_bytes = build_request(state, assets).encode()
        atomic_write_bytes(request_path, request_bytes)
        state["request_path"] = str(request_path)
        state["request_sha256"] = sha256_bytes(request_bytes)
        state["request_bytes"] = len(request_bytes)
        state["session_root"] = str(directory)
        write_json(state_path, state)
        append_event(directory, {"event": "REQUEST_PREPARED", "idempotency_key": key})
        print(json.dumps(state, ensure_ascii=False, indent=2))
    return 0


def read_response_bytes(path: Path) -> tuple[bytes, str]:
    try:
        response_bytes = path.read_bytes()
    except OSError as exc:
        raise NmemError("RESPONSE_READ_FAILED", str(exc)) from exc
    if not response_bytes or len(response_bytes) > MAX_RESPONSE_BYTES or b"\x00" in response_bytes:
        raise NmemError("RESPONSE_SIZE_INVALID", "response must be non-empty UTF-8 under 5 MiB")
    try:
        response_text = response_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NmemError("RESPONSE_NOT_UTF8", str(exc)) from exc
    return response_bytes, response_text


CAPTURE_IDENTITY_KEYS = (
    "bundle_id",
    "idempotency_key",
    "request_spec_sha256",
    "requested_target_url",
    "resolved_target_url",
    "conversation_id",
    "target_branch_anchor_message_id",
    "response_message_id",
    "captured_response_path",
    "captured_response_sha256",
    "captured_response_bytes",
    "captured_at",
)


def capture_identity_core(receipt: dict[str, Any]) -> dict[str, Any]:
    return {key: receipt.get(key) for key in CAPTURE_IDENTITY_KEYS}


def capture(args: argparse.Namespace) -> int:
    directory = session_dir(Path(args.state_root), args.bundle_id)
    state_path = directory / "state.json"
    if not state_path.is_file():
        raise NmemError("SESSION_NOT_FOUND", f"run ingest first for {args.bundle_id}")
    lock_fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_json(state_path)
        requested_url = normalize_chatgpt_url(args.requested_target_url)
        resolved_url = normalize_chatgpt_url(args.resolved_target_url)
        conversation_id = private_thread_id(resolved_url)
        if requested_url != state.get("target_thread_url"):
            raise NmemError(
                "CAPTURE_TARGET_MISMATCH", "capture requested target differs from prepared target", exit_code=3
            )
        if conversation_id != state.get("target_thread_id"):
            raise NmemError(
                "CAPTURE_TARGET_MISMATCH", "capture resolved conversation differs from prepared target", exit_code=3
            )
        branch_anchor = args.target_branch_anchor_message_id.strip()
        if not branch_anchor:
            raise NmemError("CAPTURE_BRANCH_ANCHOR_MISMATCH", "capture branch anchor is missing", exit_code=3)
        response_message_id = args.response_message_id.strip()
        if not response_message_id:
            raise NmemError("CAPTURE_RESPONSE_MESSAGE_MISSING", "capture response message ID is required", exit_code=3)
        response_path = Path(args.response_file).expanduser().resolve()
        response_bytes, _response_text = read_response_bytes(response_path)
        raw_sha = sha256_bytes(response_bytes)
        current_receipt_path = active_capture_receipt_path(directory, state)
        current_receipt = read_json(current_receipt_path) if current_receipt_path.is_file() else None
        resume_active_capture = False
        if current_receipt is not None:
            expected = {
                "requested_target_url": requested_url,
                "resolved_target_url": resolved_url,
                "conversation_id": conversation_id,
                "target_branch_anchor_message_id": branch_anchor,
                "response_message_id": response_message_id,
                "captured_response_sha256": raw_sha,
                "captured_response_bytes": len(response_bytes),
            }
            if all(current_receipt.get(key) == value for key, value in expected.items()):
                if not verify_detached_hash(current_receipt_path):
                    raise NmemError(
                        "CAPTURE_RECEIPT_HASH_MISMATCH",
                        "capture receipt detached hash is missing or wrong",
                        exit_code=6,
                    )
                duplicate_capture = {**current_receipt, "duplicate_capture_suppressed": True}
                print(json.dumps(duplicate_capture, ensure_ascii=False, indent=2))
                return 0
            if existing_final_receipt_path(directory) is not None:
                raise NmemError("CAPTURE_AFTER_COMPLETE", "cannot add a capture attempt after completion", exit_code=3)
            if state.get("status") != "PREWRITE_REJECTED":
                raise NmemError(
                    "CAPTURE_CONFLICT",
                    "a different capture requires a fail-closed prewrite rejection for the active attempt",
                    exit_code=3,
                )
            prior_sequence = capture_attempt_sequence(state, current_receipt)
            rejections = rejected_prewrite_receipts(directory)
            if not any(int(row.get("attempt_sequence") or 0) == prior_sequence for row in rejections):
                raise NmemError(
                    "PREWRITE_REJECTION_RECEIPT_MISSING",
                    "retry requires an append-only rejection receipt for the previous attempt",
                    exit_code=6,
                )
            attempt_sequence = prior_sequence + 1
            target_attempt_dir = attempt_dir(directory, attempt_sequence)
            target_attempt_dir.mkdir(parents=True, exist_ok=False)
            raw_path = target_attempt_dir / "raw_capture.md"
            receipt_path = target_attempt_dir / CAPTURE_RECEIPT_NAME
        else:
            if state.get("status") == "RAW_CAPTURED":
                required_active_fields = (
                    "active_attempt_sequence",
                    "active_attempt_id",
                    "active_requested_target_url",
                    "active_resolved_target_url",
                    "active_conversation_id",
                    "active_target_branch_anchor_message_id",
                    "active_response_message_id",
                    "active_raw_capture_path",
                    "active_raw_capture_sha256",
                    "active_raw_capture_bytes",
                    "active_capture_receipt_path",
                    "active_captured_at",
                )
                missing = [key for key in required_active_fields if state.get(key) in (None, "")]
                if missing:
                    raise NmemError(
                        "CAPTURE_RESUME_IDENTITY_MISSING",
                        f"durable active capture identity is incomplete: {missing}",
                        exit_code=6,
                    )
                attempt_sequence = int(state["active_attempt_sequence"])
                expected_attempt_id = f"{state['bundle_id']}:attempt-{attempt_sequence:04d}"
                active_identity = {
                    "active_attempt_id": expected_attempt_id,
                    "active_requested_target_url": requested_url,
                    "active_resolved_target_url": resolved_url,
                    "active_conversation_id": conversation_id,
                    "active_target_branch_anchor_message_id": branch_anchor,
                    "active_response_message_id": response_message_id,
                    "active_raw_capture_sha256": raw_sha,
                    "active_raw_capture_bytes": len(response_bytes),
                }
                mismatched = [key for key, value in active_identity.items() if state.get(key) != value]
                if int(state.get("attempt_count") or 0) != attempt_sequence:
                    mismatched.append("attempt_count")
                if mismatched:
                    raise NmemError(
                        "CAPTURE_RESUME_IDENTITY_MISMATCH",
                        f"capture retry differs from the durable active attempt: {sorted(mismatched)}",
                        exit_code=3,
                    )
                raw_path = active_raw_capture_path(directory, state)
                receipt_path = active_capture_receipt_path(directory, state)
                expected_raw_path = (
                    directory / "raw_capture.md"
                    if attempt_sequence == 1
                    else attempt_dir(directory, attempt_sequence) / "raw_capture.md"
                ).resolve()
                expected_receipt_path = (
                    directory / CAPTURE_RECEIPT_NAME
                    if attempt_sequence == 1
                    else attempt_dir(directory, attempt_sequence) / CAPTURE_RECEIPT_NAME
                ).resolve()
                if raw_path != expected_raw_path or receipt_path != expected_receipt_path:
                    raise NmemError(
                        "CAPTURE_RESUME_IDENTITY_MISMATCH",
                        "active attempt paths do not match the durable attempt sequence",
                        exit_code=6,
                    )
                if (
                    not raw_path.is_file()
                    or sha256_bytes(raw_path.read_bytes()) != raw_sha
                    or raw_path.stat().st_size != len(response_bytes)
                ):
                    raise NmemError(
                        "CAPTURE_RESUME_IDENTITY_MISMATCH",
                        "active raw capture bytes do not match the durable identity",
                        exit_code=6,
                    )
                resume_active_capture = True
            else:
                if branch_anchor != state.get("target_branch_anchor_message_id"):
                    raise NmemError(
                        "CAPTURE_BRANCH_ANCHOR_MISMATCH",
                        "first capture branch anchor differs from the prepared target",
                        exit_code=3,
                    )
                attempt_sequence = 1
                raw_path = directory / "raw_capture.md"
                receipt_path = directory / CAPTURE_RECEIPT_NAME
                if raw_path.exists() and sha256_bytes(raw_path.read_bytes()) != raw_sha:
                    raise NmemError("CAPTURE_CONFLICT", "captured response bytes changed", exit_code=3)
        if not raw_path.exists():
            atomic_write_bytes(raw_path, response_bytes)
        captured_at = str(state["active_captured_at"]) if resume_active_capture else utc_now()
        state.update(
            {
                "status": "RAW_CAPTURED",
                "raw_capture_path": str(raw_path),
                "raw_capture_sha256": raw_sha,
                "raw_capture_bytes": len(response_bytes),
                "attempt_count": attempt_sequence,
                "active_attempt_sequence": attempt_sequence,
                "active_attempt_id": f"{state['bundle_id']}:attempt-{attempt_sequence:04d}",
                "active_requested_target_url": requested_url,
                "active_resolved_target_url": resolved_url,
                "active_conversation_id": conversation_id,
                "active_target_branch_anchor_message_id": branch_anchor,
                "active_response_message_id": response_message_id,
                "active_raw_capture_path": str(raw_path),
                "active_raw_capture_sha256": raw_sha,
                "active_raw_capture_bytes": len(response_bytes),
                "active_capture_receipt_path": str(receipt_path),
                "active_captured_at": captured_at,
                "updated_at": utc_now(),
            }
        )
        write_json(state_path, state)
        append_event(
            directory,
            {
                "event": "RAW_CAPTURE_RESUMED" if resume_active_capture else "RESPONSE_BYTES_CAPTURED",
                "attempt_sequence": attempt_sequence,
                "raw_capture_sha256": raw_sha,
            },
        )
        if args.failpoint == "after-capture":
            raise NmemError("INJECTED_FAILURE_AFTER_CAPTURE", "test failpoint after durable capture", exit_code=70)

        core = {
            "bundle_id": state["bundle_id"],
            "idempotency_key": state["idempotency_key"],
            "request_spec_sha256": state["request_spec_sha256"],
            "requested_target_url": requested_url,
            "resolved_target_url": resolved_url,
            "conversation_id": conversation_id,
            "target_branch_anchor_message_id": branch_anchor,
            "response_message_id": response_message_id,
            "captured_response_path": str(raw_path),
            "captured_response_sha256": raw_sha,
            "captured_response_bytes": len(response_bytes),
            "captured_at": captured_at,
        }
        receipt = {
            "schema_version": 1,
            "attempt_sequence": attempt_sequence,
            "attempt_id": f"{state['bundle_id']}:attempt-{attempt_sequence:04d}",
            **core,
            "capture_identity_sha256": sha256_bytes(canonical_json(core).encode()),
            "capture_receipt_detached_hash_path": str(detached_hash_path(receipt_path)),
        }
        write_json(receipt_path, receipt)
        detached = write_detached_hash(receipt_path)
        state.update(
            {
                "status": "CAPTURE_RECEIPT_READY",
                "capture_receipt_path": str(receipt_path),
                "capture_receipt_detached_hash_path": str(detached),
                "updated_at": utc_now(),
            }
        )
        write_json(state_path, state)
        append_event(
            directory,
            {
                "event": "CAPTURE_IDENTITY_RECEIPT_READY",
                "attempt_sequence": attempt_sequence,
                "capture_identity_sha256": receipt["capture_identity_sha256"],
            },
        )
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return 0


def write_prewrite_rejection(
    directory: Path,
    state_path: Path,
    state: dict[str, Any],
    capture_receipt: dict[str, Any],
    capture_receipt_path: Path,
    raw_sha: str,
    error: NmemError,
) -> dict[str, Any]:
    sequence = capture_attempt_sequence(state, capture_receipt)
    rejection_dir = attempt_dir(directory, sequence)
    rejection_dir.mkdir(parents=True, exist_ok=True)
    rejection_path = rejection_dir / REJECTED_PREWRITE_RECEIPT_NAME
    core = {
        "schema_version": 1,
        "bundle_id": state["bundle_id"],
        "idempotency_key": state["idempotency_key"],
        "attempt_sequence": sequence,
        "attempt_id": f"{state['bundle_id']}:attempt-{sequence:04d}",
        "response_message_id": capture_receipt["response_message_id"],
        "capture_identity_sha256": capture_receipt["capture_identity_sha256"],
        "raw_capture_sha256": raw_sha,
        "parse_status": "REJECTED",
        "error_code": error.code,
        "error_detail": str(error),
        "nowledge_write_performed": False,
        "terminal_for_logical_operation": False,
        "capture_receipt_path": str(capture_receipt_path),
    }
    if rejection_path.exists():
        existing = read_json(rejection_path)
        if any(existing.get(key) != value for key, value in core.items()):
            raise NmemError("PREWRITE_REJECTION_RECEIPT_CONFLICT", "existing rejection receipt differs", exit_code=6)
        if not verify_detached_hash(rejection_path):
            raise NmemError(
                "DETACHED_RECEIPT_HASH_MISMATCH",
                "rejected prewrite receipt detached hash is missing or wrong",
                exit_code=6,
            )
        receipt = existing
    else:
        receipt = {
            **core,
            "rejection_receipt_detached_hash_path": str(detached_hash_path(rejection_path)),
            "recorded_at": utc_now(),
        }
        write_json(rejection_path, receipt)
        write_detached_hash(rejection_path)
    state.update(
        {
            "status": "PREWRITE_REJECTED",
            "attempt_count": sequence,
            "active_attempt_sequence": sequence,
            "active_capture_receipt_path": str(capture_receipt_path),
            "rejected_prewrite_attempts": len(rejected_prewrite_receipts(directory)),
            "updated_at": utc_now(),
        }
    )
    write_json(state_path, state)
    append_event(
        directory,
        {
            "event": "PREWRITE_ATTEMPT_REJECTED",
            "attempt_sequence": sequence,
            "error_code": error.code,
            "nowledge_write_performed": False,
        },
    )
    return receipt


def load_capture_receipt(directory: Path, state: dict[str, Any]) -> tuple[dict[str, Any], Path, bytes, str]:
    receipt_path = active_capture_receipt_path(directory, state)
    if not receipt_path.is_file() or not verify_detached_hash(receipt_path):
        raise NmemError(
            "CAPTURE_RECEIPT_HASH_MISMATCH", "capture receipt or its detached hash is missing or wrong", exit_code=6
        )
    receipt = read_json(receipt_path)
    core = capture_identity_core(receipt)
    if receipt.get("capture_identity_sha256") != sha256_bytes(canonical_json(core).encode()):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture identity digest mismatch", exit_code=6)
    if receipt.get("bundle_id") != state.get("bundle_id") or receipt.get("idempotency_key") != state.get(
        "idempotency_key"
    ):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture bundle identity mismatch", exit_code=3)
    if receipt.get("request_spec_sha256") != state.get("request_spec_sha256"):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture request-spec identity mismatch", exit_code=3)
    active_bindings = {
        "attempt_sequence": state.get("active_attempt_sequence"),
        "attempt_id": state.get("active_attempt_id"),
        "response_message_id": state.get("active_response_message_id"),
        "captured_at": state.get("active_captured_at"),
    }
    mismatched_active_fields = [
        key
        for key, expected in active_bindings.items()
        if expected in (None, "") or receipt.get(key) != expected
    ]
    if mismatched_active_fields:
        raise NmemError(
            "CAPTURE_RECEIPT_IDENTITY_MISMATCH",
            f"capture receipt differs from durable active identity: {sorted(mismatched_active_fields)}",
            exit_code=3,
        )
    if normalize_chatgpt_url(str(receipt.get("requested_target_url"))) != state.get("target_thread_url"):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture requested target mismatch", exit_code=3)
    resolved_url = normalize_chatgpt_url(str(receipt.get("resolved_target_url")))
    if private_thread_id(resolved_url) != state.get("target_thread_id") or receipt.get("conversation_id") != state.get(
        "target_thread_id"
    ):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture resolved target mismatch", exit_code=3)
    expected_anchor = state.get("active_target_branch_anchor_message_id") or state.get(
        "target_branch_anchor_message_id"
    )
    if receipt.get("target_branch_anchor_message_id") != expected_anchor:
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture branch anchor mismatch", exit_code=3)
    if not str(receipt.get("response_message_id") or "").strip():
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture response message ID is missing", exit_code=3)
    raw_path = Path(str(receipt.get("captured_response_path"))).resolve()
    try:
        raw_path.relative_to(directory.resolve())
    except ValueError as exc:
        raise NmemError(
            "CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture path is outside the session", exit_code=3
        ) from exc
    if raw_path.name != "raw_capture.md":
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture path has an invalid name", exit_code=3)
    response_bytes, response_text = read_response_bytes(raw_path)
    if receipt.get("captured_response_sha256") != sha256_bytes(response_bytes) or receipt.get(
        "captured_response_bytes"
    ) != len(response_bytes):
        raise NmemError("CAPTURE_RECEIPT_IDENTITY_MISMATCH", "capture bytes do not match the receipt", exit_code=6)
    return receipt, receipt_path, response_bytes, response_text


def record(args: argparse.Namespace) -> int:
    directory = session_dir(Path(args.state_root), args.bundle_id)
    state_path = directory / "state.json"
    if not state_path.is_file():
        raise NmemError("SESSION_NOT_FOUND", f"run ingest first for {args.bundle_id}")
    lock_fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        state = read_json(state_path)
        prepared_space_id = state.get("space_id")
        if not isinstance(prepared_space_id, str) or not prepared_space_id:
            raise NmemError("SPACE_IDENTITY_MISSING", "prepared state does not contain a Space identity", exit_code=6)
        if args.space_id != prepared_space_id:
            raise NmemError(
                "SPACE_IDENTITY_MISMATCH",
                "record Space differs from the immutable prepared destination",
                exit_code=3,
            )
        space_id = prepared_space_id
        capture_receipt, capture_receipt_path, response_bytes, response_text = load_capture_receipt(directory, state)
        raw_sha = str(capture_receipt["captured_response_sha256"])
        existing_receipt = existing_final_receipt_path(directory)
        receipt_path = existing_receipt or (directory / IMPORT_RECEIPT_NAME)
        if existing_receipt is not None:
            receipt = read_json(receipt_path)
            if not verify_detached_hash(receipt_path):
                raise NmemError(
                    "DETACHED_RECEIPT_HASH_MISMATCH", "existing receipt detached hash is missing or wrong", exit_code=6
                )
            expected_receipt_identity = {
                "status": "COMPLETE",
                "bundle_id": state["bundle_id"],
                "idempotency_key": state["idempotency_key"],
                "raw_capture_sha256": raw_sha,
                "capture_identity_sha256": capture_receipt["capture_identity_sha256"],
                "space_id": space_id,
                "exact_retrieval_all_equal": True,
            }
            mismatched_receipt_fields = [
                key for key, value in expected_receipt_identity.items() if receipt.get(key) != value
            ]
            if mismatched_receipt_fields:
                raise NmemError(
                    "FINAL_RECEIPT_IDENTITY_MISMATCH",
                    f"existing final receipt differs from durable identity: {mismatched_receipt_fields}",
                    exit_code=6,
                )
            if receipt_path.name == IMPORT_RECEIPT_NAME and (
                receipt.get("operation") != "BRIDGE_NMEM_ASSET_IMPORT"
                or receipt.get("verification_status") != "EXACT_READBACK_PASS"
            ):
                raise NmemError(
                    "FINAL_RECEIPT_IDENTITY_MISMATCH",
                    "import receipt has invalid product operation semantics",
                    exit_code=6,
                )
            validate_embedded_collaboration_receipt(
                receipt,
                directory=directory,
                state=state,
                capture_receipt=capture_receipt,
                raw_sha=raw_sha,
            )
            detached = detached_hash_path(receipt_path)
            if (
                state.get("status") != "COMPLETE"
                or state.get("receipt_path") != str(receipt_path)
                or state.get("receipt_detached_hash_path") != str(detached)
            ):
                state.update(
                    {
                        "status": "COMPLETE",
                        "receipt_path": str(receipt_path),
                        "receipt_detached_hash_path": str(detached),
                        "updated_at": utc_now(),
                    }
                )
                write_json(state_path, state)
                append_event(
                    directory,
                    {
                        "event": "FINAL_RECEIPT_STATE_REPAIRED",
                        "receipt_sha256": sha256_bytes(receipt_path.read_bytes()),
                    },
                )
            append_event(
                directory,
                {
                    "event": "DUPLICATE_RECORD_SUPPRESSED",
                    "attempt_sequence": capture_attempt_sequence(state, capture_receipt),
                    "duplicate_write_count": 0,
                },
            )
            print(json.dumps({**receipt, "duplicate_suppressed": True}, ensure_ascii=False, indent=2))
            return 0
        raw_path = Path(str(capture_receipt["captured_response_path"])).resolve()

        try:
            bundle = parse_bundle(response_text)
            assets = validate_bundle(bundle, state)
        except NmemError as exc:
            write_prewrite_rejection(
                directory,
                state_path,
                state,
                capture_receipt,
                capture_receipt_path,
                raw_sha,
                exc,
            )
            raise
        parsed_path = directory / "parsed_bundle.json"
        write_json(parsed_path, bundle)
        writes_path = directory / "write_results.json"
        exact_path = directory / "exact_retrieval.json"
        reused_existing_write = writes_path.exists() and exact_path.exists()
        writes: list[dict[str, Any]] = []
        exact_rows: list[dict[str, Any]] = []
        if reused_existing_write:
            writes_payload = read_json(writes_path)
            exact_payload = read_json(exact_path)
            if writes_payload.get("space_id") != space_id or exact_payload.get("space_id") != space_id:
                raise NmemError(
                    "SPACE_IDENTITY_MISMATCH",
                    "existing execution receipts differ from the immutable prepared destination",
                    exit_code=6,
                )
            writes = writes_payload["assets"]
            for row in writes:
                shown = run_json(
                    [args.nmem_bin, "--json", "memories", "show", row["memory_id"], "--space-id", space_id]
                )
                memory = find_memory(shown, row["memory_id"])
                if memory is None or memory.get("content") != row["canonical_content"]:
                    raise NmemError(
                        "EXACT_RETRIEVAL_MISMATCH", f"stored content mismatch for {row['asset_id']}", exit_code=6
                    )
                exact_rows.append(
                    {
                        "asset_id": row["asset_id"],
                        "memory_id": row["memory_id"],
                        "space_id": space_id,
                        "content_equal": True,
                    }
                )
        else:
            preflight: list[dict[str, Any]] = []
            for asset in assets:
                memory_id = stable_memory_id(str(asset["asset_id"]))
                content = canonical_asset_content(asset)
                memory = show_optional(args.nmem_bin, memory_id, space_id)
                if memory is not None and memory.get("content") != content:
                    raise NmemError(
                        "STABLE_MEMORY_ID_CONFLICT",
                        f"existing stable memory has different content for {asset['asset_id']}",
                        exit_code=6,
                    )
                preflight.append(
                    {
                        "asset": asset,
                        "memory_id": memory_id,
                        "canonical_content": content,
                        "existing_memory": memory,
                    }
                )
            for row in preflight:
                asset = row["asset"]
                memory_id = row["memory_id"]
                content = row["canonical_content"]
                memory = row["existing_memory"]
                if memory is None:
                    add = run_json(
                        [
                            args.nmem_bin,
                            "--json",
                            "memories",
                            "add",
                            "--id",
                            memory_id,
                            "--stdin",
                            "--title",
                            str(asset["title"]),
                            "--label",
                            "bridge-nmem",
                            "--source",
                            "auditable-advisory-bridge-direct",
                            "--source-app",
                            "codex",
                            "--unit-type",
                            UNIT_TYPES[str(asset["type"]).upper()],
                            "--when",
                            "present",
                            "--space-id",
                            space_id,
                            "--source-thread",
                            str(capture_receipt["conversation_id"]),
                            "--source-msg",
                            str(capture_receipt["response_message_id"]),
                        ],
                        stdin=content,
                    )
                    shown = run_json(
                        [args.nmem_bin, "--json", "memories", "show", memory_id, "--space-id", space_id]
                    )
                    memory = find_memory(shown, memory_id)
                else:
                    add = {"action": "EXISTING_EXACT_REUSED"}
                if memory is None or memory.get("content") != content:
                    raise NmemError(
                        "EXACT_RETRIEVAL_MISMATCH", f"stored content mismatch for {asset['asset_id']}", exit_code=6
                    )
                writes.append(
                    {
                        "asset_id": asset["asset_id"],
                        "memory_id": memory_id,
                        "space_id": space_id,
                        "canonical_content": content,
                        "canonical_content_sha256": sha256_bytes(content.encode()),
                        "normalization_version": NORMALIZATION_VERSION,
                        "nmem_add_result": add,
                    }
                )
                exact_rows.append(
                    {
                        "asset_id": asset["asset_id"],
                        "memory_id": memory_id,
                        "space_id": space_id,
                        "content_equal": True,
                    }
                )
            write_json(writes_path, {"space_id": space_id, "assets": writes, "written_at": utc_now()})
        write_json(
            exact_path,
            {"space_id": space_id, "assets": exact_rows, "verified_at": utc_now(), "all_equal": True},
        )
        state.update({"status": "WRITE_VERIFIED", "updated_at": utc_now()})
        write_json(state_path, state)
        append_event(
            directory, {"event": "WRITE_EXACT_READ_VERIFIED", "memory_ids": [row["memory_id"] for row in writes]}
        )
        if args.failpoint == "before-receipt":
            raise NmemError("INJECTED_FAILURE_BEFORE_RECEIPT", "test failpoint after write/exact read", exit_code=71)

        canonical_by_asset = {row["asset_id"]: row["canonical_content_sha256"] for row in writes}
        rejected_attempts = rejected_prewrite_receipts(directory)
        attempt_count = capture_attempt_sequence(state, capture_receipt)
        spec_bytes, request_bytes = frozen_request_identity(state)
        visibility_counts: dict[str, int] = {}
        for asset in assets:
            visibility = str(asset["source_visibility"]).upper()
            visibility_counts[visibility] = visibility_counts.get(visibility, 0) + 1
        operation_id = f"nmem:{state['bundle_id']}"
        selected_attempt_id = str(
            capture_receipt.get("attempt_id") or f"{state['bundle_id']}:attempt-{attempt_count:04d}"
        )
        receipts_directory = directory / "receipts"
        subject_path = receipts_directory / "nmem_write_subject.json"
        subject = {
            "schema_version": 1,
            "operation_id": operation_id,
            "attempt_id": selected_attempt_id,
            "bundle_id": state["bundle_id"],
            "space_id": space_id,
            "response_sha256": raw_sha,
            "asset_memory_identities": [
                {
                    "asset_id": row["asset_id"],
                    "memory_id": row["memory_id"],
                    "canonical_content_sha256": row["canonical_content_sha256"],
                }
                for row in writes
            ],
        }
        subject_sha, _subject_bytes = write_identity_manifest(subject_path, subject)
        subject_id = f"{space_id}:{state['bundle_id']}"
        exact_bytes = exact_path.read_bytes()
        writes_bytes = writes_path.read_bytes()
        evidence_entries = [
            build_evidence_entry(
                evidence_role="nmem_exact_readback",
                data=exact_bytes,
                media_type="application/json",
                source_type="nmem_exact_readback",
                operation_id=operation_id,
                attempt_id=selected_attempt_id,
                subject_kind="nmem_write",
                subject_sha256=subject_sha,
                subject_id=subject_id,
            ),
            build_evidence_entry(
                evidence_role="local_verification",
                data=exact_bytes,
                media_type="application/json",
                source_type="exact_content_comparison",
                operation_id=operation_id,
                attempt_id=selected_attempt_id,
                subject_kind="nmem_write",
                subject_sha256=subject_sha,
                subject_id=subject_id,
            ),
            build_evidence_entry(
                evidence_role="execution_authorization",
                data=spec_bytes,
                media_type="application/json",
                source_type="frozen_authorized_request_spec",
                operation_id=operation_id,
                attempt_id=selected_attempt_id,
                subject_kind="nmem_write",
                subject_sha256=subject_sha,
                subject_id=subject_id,
            ),
            build_evidence_entry(
                evidence_role="local_execution",
                data=writes_bytes,
                media_type="application/json",
                source_type="nmem_write_results",
                operation_id=operation_id,
                attempt_id=selected_attempt_id,
                subject_kind="nmem_write",
                subject_sha256=subject_sha,
                subject_id=subject_id,
            ),
        ]
        evidence_manifest = build_evidence_manifest(
            operation_id=operation_id,
            attempt_id=selected_attempt_id,
            entries=evidence_entries,
        )
        evidence_manifest_path = receipts_directory / "evidence_manifest.json"
        evidence_manifest_sha, evidence_manifest_bytes = write_identity_manifest(
            evidence_manifest_path,
            evidence_manifest,
        )
        rejected_sequences = {int(row["attempt_sequence"]) for row in rejected_attempts}
        attempt_receipts: list[dict[str, Any]] = []
        previous_capture_sha = ""
        for sequence in range(1, attempt_count + 1):
            sequence_path = (
                directory / CAPTURE_RECEIPT_NAME
                if sequence == 1
                else attempt_dir(directory, sequence) / CAPTURE_RECEIPT_NAME
            )
            if not sequence_path.is_file() or not verify_detached_hash(sequence_path):
                raise NmemError(
                    "CAPTURE_RECEIPT_HASH_MISMATCH",
                    f"capture attempt receipt is missing or invalid: {sequence_path}",
                    exit_code=6,
                )
            sequence_receipt = read_json(sequence_path)
            sequence_sha = sha256_bytes(sequence_path.read_bytes())
            attempt_receipts.append(
                {
                    "attempt_id": sequence_receipt["attempt_id"],
                    "attempt_sequence": sequence,
                    "receipt_sha256": sequence_sha,
                    "previous_attempt_receipt_sha256": previous_capture_sha,
                    "exchange_status": "blocked" if sequence in rejected_sequences else "complete",
                }
            )
            previous_capture_sha = sequence_sha
        attempt_manifest = build_attempt_manifest(
            operation_id=operation_id,
            receipts=attempt_receipts,
            selected_attempt_id=selected_attempt_id,
        )
        attempt_manifest_path = receipts_directory / "attempt_manifest.json"
        attempt_manifest_sha, attempt_manifest_bytes = write_identity_manifest(
            attempt_manifest_path,
            attempt_manifest,
        )
        collaboration_receipt = build_receipt(
            operation_id=operation_id,
            route="nmem",
            scope_id=state["bundle_id"],
            attempt_id=selected_attempt_id,
            attempt_sequence=attempt_count,
            previous_attempt_receipt_sha256=(
                attempt_receipts[-1]["previous_attempt_receipt_sha256"]
            ),
            idempotency_key=stable_idempotency_key(
                "nmem",
                state["bundle_id"],
                sha256_bytes(spec_bytes),
            ),
            input_sha256=sha256_bytes(spec_bytes),
            input_bytes=len(spec_bytes),
            prompt_sha256=sha256_bytes(request_bytes),
            prompt_bytes=len(request_bytes),
            local_executor_model=TARGET_MODEL,
            conversation_id=str(capture_receipt["conversation_id"]),
            response_message_id=str(capture_receipt["response_message_id"]),
            response_sha256=raw_sha,
            response_bytes=len(response_bytes),
            disposition="accepted_for_persistence",
            bridge_review_status="verified",
            local_verification_status="passed",
            local_execution_status="verified",
            execution_authorized=True,
            user_acceptance_required=False,
            user_visible_target_status="not_applicable",
            receipt_kind="final",
            exchange_status="complete",
            assurance_profile="standard",
            evidence_manifest_sha256=evidence_manifest_sha,
            evidence_manifest_bytes=evidence_manifest_bytes,
            attempt_manifest_sha256=attempt_manifest_sha,
            attempt_manifest_bytes=attempt_manifest_bytes,
            attempt_count=attempt_count,
            route_details={
                "authorization_scope": "nmem_persistence_only",
                "space_id": space_id,
                "asset_count": len(writes),
                "source_visibility_counts": visibility_counts,
                "exact_retrieval_all_equal": True,
                "capture_identity_sha256": capture_receipt["capture_identity_sha256"],
                "rejected_prewrite_attempts": len(rejected_attempts),
                "write_subject_path": str(subject_path),
                "evidence_manifest_path": str(evidence_manifest_path),
                "attempt_manifest_path": str(attempt_manifest_path),
            },
        )
        validate_evidence_manifest(evidence_manifest, receipt=collaboration_receipt)
        validate_attempt_manifest(attempt_manifest, receipt=collaboration_receipt)
        receipt = {
            "schema_version": 1,
            "status": "COMPLETE",
            "operation": "BRIDGE_NMEM_ASSET_IMPORT",
            "verification_status": "EXACT_READBACK_PASS",
            "bundle_id": state["bundle_id"],
            "mode": state["mode"],
            "space_id": space_id,
            "idempotency_key": state["idempotency_key"],
            "request_spec_sha256": state["request_spec_sha256"],
            "source_conversation_url": state["source_conversation_url"],
            "source_identity_kind": state["source_identity_kind"],
            "requested_target_url": capture_receipt["requested_target_url"],
            "resolved_target_url": capture_receipt["resolved_target_url"],
            "conversation_id": capture_receipt["conversation_id"],
            "target_branch_anchor_message_id": capture_receipt["target_branch_anchor_message_id"],
            "response_message_id": capture_receipt["response_message_id"],
            "capture_identity_sha256": capture_receipt["capture_identity_sha256"],
            "capture_receipt_path": str(capture_receipt_path),
            "capture_receipt_detached_hash_equal": True,
            "attempt_count": attempt_count,
            "rejected_prewrite_attempts": len(rejected_attempts),
            "successful_write_count": 1,
            "duplicate_write_count": 0,
            "raw_capture_path": str(raw_path),
            "raw_capture_sha256": raw_sha,
            "raw_capture_bytes": len(response_bytes),
            "canonical_content_sha256": next(iter(canonical_by_asset.values()))
            if len(canonical_by_asset) == 1
            else None,
            "canonical_content_sha256_by_asset": canonical_by_asset,
            "normalization_version": NORMALIZATION_VERSION,
            "parsed_bundle_path": str(parsed_path),
            "write_results_path": str(writes_path),
            "exact_retrieval_path": str(exact_path),
            "assets": [
                {
                    "asset_id": row["asset_id"],
                    "memory_id": row["memory_id"],
                    "space_id": row["space_id"],
                    "canonical_content_sha256": row["canonical_content_sha256"],
                }
                for row in writes
            ],
            "exact_retrieval_all_equal": True,
            "reused_existing_write": reused_existing_write,
            "duplicate_suppressed": False,
            "exchange_required": False,
            "auto_start": False,
            "collaboration_receipt": collaboration_receipt,
            "receipt_detached_hash_path": str(detached_hash_path(receipt_path)),
            "created_at": utc_now(),
        }
        write_json(receipt_path, receipt)
        detached = write_detached_hash(receipt_path)
        state.update(
            {
                "status": "COMPLETE",
                "receipt_path": str(receipt_path),
                "receipt_detached_hash_path": str(detached),
                "updated_at": utc_now(),
            }
        )
        write_json(state_path, state)
        append_event(
            directory,
            {
                "event": "NMEM_ASSET_IMPORT_COMPLETE",
                "space_id": space_id,
                "receipt_sha256": sha256_bytes(receipt_path.read_bytes()),
            },
        )
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return 0


def status(args: argparse.Namespace) -> int:
    directory = session_dir(Path(args.state_root), args.bundle_id)
    state = read_json(directory / "state.json")
    capture_path = active_capture_receipt_path(directory, state)
    capture_receipt = read_json(capture_path) if capture_path.exists() else None
    rejected_attempts = rejected_prewrite_receipts(directory)
    receipt_path = existing_final_receipt_path(directory)
    receipt = read_json(receipt_path) if receipt_path is not None else None
    print(
        json.dumps(
            {
                "state": state,
                "space_id": state.get("space_id"),
                "capture_receipt": capture_receipt,
                "capture_receipt_detached_hash_equal": verify_detached_hash(capture_path) if capture_receipt else None,
                "attempt_count": state.get("attempt_count", 0),
                "rejected_prewrite_attempts": rejected_attempts,
                "receipt": receipt,
                "receipt_path": str(receipt_path) if receipt_path is not None else None,
                "detached_receipt_hash_equal": verify_detached_hash(receipt_path) if receipt_path is not None else None,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="advisory-bridge nmem",
        description="Opt-in Bridge-to-Nowledge asset ingestion.",
    )
    sub = root.add_subparsers(dest="command", required=True)
    ingest = sub.add_parser("ingest")
    ingest.add_argument("--source-conversation-url", required=True)
    ingest.add_argument("--target-thread-url", required=True)
    ingest.add_argument("--target-thread-id", required=True)
    ingest.add_argument("--target-branch-anchor-message-id", required=True)
    ingest.add_argument("--bundle-id", required=True)
    ingest.add_argument("--request-spec", required=True)
    ingest.add_argument("--space-id", default="default")
    ingest.add_argument("--state-root", default=str(DEFAULT_STATE_ROOT))
    ingest.set_defaults(func=prepare)
    cap = sub.add_parser("capture", description="Freeze browser-observed target and response identity.")
    cap.add_argument("--bundle-id", required=True)
    cap.add_argument("--requested-target-url", required=True)
    cap.add_argument("--resolved-target-url", required=True)
    cap.add_argument("--target-branch-anchor-message-id", required=True)
    cap.add_argument("--response-message-id", required=True)
    cap.add_argument("--response-file", required=True)
    cap.add_argument("--state-root", default=str(DEFAULT_STATE_ROOT))
    cap.add_argument("--failpoint", choices=["", "after-capture"], default="")
    cap.set_defaults(func=capture)
    rec = sub.add_parser("record")
    rec.add_argument("--bundle-id", required=True)
    rec.add_argument("--nmem-bin", default="nmem")
    rec.add_argument("--space-id", default="default")
    rec.add_argument("--state-root", default=str(DEFAULT_STATE_ROOT))
    rec.add_argument("--failpoint", choices=["", "before-receipt"], default="")
    rec.set_defaults(func=record)
    stat = sub.add_parser("status")
    stat.add_argument("--bundle-id", required=True)
    stat.add_argument("--state-root", default=str(DEFAULT_STATE_ROOT))
    stat.set_defaults(func=status)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except NmemError as exc:
        print(
            json.dumps({"status": "ERROR", "code": exc.code, "message": str(exc)}, ensure_ascii=False), file=sys.stderr
        )
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
