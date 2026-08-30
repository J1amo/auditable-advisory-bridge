#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import LEGACY_SCHEMA_VERSIONS, SCHEMA_VERSION, TARGET_MODEL, advisory_root, validate_private_state_root
from .receipts import (
    DISPOSITIONS,
    LOCAL_EXECUTION_STATUSES,
    LOCAL_VERIFICATION_STATUSES,
    UNKNOWN_IDENTITY,
    USER_VISIBLE_TARGET_STATUSES,
    append_event,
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
    verify_detached_hash,
    verify_receipt_bundle,
    write_identity_manifest,
    write_receipt,
)
from .security import MAX_SOURCE_BYTES, block_reason
from .state import BridgeError, atomic_write_bytes, atomic_write_text, session_lock, utc_now, write_json

_LEGACY_CONTROL_ROOT = os.environ.get("CHATGPT_ADVISORY_CONTROL_ROOT", "").strip()
CONTROL_ROOT = Path(_LEGACY_CONTROL_ROOT).expanduser().resolve() if _LEGACY_CONTROL_ROOT else None
BRIDGE_ROOT = CONTROL_ROOT / ".agent/chatgpt-advisory" if CONTROL_ROOT else advisory_root()
SESSIONS = BRIDGE_ROOT / "sessions"
GENERATED = CONTROL_ROOT / ".agent/inventory/generated" if CONTROL_ROOT else BRIDGE_ROOT / "generated"
DISPATCH = CONTROL_ROOT / ".agent/dispatch" if CONTROL_ROOT else BRIDGE_ROOT / "dispatch"

OUT_JSON = GENERATED / "chatgpt-advisory-bridge-current.json"
OUT_MD = DISPATCH / "chatgpt-advisory-bridge-current.md"
README = BRIDGE_ROOT / "README.md"
MAX_IDENTITY_EVIDENCE_BYTES = 10_000_000


def now_text() -> str:
    return utc_now()


def safe_slug(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip()).strip("-").lower()
    return slug or "chatgpt-advisory"


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text())


def rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def ensure_bridge_docs() -> None:
    for path in [
        BRIDGE_ROOT,
        SESSIONS,
        BRIDGE_ROOT / "templates",
        GENERATED,
        DISPATCH,
    ]:
        path.mkdir(parents=True, exist_ok=True)
    if not README.exists():
        atomic_write_text(
            README,
            "\n".join(
                [
                    "# ChatGPT Advisory Bridge",
                    "",
                    "This directory stores Codex-controlled advisory exchanges with ChatGPT.",
                    "ChatGPT is an internal AI advisory collaborator; Codex remains the local executor.",
                    "",
                    "## Normal Loop",
                    "",
                    "1. Create a session packet with `advisory-bridge advisory new`.",
                    "2. Send the generated prompt and listed files to ChatGPT.",
                    "3. Save ChatGPT's full answer to a local file.",
                    "4. Record it with `advisory-bridge advisory record` and observed identity evidence.",
                    "5. Save a structured decision with `advisory-bridge advisory decide`.",
                    "6. Verify the receipt and complete it with "
                    "`advisory-bridge advisory audit --complete-session SESSION_ID`.",
                    "",
                    "## Boundaries",
                    "",
                    "- Do not include secrets, credentials, auth files, cookies, private keys, or account tokens.",
                    "- Do not ask ChatGPT to operate this machine directly.",
                    "- Do not treat ChatGPT output as execution evidence.",
                    "- Local file changes, tests, commits, pushes, publishes, account actions, "
                    "or device actions remain Codex/user-controlled.",
                ]
            )
            + "\n",
        )


def path_is_sensitive(path: Path) -> str:
    return block_reason(path, "")


def text_secret_reason(text: str) -> str:
    return block_reason(Path("<content>"), text, check_path=False)


def source_label(row: dict[str, Any]) -> str:
    if row.get("source_label"):
        return str(row["source_label"])
    source_path = row.get("source_path", "")
    return Path(source_path).name if source_path else "source"


def collect_source_file(session_dir: Path, source: Path, round_number: int, ordinal: int) -> dict[str, Any]:
    source = source.expanduser().resolve()
    entry: dict[str, Any] = {
        "round": round_number,
        "source_path": str(source),
        "source_label": source.name,
        "status": "blocked",
        "stored_path": "",
        "bytes": 0,
        "sha256": "",
        "reason": "",
    }
    try:
        stat = source.stat()
    except FileNotFoundError:
        entry["reason"] = "missing source file"
        return entry
    except OSError as exc:
        entry["reason"] = f"source stat failed: {exc}"
        return entry
    if not source.is_file():
        entry["reason"] = "source is not a regular file"
        return entry
    sensitive = path_is_sensitive(source)
    if sensitive:
        entry["reason"] = sensitive
        return entry
    entry["bytes"] = stat.st_size
    if stat.st_size > MAX_SOURCE_BYTES:
        entry["reason"] = f"file exceeds max source size {MAX_SOURCE_BYTES} bytes"
        return entry
    try:
        with source.open("rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    except OSError as exc:
        entry["reason"] = f"source read failed: {exc}"
        return entry
    entry["bytes"] = len(data)
    entry["sha256"] = sha256_bytes(data)
    if len(data) > MAX_SOURCE_BYTES:
        entry["reason"] = f"file exceeds max source size {MAX_SOURCE_BYTES} bytes"
        return entry
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        entry["reason"] = "file is not utf-8 text"
        return entry
    secret = text_secret_reason(text)
    if secret:
        entry["reason"] = secret
        return entry
    target_name = f"{ordinal:02d}-{safe_slug(source.stem)}{source.suffix}"
    target = session_dir / "files" / f"round-{round_number:02d}" / target_name
    atomic_write_bytes(target, data)
    entry["status"] = "included"
    entry["stored_path"] = rel(target, session_dir)
    entry["reason"] = "included"
    return entry


def included_count(source_files: list[dict[str, Any]]) -> int:
    return sum(1 for row in source_files if row.get("status") == "included")


def no_sources_blocked(source_files: list[dict[str, Any]], requested_count: int, allow_empty: bool) -> bool:
    return requested_count > 0 and included_count(source_files) == 0 and not allow_empty


def create_session_dir(slug: str) -> tuple[str, Path]:
    SESSIONS.mkdir(parents=True, exist_ok=True)
    for _ in range(20):
        session_id = f"{datetime.now(UTC).strftime('%Y%m%d-%H%M%S-%f')}-{slug}"
        session_dir = SESSIONS / session_id
        try:
            session_dir.mkdir(parents=True, exist_ok=False)
            return session_id, session_dir
        except FileExistsError:
            continue
    session_id = f"{datetime.now(UTC).strftime('%Y%m%d-%H%M%S-%f')}-{uuid.uuid4().hex[:8]}-{slug}"
    session_dir = SESSIONS / session_id
    session_dir.mkdir(parents=True, exist_ok=False)
    return session_id, session_dir


def find_round(manifest: dict[str, Any], round_number: int) -> dict[str, Any]:
    for item in manifest.get("rounds", []):
        if item.get("round") == round_number:
            return item
    raise SystemExit(f"round {round_number} is not registered in manifest")


def source_files_for_round(manifest: dict[str, Any], round_number: int) -> list[dict[str, Any]]:
    row = find_round(manifest, round_number)
    files = row.get("source_files")
    if files is None:
        files = manifest.get("source_files", [])
    return list(files)


def resolve_session_relative(session_dir: Path, stored_rel: str) -> Path:
    if not stored_rel:
        raise ValueError("stored_path is empty")
    rel_path = Path(stored_rel)
    if rel_path.is_absolute():
        raise ValueError(f"stored_path is absolute: {stored_rel}")
    target = (session_dir / rel_path).resolve()
    root = session_dir.resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise ValueError(f"stored_path escapes session: {stored_rel}") from None
    return target


def verify_included_source(session_dir: Path, row: dict[str, Any]) -> tuple[Path, str]:
    stored_rel = row.get("stored_path")
    stored_path = resolve_session_relative(session_dir, str(stored_rel or ""))
    if not stored_path.exists():
        raise ValueError(f"missing included source snapshot: {stored_rel}")
    if not stored_path.is_file():
        raise ValueError(f"included source snapshot is not a regular file: {stored_rel}")
    data = stored_path.read_bytes()
    expected_bytes = row.get("bytes")
    if expected_bytes is not None and len(data) != int(expected_bytes):
        raise ValueError(f"snapshot byte mismatch: {stored_rel}")
    expected_sha = row.get("sha256")
    if expected_sha and sha256_bytes(data) != expected_sha:
        raise ValueError(f"snapshot sha256 mismatch: {stored_rel}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"snapshot is not utf-8: {stored_rel}") from None
    secret = text_secret_reason(text)
    if secret:
        raise ValueError(f"snapshot sensitive content: {stored_rel}: {secret}")
    return stored_path, text


def markdown_fence_for(text: str) -> str:
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def prompt_text(
    session_id: str,
    objective: str,
    question: str,
    source_files: list[dict[str, Any]],
    round_number: int,
    previous_round_summary: str = "",
) -> str:
    included = [row for row in source_files if row.get("status") == "included"]
    blocked = [row for row in source_files if row.get("status") != "included"]
    lines = [
        "# ChatGPT Advisory Request",
        "",
        f"Session: `{session_id}`",
        f"Round: `{round_number}`",
        "",
        "## Role Boundary",
        "",
        "You are an internal AI advisory collaborator. Codex is the only local executor.",
        "Do not ask to run commands, operate local files directly, use credentials, or perform account/public actions.",
        "Return analysis, architecture, questions, and Codex-ready tasks only.",
        "",
        "## Objective",
        "",
        objective.strip(),
        "",
        "## Current Question",
        "",
        question.strip() or "Review the attached context and propose the next Codex-executable plan.",
        "",
    ]
    if previous_round_summary:
        lines.extend(["## Previous Round Context", "", previous_round_summary.strip(), ""])
    lines.extend(["## Files Provided", ""])
    if included:
        for row in included:
            lines.append(
                f"- `{row['stored_path']}` from `{source_label(row)}` "
                f"({row['bytes']} bytes, sha256 `{row['sha256'][:12]}`)"
            )
    else:
        lines.append("- none")
    if blocked:
        lines.extend(["", "## Files Not Provided", ""])
        for row in blocked:
            lines.append(f"- `{source_label(row)}`: {row['reason']}")
    lines.extend(
        [
            "",
            "## Required Response Format",
            "",
            "1. `总体判断`: direct answer first.",
            "2. `还缺什么信息`: only information that materially changes the blueprint.",
            "3. `建议蓝图`: concrete architecture or workflow.",
            "4. `落地任务`: Codex-executable tasks, ordered by dependency.",
            "5. `风险与边界`: where Codex must verify locally or stop for approval.",
            "6. `下一轮问题`: the smallest set of questions/files needed for the next round, if any.",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def intake_template(session_id: str, round_number: int, response_path: Path) -> str:
    return (
        "\n".join(
            [
                "# ChatGPT Advisory Intake",
                "",
                f"Session: `{session_id}`",
                f"Round: `{round_number}`",
                "Status: `awaiting_review`",
                f"Response: `{response_path.name}`",
                "",
                "## Codex Decision Matrix",
                "",
                "### Accepted For Execution",
                "",
                "- none recorded yet",
                "",
                "### Rejected",
                "",
                "- none recorded yet",
                "",
                "### Needs Local Verification",
                "",
                "- none recorded yet",
                "",
                "### Needs Next ChatGPT Round",
                "",
                "- none recorded yet",
                "",
                "## Execution Boundary",
                "",
                "- ChatGPT response is advisory only.",
                "- Codex must verify accepted items against local files, tests, status, and approvals.",
            ]
        )
        + "\n"
    )


def load_manifest(session_dir: Path) -> dict[str, Any]:
    manifest = read_json(session_dir / "manifest.json")
    if not manifest:
        raise SystemExit(f"missing manifest: {session_dir / 'manifest.json'}")
    return manifest


def save_manifest(session_dir: Path, manifest: dict[str, Any]) -> None:
    manifest["updated_at"] = now_text()
    write_json(session_dir / "manifest.json", manifest)


def ensure_private_bridge_root() -> None:
    validate_private_state_root(BRIDGE_ROOT)


def events_path(session_dir: Path) -> Path:
    return session_dir / "events.jsonl"


def request_receipt_path(session_dir: Path, round_number: int) -> Path:
    return session_dir / "receipts" / f"round-{round_number:02d}" / "request_receipt.json"


def attempt_directory(session_dir: Path, round_number: int, sequence: int) -> Path:
    return session_dir / "attempts" / f"round-{round_number:02d}" / f"{sequence:04d}"


def active_attempt(session_dir: Path, round_row: dict[str, Any]) -> tuple[dict[str, Any], Path]:
    attempts = round_row.get("attempts", [])
    if not isinstance(attempts, list) or not attempts:
        raise BridgeError("RESPONSE_IDENTITY_MISSING", "advisory round has no immutable response attempt")
    sequence = round_row.get("active_attempt_sequence")
    selected = next((row for row in attempts if row.get("sequence") == sequence), None)
    if not isinstance(selected, dict):
        raise BridgeError("SESSION_CORRUPT", "active advisory attempt is not registered")
    stored = str(selected.get("directory", ""))
    if not stored:
        raise BridgeError("SESSION_CORRUPT", "active advisory attempt directory is missing")
    return selected, resolve_session_relative(session_dir, stored)


def input_identity(
    session_dir: Path,
    *,
    objective: str,
    question: str,
    source_files: list[dict[str, Any]],
    previous_round_summary: str = "",
) -> tuple[str, int]:
    parts: list[tuple[str, bytes]] = [
        ("objective", objective.encode("utf-8")),
        ("question", question.encode("utf-8")),
    ]
    if previous_round_summary:
        parts.append(("previous_round_summary", previous_round_summary.encode("utf-8")))
    for row in source_files:
        if row.get("status") != "included":
            continue
        stored, _text = verify_included_source(session_dir, row)
        parts.append((str(row["stored_path"]), stored.read_bytes()))
    return bundle_identity(parts)


def write_request_receipt(
    session_dir: Path,
    manifest: dict[str, Any],
    round_row: dict[str, Any],
    *,
    question: str,
    previous_round_summary: str = "",
) -> Path:
    round_number = int(round_row["round"])
    prompt_path = resolve_session_relative(session_dir, str(round_row["prompt"]))
    prompt_bytes = prompt_path.read_bytes()
    input_sha, input_bytes = input_identity(
        session_dir,
        objective=str(manifest.get("objective", "")),
        question=question,
        source_files=source_files_for_round(manifest, round_number),
        previous_round_summary=previous_round_summary,
    )
    operation_id = f"advisory:{manifest['session_id']}:round-{round_number:02d}"
    receipt = build_receipt(
        operation_id=operation_id,
        route="advisory",
        scope_id=f"{manifest['session_id']}:round-{round_number:02d}",
        input_sha256=input_sha,
        input_bytes=input_bytes,
        prompt_sha256=sha256_bytes(prompt_bytes),
        prompt_bytes=len(prompt_bytes),
        local_executor_model=str(manifest.get("local_executor_model", TARGET_MODEL)),
        advisory_requested_model=str(manifest.get("advisory_requested_model", UNKNOWN_IDENTITY)),
        reasoning_effort=str(manifest.get("advisory_reasoning_effort", UNKNOWN_IDENTITY)),
        bridge_review_status="not_started",
        local_execution_status="not_authorized",
        receipt_kind="request",
        exchange_status=str(round_row.get("status", "packet_ready")),
        assurance_profile="required_model_match"
        if manifest.get("require_model_match", False)
        else "standard",
        route_details={
            "session_id": manifest["session_id"],
            "round": round_number,
            "source_count": included_count(source_files_for_round(manifest, round_number)),
        },
    )
    path = request_receipt_path(session_dir, round_number)
    if path.exists():
        validate_operation_reuse(read_verified_receipt(path), receipt)
        round_row["request_receipt"] = rel(path, session_dir)
        return path
    write_receipt(path, receipt)
    round_row["request_receipt"] = rel(path, session_dir)
    append_event(
        events_path(session_dir),
        {
            "event": "ADVISORY_REQUEST_RECEIPT_READY",
            "round": round_number,
            "operation_id": operation_id,
            "receipt_sha256": sha256_bytes(path.read_bytes()),
        },
    )
    return path


def command_bootstrap(_args: argparse.Namespace) -> int:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    audit = build_audit()
    write_audit(audit)
    print(
        json.dumps(
            {"overall_status": audit["overall_status"], "root": str(BRIDGE_ROOT), "readme": str(README)},
            ensure_ascii=False,
        )
    )
    return 0 if audit["overall_status"] == "pass" else 1


def create_session(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    slug = safe_slug(args.slug or args.objective[:50])
    session_id, session_dir = create_session_dir(slug)
    for path in ["files", "prompts", "exports", "responses", "intake", "attempts", "receipts"]:
        (session_dir / path).mkdir(parents=True, exist_ok=True)
    source_files = [
        collect_source_file(session_dir, Path(item), 1, index) for index, item in enumerate(args.source, start=1)
    ]
    blocked_no_sources = no_sources_blocked(source_files, len(args.source), args.allow_empty)
    session_status = "blocked" if blocked_no_sources else "packet_ready"
    prompt = prompt_text(session_id, args.objective, args.question, source_files, 1)
    prompt_path = session_dir / "prompts/round-01.md"
    atomic_write_text(prompt_path, prompt)
    created_at = now_text()
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "session_id": session_id,
        "route": "advisory",
        "created_at": created_at,
        "updated_at": created_at,
        "model_target": TARGET_MODEL,
        "local_executor_model": TARGET_MODEL,
        "advisory_requested_model": args.advisory_model,
        "advisory_reasoning_effort": args.reasoning_effort,
        "require_model_match": args.require_model_match,
        "slug": slug,
        "objective": args.objective,
        "status": session_status,
        "current_round": 1,
        "source_files": source_files,
        "rounds": [
            {
                "round": 1,
                "status": session_status,
                "question": args.question,
                "prompt": rel(prompt_path, session_dir),
                "response": "",
                "intake": "",
                "decision": "",
                "attempts": [],
                "active_attempt_sequence": 0,
                "source_files": source_files,
            }
        ],
        "boundaries": {
            "chatgpt_role": "advisory_only",
            "codex_role": "local_executor",
            "secret_contents_included": False,
            "public_or_account_action_granted": False,
            "local_execution_granted_to_chatgpt": False,
        },
        "provenance": {"origin": "advisory-bridge-v3", "transport": "not_sent"},
        "artifacts": {"session_root": str(session_dir)},
        "checksums": {},
        "external": {},
        "error": (
            {
                "code": "SOURCE_BLOCKED",
                "message": "all requested sources were blocked",
                "retryable": False,
            }
            if blocked_no_sources
            else None
        ),
    }
    with session_lock(session_dir):
        write_request_receipt(session_dir, manifest, manifest["rounds"][0], question=args.question)
        save_manifest(session_dir, manifest)
    return (
        {
            "session_id": session_id,
            "status": manifest["status"],
            "ok": not blocked_no_sources,
            "prompt": str(prompt_path),
            "files_dir": str(session_dir / "files"),
            "included_source_count": included_count(source_files),
            "blocked_source_count": sum(1 for row in source_files if row["status"] != "included"),
            "request_receipt": str(request_receipt_path(session_dir, 1)),
            "advisory_requested_model": args.advisory_model,
            "require_model_match": args.require_model_match,
        },
        2 if blocked_no_sources else 0,
    )


def command_new(args: argparse.Namespace) -> int:
    result, exit_status = create_session(args)
    audit = build_audit()
    write_audit(audit)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_status


def _record_response_legacy(
    args: argparse.Namespace,
    session_dir: Path,
    source: Path,
    manifest: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    text = source.read_text(errors="replace")
    round_number = args.round or int(manifest.get("current_round", 1))
    if round_number < 1:
        raise SystemExit("round must be a positive integer")
    round_row = find_round(manifest, round_number)
    if not round_row.get("prompt"):
        raise SystemExit(f"round {round_number} has no prompt; refusing orphan response")
    response_path = session_dir / "responses" / f"round-{round_number:02d}.md"
    if response_path.exists() and not args.force:
        raise SystemExit(f"response already exists for round {round_number}; pass --force to replace it")
    atomic_write_text(response_path, text.rstrip() + "\n")
    intake_path = session_dir / "intake" / f"round-{round_number:02d}.md"
    if not intake_path.exists():
        atomic_write_text(intake_path, intake_template(args.session_id, round_number, response_path))
    round_row["status"] = "awaiting_review"
    round_row["response"] = rel(response_path, session_dir)
    round_row["intake"] = rel(intake_path, session_dir)
    manifest["status"] = "awaiting_review"
    manifest["provenance"] = {**manifest.get("provenance", {}), "response_origin": str(source)}
    manifest["error"] = None
    manifest["current_round"] = max(round_number, int(manifest.get("current_round", 1)))
    save_manifest(session_dir, manifest)
    return {
        "session_id": args.session_id,
        "round": round_number,
        "response": str(response_path),
        "intake": str(intake_path),
        "status": manifest["status"],
        "schema_version": manifest.get("schema_version"),
    }, 0


def _identity_evidence(args: argparse.Namespace, directory: Path) -> tuple[str, str]:
    source_value = str(args.model_identity_evidence or "").strip()
    if not source_value:
        return "", ""
    source = Path(source_value).expanduser().resolve()
    if not source.is_file():
        raise SystemExit(f"model identity evidence is missing or not a file: {source}")
    data = source.read_bytes()
    if len(data) > MAX_IDENTITY_EVIDENCE_BYTES:
        raise SystemExit(f"model identity evidence exceeds {MAX_IDENTITY_EVIDENCE_BYTES} bytes: {source}")
    suffix = source.suffix if len(source.suffix) <= 16 else ""
    target = directory / f"model_identity_evidence{suffix}"
    atomic_write_bytes(target, data)
    return str(target), sha256_bytes(data)


def _record_response_v3(
    args: argparse.Namespace,
    session_dir: Path,
    source: Path,
    response_bytes: bytes,
    manifest: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    try:
        response_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"response is not UTF-8 text: {source}") from exc
    round_number = args.round or int(manifest.get("current_round", 1))
    if round_number < 1:
        raise SystemExit("round must be a positive integer")
    round_row = find_round(manifest, round_number)
    if not round_row.get("prompt") or not round_row.get("request_receipt"):
        raise SystemExit(f"round {round_number} lacks a frozen V3 request receipt")
    if manifest.get("status") == "complete":
        doctor = advisory_session_doctor(args.session_id)
        if doctor.get("overall") != "pass" or doctor.get("session_complete") is not True:
            issue_codes = sorted(
                {
                    str(issue.get("code", "SESSION_CORRUPT"))
                    for issue in doctor.get("issues", [])
                    if isinstance(issue, dict)
                }
            )
            raise BridgeError(
                "FINAL_RECEIPT_BUNDLE_INVALID",
                f"completed Advisory session failed full-bundle verification: {issue_codes}",
            )
        attempt_row, directory = active_attempt(session_dir, round_row)
        final_path = directory / "collaboration_receipt.json"
        final_receipt = read_verified_receipt(final_path, require_response=True)
        same_identity = (
            final_receipt["response_sha256"] == sha256_bytes(response_bytes)
            and final_receipt["advisory_observed_model"]
            == (str(args.observed_model or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY)
            and final_receipt["conversation_id"]
            == (str(args.conversation_id or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY)
            and final_receipt["response_message_id"]
            == (str(args.response_message_id or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY)
        )
        if not same_identity:
            raise BridgeError(
                "FINAL_RECEIPT_IDENTITY_MISMATCH",
                "completed Advisory session cannot accept a different response identity",
            )
        return {
            "session_id": args.session_id,
            "round": round_number,
            "attempt_sequence": attempt_row["sequence"],
            "response": str(resolve_session_relative(session_dir, str(attempt_row["response"]))),
            "response_receipt": str(
                resolve_session_relative(session_dir, str(attempt_row["response_receipt"]))
            ),
            "status": "complete",
            "ok": True,
            "duplicate_suppressed": True,
            "replacement_performed": False,
        }, 0
    if manifest.get("status") == "reviewed":
        raise BridgeError(
            "ADVISORY_DECISION_ALREADY_RECORDED",
            "the active response already has an immutable decision; start a new round instead",
        )
    attempts = round_row.setdefault("attempts", [])
    if not isinstance(attempts, list):
        raise BridgeError("SESSION_CORRUPT", "advisory attempts must be a list")
    sequence = max((int(row.get("sequence", 0)) for row in attempts if isinstance(row, dict)), default=0) + 1
    previous_receipt_sha = ""
    if attempts:
        previous_path = resolve_session_relative(session_dir, str(attempts[-1].get("response_receipt", "")))
        previous_receipt_sha = sha256_bytes(previous_path.read_bytes())
    directory = attempt_directory(session_dir, round_number, sequence)
    if directory.exists():
        raise BridgeError(
            "ADVISORY_ATTEMPT_CONFLICT",
            f"unregistered immutable attempt directory already exists: {directory}",
        )
    directory.mkdir(parents=True)
    response_path = directory / "raw_response.md"
    atomic_write_bytes(response_path, response_bytes)
    evidence_path, evidence_sha = _identity_evidence(args, directory)

    request_path = resolve_session_relative(session_dir, str(round_row["request_receipt"]))
    request = read_verified_receipt(request_path)
    observed_model = str(args.observed_model or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY
    identity_source = str(args.model_identity_source or UNKNOWN_IDENTITY)
    conversation_id = str(args.conversation_id or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY
    response_message_id = str(args.response_message_id or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY
    required_model = bool(manifest.get("require_model_match", False))
    identity_errors: list[str] = []
    if observed_model != UNKNOWN_IDENTITY and (identity_source == UNKNOWN_IDENTITY or not evidence_sha):
        identity_errors.append("observed model lacks identity source or evidence")
    if required_model and observed_model != manifest.get("advisory_requested_model"):
        identity_errors.append("observed model does not match the required advisory model")
    if required_model and UNKNOWN_IDENTITY in {conversation_id, response_message_id}:
        identity_errors.append("required-model response lacks conversation or message identity")
    receipt_observed_model = (
        observed_model if identity_source != UNKNOWN_IDENTITY and bool(evidence_sha) else UNKNOWN_IDENTITY
    )
    receipt_identity_source = identity_source if receipt_observed_model != UNKNOWN_IDENTITY else UNKNOWN_IDENTITY
    receipt_status = "blocked" if identity_errors else "awaiting_review"
    bridge_status = "blocked" if identity_errors else "awaiting_review"
    operation_id = str(request["operation_id"])
    attempt_id = f"{operation_id}:attempt-{sequence:04d}"
    evidence_manifest_path = directory / "evidence_manifest.json"
    evidence_manifest_sha = ""
    evidence_manifest_bytes = 0
    if receipt_observed_model != UNKNOWN_IDENTITY and evidence_path:
        evidence_bytes = Path(evidence_path).read_bytes()
        evidence_entry = build_evidence_entry(
            evidence_role="model_identity",
            data=evidence_bytes,
            media_type="text/plain",
            source_type=receipt_identity_source,
            operation_id=operation_id,
            attempt_id=attempt_id,
            subject_kind="response",
            subject_sha256=sha256_bytes(response_bytes),
            subject_id=f"{conversation_id}:{response_message_id}",
        )
        evidence_manifest = build_evidence_manifest(
            operation_id=operation_id,
            attempt_id=attempt_id,
            entries=[evidence_entry],
        )
        evidence_manifest_sha, evidence_manifest_bytes = write_identity_manifest(
            evidence_manifest_path,
            evidence_manifest,
        )
    response_receipt = build_receipt(
        operation_id=operation_id,
        route="advisory",
        scope_id=str(request["scope_id"]),
        input_sha256=str(request["input_sha256"]),
        input_bytes=int(request["input_bytes"]),
        prompt_sha256=str(request["prompt_sha256"]),
        prompt_bytes=int(request["prompt_bytes"]),
        local_executor_model=str(request["local_executor_model"]),
        advisory_requested_model=str(request["advisory_requested_model"]),
        advisory_observed_model=receipt_observed_model,
        reasoning_effort=str(request["reasoning_effort"]),
        model_identity_source=receipt_identity_source,
        model_identity_evidence_sha256=evidence_sha if receipt_observed_model != UNKNOWN_IDENTITY else "",
        conversation_id=conversation_id,
        response_message_id=response_message_id,
        response_sha256=sha256_bytes(response_bytes),
        response_bytes=len(response_bytes),
        disposition="pending",
        bridge_review_status=bridge_status,
        local_verification_status="not_started",
        local_execution_status="not_authorized",
        receipt_kind="attempt",
        exchange_status=receipt_status,
        assurance_profile="required_model_match" if required_model else "standard",
        attempt_sequence=sequence,
        attempt_id=attempt_id,
        previous_attempt_receipt_sha256=previous_receipt_sha,
        idempotency_key=str(request["idempotency_key"]),
        evidence_manifest_sha256=evidence_manifest_sha,
        evidence_manifest_bytes=evidence_manifest_bytes,
        route_details={
            **dict(request.get("route_details", {})),
            "response_path": rel(response_path, session_dir),
            "model_identity_evidence_path": rel(Path(evidence_path), session_dir) if evidence_path else "",
            "unverified_observed_model_claim": observed_model,
            "unverified_model_identity_source_claim": identity_source,
            "identity_errors": identity_errors,
            "evidence_manifest_path": rel(evidence_manifest_path, session_dir)
            if evidence_manifest_sha
            else "",
        },
    )
    response_receipt_path = directory / "response_identity_receipt.json"
    write_receipt(response_receipt_path, response_receipt, require_response=True)
    intake_path = directory / "intake.md"
    atomic_write_text(intake_path, intake_template(args.session_id, round_number, response_path))
    attempt_row = {
        "sequence": sequence,
        "directory": rel(directory, session_dir),
        "response": rel(response_path, session_dir),
        "response_receipt": rel(response_receipt_path, session_dir),
        "intake": rel(intake_path, session_dir),
        "decision": "",
        "collaboration_receipt": "",
        "status": receipt_status,
    }
    attempts.append(attempt_row)
    round_row.update(
        {
            "status": receipt_status,
            "active_attempt_sequence": sequence,
            "response": attempt_row["response"],
            "intake": attempt_row["intake"],
            "decision": "",
        }
    )
    manifest["status"] = receipt_status
    manifest["provenance"] = {**manifest.get("provenance", {}), "response_origin": str(source)}
    manifest["error"] = (
        {"code": "ADVISORY_IDENTITY_BLOCKED", "message": "; ".join(identity_errors), "retryable": True}
        if identity_errors
        else None
    )
    manifest["current_round"] = max(round_number, int(manifest.get("current_round", 1)))
    save_manifest(session_dir, manifest)
    append_event(
        events_path(session_dir),
        {
            "event": "ADVISORY_RESPONSE_CAPTURED" if not identity_errors else "ADVISORY_RESPONSE_IDENTITY_BLOCKED",
            "round": round_number,
            "attempt_sequence": sequence,
            "response_sha256": response_receipt["response_sha256"],
            "identity_errors": identity_errors,
        },
    )
    return {
        "session_id": args.session_id,
        "round": round_number,
        "attempt_sequence": sequence,
        "response": str(response_path),
        "response_receipt": str(response_receipt_path),
        "intake": str(intake_path),
        "status": receipt_status,
        "ok": not identity_errors,
        "identity_errors": identity_errors,
        "replacement_performed": False,
    }, 2 if identity_errors else 0


def record_response(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    session_dir = SESSIONS / args.session_id
    source = Path(args.from_file).expanduser().resolve()
    if not source.exists() or not source.is_file():
        raise SystemExit(f"missing response file: {source}")
    response_bytes = source.read_bytes()
    with session_lock(session_dir):
        manifest = load_manifest(session_dir)
        if manifest.get("schema_version") in LEGACY_SCHEMA_VERSIONS:
            result, exit_status = _record_response_legacy(args, session_dir, source, manifest)
        elif manifest.get("schema_version") == SCHEMA_VERSION:
            result, exit_status = _record_response_v3(args, session_dir, source, response_bytes, manifest)
        else:
            raise SystemExit(f"unsupported advisory schema version: {manifest.get('schema_version')}")
    return result, exit_status


def command_record_response(args: argparse.Namespace) -> int:
    result, exit_status = record_response(args)
    audit = build_audit()
    write_audit(audit)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_status


DECISION_INPUT_FIELDS = frozenset(
    {
        "disposition",
        "recommended_for_local_execution_review",
        "rejected",
        "needs_local_verification",
        "needs_next_round",
        "rationale",
        "local_verification_status",
        "local_execution_status",
        "execution_authorized",
        "user_acceptance_required",
        "user_visible_target_status",
        "user_visible_target_id",
        "user_visible_target_sha256",
    }
)
LEGACY_DECISION_FIELD = "accepted_for_execution"
DECISION_EVIDENCE_ROLES = frozenset(
    {"local_verification", "execution_authorization", "local_execution", "user_acceptance"}
)
PERSISTED_DECISION_FIELDS = frozenset(
    {
        "schema_version",
        "session_id",
        "round",
        "attempt_sequence",
        "evidence_by_role",
        "user_acceptance_evidence_path",
        "user_acceptance_evidence_sha256",
        "decision_input_sha256",
        "decided_at",
    }
) | DECISION_INPUT_FIELDS
DECISION_EVIDENCE_FIELDS = frozenset({"path", "sha256", "bytes"})


def normalized_decision(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise BridgeError("DECISION_SCHEMA_INVALID", "advisory decision must be a JSON object")
    extra = sorted(set(payload) - DECISION_INPUT_FIELDS - {LEGACY_DECISION_FIELD})
    if extra:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"unknown advisory decision fields: {extra}")
    if LEGACY_DECISION_FIELD in payload and "recommended_for_local_execution_review" in payload:
        raise BridgeError("DECISION_SCHEMA_INVALID", "decision cannot mix legacy and V3.1 recommendation fields")
    disposition = str(payload.get("disposition", "")).strip()
    if disposition not in DISPOSITIONS - {"pending", "accepted_for_persistence"}:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"invalid advisory disposition: {disposition}")
    result: dict[str, Any] = {"disposition": disposition}
    for field in ("recommended_for_local_execution_review", "rejected", "needs_local_verification", "needs_next_round"):
        values = payload.get(
            field,
            payload.get(LEGACY_DECISION_FIELD, [])
            if field == "recommended_for_local_execution_review"
            else [],
        )
        if not isinstance(values, list) or any(not isinstance(item, str) or not item.strip() for item in values):
            raise BridgeError("DECISION_SCHEMA_INVALID", f"decision {field} must be a list of non-empty strings")
        result[field] = [item.strip() for item in values]
    rationale = payload.get("rationale", "")
    if not isinstance(rationale, str):
        raise BridgeError("DECISION_SCHEMA_INVALID", "decision rationale must be text")
    result["rationale"] = rationale.strip()
    local_verification = str(payload.get("local_verification_status", "not_started"))
    local_execution = str(payload.get("local_execution_status", "not_started"))
    user_target = str(payload.get("user_visible_target_status", "not_started"))
    if local_verification not in LOCAL_VERIFICATION_STATUSES:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"invalid local_verification_status: {local_verification}")
    if local_execution not in LOCAL_EXECUTION_STATUSES:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"invalid local_execution_status: {local_execution}")
    if user_target not in USER_VISIBLE_TARGET_STATUSES:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"invalid user_visible_target_status: {user_target}")
    for field in ("execution_authorized", "user_acceptance_required"):
        if field in payload and not isinstance(payload[field], bool):
            raise BridgeError("DECISION_SCHEMA_INVALID", f"decision {field} must be a boolean")
    target_id = str(payload.get("user_visible_target_id", UNKNOWN_IDENTITY)).strip() or UNKNOWN_IDENTITY
    target_sha = str(payload.get("user_visible_target_sha256", "")).strip()
    if target_sha and (len(target_sha) != 64 or any(character not in "0123456789abcdef" for character in target_sha)):
        raise BridgeError("DECISION_SCHEMA_INVALID", "user_visible_target_sha256 must be a lowercase SHA-256")
    execution_authorized = bool(payload.get("execution_authorized", False))
    if local_execution == "verified" and not execution_authorized:
        raise BridgeError("DECISION_SCHEMA_INVALID", "verified local execution requires external authorization")
    if local_execution == "verified" and (target_id == UNKNOWN_IDENTITY or not target_sha):
        raise BridgeError(
            "DECISION_SCHEMA_INVALID",
            "verified local execution requires the exact user-visible target identity",
        )
    if user_target == "accepted" and (target_id == UNKNOWN_IDENTITY or not target_sha):
        raise BridgeError("DECISION_SCHEMA_INVALID", "accepted user-visible target requires ID and SHA-256")
    result.update(
        {
            "local_verification_status": local_verification,
            "local_execution_status": local_execution,
            "execution_authorized": execution_authorized,
            "user_acceptance_required": bool(payload.get("user_acceptance_required", False)),
            "user_visible_target_status": user_target,
            "user_visible_target_id": target_id,
            "user_visible_target_sha256": target_sha,
        }
    )
    return result


def validate_persisted_decision(
    payload: Any,
    *,
    receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise BridgeError("DECISION_SCHEMA_INVALID", "persisted advisory decision must be a JSON object")
    missing = sorted(PERSISTED_DECISION_FIELDS - set(payload))
    extra = sorted(set(payload) - PERSISTED_DECISION_FIELDS)
    if missing or extra:
        raise BridgeError(
            "DECISION_SCHEMA_INVALID",
            f"persisted decision fields differ; missing={missing}, extra={extra}",
        )
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise BridgeError("DECISION_SCHEMA_INVALID", "persisted decision schema version is invalid")
    if not isinstance(payload.get("session_id"), str) or not payload["session_id"].strip():
        raise BridgeError("DECISION_SCHEMA_INVALID", "persisted decision session_id must be non-empty")
    for field in ("round", "attempt_sequence"):
        if not isinstance(payload.get(field), int) or isinstance(payload[field], bool) or payload[field] < 1:
            raise BridgeError("DECISION_SCHEMA_INVALID", f"persisted decision {field} must be positive")
    if not isinstance(payload.get("decided_at"), str) or not payload["decided_at"].strip():
        raise BridgeError("DECISION_SCHEMA_INVALID", "persisted decision decided_at must be non-empty")

    decision_input = normalized_decision({field: payload[field] for field in DECISION_INPUT_FIELDS})
    evidence_by_role = payload.get("evidence_by_role")
    if not isinstance(evidence_by_role, dict) or set(evidence_by_role) != DECISION_EVIDENCE_ROLES:
        raise BridgeError(
            "DECISION_SCHEMA_INVALID",
            "persisted decision evidence_by_role must contain the closed evidence-role set",
        )
    evidence_sha256_by_role: dict[str, str] = {}
    for role in sorted(DECISION_EVIDENCE_ROLES):
        row = evidence_by_role[role]
        if not isinstance(row, dict) or set(row) != DECISION_EVIDENCE_FIELDS:
            raise BridgeError(
                "DECISION_SCHEMA_INVALID",
                f"persisted decision {role} evidence fields are invalid",
            )
        path_value = row.get("path")
        sha_value = row.get("sha256")
        byte_count = row.get("bytes")
        if not isinstance(path_value, str) or not isinstance(sha_value, str):
            raise BridgeError("DECISION_SCHEMA_INVALID", f"persisted decision {role} evidence identity is invalid")
        if not isinstance(byte_count, int) or isinstance(byte_count, bool) or byte_count < 0:
            raise BridgeError("DECISION_SCHEMA_INVALID", f"persisted decision {role} evidence bytes are invalid")
        valid_sha = len(sha_value) == 64 and all(character in "0123456789abcdef" for character in sha_value)
        if bool(path_value) != bool(sha_value) or bool(sha_value) != (byte_count > 0) or (sha_value and not valid_sha):
            raise BridgeError(
                "DECISION_SCHEMA_INVALID",
                f"persisted decision {role} evidence path, hash, and bytes disagree",
            )
        evidence_sha256_by_role[role] = sha_value

    expected_input_sha = sha256_bytes(
        canonical_json_bytes(
            {
                **decision_input,
                "evidence_sha256_by_role": evidence_sha256_by_role,
            }
        )
    )
    if payload.get("decision_input_sha256") != expected_input_sha:
        raise BridgeError(
            "ADVISORY_DECISION_INPUT_MISMATCH",
            "persisted decision input identity is not reproducible",
        )
    acceptance_row = evidence_by_role["user_acceptance"]
    if (
        payload.get("user_acceptance_evidence_path") != acceptance_row["path"]
        or payload.get("user_acceptance_evidence_sha256") != acceptance_row["sha256"]
    ):
        raise BridgeError(
            "ADVISORY_DECISION_EVIDENCE_MISMATCH",
            "persisted user acceptance evidence differs from its evidence-role record",
        )

    if receipt is not None:
        route_details = receipt.get("route_details", {})
        expected_receipt_values = {
            "session_id": route_details.get("session_id"),
            "round": route_details.get("round"),
            "attempt_sequence": receipt.get("attempt_sequence"),
            "disposition": receipt.get("disposition"),
            "local_verification_status": receipt.get("local_verification_status"),
            "local_execution_status": receipt.get("local_execution_status"),
            "execution_authorized": receipt.get("execution_authorized"),
            "user_acceptance_required": receipt.get("user_acceptance_required"),
            "user_visible_target_status": receipt.get("user_visible_target_status"),
            "user_visible_target_id": receipt.get("user_visible_target_id"),
            "user_visible_target_sha256": receipt.get("user_visible_target_sha256"),
            "user_acceptance_evidence_sha256": receipt.get("user_acceptance_evidence_sha256"),
            "decision_input_sha256": route_details.get("decision_input_sha256"),
        }
        mismatches = sorted(
            field for field, expected in expected_receipt_values.items() if payload.get(field) != expected
        )
        if receipt.get("bridge_review_status") != _bridge_status_for_disposition(
            decision_input["disposition"]
        ):
            mismatches.append("bridge_review_status")
        if mismatches:
            raise BridgeError(
                "ADVISORY_DECISION_RECEIPT_MISMATCH",
                f"persisted decision differs from final receipt fields: {sorted(set(mismatches))}",
            )
    return decision_input


def decision_markdown(decision: dict[str, Any]) -> str:
    lines = [
        "# Advisory Decision",
        "",
        f"Disposition: `{decision['disposition']}`",
        "Bridge review: `reviewed`",
        f"Local verification: `{decision['local_verification_status']}`",
        f"Local execution: `{decision['local_execution_status']}`",
        f"User-visible target: `{decision['user_visible_target_status']}`",
        "",
    ]
    for title, field in (
        ("Recommended For Local Execution Review", "recommended_for_local_execution_review"),
        ("Rejected", "rejected"),
        ("Needs Local Verification", "needs_local_verification"),
        ("Needs Next ChatGPT Round", "needs_next_round"),
    ):
        lines.extend([f"## {title}", ""])
        values = decision[field]
        lines.extend([f"- {value}" for value in values] or ["- none"])
        lines.append("")
    lines.extend(["## Rationale", "", decision.get("rationale") or "None recorded.", ""])
    return "\n".join(lines)


def copy_decision_evidence(
    source_value: str,
    *,
    directory: Path,
    session_dir: Path,
    stem: str,
) -> tuple[str, str, int]:
    if not source_value:
        return "", "", 0
    source = Path(source_value).expanduser().resolve()
    if not source.is_file():
        raise SystemExit(f"{stem} evidence is missing or not a file: {source}")
    data = source.read_bytes()
    if not data or len(data) > MAX_IDENTITY_EVIDENCE_BYTES:
        raise SystemExit(f"{stem} evidence must be non-empty and at most {MAX_IDENTITY_EVIDENCE_BYTES} bytes")
    suffix = source.suffix if len(source.suffix) <= 16 else ""
    stored = directory / f"{stem}_evidence{suffix}"
    if stored.exists() and stored.read_bytes() != data:
        raise BridgeError("ADVISORY_DECISION_CONFLICT", f"immutable {stem} evidence already differs")
    if not stored.exists():
        atomic_write_bytes(stored, data)
    return rel(stored, session_dir), sha256_bytes(data), len(data)


def command_decide(args: argparse.Namespace) -> int:
    ensure_private_bridge_root()
    session_dir = SESSIONS / args.session_id
    source = Path(args.from_file).expanduser().resolve()
    if not source.is_file():
        raise SystemExit(f"decision file is missing or not a file: {source}")
    try:
        raw_payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeError("DECISION_SCHEMA_INVALID", f"cannot read advisory decision JSON: {exc}") from exc
    decision_input = normalized_decision(raw_payload)
    with session_lock(session_dir):
        manifest = load_manifest(session_dir)
        if manifest.get("schema_version") != SCHEMA_VERSION:
            raise SystemExit("structured decisions require a V3 advisory session")
        round_number = args.round or int(manifest.get("current_round", 1))
        round_row = find_round(manifest, round_number)
        attempt_row, directory = active_attempt(session_dir, round_row)
        if attempt_row.get("status") == "blocked":
            raise BridgeError(
                "ADVISORY_IDENTITY_BLOCKED",
                "the active response attempt has blocked identity; capture a corrected immutable attempt",
            )
        if decision_input["local_verification_status"] == "passed" and not args.local_verification_evidence:
            raise BridgeError(
                "LOCAL_VERIFICATION_EVIDENCE_MISSING",
                "passed local verification requires --local-verification-evidence",
            )
        if decision_input["execution_authorized"] and not args.execution_authorization_evidence:
            raise BridgeError(
                "EXECUTION_AUTHORIZATION_EVIDENCE_MISSING",
                "execution authorization requires --execution-authorization-evidence",
            )
        if decision_input["local_execution_status"] == "verified" and not args.local_execution_evidence:
            raise BridgeError(
                "LOCAL_EXECUTION_EVIDENCE_MISSING",
                "verified local execution requires --local-execution-evidence",
            )
        evidence_inputs = {
            "local_verification": args.local_verification_evidence,
            "execution_authorization": args.execution_authorization_evidence,
            "local_execution": args.local_execution_evidence,
            "user_acceptance": args.user_acceptance_evidence,
        }
        copied_evidence = {
            role: copy_decision_evidence(
                source_value,
                directory=directory,
                session_dir=session_dir,
                stem=role,
            )
            for role, source_value in evidence_inputs.items()
        }
        acceptance_evidence_path, acceptance_evidence_sha, _acceptance_evidence_bytes = copied_evidence[
            "user_acceptance"
        ]
        if decision_input["local_verification_status"] == "passed" and not copied_evidence[
            "local_verification"
        ][1]:
            raise BridgeError(
                "LOCAL_VERIFICATION_EVIDENCE_MISSING",
                "passed local verification requires --local-verification-evidence",
            )
        if decision_input["execution_authorized"] and not copied_evidence["execution_authorization"][1]:
            raise BridgeError(
                "EXECUTION_AUTHORIZATION_EVIDENCE_MISSING",
                "execution authorization requires --execution-authorization-evidence",
            )
        if decision_input["local_execution_status"] == "verified" and not copied_evidence["local_execution"][1]:
            raise BridgeError(
                "LOCAL_EXECUTION_EVIDENCE_MISSING",
                "verified local execution requires --local-execution-evidence",
            )
        if decision_input["user_visible_target_status"] == "accepted" and not acceptance_evidence_sha:
            raise BridgeError(
                "USER_ACCEPTANCE_EVIDENCE_MISSING",
                "accepted user-visible target status requires --user-acceptance-evidence",
            )
        input_digest = sha256_bytes(
            canonical_json_bytes(
                {
                    **decision_input,
                    "evidence_sha256_by_role": {
                        role: values[1] for role, values in copied_evidence.items()
                    },
                }
            )
        )
        decision_path = directory / "decision.json"
        if decision_path.exists():
            existing = read_json(decision_path)
            validate_persisted_decision(existing)
            if existing.get("decision_input_sha256") != input_digest:
                raise BridgeError(
                    "ADVISORY_DECISION_CONFLICT",
                    "an immutable different decision already exists for the active response attempt",
                )
            result = {
                "session_id": args.session_id,
                "round": round_number,
                "attempt_sequence": attempt_row["sequence"],
                "decision": str(decision_path),
                "status": manifest.get("status"),
                "duplicate_suppressed": True,
            }
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        decision = {
            "schema_version": SCHEMA_VERSION,
            "session_id": args.session_id,
            "round": round_number,
            "attempt_sequence": attempt_row["sequence"],
            **decision_input,
            "evidence_by_role": {
                role: {"path": values[0], "sha256": values[1], "bytes": values[2]}
                for role, values in copied_evidence.items()
            },
            "user_acceptance_evidence_path": acceptance_evidence_path,
            "user_acceptance_evidence_sha256": acceptance_evidence_sha,
            "decision_input_sha256": input_digest,
            "decided_at": now_text(),
        }
        validate_persisted_decision(decision)
        write_json(decision_path, decision)
        decision_view = directory / "decision.md"
        atomic_write_text(decision_view, decision_markdown(decision))
        attempt_row.update(
            {
                "decision": rel(decision_path, session_dir),
                "decision_view": rel(decision_view, session_dir),
                "status": "reviewed",
            }
        )
        round_row.update(
            {
                "decision": attempt_row["decision"],
                "intake": attempt_row["decision_view"],
                "status": "reviewed",
            }
        )
        manifest["status"] = "reviewed"
        manifest["error"] = None
        save_manifest(session_dir, manifest)
        append_event(
            events_path(session_dir),
            {
                "event": "ADVISORY_DECISION_RECORDED",
                "round": round_number,
                "attempt_sequence": attempt_row["sequence"],
                "decision_input_sha256": input_digest,
                "disposition": decision["disposition"],
            },
        )
    result = {
        "session_id": args.session_id,
        "round": round_number,
        "attempt_sequence": attempt_row["sequence"],
        "decision": str(decision_path),
        "decision_view": str(decision_view),
        "status": "reviewed",
        "duplicate_suppressed": False,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def command_next_round(args: argparse.Namespace) -> int:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    session_dir = SESSIONS / args.session_id
    with session_lock(session_dir):
        manifest = load_manifest(session_dir)
        previous_round = int(manifest.get("current_round", 1))
        next_round = previous_round + 1
        context_parts = []
        previous_round_row = find_round(manifest, previous_round)
        if manifest.get("schema_version") == SCHEMA_VERSION and previous_round_row.get("attempts"):
            previous_attempt, _directory = active_attempt(session_dir, previous_round_row)
            decision_view_rel = str(previous_attempt.get("decision_view", ""))
            response_rel = str(previous_attempt.get("response", ""))
            if decision_view_rel:
                previous_view = resolve_session_relative(session_dir, decision_view_rel)
                context_parts.append(
                    f"Codex decision from previous round:\n\n{previous_view.read_text(errors='replace')}"
                )
            elif response_rel:
                previous_response = resolve_session_relative(session_dir, response_rel)
                context_parts.append(
                    f"ChatGPT previous response:\n\n{previous_response.read_text(errors='replace')}"
                )
        else:
            previous_response = session_dir / "responses" / f"round-{previous_round:02d}.md"
            previous_intake = session_dir / "intake" / f"round-{previous_round:02d}.md"
            if previous_intake.exists():
                context_parts.append(
                    f"Codex intake from previous round:\n\n{previous_intake.read_text(errors='replace')}"
                )
            elif previous_response.exists():
                context_parts.append(
                    f"ChatGPT previous response:\n\n{previous_response.read_text(errors='replace')}"
                )
        if not context_parts:
            raise SystemExit("cannot create next round before a response, decision, or intake exists")
        previous_source_files = source_files_for_round(manifest, previous_round)
        source_inputs = args.source or [row["source_path"] for row in previous_source_files if row.get("source_path")]
        source_files = [
            collect_source_file(session_dir, Path(item), next_round, index)
            for index, item in enumerate(source_inputs, start=1)
        ]
        blocked_no_sources = no_sources_blocked(source_files, len(source_inputs), args.allow_empty)
        session_status = "blocked" if blocked_no_sources else "packet_ready"
        question = args.question or args.focus
        previous_summary = "\n\n".join(context_parts)
        prompt = prompt_text(
            args.session_id,
            manifest.get("objective", ""),
            question,
            source_files,
            next_round,
            previous_summary,
        )
        prompt_path = session_dir / "prompts" / f"round-{next_round:02d}.md"
        if prompt_path.exists():
            raise SystemExit(f"prompt already exists for round {next_round}: {prompt_path}")
        atomic_write_text(prompt_path, prompt)
        next_round_row = {
            "round": next_round,
            "status": session_status,
            "question": question,
            "prompt": rel(prompt_path, session_dir),
            "response": "",
            "intake": "",
            "source_files": source_files,
        }
        if manifest.get("schema_version") == SCHEMA_VERSION:
            next_round_row.update({"decision": "", "attempts": [], "active_attempt_sequence": 0})
        manifest.setdefault("rounds", []).append(next_round_row)
        manifest["status"] = session_status
        manifest["current_round"] = next_round
        manifest["error"] = (
            {
                "code": "SOURCE_BLOCKED",
                "message": "all requested sources were blocked",
                "retryable": False,
            }
            if blocked_no_sources
            else None
        )
        if manifest.get("schema_version") == SCHEMA_VERSION:
            write_request_receipt(
                session_dir,
                manifest,
                next_round_row,
                question=question,
                previous_round_summary=previous_summary,
            )
        save_manifest(session_dir, manifest)
    audit = build_audit()
    write_audit(audit)
    print(
        json.dumps(
            {
                "session_id": args.session_id,
                "round": next_round,
                "prompt": str(prompt_path),
                "status": manifest["status"],
                "ok": not blocked_no_sources,
                "included_source_count": included_count(source_files),
                "blocked_source_count": sum(1 for row in source_files if row["status"] != "included"),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 2 if blocked_no_sources else 0


def export_session_message(args: argparse.Namespace) -> dict[str, Any]:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    session_dir = SESSIONS / args.session_id
    with session_lock(session_dir):
        manifest = load_manifest(session_dir)
        round_number = args.round or int(manifest.get("current_round", 1))
        round_row = next(
            (row for row in manifest.get("rounds", []) if row.get("round") == round_number),
            {},
        )
        if round_row.get("status") == "blocked":
            raise SystemExit(f"round {round_number} is blocked because requested sources were not included")
        prompt_rel = round_row.get("prompt")
        if not prompt_rel:
            raise SystemExit(f"round {round_number} has no prompt")
        prompt_path = session_dir / prompt_rel
        if not prompt_path.exists():
            raise SystemExit(f"missing prompt file: {prompt_path}")

        lines = [
            prompt_path.read_text(errors="replace").rstrip(),
            "",
            "---",
            "",
            "# Attached File Contents",
            "",
            "The following files were screened and copied by Codex for this advisory round.",
            "",
        ]
        source_files = source_files_for_round(manifest, round_number)
        included = [row for row in source_files if row.get("status") == "included"]
        blocks: list[str] = []
        if not included:
            lines.append("- none")
        for row in included:
            suffix = Path(row["stored_path"]).suffix.lstrip(".") or "text"
            stored_text = verified_snapshot_text(session_dir, row)
            fence = markdown_fence_for(stored_text)
            framing_newline = "" if stored_text.endswith("\n") else "\n"
            blocks.append(
                f"## `{row['stored_path']}`\n\n"
                f"Source label: `{source_label(row)}`\n\n"
                f"Snapshot bytes: {row['bytes']}; SHA-256: {row['sha256']}\n\n"
                f"{fence}{suffix}\n"
                f"{stored_text}{framing_newline}"
                f"{fence}\n\n"
            )
        out = (
            Path(args.out).expanduser().resolve()
            if args.out
            else session_dir / "exports" / f"round-{round_number:02d}-chatgpt-message.md"
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        prefix = "\n".join(lines).rstrip() + "\n"
        atomic_write_text(out, prefix + "".join(blocks))
        round_row["export"] = rel(out, session_dir) if out.is_relative_to(session_dir) else str(out)
        manifest["provenance"] = {
            **manifest.get("provenance", {}),
            "transport": "exported_not_sent",
        }
        save_manifest(session_dir, manifest)
    return {
        "session_id": args.session_id,
        "round": round_number,
        "export": str(out),
        "bytes": out.stat().st_size,
    }


def command_export_message(args: argparse.Namespace) -> int:
    result = export_session_message(args)
    audit = build_audit()
    write_audit(audit)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def all_source_rows(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rows.extend(manifest.get("source_files", []))
    for item in manifest.get("rounds", []):
        rows.extend(item.get("source_files", []))
    seen: set[tuple[str, str, int]] = set()
    unique: list[dict[str, Any]] = []
    for row in rows:
        key = (
            str(row.get("stored_path", "")),
            str(row.get("source_path", "")),
            int(row.get("round", 0) or 0),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique


def validate_source_integrity(session_dir: Path, source_rows: list[dict[str, Any]]) -> list[str]:
    issues: list[str] = []
    for row in source_rows:
        if row.get("status") != "included":
            continue
        try:
            verify_included_source(session_dir, row)
        except ValueError as exc:
            issues.append(str(exc))
    return issues


def verified_snapshot_text(session_dir: Path, row: dict[str, Any]) -> str:
    try:
        _stored_path, text = verify_included_source(session_dir, row)
    except ValueError as exc:
        raise SystemExit(f"{exc} before export") from exc
    return text


def session_rows() -> list[dict[str, Any]]:
    ensure_bridge_docs()
    rows: list[dict[str, Any]] = []
    for manifest_path in sorted(SESSIONS.glob("*/manifest.json")):
        session_dir = manifest_path.parent
        issues: list[str] = []
        try:
            manifest = read_json(manifest_path)
        except json.JSONDecodeError as exc:
            rows.append(
                {
                    "session_id": session_dir.name,
                    "status": "corrupt_manifest",
                    "objective": "",
                    "current_round": 0,
                    "round_count": 0,
                    "included_file_count": 0,
                    "blocked_file_count": 0,
                    "file_integrity_issue_count": 1,
                    "blocked_files": [],
                    "issues": [f"manifest json decode failed: {exc}"],
                    "path": str(session_dir),
                }
            )
            continue
        rounds = manifest.get("rounds", [])
        if manifest.get("schema_version") not in LEGACY_SCHEMA_VERSIONS | {SCHEMA_VERSION}:
            issues.append("unsupported or missing schema_version")
        if not manifest.get("session_id"):
            issues.append("missing session_id")
        if not isinstance(rounds, list) or not rounds:
            issues.append("missing rounds")
            rounds = []
        round_numbers: list[int] = []
        for item in rounds:
            round_number = item.get("round")
            if not isinstance(round_number, int) or round_number < 1:
                issues.append(f"invalid round number: {round_number}")
            else:
                round_numbers.append(round_number)
            prompt = item.get("prompt")
            response = item.get("response")
            intake = item.get("intake")
            export = item.get("export")
            if prompt and not (session_dir / prompt).exists():
                issues.append(f"missing prompt for round {item.get('round')}")
            if not prompt:
                issues.append(f"missing prompt path for round {item.get('round')}")
            if export and not (session_dir / export).exists():
                issues.append(f"missing export for round {item.get('round')}")
            if response and not (session_dir / response).exists():
                issues.append(f"missing response for round {item.get('round')}")
            if intake and not (session_dir / intake).exists():
                issues.append(f"missing intake for round {item.get('round')}")
            if response and not intake:
                issues.append(f"missing intake path for response round {item.get('round')}")
            if manifest.get("schema_version") == SCHEMA_VERSION:
                request_receipt = item.get("request_receipt")
                if not request_receipt:
                    issues.append(f"missing V3 request receipt for round {item.get('round')}")
                else:
                    try:
                        read_verified_receipt(resolve_session_relative(session_dir, str(request_receipt)))
                    except (ValueError, BridgeError) as exc:
                        issues.append(f"invalid V3 request receipt for round {item.get('round')}: {exc}")
                attempts = item.get("attempts", [])
                if not isinstance(attempts, list):
                    issues.append(f"invalid V3 attempts for round {item.get('round')}")
                else:
                    for attempt in attempts:
                        if not isinstance(attempt, dict):
                            issues.append(f"invalid V3 attempt row for round {item.get('round')}")
                            continue
                        try:
                            response_receipt = resolve_session_relative(
                                session_dir, str(attempt.get("response_receipt", ""))
                            )
                            read_verified_receipt(response_receipt, require_response=True)
                            collaboration_receipt = str(attempt.get("collaboration_receipt", ""))
                            if collaboration_receipt:
                                read_verified_receipt(
                                    resolve_session_relative(session_dir, collaboration_receipt),
                                    require_response=True,
                                    require_model_match=bool(manifest.get("require_model_match", False)),
                                )
                        except (ValueError, BridgeError) as exc:
                            issues.append(f"invalid V3 attempt receipt for round {item.get('round')}: {exc}")
        duplicates = [number for number, count in Counter(round_numbers).items() if count > 1]
        for number in duplicates:
            issues.append(f"duplicate round number: {number}")
        current_round = manifest.get("current_round", 0)
        if round_numbers and current_round not in round_numbers:
            issues.append(f"current_round not present in rounds: {current_round}")
        source_rows = all_source_rows(manifest)
        integrity_issues = validate_source_integrity(session_dir, source_rows)
        issues.extend(integrity_issues)
        included_paths = {
            row.get("stored_path") for row in source_rows if row.get("status") == "included" and row.get("stored_path")
        }
        blocked_files = [row for row in source_rows if row.get("status") != "included"]
        rows.append(
            {
                "session_id": manifest.get("session_id", manifest_path.parent.name),
                "status": manifest.get("status", "unknown"),
                "objective": manifest.get("objective", ""),
                "current_round": current_round,
                "round_count": len(rounds),
                "included_file_count": len(included_paths),
                "blocked_file_count": len(blocked_files),
                "file_integrity_issue_count": len(integrity_issues),
                "blocked_files": blocked_files,
                "issues": issues,
                "path": str(session_dir),
            }
        )
    return rows


def build_audit() -> dict[str, Any]:
    ensure_bridge_docs()
    rows = session_rows()
    status_counts = Counter(row["status"] for row in rows)
    issue_rows = [row for row in rows if row["issues"]]
    blocking_secret_rows = [
        row
        for row in rows
        for blocked in row["blocked_files"]
        if "sensitive" in blocked.get("reason", "") or "secret" in blocked.get("reason", "")
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_text(),
        "overall_status": "pass" if not issue_rows else "needs_work",
        "modified_originals": False,
        "project_files_modified": False,
        "project_entries_modified": False,
        "directories_modified": False,
        "rules_or_skills_modified": False,
        "project_ops_modified": False,
        "tests_executed": False,
        "services_started": False,
        "dependency_installs": False,
        "device_actions": False,
        "secret_contents_read": False,
        "diff_contents_read": False,
        "git_mutations": False,
        "directory_changes_executed": False,
        "process_actions_executed": False,
        "public_or_account_actions": False,
        "approval_or_execution_granted": False,
        "bridge_root": str(BRIDGE_ROOT),
        "readme": str(README),
        "session_count": len(rows),
        "status_counts": dict(sorted(status_counts.items())),
        "active_session_count": sum(
            1
            for row in rows
            if row["status"] in {"packet_ready", "awaiting_external", "awaiting_review", "reviewed"}
        ),
        "included_file_count": sum(row["included_file_count"] for row in rows),
        "blocked_file_count": sum(row["blocked_file_count"] for row in rows),
        "file_integrity_issue_count": sum(row.get("file_integrity_issue_count", 0) for row in rows),
        "blocking_secret_file_count": len(blocking_secret_rows),
        "rows": rows,
        "issues": [f"{row['session_id']}: {issue}" for row in issue_rows for issue in row["issues"]],
    }


def write_audit(result: dict[str, Any]) -> None:
    write_json(OUT_JSON, result)
    lines = [
        "# ChatGPT Advisory Bridge",
        "",
        "Status: Codex-controlled ChatGPT advisory exchange state.",
        f"Generated: {result['generated_at']}",
        f"Overall status: `{result['overall_status']}`",
        "",
        "## Summary",
        "",
        f"- Sessions: `{result['session_count']}`",
        f"- Active sessions: `{result['active_session_count']}`",
        f"- Status counts: `{result['status_counts']}`",
        f"- Included files: `{result['included_file_count']}`",
        f"- Blocked files: `{result['blocked_file_count']}`",
        f"- File integrity issues: `{result['file_integrity_issue_count']}`",
        "",
        "## Sessions",
        "",
    ]
    if result["rows"]:
        for row in result["rows"]:
            lines.append(
                f"- `{row['session_id']}`: `{row['status']}`, round `{row['current_round']}`, "
                f"files `{row['included_file_count']}`, path `{row['path']}`"
            )
    else:
        lines.append("- none")
    if result["issues"]:
        lines.extend(["", "## Issues", ""])
        lines.extend(f"- {issue}" for issue in result["issues"])
    lines.extend(
        [
            "",
            "## Boundary",
            "",
            "- ChatGPT is advisory only; Codex remains the executor.",
            "- This bridge does not grant local shell, project-root, account, public-action, "
            "credential, or device access to ChatGPT.",
            "- Source files are copied into per-session packets only after path and content screening.",
        ]
    )
    body = "\n".join(lines).rstrip() + "\n"
    atomic_write_text(OUT_MD, body)
    dated_md = DISPATCH / f"{utc_now()[:10]}_chatgpt-advisory-bridge.md"
    if dated_md != OUT_MD:
        atomic_write_text(dated_md, body)


def _complete_session_legacy(session_id: str, session_dir: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    if manifest.get("status") != "awaiting_review":
        raise SystemExit(
            f"session must be awaiting_review before completion; found {manifest.get('status', 'unknown')}"
        )
    round_number = int(manifest.get("current_round", 0))
    round_row = find_round(manifest, round_number)
    response_rel = str(round_row.get("response", ""))
    intake_rel = str(round_row.get("intake", ""))
    if not response_rel or not intake_rel:
        raise SystemExit("session cannot complete without a recorded response and intake")
    try:
        response_path = resolve_session_relative(session_dir, response_rel)
        intake_path = resolve_session_relative(session_dir, intake_rel)
    except ValueError as exc:
        raise SystemExit(f"invalid advisory artifact path: {exc}") from exc
    if not response_path.is_file() or not intake_path.is_file():
        raise SystemExit("session cannot complete while response or intake is missing")
    intake_text = intake_path.read_text(errors="replace")
    if "- none recorded yet" in intake_text:
        raise SystemExit("review intake still contains unresolved template decisions")

    completed_at = now_text()
    reviewed_intake = re.sub(
        r"(?m)^Status: `awaiting_review`$",
        "Status: `complete`",
        intake_text,
        count=1,
    )
    if reviewed_intake != intake_text:
        atomic_write_text(intake_path, reviewed_intake)
    round_row["status"] = "complete"
    manifest["status"] = "complete"
    manifest["error"] = None
    manifest["provenance"] = {**manifest.get("provenance", {}), "review_completed_at": completed_at}
    checksums = dict(manifest.get("checksums", {}))
    checksums[response_rel] = sha256_bytes(response_path.read_bytes())
    checksums[intake_rel] = sha256_bytes(intake_path.read_bytes())
    manifest["checksums"] = checksums
    save_manifest(session_dir, manifest)
    return {
        "session_id": session_id,
        "round": round_number,
        "status": "complete",
        "schema_version": manifest.get("schema_version"),
        "response_sha256": checksums[response_rel],
        "intake_sha256": checksums[intake_rel],
    }


def _bridge_status_for_disposition(disposition: str) -> str:
    return {
        "accepted": "accepted",
        "rejected": "rejected",
        "mixed": "mixed",
        "needs_local_verification": "needs_local_verification",
        "needs_next_round": "needs_next_round",
    }[disposition]


def _complete_session_v3(session_id: str, session_dir: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    if manifest.get("status") == "complete":
        round_row = find_round(manifest, int(manifest.get("current_round", 0)))
        attempt_row, directory = active_attempt(session_dir, round_row)
        final_path = directory / "collaboration_receipt.json"
        receipt = read_verified_receipt(
            final_path,
            require_response=True,
            require_model_match=bool(manifest.get("require_model_match", False)),
        )
        if receipt.get("receipt_contract_version") == "3.1":
            doctor = advisory_session_doctor(session_id)
            if doctor.get("overall") != "pass":
                raise BridgeError(
                    "ADVISORY_BUNDLE_VERIFICATION_FAILED",
                    f"completed Advisory bundle failed doctor: {doctor.get('issues', [])}",
                )
        return {
            "session_id": session_id,
            "round": round_row["round"],
            "attempt_sequence": attempt_row["sequence"],
            "status": "complete",
            "collaboration_receipt": str(final_path),
            "receipt_sha256": sha256_bytes(final_path.read_bytes()),
            "duplicate_suppressed": True,
            "bridge_review_status": receipt["bridge_review_status"],
            "local_execution_status": receipt["local_execution_status"],
            "user_visible_target_status": receipt["user_visible_target_status"],
        }
    if manifest.get("status") != "reviewed":
        raise SystemExit(f"V3 session must be reviewed before completion; found {manifest.get('status', 'unknown')}")
    round_number = int(manifest.get("current_round", 0))
    round_row = find_round(manifest, round_number)
    attempt_row, directory = active_attempt(session_dir, round_row)
    response_receipt_path = resolve_session_relative(session_dir, str(attempt_row.get("response_receipt", "")))
    response_receipt = read_verified_receipt(response_receipt_path, require_response=True)
    response_path = resolve_session_relative(session_dir, str(attempt_row.get("response", "")))
    response_bytes = response_path.read_bytes()
    if response_receipt["response_sha256"] != sha256_bytes(response_bytes) or response_receipt[
        "response_bytes"
    ] != len(response_bytes):
        raise BridgeError("RESPONSE_HASH_MISMATCH", "recorded Advisory response differs from its identity receipt")
    required_model = bool(manifest.get("require_model_match", False))
    validate_receipt(response_receipt, require_response=True, require_model_match=required_model)
    if required_model and UNKNOWN_IDENTITY in {
        response_receipt["conversation_id"],
        response_receipt["response_message_id"],
    }:
        raise BridgeError(
            "ADVISORY_MESSAGE_IDENTITY_MISSING",
            "required-model Advisory completion requires conversation and response message IDs",
        )
    evidence_rel = str(response_receipt.get("route_details", {}).get("model_identity_evidence_path", ""))
    if response_receipt["model_identity_evidence_sha256"]:
        evidence_path = resolve_session_relative(session_dir, evidence_rel)
        if sha256_bytes(evidence_path.read_bytes()) != response_receipt["model_identity_evidence_sha256"]:
            raise BridgeError("MODEL_IDENTITY_EVIDENCE_MISMATCH", "model identity evidence hash differs")
    decision_path = resolve_session_relative(session_dir, str(attempt_row.get("decision", "")))
    decision = read_json(decision_path)
    decision_input = validate_persisted_decision(decision)
    if decision_input["disposition"] == "needs_next_round":
        raise BridgeError(
            "ADVISORY_NEXT_ROUND_REQUIRED",
            "decision requires another Advisory round; create it instead of completing the session",
        )
    acceptance_evidence_sha = str(decision.get("user_acceptance_evidence_sha256", ""))
    acceptance_evidence_rel = str(decision.get("user_acceptance_evidence_path", ""))
    if acceptance_evidence_sha:
        acceptance_evidence_path = resolve_session_relative(session_dir, acceptance_evidence_rel)
        if sha256_bytes(acceptance_evidence_path.read_bytes()) != acceptance_evidence_sha:
            raise BridgeError("USER_ACCEPTANCE_EVIDENCE_MISMATCH", "user acceptance evidence hash differs")
    decision_bytes = decision_path.read_bytes()
    operation_id = str(response_receipt["operation_id"])
    attempt_id = str(response_receipt["attempt_id"])
    evidence_entries: list[dict[str, Any]] = []
    response_evidence_rel = str(response_receipt.get("route_details", {}).get("evidence_manifest_path", ""))
    if response_receipt.get("evidence_manifest_sha256"):
        response_evidence_path = resolve_session_relative(session_dir, response_evidence_rel)
        if not verify_detached_hash(response_evidence_path):
            raise BridgeError("EVIDENCE_MANIFEST_HASH_MISMATCH", "response evidence checksum differs")
        response_evidence_bytes = response_evidence_path.read_bytes()
        if (
            sha256_bytes(response_evidence_bytes) != response_receipt["evidence_manifest_sha256"]
            or len(response_evidence_bytes) != response_receipt["evidence_manifest_bytes"]
        ):
            raise BridgeError("EVIDENCE_MANIFEST_HASH_MISMATCH", "response evidence identity differs")
        response_evidence = read_json(response_evidence_path)
        validate_evidence_manifest(response_evidence, receipt=response_receipt)
        evidence_entries.extend(dict(entry) for entry in response_evidence["entries"])
    evidence_entries.append(
        build_evidence_entry(
            evidence_role="decision",
            data=decision_bytes,
            media_type="application/json",
            source_type="codex_structured_decision",
            operation_id=operation_id,
            attempt_id=attempt_id,
            subject_kind="decision",
            subject_sha256=sha256_bytes(decision_bytes),
            subject_id=rel(decision_path, session_dir),
        )
    )
    evidence_by_role = decision.get("evidence_by_role", {})
    if not isinstance(evidence_by_role, dict):
        raise BridgeError("DECISION_SCHEMA_INVALID", "decision evidence_by_role must be an object")
    for role in ("local_verification", "execution_authorization", "local_execution", "user_acceptance"):
        row = evidence_by_role.get(role, {})
        if not isinstance(row, dict) or not row.get("sha256"):
            continue
        evidence_path = resolve_session_relative(session_dir, str(row.get("path", "")))
        evidence_bytes = evidence_path.read_bytes()
        if sha256_bytes(evidence_bytes) != row.get("sha256") or len(evidence_bytes) != row.get("bytes"):
            raise BridgeError("DECISION_EVIDENCE_MISMATCH", f"{role} evidence differs from the decision")
        target_bound = role in {"local_execution", "user_acceptance"}
        decision_bound = role == "execution_authorization"
        evidence_entries.append(
            build_evidence_entry(
                evidence_role=role,
                data=evidence_bytes,
                media_type="application/octet-stream",
                source_type="user_or_local_evidence",
                operation_id=operation_id,
                attempt_id=attempt_id,
                subject_kind=(
                    "user_visible_target" if target_bound else "decision" if decision_bound else "response"
                ),
                subject_sha256=(
                    decision_input["user_visible_target_sha256"]
                    if target_bound
                    else sha256_bytes(decision_bytes)
                    if decision_bound
                    else str(response_receipt["response_sha256"])
                ),
                subject_id=(
                    decision_input["user_visible_target_id"]
                    if target_bound
                    else rel(decision_path, session_dir)
                    if decision_bound
                    else f"{response_receipt['conversation_id']}:{response_receipt['response_message_id']}"
                ),
            )
        )
    final_evidence = build_evidence_manifest(
        operation_id=operation_id,
        attempt_id=attempt_id,
        entries=evidence_entries,
    )
    final_evidence_path = directory / "final_evidence_manifest.json"
    final_evidence_sha, final_evidence_bytes = write_identity_manifest(final_evidence_path, final_evidence)

    attempt_receipts: list[dict[str, Any]] = []
    for row in round_row.get("attempts", []):
        attempt_receipt_path = resolve_session_relative(session_dir, str(row.get("response_receipt", "")))
        attempt_receipt = read_verified_receipt(attempt_receipt_path, require_response=True)
        attempt_receipts.append(
            {
                "attempt_id": attempt_receipt["attempt_id"],
                "attempt_sequence": attempt_receipt["attempt_sequence"],
                "receipt_sha256": sha256_bytes(attempt_receipt_path.read_bytes()),
                "previous_attempt_receipt_sha256": attempt_receipt.get(
                    "previous_attempt_receipt_sha256",
                    "",
                ),
                "exchange_status": attempt_receipt.get("exchange_status", attempt_receipt.get("status")),
                "response_sha256": attempt_receipt["response_sha256"],
                "response_bytes": attempt_receipt["response_bytes"],
                "advisory_observed_model": attempt_receipt["advisory_observed_model"],
                "conversation_id": attempt_receipt["conversation_id"],
                "response_message_id": attempt_receipt["response_message_id"],
            }
        )
    attempt_manifest = build_attempt_manifest(
        operation_id=operation_id,
        receipts=attempt_receipts,
        selected_attempt_id=attempt_id,
    )
    attempt_manifest_path = directory / "attempt_manifest.json"
    attempt_manifest_sha, attempt_manifest_bytes = write_identity_manifest(
        attempt_manifest_path,
        attempt_manifest,
    )
    final_path = directory / "collaboration_receipt.json"
    final_receipt = build_receipt(
        operation_id=str(response_receipt["operation_id"]),
        route="advisory",
        scope_id=str(response_receipt["scope_id"]),
        input_sha256=str(response_receipt["input_sha256"]),
        input_bytes=int(response_receipt["input_bytes"]),
        prompt_sha256=str(response_receipt["prompt_sha256"]),
        prompt_bytes=int(response_receipt["prompt_bytes"]),
        local_executor_model=str(response_receipt["local_executor_model"]),
        advisory_requested_model=str(response_receipt["advisory_requested_model"]),
        advisory_observed_model=str(response_receipt["advisory_observed_model"]),
        reasoning_effort=str(response_receipt["reasoning_effort"]),
        model_identity_source=str(response_receipt["model_identity_source"]),
        model_identity_evidence_sha256=str(response_receipt["model_identity_evidence_sha256"]),
        conversation_id=str(response_receipt["conversation_id"]),
        response_message_id=str(response_receipt["response_message_id"]),
        response_sha256=str(response_receipt["response_sha256"]),
        response_bytes=int(response_receipt["response_bytes"]),
        disposition=decision_input["disposition"],
        bridge_review_status=_bridge_status_for_disposition(decision_input["disposition"]),
        local_verification_status=decision_input["local_verification_status"],
        local_execution_status=decision_input["local_execution_status"],
        execution_authorized=decision_input["execution_authorized"],
        user_acceptance_required=decision_input["user_acceptance_required"],
        user_visible_target_status=decision_input["user_visible_target_status"],
        user_visible_target_id=decision_input["user_visible_target_id"],
        user_visible_target_sha256=decision_input["user_visible_target_sha256"],
        user_acceptance_evidence_sha256=acceptance_evidence_sha,
        receipt_kind="final",
        exchange_status="complete",
        assurance_profile="required_model_match" if required_model else "standard",
        attempt_sequence=int(response_receipt["attempt_sequence"]),
        attempt_id=attempt_id,
        previous_attempt_receipt_sha256=str(response_receipt.get("previous_attempt_receipt_sha256", "")),
        idempotency_key=str(response_receipt["idempotency_key"]),
        decision_sha256=sha256_bytes(decision_bytes),
        decision_bytes=len(decision_bytes),
        evidence_manifest_sha256=final_evidence_sha,
        evidence_manifest_bytes=final_evidence_bytes,
        attempt_manifest_sha256=attempt_manifest_sha,
        attempt_manifest_bytes=attempt_manifest_bytes,
        attempt_count=len(attempt_receipts),
        route_details={
            **dict(response_receipt.get("route_details", {})),
            "decision_path": rel(decision_path, session_dir),
            "decision_input_sha256": decision.get("decision_input_sha256"),
            "user_acceptance_evidence_path": acceptance_evidence_rel,
            "evidence_manifest_path": rel(final_evidence_path, session_dir),
            "attempt_manifest_path": rel(attempt_manifest_path, session_dir),
        },
    )
    validate_evidence_manifest(final_evidence, receipt=final_receipt)
    validate_attempt_manifest(attempt_manifest, receipt=final_receipt)
    verify_receipt_bundle(
        final_receipt,
        decision_path=decision_path,
        evidence_manifest_path=final_evidence_path,
        attempt_manifest_path=attempt_manifest_path,
        actual_attempts=attempt_receipts,
        decision_validator=lambda payload: validate_persisted_decision(
            dict(payload),
            receipt=final_receipt,
        ),
        require_model_match=required_model,
    )
    write_receipt(final_path, final_receipt, require_response=True)
    validate_receipt(final_receipt, require_response=True, require_model_match=required_model)
    attempt_row.update(
        {
            "collaboration_receipt": rel(final_path, session_dir),
            "status": "complete",
        }
    )
    round_row["status"] = "complete"
    manifest["status"] = "complete"
    manifest["error"] = None
    manifest["provenance"] = {**manifest.get("provenance", {}), "review_completed_at": now_text()}
    save_manifest(session_dir, manifest)
    append_event(
        events_path(session_dir),
        {
            "event": "ADVISORY_COLLABORATION_RECEIPT_COMPLETE",
            "round": round_number,
            "attempt_sequence": attempt_row["sequence"],
            "receipt_sha256": sha256_bytes(final_path.read_bytes()),
            "bridge_review_status": final_receipt["bridge_review_status"],
            "local_execution_status": final_receipt["local_execution_status"],
            "user_visible_target_status": final_receipt["user_visible_target_status"],
        },
    )
    return {
        "session_id": session_id,
        "round": round_number,
        "attempt_sequence": attempt_row["sequence"],
        "status": "complete",
        "collaboration_receipt": str(final_path),
        "receipt_sha256": sha256_bytes(final_path.read_bytes()),
        "duplicate_suppressed": False,
        "bridge_review_status": final_receipt["bridge_review_status"],
        "local_verification_status": final_receipt["local_verification_status"],
        "local_execution_status": final_receipt["local_execution_status"],
        "user_visible_target_status": final_receipt["user_visible_target_status"],
    }


def command_complete_session(session_id: str) -> int:
    ensure_private_bridge_root()
    ensure_bridge_docs()
    session_dir = SESSIONS / session_id
    with session_lock(session_dir):
        manifest = load_manifest(session_dir)
        if manifest.get("schema_version") in LEGACY_SCHEMA_VERSIONS:
            result = _complete_session_legacy(session_id, session_dir, manifest)
        elif manifest.get("schema_version") == SCHEMA_VERSION:
            result = _complete_session_v3(session_id, session_dir, manifest)
        else:
            raise SystemExit(f"unsupported advisory schema version: {manifest.get('schema_version')}")
    audit = build_audit()
    write_audit(audit)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _doctor_issue(code: str, message: str, *, artifact: str = "") -> dict[str, Any]:
    return {"code": code, "message": message, "artifact": artifact}


def _context_orchestration_issues(session_dir: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    context = manifest.get("context_orchestration")
    if context is None:
        return []
    if not isinstance(context, dict):
        return [_doctor_issue("CONTEXT_BINDING_INVALID", "context_orchestration must be an object")]
    required = {
        "schema_version",
        "task_id",
        "selection_identity_sha256",
        "selection_sha256",
        "selection_stored_path",
        "dispatch_path",
        "dispatch_sha256",
        "transport_adapter",
        "transport_mode",
        "transport_model",
        "transport_protocol",
        "nowledge_status",
        "writeback_policy",
    }
    missing = sorted(required - set(context))
    if missing:
        return [_doctor_issue("CONTEXT_BINDING_INVALID", f"context binding missing fields: {missing}")]
    issues: list[dict[str, Any]] = []
    try:
        selection_path = resolve_session_relative(session_dir, str(context["selection_stored_path"]))
        selection_bytes = selection_path.read_bytes()
        if sha256_bytes(selection_bytes) != context["selection_sha256"]:
            issues.append(_doctor_issue("CONTEXT_SELECTION_MISMATCH", "context selection snapshot hash differs"))
        selection_document = json.loads(selection_bytes)
        if selection_document.get("selection_identity_sha256") != context["selection_identity_sha256"]:
            issues.append(
                _doctor_issue("CONTEXT_SELECTION_MISMATCH", "context selection identity differs from manifest")
            )
        selection = selection_document.get("selection")
        if not isinstance(selection, dict) or sha256_bytes(canonical_json_bytes(selection)) != context[
            "selection_identity_sha256"
        ]:
            issues.append(
                _doctor_issue("CONTEXT_SELECTION_MISMATCH", "context selection canonical identity is invalid")
            )
    except (OSError, ValueError, json.JSONDecodeError, KeyError) as exc:
        issues.append(_doctor_issue("CONTEXT_SELECTION_MISMATCH", str(exc)))
        selection_bytes = b""
    try:
        dispatch_path = resolve_session_relative(session_dir, str(context["dispatch_path"]))
        dispatch_bytes = dispatch_path.read_bytes()
        if sha256_bytes(dispatch_bytes) != context["dispatch_sha256"]:
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "native dispatch hash differs"))
        dispatch = json.loads(dispatch_bytes)
        if dispatch.get("advisory", {}).get("session_id") != manifest.get("session_id"):
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "dispatch session identity differs"))
        transport = dispatch.get("transport", {})
        expected_transport = {
            "adapter": context["transport_adapter"],
            "mode": context["transport_mode"],
            "model": context["transport_model"],
            "protocol": context["transport_protocol"],
        }
        if not isinstance(transport, dict) or any(
            transport.get(key) != value for key, value in expected_transport.items()
        ):
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "dispatch transport identity differs"))
        input_row = dispatch.get("input", {})
        if not isinstance(input_row, dict) or input_row.get("context_selection_sha256") != sha256_bytes(
            selection_bytes
        ):
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "dispatch selection identity differs"))
        prompt_path = Path(str(input_row.get("prompt_path", ""))).expanduser().resolve()
        prompt_path.relative_to(session_dir.resolve())
        prompt_bytes = prompt_path.read_bytes()
        if (
            input_row.get("prompt_sha256") != sha256_bytes(prompt_bytes)
            or input_row.get("prompt_bytes") != len(prompt_bytes)
        ):
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "dispatch prompt identity differs"))
        images = input_row.get("images", [])
        if not isinstance(images, list):
            issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", "dispatch images must be a list"))
        else:
            for index, image_row in enumerate(images):
                if not isinstance(image_row, dict):
                    issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", f"dispatch image {index} is invalid"))
                    continue
                image_path = Path(str(image_row.get("stored_path", ""))).expanduser().resolve()
                image_path.relative_to(session_dir.resolve())
                image_bytes = image_path.read_bytes()
                if (
                    image_row.get("sha256") != sha256_bytes(image_bytes)
                    or image_row.get("bytes") != len(image_bytes)
                ):
                    issues.append(
                        _doctor_issue("NATIVE_DISPATCH_MISMATCH", f"dispatch image {index} identity differs")
                    )
    except (OSError, ValueError, json.JSONDecodeError, KeyError, AttributeError) as exc:
        issues.append(_doctor_issue("NATIVE_DISPATCH_MISMATCH", str(exc)))
    return issues


def advisory_session_doctor(session_id: str) -> dict[str, Any]:
    if Path(session_id).name != session_id or session_id in {"", ".", ".."}:
        return {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "overall": "blocked",
            "session_complete": False,
            "compatibility": "invalid",
            "issues": [_doctor_issue("SESSION_ID_INVALID", "session ID must be one path component")],
        }
    session_dir = SESSIONS / session_id
    manifest_path = session_dir / "manifest.json"
    if not manifest_path.is_file():
        return {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "overall": "blocked",
            "session_complete": False,
            "compatibility": "missing",
            "issues": [_doctor_issue("SESSION_NOT_FOUND", f"missing advisory manifest: {manifest_path}")],
        }
    issues: list[dict[str, Any]] = []
    try:
        manifest = read_json(manifest_path)
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "overall": "blocked",
            "session_complete": False,
            "compatibility": "corrupt",
            "issues": [_doctor_issue("SESSION_CORRUPT", f"cannot read advisory manifest: {exc}")],
        }
    version = manifest.get("schema_version")
    source_issues = validate_source_integrity(session_dir, all_source_rows(manifest))
    issues.extend(_doctor_issue("SOURCE_SNAPSHOT_MISMATCH", message) for message in source_issues)
    issues.extend(_context_orchestration_issues(session_dir, manifest))
    if version in LEGACY_SCHEMA_VERSIONS:
        issues.append(
            _doctor_issue(
                "LEGACY_SESSION_NO_V3_RECEIPT",
                "legacy Advisory session is readable but has no V3 identity and disposition receipt",
            )
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "session_id": session_id,
            "session_schema_version": version,
            "overall": "blocked" if source_issues else "pending",
            "session_complete": manifest.get("status") == "complete",
            "compatibility": f"legacy_v{version}",
            "bridge_review_status": "unknown",
            "local_verification_status": "unknown",
            "local_execution_status": "unknown",
            "user_visible_target_status": "unknown",
            "issues": issues,
        }
    if version != SCHEMA_VERSION:
        issues.append(_doctor_issue("SESSION_SCHEMA_UNSUPPORTED", f"unsupported advisory schema: {version}"))
    rounds = manifest.get("rounds")
    if not isinstance(rounds, list) or not rounds:
        issues.append(_doctor_issue("SESSION_CORRUPT", "advisory manifest has no rounds"))
        rounds = []
    seen_rounds: set[int] = set()
    for round_row in rounds:
        round_number = round_row.get("round") if isinstance(round_row, dict) else None
        if not isinstance(round_number, int) or round_number < 1 or round_number in seen_rounds:
            issues.append(_doctor_issue("ROUND_IDENTITY_INVALID", f"invalid or duplicate round: {round_number}"))
            continue
        seen_rounds.add(round_number)
        prompt_rel = str(round_row.get("prompt", ""))
        request_rel = str(round_row.get("request_receipt", ""))
        try:
            prompt_path = resolve_session_relative(session_dir, prompt_rel)
            request_path = resolve_session_relative(session_dir, request_rel)
            request = read_verified_receipt(request_path)
            prompt_bytes = prompt_path.read_bytes()
            if request["prompt_sha256"] != sha256_bytes(prompt_bytes) or request["prompt_bytes"] != len(prompt_bytes):
                issues.append(
                    _doctor_issue("PROMPT_HASH_MISMATCH", f"round {round_number} prompt differs from request receipt")
                )
        except (ValueError, OSError, BridgeError) as exc:
            issues.append(
                _doctor_issue(getattr(exc, "code", "REQUEST_RECEIPT_INVALID"), str(exc), artifact=request_rel)
            )
        attempts = round_row.get("attempts", [])
        if not isinstance(attempts, list):
            issues.append(_doctor_issue("SESSION_CORRUPT", f"round {round_number} attempts is not a list"))
            continue
        sequences = [row.get("sequence") for row in attempts if isinstance(row, dict)]
        if len(sequences) != len(set(sequences)):
            issues.append(_doctor_issue("ADVISORY_ATTEMPT_CONFLICT", f"round {round_number} has duplicate attempts"))
    final_receipt: dict[str, Any] | None = None
    decision_source: dict[str, Any] = {}
    current_round = int(manifest.get("current_round", 0) or 0)
    current_row = next((row for row in rounds if isinstance(row, dict) and row.get("round") == current_round), None)
    if isinstance(current_row, dict) and current_row.get("attempts"):
        try:
            attempt_row, directory = active_attempt(session_dir, current_row)
            response_receipt_path = resolve_session_relative(
                session_dir, str(attempt_row.get("response_receipt", ""))
            )
            response_receipt = read_verified_receipt(response_receipt_path, require_response=True)
            response_path = resolve_session_relative(session_dir, str(attempt_row.get("response", "")))
            response_bytes = response_path.read_bytes()
            if response_receipt["response_sha256"] != sha256_bytes(response_bytes) or response_receipt[
                "response_bytes"
            ] != len(response_bytes):
                issues.append(_doctor_issue("RESPONSE_HASH_MISMATCH", "active response differs from its receipt"))
            evidence_rel = str(response_receipt.get("route_details", {}).get("model_identity_evidence_path", ""))
            if response_receipt.get("model_identity_evidence_sha256"):
                evidence_path = resolve_session_relative(session_dir, evidence_rel)
                if sha256_bytes(evidence_path.read_bytes()) != response_receipt["model_identity_evidence_sha256"]:
                    issues.append(
                        _doctor_issue("MODEL_IDENTITY_EVIDENCE_MISMATCH", "model identity evidence differs")
                    )
            if manifest.get("require_model_match"):
                try:
                    validate_receipt(response_receipt, require_response=True, require_model_match=True)
                except BridgeError as exc:
                    issues.append(_doctor_issue(exc.code, str(exc)))
                if UNKNOWN_IDENTITY in {
                    response_receipt.get("conversation_id"),
                    response_receipt.get("response_message_id"),
                }:
                    issues.append(
                        _doctor_issue(
                            "ADVISORY_MESSAGE_IDENTITY_MISSING",
                            "required-model response lacks conversation or response message identity",
                        )
                    )
            if manifest.get("status") in {"reviewed", "complete"}:
                decision_rel = str(attempt_row.get("decision", ""))
                decision_path = resolve_session_relative(session_dir, decision_rel)
                decision = read_json(decision_path)
                decision_input = validate_persisted_decision(decision)
                decision_source = {
                    "bridge_review_status": _bridge_status_for_disposition(decision_input["disposition"]),
                    "local_verification_status": decision_input["local_verification_status"],
                    "local_execution_status": decision_input["local_execution_status"],
                    "user_visible_target_status": decision_input["user_visible_target_status"],
                }
            if manifest.get("status") == "complete":
                final_path = directory / "collaboration_receipt.json"
                final_receipt = read_verified_receipt(
                    final_path,
                    require_response=True,
                    require_model_match=bool(manifest.get("require_model_match", False)),
                )
                if attempt_row.get("collaboration_receipt") != rel(final_path, session_dir):
                    issues.append(
                        _doctor_issue("FINAL_RECEIPT_STATE_MISMATCH", "manifest does not point to final receipt")
                    )
                if final_receipt.get("receipt_contract_version") == "3.1":
                    decision_bytes = decision_path.read_bytes()
                    if (
                        final_receipt.get("decision_sha256") != sha256_bytes(decision_bytes)
                        or final_receipt.get("decision_bytes") != len(decision_bytes)
                    ):
                        issues.append(
                            _doctor_issue(
                                "ADVISORY_DECISION_IDENTITY_MISMATCH",
                                "final receipt decision identity differs from decision.json",
                            )
                        )
                    evidence_path = resolve_session_relative(
                        session_dir,
                        str(final_receipt.get("route_details", {}).get("evidence_manifest_path", "")),
                    )
                    if not verify_detached_hash(evidence_path):
                        raise BridgeError(
                            "EVIDENCE_MANIFEST_HASH_MISMATCH",
                            "final evidence manifest checksum differs",
                        )
                    evidence_bytes = evidence_path.read_bytes()
                    if (
                        final_receipt.get("evidence_manifest_sha256") != sha256_bytes(evidence_bytes)
                        or final_receipt.get("evidence_manifest_bytes") != len(evidence_bytes)
                    ):
                        raise BridgeError(
                            "EVIDENCE_MANIFEST_HASH_MISMATCH",
                            "final evidence manifest identity differs",
                        )
                    final_evidence = read_json(evidence_path)
                    validate_evidence_manifest(final_evidence, receipt=final_receipt)
                    manifest_roles = {
                        (str(entry["evidence_role"]), str(entry["sha256"]))
                        for entry in final_evidence["entries"]
                    }
                    if ("decision", sha256_bytes(decision_bytes)) not in manifest_roles:
                        issues.append(
                            _doctor_issue(
                                "ADVISORY_DECISION_EVIDENCE_MISSING",
                                "final evidence manifest does not bind decision.json",
                            )
                        )
                    evidence_by_role = decision.get("evidence_by_role", {})
                    if isinstance(evidence_by_role, dict):
                        for role, row in evidence_by_role.items():
                            if not isinstance(row, dict) or not row.get("sha256"):
                                continue
                            role_path = resolve_session_relative(session_dir, str(row.get("path", "")))
                            role_bytes = role_path.read_bytes()
                            if (
                                sha256_bytes(role_bytes) != row.get("sha256")
                                or len(role_bytes) != row.get("bytes")
                                or (str(role), str(row["sha256"])) not in manifest_roles
                            ):
                                issues.append(
                                    _doctor_issue(
                                        "DECISION_EVIDENCE_MISMATCH",
                                        f"{role} evidence differs or is not bound by the final manifest",
                                    )
                                )
                    attempt_manifest_path = resolve_session_relative(
                        session_dir,
                        str(final_receipt.get("route_details", {}).get("attempt_manifest_path", "")),
                    )
                    if not verify_detached_hash(attempt_manifest_path):
                        raise BridgeError(
                            "ATTEMPT_MANIFEST_HASH_MISMATCH",
                            "attempt manifest checksum differs",
                        )
                    attempt_manifest_bytes = attempt_manifest_path.read_bytes()
                    if (
                        final_receipt.get("attempt_manifest_sha256")
                        != sha256_bytes(attempt_manifest_bytes)
                        or final_receipt.get("attempt_manifest_bytes") != len(attempt_manifest_bytes)
                    ):
                        raise BridgeError(
                            "ATTEMPT_MANIFEST_HASH_MISMATCH",
                            "attempt manifest identity differs",
                        )
                    attempt_manifest = read_json(attempt_manifest_path)
                    validate_attempt_manifest(attempt_manifest, receipt=final_receipt)
                    actual_attempts = []
                    for row in current_row.get("attempts", []):
                        row_path = resolve_session_relative(
                            session_dir,
                            str(row.get("response_receipt", "")),
                        )
                        row_receipt = read_verified_receipt(row_path, require_response=True)
                        actual_attempts.append(
                            {
                                "attempt_id": row_receipt["attempt_id"],
                                "attempt_sequence": row_receipt["attempt_sequence"],
                                "receipt_sha256": sha256_bytes(row_path.read_bytes()),
                                "previous_attempt_receipt_sha256": row_receipt.get(
                                    "previous_attempt_receipt_sha256",
                                    "",
                                ),
                                "exchange_status": row_receipt.get(
                                    "exchange_status",
                                    row_receipt.get("status"),
                                ),
                                "response_sha256": row_receipt["response_sha256"],
                                "response_bytes": row_receipt["response_bytes"],
                                "advisory_observed_model": row_receipt["advisory_observed_model"],
                                "conversation_id": row_receipt["conversation_id"],
                                "response_message_id": row_receipt["response_message_id"],
                            }
                        )
                    verify_receipt_bundle(
                        final_receipt,
                        decision_path=decision_path,
                        evidence_manifest_path=evidence_path,
                        attempt_manifest_path=attempt_manifest_path,
                        actual_attempts=actual_attempts,
                        decision_validator=lambda payload: validate_persisted_decision(
                            dict(payload),
                            receipt=final_receipt,
                        ),
                        require_model_match=bool(manifest.get("require_model_match", False)),
                    )
        except (ValueError, OSError, KeyError, BridgeError) as exc:
            issues.append(_doctor_issue(getattr(exc, "code", "SESSION_CORRUPT"), str(exc)))
    elif manifest.get("status") in {"awaiting_review", "reviewed", "complete"}:
        issues.append(_doctor_issue("RESPONSE_IDENTITY_MISSING", "session status requires a response attempt"))
    session_complete = manifest.get("status") == "complete" and final_receipt is not None and not issues
    overall = "blocked" if issues else ("pass" if session_complete else "pending")
    source = final_receipt or decision_source
    return {
        "schema_version": SCHEMA_VERSION,
        "session_id": session_id,
        "session_schema_version": version,
        "overall": overall,
        "session_complete": session_complete,
        "compatibility": "v3",
        "bridge_review_status": source.get("bridge_review_status", manifest.get("status", "unknown")),
        "local_verification_status": source.get("local_verification_status", "not_started"),
        "local_execution_status": source.get("local_execution_status", "not_started"),
        "user_visible_target_status": source.get("user_visible_target_status", "not_started"),
        "issues": issues,
    }


def command_doctor(args: argparse.Namespace) -> int:
    result = advisory_session_doctor(args.session_id)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result["overall"] == "pass":
        return 0
    return 2 if result["overall"] == "blocked" else 1


def command_audit(args: argparse.Namespace) -> int:
    ensure_private_bridge_root()
    if args.complete_session:
        return command_complete_session(args.complete_session)
    result = build_audit()
    write_audit(result)
    print(
        json.dumps(
            {
                "overall_status": result["overall_status"],
                "session_count": result["session_count"],
                "active_session_count": result["active_session_count"],
                "json": str(OUT_JSON),
                "markdown": str(OUT_MD),
            },
            ensure_ascii=False,
        )
    )
    return 0 if result["overall_status"] == "pass" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage Codex-controlled ChatGPT advisory file-exchange sessions.")
    sub = parser.add_subparsers(dest="command", required=True)

    bootstrap = sub.add_parser("bootstrap", help="Create bridge directories and readme, then audit.")
    bootstrap.set_defaults(func=command_bootstrap)

    new = sub.add_parser("new", help="Create a new advisory session and round-1 prompt.")
    new.add_argument("--slug", default="", help="Short session slug.")
    new.add_argument("--objective", required=True, help="Objective to ask ChatGPT about.")
    new.add_argument("--question", default="", help="Specific round-1 question.")
    new.add_argument(
        "--advisory-model",
        default=UNKNOWN_IDENTITY,
        help="Requested ChatGPT model/tier; use an exact visible label when the task requires one.",
    )
    new.add_argument("--reasoning-effort", default=UNKNOWN_IDENTITY)
    new.add_argument(
        "--require-model-match",
        action="store_true",
        help="Block completion unless observed model evidence matches --advisory-model.",
    )
    new.add_argument("--source", action="append", default=[], help="Text file to copy into the packet; repeatable.")
    new.add_argument(
        "--allow-empty", action="store_true", help="Allow packet_ready even when requested sources are all blocked."
    )
    new.set_defaults(func=command_new)

    record = sub.add_parser("record-response", help="Record a ChatGPT answer from a local text/markdown file.")
    record.add_argument("--session-id", required=True)
    record.add_argument("--round", type=int, default=0)
    record.add_argument("--from-file", required=True)
    record.add_argument("--observed-model", default=UNKNOWN_IDENTITY)
    record.add_argument(
        "--model-identity-source",
        default=UNKNOWN_IDENTITY,
        choices=[
            "unknown",
            "browser_dom",
            "screenshot",
            "manual_visual_confirmation",
            "api_metadata",
        ],
    )
    record.add_argument("--model-identity-evidence", default="")
    record.add_argument("--conversation-id", default=UNKNOWN_IDENTITY)
    record.add_argument("--response-message-id", default=UNKNOWN_IDENTITY)
    record.add_argument(
        "--force",
        action="store_true",
        help="Legacy V2 only. V3 always creates a new immutable attempt and never replaces prior bytes.",
    )
    record.set_defaults(func=command_record_response)

    decide = sub.add_parser("decide", help="Record an immutable structured disposition for the active response.")
    decide.add_argument("--session-id", required=True)
    decide.add_argument("--round", type=int, default=0)
    decide.add_argument("--from-file", required=True, help="V3 decision JSON file.")
    decide.add_argument("--local-verification-evidence", default="")
    decide.add_argument("--execution-authorization-evidence", default="")
    decide.add_argument("--local-execution-evidence", default="")
    decide.add_argument("--user-acceptance-evidence", default="")
    decide.set_defaults(func=command_decide)

    doctor = sub.add_parser("doctor", help="Verify one Advisory session without probing global route health.")
    doctor.add_argument("--session-id", required=True)
    doctor.set_defaults(func=command_doctor)

    next_round = sub.add_parser("next-round", help="Create the next-round prompt after a response/intake exists.")
    next_round.add_argument("--session-id", required=True)
    next_round.add_argument("--focus", required=True)
    next_round.add_argument("--question", default="")
    next_round.add_argument(
        "--source", action="append", default=[], help="Text file to snapshot for this round; repeatable."
    )
    next_round.add_argument(
        "--allow-empty", action="store_true", help="Allow packet_ready even when requested sources are all blocked."
    )
    next_round.set_defaults(func=command_next_round)

    export = sub.add_parser(
        "export-message", help="Export a single paste-ready ChatGPT message with screened file contents inlined."
    )
    export.add_argument("--session-id", required=True)
    export.add_argument("--round", type=int, default=0)
    export.add_argument("--out", default="")
    export.set_defaults(func=command_export_message)

    audit = sub.add_parser("audit", help="Refresh audit artifacts or close a reviewed Advisory session.")
    audit.add_argument(
        "--complete-session",
        default="",
        help="Mark a reviewed response/intake round complete after validating its artifacts.",
    )
    audit.set_defaults(func=command_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
