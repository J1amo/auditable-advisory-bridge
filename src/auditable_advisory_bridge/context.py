"""Deterministic context selection for audited ChatGPT Web reviews.

Codex remains responsible for choosing current local files and historical
Nowledge context.  This module freezes that selection, creates a normal
Advisory session, and emits one dispatch envelope that can be consumed either
by a native Codex child model or the project-private source transport.  It does
not install, start, or authenticate a transport as a side effect of selection.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import advisory
from .config import state_root, validate_private_state_root
from .receipts import UNKNOWN_IDENTITY, canonical_json_bytes, sha256_bytes
from .security import MAX_SOURCE_BYTES, block_reason
from .state import BridgeError, atomic_write_bytes, read_json, session_lock, utc_now, write_json

CONTEXT_ROOT = state_root() / "context"
MAX_TOTAL_CONTEXT_BYTES = 2_500_000
MAX_IMAGE_BYTES = 15_000_000
MAX_TOTAL_IMAGE_BYTES = 30_000_000
MAX_IMAGE_COUNT = 10
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$")
KFS_ROOTS = frozenset(
    {
        "/artifacts",
        "/context",
        "/memories",
        "/sources",
        "/threads",
        "/wiki",
        "/working-memory",
    }
)
SOURCE_VISIBILITIES = frozenset({"PUBLIC", "PRIVATE", "UNPUBLISHED", "INTERNAL"})
DISCLOSURE_REQUIRED_VISIBILITIES = frozenset({"PRIVATE", "UNPUBLISHED", "INTERNAL"})

SPEC_FIELDS = frozenset(
    {
        "schema_version",
        "task_id",
        "objective",
        "question",
        "project_root",
        "project_map",
        "local_sources",
        "local_images",
        "nowledge",
        "advisory",
    }
)
PROJECT_MAP_FIELDS = frozenset({"path", "version", "reason", "required"})
LOCAL_SOURCE_FIELDS = frozenset({"path", "reason", "map_reference", "required"})
LOCAL_IMAGE_FIELDS = frozenset(
    {
        "path",
        "reason",
        "map_reference",
        "required",
        "source_visibility",
        "disclosure_approval_ref",
        "detail",
    }
)
NOWLEDGE_FIELDS = frozenset(
    {"mode", "space_id", "source_visibility", "disclosure_approval_ref", "queries"}
)
NOWLEDGE_QUERY_FIELDS = frozenset({"query", "root", "limit", "reason"})
ADVISORY_FIELDS = frozenset(
    {"model", "reasoning_effort", "require_model_match", "transport", "writeback"}
)
TRANSPORT_FIELDS = frozenset({"adapter", "mode", "model", "protocol", "entrypoint"})
WRITEBACK_FIELDS = frozenset({"policy", "space_id"})
NATIVE_METADATA_FIELDS = frozenset(
    {
        "schema_version",
        "transport",
        "adapter",
        "transport_mode",
        "protocol",
        "observed_model",
        "actual_model_tier",
        "tier_selection_verified",
        "model_evidence_description",
        "codex_child_thread_id",
        "codex_child_turn_id",
        "provider_conversation_id",
        "provider_response_message_id",
        "dispatch_sha256",
        "prompt_sha256",
        "response_sha256",
    }
)
NATIVE_METADATA_REQUIRED = NATIVE_METADATA_FIELDS - {
    "provider_conversation_id",
    "provider_response_message_id",
}


def _closed_object(value: Any, *, fields: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label} must be an object")
    extras = sorted(set(value) - fields)
    if extras:
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label} has unknown fields: {extras}")
    return value


def _text(value: Any, *, label: str, required: bool = True) -> str:
    if not isinstance(value, str) or (required and not value.strip()):
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label} must be a non-empty string")
    if any(character in value for character in ("\x00", "\r")):
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label} contains an invalid control character")
    return value.strip()


def _read_screened_bytes(path: Path, *, label: str, check_path: bool = True) -> tuple[bytes, str]:
    source = path.expanduser().resolve()
    if not source.is_file():
        raise BridgeError("CONTEXT_SOURCE_MISSING", f"{label} is missing or not a file: {source}")
    data = source.read_bytes()
    if not data or len(data) > MAX_SOURCE_BYTES:
        raise BridgeError(
            "CONTEXT_SOURCE_BLOCKED",
            f"{label} must be non-empty and no larger than {MAX_SOURCE_BYTES} bytes: {source}",
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BridgeError("CONTEXT_SOURCE_BLOCKED", f"{label} is not UTF-8 text: {source}") from exc
    reason = block_reason(source, text, check_path=check_path)
    if reason:
        raise BridgeError("CONTEXT_SOURCE_BLOCKED", f"{label} is blocked: {reason}")
    return data, text


def _read_spec(path: Path) -> tuple[bytes, dict[str, Any]]:
    source = path.expanduser().resolve()
    data, text = _read_screened_bytes(source, label="context spec")
    try:
        spec = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BridgeError("CONTEXT_SPEC_INVALID", f"context spec is not valid JSON: {exc}") from exc
    spec = _closed_object(spec, fields=SPEC_FIELDS, label="context spec")
    if spec.get("schema_version") != 1:
        raise BridgeError("CONTEXT_SPEC_INVALID", "context spec schema_version must equal 1")
    return data, spec


def _resolve_project_path(project_root: Path, value: str, *, label: str) -> tuple[Path, str]:
    candidate = Path(value).expanduser()
    resolved = (candidate if candidate.is_absolute() else project_root / candidate).resolve()
    try:
        relative = resolved.relative_to(project_root).as_posix()
    except ValueError as exc:
        raise BridgeError("CONTEXT_PATH_ESCAPE", f"{label} is outside project_root: {resolved}") from exc
    return resolved, relative


def _local_selection(
    project_root: Path,
    value: Any,
    *,
    fields: frozenset[str],
    label: str,
    kind: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    row = _closed_object(value, fields=fields, label=label)
    path_value = _text(row.get("path"), label=f"{label}.path")
    reason = _text(row.get("reason"), label=f"{label}.reason")
    required = row.get("required", True)
    if not isinstance(required, bool):
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label}.required must be a boolean")
    path, relative = _resolve_project_path(project_root, path_value, label=label)
    try:
        data, _text_value = _read_screened_bytes(path, label=label)
    except BridgeError as exc:
        if required:
            raise
        return None, {"kind": kind, "path": relative, "code": exc.code, "message": str(exc)}
    public = {
        "kind": kind,
        "project_relative_path": relative,
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "reason": reason,
        "map_reference": str(row.get("map_reference", "")),
    }
    if kind == "project_map":
        public["version"] = str(row.get("version", ""))
    return {"absolute_path": path, "public": public}, None


def _image_media_type(data: bytes, path: Path) -> tuple[str, str]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif", ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", ".webp"
    raise BridgeError(
        "CONTEXT_IMAGE_BLOCKED",
        f"image is not a supported PNG, JPEG, GIF, or WebP file: {path}",
    )


def _local_image_selection(
    project_root: Path,
    value: Any,
    *,
    label: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    row = _closed_object(value, fields=LOCAL_IMAGE_FIELDS, label=label)
    path_value = _text(row.get("path"), label=f"{label}.path")
    reason = _text(row.get("reason"), label=f"{label}.reason")
    required = row.get("required", True)
    if not isinstance(required, bool):
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label}.required must be a boolean")
    visibility = str(row.get("source_visibility", "INTERNAL")).upper()
    if visibility not in SOURCE_VISIBILITIES:
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label}.source_visibility is invalid")
    approval_ref = str(row.get("disclosure_approval_ref", "")).strip()
    if visibility in DISCLOSURE_REQUIRED_VISIBILITIES and not approval_ref:
        raise BridgeError(
            "DISCLOSURE_APPROVAL_REQUIRED",
            f"{visibility} image selection requires disclosure_approval_ref",
        )
    detail = str(row.get("detail", "auto"))
    if detail not in {"auto", "low", "high", "original"}:
        raise BridgeError("CONTEXT_SPEC_INVALID", f"{label}.detail is invalid")
    path, relative = _resolve_project_path(project_root, path_value, label=label)
    try:
        if not path.is_file():
            raise BridgeError("CONTEXT_SOURCE_MISSING", f"{label} is missing or not a file: {path}")
        data = path.read_bytes()
        if not data or len(data) > MAX_IMAGE_BYTES:
            raise BridgeError(
                "CONTEXT_IMAGE_BLOCKED",
                f"{label} must be non-empty and no larger than {MAX_IMAGE_BYTES} bytes: {path}",
            )
        path_reason = block_reason(path, "", check_path=True)
        if path_reason:
            raise BridgeError("CONTEXT_IMAGE_BLOCKED", f"{label} path is blocked: {path_reason}")
        media_type, suffix = _image_media_type(data, path)
    except (OSError, BridgeError) as exc:
        if required:
            if isinstance(exc, BridgeError):
                raise
            raise BridgeError("CONTEXT_SOURCE_MISSING", f"cannot read {label}: {path}: {exc}") from exc
        code = exc.code if isinstance(exc, BridgeError) else "CONTEXT_SOURCE_MISSING"
        return None, {"kind": "local_image", "path": relative, "code": code, "message": str(exc)}
    public = {
        "kind": "local_image",
        "project_relative_path": relative,
        "media_type": media_type,
        "detail": detail,
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "reason": reason,
        "map_reference": str(row.get("map_reference", "")),
        "source_visibility": visibility,
        "disclosure_approval_ref": approval_ref,
        "content_screening": "binary_signature_and_explicit_visibility_only",
    }
    return {"data": data, "suffix": suffix, "public": public}, None


def run_nmem_json(command: list[str]) -> dict[str, Any]:
    try:
        completed = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BridgeError("NOWLEDGE_UNAVAILABLE", f"Nowledge command failed: {exc}") from exc
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout).strip().replace("\x00", "")[:600]
        raise BridgeError("NOWLEDGE_UNAVAILABLE", f"Nowledge command failed: {message}")
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise BridgeError("NOWLEDGE_RESPONSE_INVALID", "Nowledge returned non-JSON output") from exc
    if not isinstance(payload, dict):
        raise BridgeError("NOWLEDGE_RESPONSE_INVALID", "Nowledge response must be an object")
    return payload


def _kfs_path_within(path: str, root: str) -> bool:
    return path == root or path.startswith(f"{root.rstrip('/')}/")


def _retrieve_nowledge(
    value: Any,
    *,
    nmem_bin: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    config = _closed_object(value or {}, fields=NOWLEDGE_FIELDS, label="nowledge")
    mode = str(config.get("mode", "off")).lower()
    if mode not in {"off", "optional", "required"}:
        raise BridgeError("CONTEXT_SPEC_INVALID", "nowledge.mode must be off, optional, or required")
    space_id = _text(config.get("space_id", "default"), label="nowledge.space_id")
    if space_id != "default":
        raise BridgeError(
            "NOWLEDGE_SPACE_UNSUPPORTED",
            "the current KFS CLI cannot bind recall to a non-default Space; refusing to imply that it can",
        )
    visibility = str(config.get("source_visibility", "PUBLIC")).upper()
    if visibility not in SOURCE_VISIBILITIES:
        raise BridgeError("CONTEXT_SPEC_INVALID", "nowledge.source_visibility is invalid")
    approval_ref = str(config.get("disclosure_approval_ref", "")).strip()
    if mode != "off" and visibility in DISCLOSURE_REQUIRED_VISIBILITIES and not approval_ref:
        raise BridgeError(
            "DISCLOSURE_APPROVAL_REQUIRED",
            f"{visibility} Nowledge context requires disclosure_approval_ref",
        )
    queries = config.get("queries", [])
    if not isinstance(queries, list):
        raise BridgeError("CONTEXT_SPEC_INVALID", "nowledge.queries must be a list")
    if mode != "off" and not queries:
        raise BridgeError("CONTEXT_SPEC_INVALID", "enabled Nowledge retrieval requires at least one query")
    public: dict[str, Any] = {
        "mode": mode,
        "space_id": space_id,
        "source_visibility": visibility,
        "disclosure_approval_ref": approval_ref,
        "status": "not_requested" if mode == "off" else "available",
        "queries": [],
        "selected": [],
        "gaps": [],
    }
    selected_bodies: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    if mode == "off":
        return public, selected_bodies
    any_query_failed = False
    for index, raw_query in enumerate(queries):
        query = _closed_object(raw_query, fields=NOWLEDGE_QUERY_FIELDS, label=f"nowledge.queries[{index}]")
        query_text = _text(query.get("query"), label=f"nowledge.queries[{index}].query")
        root = str(query.get("root", "/memories")).rstrip("/") or "/"
        if root not in KFS_ROOTS:
            raise BridgeError("CONTEXT_SPEC_INVALID", f"unsupported Nowledge KFS root: {root}")
        reason = _text(query.get("reason"), label=f"nowledge.queries[{index}].reason")
        limit = query.get("limit", 5)
        if not isinstance(limit, int) or not 1 <= limit <= 20:
            raise BridgeError("CONTEXT_SPEC_INVALID", "Nowledge query limit must be between 1 and 20")
        query_public = {"query": query_text, "root": root, "limit": limit, "reason": reason}
        public["queries"].append(query_public)
        try:
            recall = run_nmem_json([nmem_bin, "--json", "fs", "recall", query_text, "--in", root, "-k", str(limit)])
            paths = recall.get("paths")
            if not isinstance(paths, list):
                raise BridgeError("NOWLEDGE_RESPONSE_INVALID", "KFS recall response lacks a paths list")
            if not paths:
                raise BridgeError("NOWLEDGE_CONTEXT_MISSING", f"no Nowledge result for query: {query_text}")
            for result in paths[:limit]:
                if not isinstance(result, dict) or not isinstance(result.get("path"), str):
                    raise BridgeError("NOWLEDGE_RESPONSE_INVALID", "KFS recall result has no path")
                kfs_path = str(result["path"])
                if not _kfs_path_within(kfs_path, root):
                    raise BridgeError("NOWLEDGE_PATH_ESCAPE", f"KFS result escapes requested root: {kfs_path}")
                if kfs_path in seen_paths:
                    continue
                fetched = run_nmem_json([nmem_bin, "--json", "fs", "cat", kfs_path])
                body = fetched.get("body")
                if not isinstance(body, str) or not body.strip():
                    raise BridgeError("NOWLEDGE_RESPONSE_INVALID", f"KFS file has no body: {kfs_path}")
                body_bytes = body.encode("utf-8")
                if len(body_bytes) > MAX_SOURCE_BYTES:
                    raise BridgeError("NOWLEDGE_CONTEXT_BLOCKED", f"KFS file exceeds size limit: {kfs_path}")
                secret_reason = block_reason(Path("<nowledge>"), body, check_path=False)
                if secret_reason:
                    raise BridgeError("NOWLEDGE_CONTEXT_BLOCKED", f"KFS file is blocked: {secret_reason}")
                row = {
                    "path": kfs_path,
                    "bytes": len(body_bytes),
                    "sha256": sha256_bytes(body_bytes),
                    "query": query_text,
                    "root": root,
                    "reason": reason,
                }
                public["selected"].append(row)
                selected_bodies.append({**row, "body": body})
                seen_paths.add(kfs_path)
        except BridgeError as exc:
            any_query_failed = True
            gap = {"query": query_text, "root": root, "code": exc.code, "message": str(exc)}
            public["gaps"].append(gap)
            if mode == "required":
                raise BridgeError(
                    "NOWLEDGE_REQUIRED_MISSING",
                    f"required Nowledge context is incomplete: {query_text}: {exc}",
                ) from exc
    total_bytes = sum(int(row["bytes"]) for row in public["selected"])
    if total_bytes > MAX_TOTAL_CONTEXT_BYTES:
        raise BridgeError(
            "NOWLEDGE_CONTEXT_TOO_LARGE",
            f"selected Nowledge context exceeds {MAX_TOTAL_CONTEXT_BYTES} bytes",
        )
    if not public["selected"]:
        public["status"] = "unavailable"
    elif any_query_failed:
        public["status"] = "partial"
    return public, selected_bodies


def _nowledge_markdown(nowledge: dict[str, Any], bodies: list[dict[str, Any]]) -> bytes:
    lines = [
        "# Selected Nowledge Context",
        "",
        f"Mode: `{nowledge['mode']}`",
        f"Status: `{nowledge['status']}`",
        f"Space: `{nowledge['space_id']}`",
        "",
        "These snapshots are historical context. Local project files remain current truth.",
        "Nowledge availability is not evidence that the advisory transport completed.",
        "",
    ]
    if not bodies:
        lines.extend(["- No Nowledge body was selected.", ""])
    for row in bodies:
        body = str(row["body"])
        fence = advisory.markdown_fence_for(body)
        framing = "" if body.endswith("\n") else "\n"
        lines.extend(
            [
                f"## `{row['path']}`",
                "",
                f"Selection reason: {row['reason']}",
                f"Query: `{row['query']}`",
                f"Snapshot bytes: {row['bytes']}; SHA-256: `{row['sha256']}`",
                "",
                f"{fence}md",
                f"{body}{framing}{fence}",
                "",
            ]
        )
    if nowledge["gaps"]:
        lines.extend(["## Retrieval Gaps", ""])
        for gap in nowledge["gaps"]:
            lines.append(f"- `{gap['code']}` for `{gap['query']}`: {gap['message']}")
        lines.append("")
    return ("\n".join(lines).rstrip() + "\n").encode("utf-8")


def _write_exact(path: Path, data: bytes) -> None:
    if path.exists():
        if path.read_bytes() != data:
            raise BridgeError("CONTEXT_IDEMPOTENCY_CONFLICT", f"existing context artifact differs: {path}")
        return
    atomic_write_bytes(path, data)


def _prepare(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    validate_private_state_root(CONTEXT_ROOT)
    spec_path = Path(args.spec).expanduser().resolve()
    spec_bytes, spec = _read_spec(spec_path)
    task_id = _text(spec.get("task_id"), label="task_id")
    if not TASK_ID_RE.fullmatch(task_id):
        raise BridgeError("CONTEXT_SPEC_INVALID", "task_id format is invalid")
    objective = _text(spec.get("objective"), label="objective")
    question = _text(spec.get("question", ""), label="question", required=False)
    project_value = _text(spec.get("project_root"), label="project_root")
    project_root = Path(project_value).expanduser()
    project_root = (project_root if project_root.is_absolute() else spec_path.parent / project_root).resolve()
    if not project_root.is_dir():
        raise BridgeError("CONTEXT_PROJECT_MISSING", f"project_root is not a directory: {project_root}")

    local_internal: list[dict[str, Any]] = []
    local_public: list[dict[str, Any]] = []
    local_gaps: list[dict[str, Any]] = []
    local_images_internal: list[dict[str, Any]] = []
    local_images_public: list[dict[str, Any]] = []
    project_map_public: dict[str, Any] | None = None
    project_map = spec.get("project_map")
    if project_map is not None:
        selected, gap = _local_selection(
            project_root,
            project_map,
            fields=PROJECT_MAP_FIELDS,
            label="project_map",
            kind="project_map",
        )
        if selected is not None:
            local_internal.append(selected)
            project_map_public = selected["public"]
        if gap is not None:
            local_gaps.append(gap)
    local_sources = spec.get("local_sources", [])
    if not isinstance(local_sources, list):
        raise BridgeError("CONTEXT_SPEC_INVALID", "local_sources must be a list")
    for index, value in enumerate(local_sources):
        selected, gap = _local_selection(
            project_root,
            value,
            fields=LOCAL_SOURCE_FIELDS,
            label=f"local_sources[{index}]",
            kind="local_file",
        )
        if selected is not None:
            local_internal.append(selected)
            local_public.append(selected["public"])
        if gap is not None:
            local_gaps.append(gap)
    local_images = spec.get("local_images", [])
    if not isinstance(local_images, list) or len(local_images) > MAX_IMAGE_COUNT:
        raise BridgeError(
            "CONTEXT_SPEC_INVALID",
            f"local_images must be a list with no more than {MAX_IMAGE_COUNT} entries",
        )
    for index, value in enumerate(local_images):
        selected_image, gap = _local_image_selection(
            project_root,
            value,
            label=f"local_images[{index}]",
        )
        if selected_image is not None:
            local_images_internal.append(selected_image)
            local_images_public.append(selected_image["public"])
        if gap is not None:
            local_gaps.append(gap)
    if sum(len(row["data"]) for row in local_images_internal) > MAX_TOTAL_IMAGE_BYTES:
        raise BridgeError(
            "CONTEXT_IMAGE_BLOCKED",
            f"selected image bytes exceed the {MAX_TOTAL_IMAGE_BYTES}-byte total limit",
        )

    nowledge, nowledge_bodies = _retrieve_nowledge(spec.get("nowledge", {}), nmem_bin=args.nmem_bin)
    advisory_config = _closed_object(spec.get("advisory"), fields=ADVISORY_FIELDS, label="advisory")
    transport = _closed_object(
        advisory_config.get("transport"), fields=TRANSPORT_FIELDS, label="advisory.transport"
    )
    adapter = _text(transport.get("adapter"), label="advisory.transport.adapter")
    transport_mode = _text(transport.get("mode"), label="advisory.transport.mode")
    transport_model = _text(transport.get("model"), label="advisory.transport.model")
    protocol = _text(transport.get("protocol"), label="advisory.transport.protocol")
    transport_entrypoint = _text(
        transport.get("entrypoint", "native-child"),
        label="advisory.transport.entrypoint",
    )
    if adapter != "codex-chatgpt-web":
        raise BridgeError("CONTEXT_SPEC_INVALID", "the native context route supports codex-chatgpt-web only")
    if transport_mode != "browser-only":
        raise BridgeError(
            "CONTEXT_SPEC_INVALID",
            "audited native Advisory dispatch requires browser-only mode; local tools remain owned by Codex",
        )
    if not transport_model.startswith("chatgpt-web/"):
        raise BridgeError("CONTEXT_SPEC_INVALID", "native transport model must use the chatgpt-web/ namespace")
    if protocol not in {"compatibility-v1", "native"}:
        raise BridgeError("CONTEXT_SPEC_INVALID", "unsupported native subagent protocol")
    if transport_entrypoint not in {"native-child", "managed-source"}:
        raise BridgeError(
            "CONTEXT_SPEC_INVALID",
            "advisory.transport.entrypoint must be native-child or managed-source",
        )
    transport_kind = (
        "codex_native_subagent" if transport_entrypoint == "native-child" else "source_managed_responses"
    )
    requested_model = _text(
        advisory_config.get("model", transport_model), label="advisory.model"
    )
    if requested_model != transport_model:
        raise BridgeError(
            "CONTEXT_SPEC_INVALID",
            "advisory.model must exactly match advisory.transport.model for a native child dispatch",
        )
    reasoning_effort = _text(
        advisory_config.get("reasoning_effort", UNKNOWN_IDENTITY),
        label="advisory.reasoning_effort",
    )
    require_model_match = advisory_config.get("require_model_match", False)
    if not isinstance(require_model_match, bool):
        raise BridgeError("CONTEXT_SPEC_INVALID", "advisory.require_model_match must be a boolean")
    writeback = _closed_object(
        advisory_config.get("writeback", {"policy": "disabled", "space_id": nowledge["space_id"]}),
        fields=WRITEBACK_FIELDS,
        label="advisory.writeback",
    )
    writeback_policy = str(writeback.get("policy", "disabled"))
    if writeback_policy not in {"disabled", "reviewed_candidates"}:
        raise BridgeError(
            "CONTEXT_SPEC_INVALID", "advisory.writeback.policy must be disabled or reviewed_candidates"
        )
    writeback_space = _text(
        writeback.get("space_id", nowledge["space_id"]), label="advisory.writeback.space_id"
    )

    selection = {
        "schema_version": 1,
        "task_id": task_id,
        "objective": objective,
        "question": question,
        "spec_sha256": sha256_bytes(spec_bytes),
        "project": {
            "label": project_root.name,
            "project_map": project_map_public,
            "local_sources": local_public,
            "local_images": local_images_public,
            "gaps": local_gaps,
        },
        "nowledge": nowledge,
        "transport": {
            "kind": transport_kind,
            "entrypoint": transport_entrypoint,
            "adapter": adapter,
            "mode": transport_mode,
            "model": transport_model,
            "protocol": protocol,
        },
        "writeback": {
            "policy": writeback_policy,
            "space_id": writeback_space,
            "direct_chatgpt_write_allowed": False,
            "codex_review_required": True,
        },
        "selection_policy": {
            "local_files_are_current_truth": True,
            "nowledge_is_historical_context_only": True,
            "nowledge_is_transport_prerequisite": False,
            "exact_selected_content_is_inlined_or_attached": True,
            "chatgpt_is_advisory_only": True,
        },
    }
    selection_identity = sha256_bytes(canonical_json_bytes(selection))
    selection_document = {
        "selection_identity_sha256": selection_identity,
        "selection": selection,
    }
    selection_bytes = (json.dumps(selection_document, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    pack_dir = CONTEXT_ROOT / "packs" / advisory.safe_slug(task_id) / selection_identity
    pack_dir.mkdir(parents=True, exist_ok=True)
    selection_path = pack_dir / "context-selection.json"
    nowledge_path = pack_dir / "nowledge-context.md"
    _write_exact(selection_path, selection_bytes)
    nowledge_bytes = _nowledge_markdown(nowledge, nowledge_bodies)
    _write_exact(nowledge_path, nowledge_bytes)

    sources = [str(selection_path), str(nowledge_path)]
    sources.extend(str(row["absolute_path"]) for row in local_internal)
    if writeback_policy == "reviewed_candidates":
        memory_instruction = (
            "\n\nAlso return a section named `长期记忆候选`. List only durable candidate decisions, "
            "preferences, procedures, or lessons with provenance and scope. Do not write to Nowledge; "
            "Codex will review, verify, and persist selected candidates separately."
        )
        question = f"{question}{memory_instruction}".strip()
    new_args = argparse.Namespace(
        slug=f"context-{task_id}",
        objective=objective,
        question=question,
        advisory_model=requested_model,
        reasoning_effort=reasoning_effort,
        require_model_match=require_model_match,
        source=sources,
        allow_empty=False,
    )
    created, exit_status = advisory.create_session(new_args)
    if exit_status != 0:
        return {**created, "context_selection": str(selection_path)}, exit_status
    export = advisory.export_session_message(
        argparse.Namespace(session_id=created["session_id"], round=1, out="")
    )
    session_id = str(created["session_id"])
    session_dir = advisory.SESSIONS / session_id
    native_dir = session_dir / "native"
    native_dir.mkdir(parents=True, exist_ok=True)
    dispatch_images: list[dict[str, Any]] = []
    for index, selected_image in enumerate(local_images_internal, start=1):
        public = selected_image["public"]
        stored_image = native_dir / "images" / (
            f"{index:02d}-{public['sha256'][:12]}{selected_image['suffix']}"
        )
        _write_exact(stored_image, selected_image["data"])
        dispatch_images.append({**public, "stored_path": str(stored_image)})
    prompt_path = Path(str(export["export"])).resolve()
    prompt_bytes = prompt_path.read_bytes()
    response_path = native_dir / "response.md"
    metadata_path = native_dir / "response-metadata.json"
    raw_response_path = native_dir / "responses-api.json"
    source_transaction_path = native_dir / "source-run.json"
    if transport_entrypoint == "native-child":
        output_contract = {
            "response_path": str(response_path),
            "metadata_path": str(metadata_path),
            "required_metadata_fields": sorted(NATIVE_METADATA_REQUIRED),
            "record_command": [
                "advisory-bridge",
                "context",
                "record-native-response",
                "--session-id",
                session_id,
                "--response-file",
                str(response_path),
                "--metadata-file",
                str(metadata_path),
            ],
        }
    else:
        output_contract = {
            "response_path": str(response_path),
            "metadata_path": str(metadata_path),
            "raw_api_response_path": str(raw_response_path),
            "transaction_path": str(source_transaction_path),
            "record_command": [
                "advisory-bridge",
                "context",
                "run-source-response",
                "--session-id",
                session_id,
            ],
        }
    dispatch = {
        "schema_version": 1,
        "task_id": task_id,
        "transport": {
            "kind": transport_kind,
            "entrypoint": transport_entrypoint,
            "adapter": adapter,
            "mode": transport_mode,
            "model": transport_model,
            "protocol": protocol,
        },
        "advisory": {
            "session_id": session_id,
            "round": 1,
            "requested_model": requested_model,
            "reasoning_effort": reasoning_effort,
            "require_model_match": require_model_match,
        },
        "input": {
            "prompt_path": str(prompt_path),
            "prompt_sha256": sha256_bytes(prompt_bytes),
            "prompt_bytes": len(prompt_bytes),
            "context_selection_path": str(selection_path),
            "context_selection_sha256": sha256_bytes(selection_bytes),
            "context_selection_identity_sha256": selection_identity,
            "request_receipt_path": str(created["request_receipt"]),
            "images": dispatch_images,
        },
        "output_contract": output_contract,
        "writeback": selection["writeback"],
    }
    dispatch_path = native_dir / "dispatch.json"
    dispatch_bytes = (json.dumps(dispatch, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    atomic_write_bytes(dispatch_path, dispatch_bytes)
    dispatch_sha = sha256_bytes(dispatch_bytes)
    with session_lock(session_dir):
        manifest = advisory.load_manifest(session_dir)
        selection_row = next(
            (
                row
                for row in advisory.source_files_for_round(manifest, 1)
                if row.get("source_label") == selection_path.name and row.get("sha256") == sha256_bytes(selection_bytes)
            ),
            None,
        )
        if not isinstance(selection_row, dict):
            raise BridgeError("CONTEXT_SELECTION_UNBOUND", "Advisory session did not bind context-selection.json")
        manifest["context_orchestration"] = {
            "schema_version": 1,
            "task_id": task_id,
            "selection_identity_sha256": selection_identity,
            "selection_sha256": sha256_bytes(selection_bytes),
            "selection_stored_path": str(selection_row["stored_path"]),
            "dispatch_path": advisory.rel(dispatch_path, session_dir),
            "dispatch_sha256": dispatch_sha,
            "transport_adapter": adapter,
            "transport_kind": transport_kind,
            "transport_entrypoint": transport_entrypoint,
            "transport_mode": transport_mode,
            "transport_model": transport_model,
            "transport_protocol": protocol,
            "nowledge_status": nowledge["status"],
            "writeback_policy": writeback_policy,
        }
        manifest["provenance"] = {
            **manifest.get("provenance", {}),
            "transport": (
                "native_subagent_packet_ready"
                if transport_entrypoint == "native-child"
                else "source_managed_packet_ready"
            ),
            "transport_adapter": adapter,
        }
        advisory.save_manifest(session_dir, manifest)
    audit = advisory.build_audit()
    advisory.write_audit(audit)
    return (
        {
            "status": "packet_ready",
            "task_id": task_id,
            "session_id": session_id,
            "context_selection": str(selection_path),
            "context_selection_identity_sha256": selection_identity,
            "nowledge_status": nowledge["status"],
            "dispatch": str(dispatch_path),
            "dispatch_sha256": dispatch_sha,
            "prompt": str(prompt_path),
            "prompt_sha256": sha256_bytes(prompt_bytes),
            "transport_model": transport_model,
            "transport_entrypoint": transport_entrypoint,
            "transport_installation_and_authentication_verified": False,
            "writeback_policy": writeback_policy,
        },
        0,
    )


def _read_native_metadata(path: Path) -> tuple[bytes, dict[str, Any]]:
    data, text = _read_screened_bytes(path, label="native response metadata", check_path=False)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BridgeError("NATIVE_METADATA_INVALID", f"metadata is not valid JSON: {exc}") from exc
    payload = _closed_object(payload, fields=NATIVE_METADATA_FIELDS, label="native response metadata")
    missing = sorted(NATIVE_METADATA_REQUIRED - set(payload))
    if missing:
        raise BridgeError("NATIVE_METADATA_INVALID", f"native response metadata missing fields: {missing}")
    if payload.get("schema_version") != 1:
        raise BridgeError("NATIVE_METADATA_INVALID", "native metadata schema_version must equal 1")
    return data, payload


def _record_native(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    session_dir = advisory.SESSIONS / args.session_id
    with session_lock(session_dir):
        manifest = advisory.load_manifest(session_dir)
        context = manifest.get("context_orchestration")
        if not isinstance(context, dict):
            raise BridgeError("NATIVE_CONTEXT_MISSING", "Advisory session has no native context dispatch")
        if context.get("transport_entrypoint", "native-child") != "native-child":
            raise BridgeError(
                "NATIVE_CONTEXT_MISMATCH",
                "record-native-response cannot consume a managed-source dispatch",
            )
        dispatch_path = advisory.resolve_session_relative(session_dir, str(context.get("dispatch_path", "")))
        dispatch_bytes = dispatch_path.read_bytes()
        if sha256_bytes(dispatch_bytes) != context.get("dispatch_sha256"):
            raise BridgeError("NATIVE_DISPATCH_MISMATCH", "native dispatch differs from the frozen manifest")
        dispatch = json.loads(dispatch_bytes)
    response_path = Path(args.response_file).expanduser().resolve()
    response_bytes, _response_text = _read_screened_bytes(
        response_path, label="native response", check_path=False
    )


    metadata_path = Path(args.metadata_file).expanduser().resolve()
    metadata_bytes, metadata = _read_native_metadata(metadata_path)
    expected = {
        "transport": "codex_native_subagent",
        "adapter": context["transport_adapter"],
        "transport_mode": context["transport_mode"],
        "protocol": context["transport_protocol"],
        "dispatch_sha256": context["dispatch_sha256"],
        "prompt_sha256": dispatch["input"]["prompt_sha256"],
        "response_sha256": sha256_bytes(response_bytes),
    }
    mismatched = sorted(key for key, value in expected.items() if metadata.get(key) != value)
    if mismatched:
        raise BridgeError("NATIVE_METADATA_MISMATCH", f"native metadata differs for fields: {mismatched}")
    for field in (
        "observed_model",
        "actual_model_tier",
        "model_evidence_description",
        "codex_child_thread_id",
        "codex_child_turn_id",
    ):
        _text(metadata.get(field), label=f"native metadata {field}")
    verified = metadata.get("tier_selection_verified")
    if not isinstance(verified, bool):
        raise BridgeError("NATIVE_METADATA_INVALID", "tier_selection_verified must be a boolean")
    if manifest.get("require_model_match"):
        if not verified:
            raise BridgeError("NATIVE_MODEL_UNVERIFIED", "required native model tier was not verified")
        if metadata["observed_model"] != manifest.get("advisory_requested_model"):
            raise BridgeError("NATIVE_MODEL_MISMATCH", "observed native model differs from the required model")
        if str(context.get("transport_model", "")).endswith("/pro") and str(
            metadata.get("actual_model_tier", "")
        ).casefold() != "pro":
            raise BridgeError("NATIVE_MODEL_MISMATCH", "chatgpt-web/pro requires actual_model_tier=Pro")
    provider_conversation = str(metadata.get("provider_conversation_id", "")).strip()
    provider_message = str(metadata.get("provider_response_message_id", "")).strip()
    if bool(provider_conversation) != bool(provider_message):
        raise BridgeError(
            "NATIVE_METADATA_INVALID",
            "provider conversation and response-message IDs must either both be present or both be absent",
        )
    conversation_id = (
        provider_conversation if provider_conversation else f"codex-child:{metadata['codex_child_thread_id']}"
    )
    response_message_id = (
        provider_message if provider_message else f"codex-turn:{metadata['codex_child_turn_id']}"
    )
    record_args = argparse.Namespace(
        session_id=args.session_id,
        round=0,
        from_file=str(response_path),
        observed_model=str(metadata["observed_model"]),
        model_identity_source="api_metadata",
        model_identity_evidence=str(metadata_path),
        conversation_id=conversation_id,
        response_message_id=response_message_id,
        force=False,
    )
    result, exit_status = advisory.record_response(record_args)
    with session_lock(session_dir):
        manifest = advisory.load_manifest(session_dir)
        manifest["provenance"] = {
            **manifest.get("provenance", {}),
            "transport": "native_subagent_response_captured",
            "transport_adapter": context["transport_adapter"],
            "native_response_metadata_sha256": sha256_bytes(metadata_bytes),
        }
        advisory.save_manifest(session_dir, manifest)
    audit = advisory.build_audit()
    advisory.write_audit(audit)
    return (
        {
            **result,
            "transport": "codex_native_subagent",
            "transport_adapter": context["transport_adapter"],
            "metadata_sha256": sha256_bytes(metadata_bytes),
            "identity_namespace": "provider" if provider_conversation and provider_message else "codex_native_child",
        },
        exit_status,
    )


def _validate_source_transaction(
    transaction: dict[str, Any],
    *,
    session_id: str,
    dispatch_sha: str,
    prompt_sha: str,
) -> None:
    expected = {
        "schema_version": 1,
        "session_id": session_id,
        "dispatch_sha256": dispatch_sha,
        "prompt_sha256": prompt_sha,
    }
    if any(transaction.get(key) != value for key, value in expected.items()):
        raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction binding is invalid")
    if transaction.get("status") not in {"dispatching", "failed", "captured", "recording", "recorded"}:
        raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction status is invalid")
    if not isinstance(transaction.get("attempt_sequence"), int) or transaction["attempt_sequence"] < 1:
        raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction sequence is invalid")
    source_thread_id, source_turn_id = _source_turn_identity(
        session_id=session_id,
        dispatch_sha=dispatch_sha,
        attempt_sequence=transaction["attempt_sequence"],
    )
    if transaction.get("source_thread_id") not in {None, source_thread_id}:
        raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction thread identity is invalid")
    if transaction.get("source_turn_id") not in {None, source_turn_id}:
        raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction turn identity is invalid")


def _source_turn_identity(
    *,
    session_id: str,
    dispatch_sha: str,
    attempt_sequence: int,
) -> tuple[str, str]:
    thread_digest = sha256_bytes(session_id.encode("utf-8"))
    turn_digest = sha256_bytes(
        canonical_json_bytes(
            {
                "session_id": session_id,
                "dispatch_sha256": dispatch_sha,
                "attempt_sequence": attempt_sequence,
            }
        )
    )
    return f"thread_bridge_{thread_digest[:32]}", f"turn_bridge_{turn_digest[:32]}"


def _validated_source_capture(
    *,
    response_path: Path,
    metadata_path: Path,
    raw_response_path: Path,
    requested_model: str,
    dispatch_sha: str,
    prompt_sha: str,
    image_sha256: list[str],
    transaction: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from .transport import extract_response_text

    for path in (response_path, metadata_path, raw_response_path):
        if not path.is_file():
            raise BridgeError("SOURCE_CAPTURE_INCOMPLETE", f"source capture is missing: {path}")
    response_bytes = response_path.read_bytes()
    metadata_bytes = metadata_path.read_bytes()
    raw_response_bytes = raw_response_path.read_bytes()
    try:
        metadata = json.loads(metadata_bytes)
        raw_response = json.loads(raw_response_bytes)
    except json.JSONDecodeError as exc:
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source capture JSON is invalid") from exc
    if not isinstance(metadata, dict) or not isinstance(raw_response, dict):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source capture JSON must contain objects")
    response_sha = sha256_bytes(response_bytes)
    metadata_sha = sha256_bytes(metadata_bytes)
    raw_response_sha = sha256_bytes(raw_response_bytes)
    expected_metadata = {
        "schema_version": 1,
        "transport": "source_managed_responses",
        "observed_model": requested_model,
        "dispatch_sha256": dispatch_sha,
        "prompt_sha256": prompt_sha,
        "response_sha256": response_sha,
        "raw_api_response_sha256": raw_response_sha,
        "image_count": len(image_sha256),
        "image_sha256": image_sha256,
    }
    if any(metadata.get(key) != value for key, value in expected_metadata.items()):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source response metadata differs from frozen inputs")
    if metadata.get("tier_selection_verified") is not True:
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source response lacks verified model-tier evidence")
    if not TASK_ID_RE.fullmatch(str(metadata.get("source_thread_id", ""))):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source response thread identity is invalid")
    if not TASK_ID_RE.fullmatch(str(metadata.get("source_turn_id", ""))):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source response turn identity is invalid")
    if raw_response.get("status") != "completed":
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "raw source response is not complete")
    if raw_response.get("id") != metadata.get("source_response_id"):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "raw source response identity differs from metadata")
    if raw_response.get("model") != requested_model:
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "raw source response model differs from dispatch")
    extracted_text, extracted_message_id = extract_response_text(raw_response)
    if extracted_text.encode("utf-8") != response_bytes:
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "captured response text differs from raw API response")
    if extracted_message_id != metadata.get("source_response_message_id"):
        raise BridgeError("SOURCE_CAPTURE_MISMATCH", "source response message identity differs from metadata")
    if transaction is not None and transaction.get("status") in {"captured", "recording", "recorded"}:
        expected_transaction = {
            "response_sha256": response_sha,
            "metadata_sha256": metadata_sha,
            "raw_api_response_sha256": raw_response_sha,
            "source_thread_id": metadata["source_thread_id"],
            "source_turn_id": metadata["source_turn_id"],
        }
        if any(transaction.get(key) != value for key, value in expected_transaction.items()):
            raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "captured output differs from source transaction")
    return {
        "response_bytes": response_bytes,
        "metadata": metadata,
        "metadata_bytes": metadata_bytes,
        "raw_response_bytes": raw_response_bytes,
        "response_sha256": response_sha,
        "metadata_sha256": metadata_sha,
        "raw_api_response_sha256": raw_response_sha,
    }


def _run_source(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    from . import transport as source_transport

    session_dir = advisory.SESSIONS / args.session_id
    capture: dict[str, Any] | None = None
    should_invoke = False
    with session_lock(session_dir):
        manifest = advisory.load_manifest(session_dir)
        context = manifest.get("context_orchestration")
        if not isinstance(context, dict):
            raise BridgeError("SOURCE_CONTEXT_MISSING", "Advisory session has no context dispatch")
        if context.get("transport_entrypoint") != "managed-source":
            raise BridgeError("SOURCE_CONTEXT_MISMATCH", "run-source-response requires a managed-source dispatch")
        dispatch_path = advisory.resolve_session_relative(session_dir, str(context.get("dispatch_path", "")))
        dispatch_bytes = dispatch_path.read_bytes()
        if sha256_bytes(dispatch_bytes) != context.get("dispatch_sha256"):
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source dispatch differs from the frozen manifest")
        try:
            dispatch = json.loads(dispatch_bytes)
        except json.JSONDecodeError as exc:
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source dispatch is not valid JSON") from exc
        if dispatch.get("transport", {}).get("kind") != "source_managed_responses":
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "dispatch is not bound to source-managed Responses")
        prompt_path = Path(str(dispatch.get("input", {}).get("prompt_path", ""))).expanduser().resolve()
        try:
            prompt_path.relative_to(session_dir.resolve())
        except ValueError as exc:
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source prompt escapes the Advisory session") from exc
        prompt_bytes = prompt_path.read_bytes()
        if (
            sha256_bytes(prompt_bytes) != dispatch.get("input", {}).get("prompt_sha256")
            or len(prompt_bytes) != dispatch.get("input", {}).get("prompt_bytes")
        ):
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source prompt differs from the frozen dispatch")
        try:
            prompt = prompt_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BridgeError("SOURCE_PROMPT_INVALID", "frozen source prompt is not UTF-8") from exc
        image_rows = dispatch.get("input", {}).get("images", [])
        if not isinstance(image_rows, list) or len(image_rows) > MAX_IMAGE_COUNT:
            raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source dispatch images are invalid")
        source_images: list[dict[str, Any]] = []
        for index, image_row in enumerate(image_rows):
            if not isinstance(image_row, dict):
                raise BridgeError("SOURCE_DISPATCH_MISMATCH", f"source image {index} is invalid")
            image_path = Path(str(image_row.get("stored_path", ""))).expanduser().resolve()
            try:
                image_path.relative_to(session_dir.resolve())
            except ValueError as exc:
                raise BridgeError("SOURCE_DISPATCH_MISMATCH", "source image escapes the Advisory session") from exc
            image_bytes = image_path.read_bytes()
            if (
                len(image_bytes) != image_row.get("bytes")
                or sha256_bytes(image_bytes) != image_row.get("sha256")
            ):
                raise BridgeError("SOURCE_DISPATCH_MISMATCH", f"source image {index} identity differs")
            source_images.append(
                {
                    "data": image_bytes,
                    "media_type": image_row.get("media_type"),
                    "detail": image_row.get("detail", "auto"),
                    "sha256": image_row.get("sha256"),
                }
            )
        round_row = advisory.find_round(manifest, 1)
        if round_row.get("attempts"):
            raise BridgeError(
                "SOURCE_RESPONSE_ALREADY_RECORDED",
                "this Advisory round already has an immutable response attempt",
            )
        output_contract = dispatch.get("output_contract", {})
        response_path = Path(str(output_contract.get("response_path", ""))).expanduser().resolve()
        metadata_path = Path(str(output_contract.get("metadata_path", ""))).expanduser().resolve()
        raw_response_path = Path(str(output_contract.get("raw_api_response_path", ""))).expanduser().resolve()
        transaction_path = Path(str(output_contract.get("transaction_path", ""))).expanduser().resolve()
        for output_path in (response_path, metadata_path, raw_response_path, transaction_path):
            try:
                output_path.relative_to(session_dir.resolve())
            except ValueError as exc:
                raise BridgeError(
                    "SOURCE_DISPATCH_MISMATCH",
                    "source output path escapes the Advisory session",
                ) from exc
        requested_model = str(dispatch.get("transport", {}).get("model", ""))
        dispatch_sha = str(context["dispatch_sha256"])
        prompt_sha = str(dispatch["input"]["prompt_sha256"])
        image_sha256 = [str(row["sha256"]) for row in source_images]
        output_paths = (response_path, metadata_path, raw_response_path)
        now = utc_now()
        if transaction_path.exists():
            transaction = read_json(transaction_path)
            _validate_source_transaction(
                transaction,
                session_id=args.session_id,
                dispatch_sha=dispatch_sha,
                prompt_sha=prompt_sha,
            )
            status = str(transaction["status"])
            if status == "recorded":
                raise BridgeError(
                    "SOURCE_RESPONSE_ALREADY_RECORDED",
                    "this source transaction is already recorded",
                )
            if status == "recording":
                raise BridgeError(
                    "SOURCE_RECORD_IN_PROGRESS",
                    "this source capture is already being recorded",
                    retryable=True,
                )
            if status == "dispatching":
                if not all(path.is_file() for path in output_paths):
                    raise BridgeError(
                        "SOURCE_DISPATCH_IN_PROGRESS",
                        "this source request is already dispatching; refusing a duplicate external request",
                        retryable=True,
                    )
                capture = _validated_source_capture(
                    response_path=response_path,
                    metadata_path=metadata_path,
                    raw_response_path=raw_response_path,
                    requested_model=requested_model,
                    dispatch_sha=dispatch_sha,
                    prompt_sha=prompt_sha,
                    image_sha256=image_sha256,
                )
            elif status == "failed":
                if any(path.exists() for path in output_paths):
                    raise BridgeError(
                        "SOURCE_RETRY_OUTPUT_CONFLICT",
                        "failed source transaction has captured output; refusing an ambiguous retry",
                    )
                if not getattr(args, "retry_failed", False):
                    raise BridgeError(
                        "SOURCE_RETRY_ACK_REQUIRED",
                        "source dispatch failed; pass --retry-failed to acknowledge a new external request",
                    )
                transaction.update(
                    {
                        "status": "dispatching",
                        "attempt_sequence": int(transaction["attempt_sequence"]) + 1,
                        "updated_at": now,
                        "last_error": None,
                    }
                )
                source_thread_id, source_turn_id = _source_turn_identity(
                    session_id=args.session_id,
                    dispatch_sha=dispatch_sha,
                    attempt_sequence=transaction["attempt_sequence"],
                )
                transaction["source_thread_id"] = source_thread_id
                transaction["source_turn_id"] = source_turn_id
                write_json(transaction_path, transaction)
                should_invoke = True
            elif status == "captured":
                capture = _validated_source_capture(
                    response_path=response_path,
                    metadata_path=metadata_path,
                    raw_response_path=raw_response_path,
                    requested_model=requested_model,
                    dispatch_sha=dispatch_sha,
                    prompt_sha=prompt_sha,
                    image_sha256=image_sha256,
                    transaction=transaction,
                )
            if capture is not None:
                transaction.update(
                    {
                        "status": "recording",
                        "updated_at": now,
                        "response_sha256": capture["response_sha256"],
                        "metadata_sha256": capture["metadata_sha256"],
                        "raw_api_response_sha256": capture["raw_api_response_sha256"],
                        "record_error": None,
                    }
                )
                write_json(transaction_path, transaction)
        else:
            if any(path.exists() for path in output_paths):
                raise BridgeError(
                    "SOURCE_RESPONSE_ALREADY_CAPTURED",
                    "source output exists without a bound source transaction",
                )
            source_thread_id, source_turn_id = _source_turn_identity(
                session_id=args.session_id,
                dispatch_sha=dispatch_sha,
                attempt_sequence=1,
            )
            transaction = {
                "schema_version": 1,
                "session_id": args.session_id,
                "status": "dispatching",
                "dispatch_sha256": dispatch_sha,
                "prompt_sha256": prompt_sha,
                "attempt_sequence": 1,
                "source_thread_id": source_thread_id,
                "source_turn_id": source_turn_id,
                "started_at": now,
                "updated_at": now,
                "last_error": None,
            }
            write_json(transaction_path, transaction)
            should_invoke = True
        transaction_sequence = int(transaction["attempt_sequence"])
        source_thread_id, source_turn_id = _source_turn_identity(
            session_id=args.session_id,
            dispatch_sha=dispatch_sha,
            attempt_sequence=transaction_sequence,
        )
        if transaction.get("source_thread_id") not in {None, source_thread_id}:
            raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction thread identity changed")
        if transaction.get("source_turn_id") not in {None, source_turn_id}:
            raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction turn identity changed")

    if should_invoke:
        try:
            invoked = source_transport.invoke_response(
                prompt=prompt,
                model=requested_model,
                thread_id=source_thread_id,
                turn_id=source_turn_id,
                images=source_images,
                timeout=args.timeout,
            )
            response_bytes = str(invoked["response_text"]).encode("utf-8")
            login_marker_bytes = Path(str(invoked["login_marker_path"])).read_bytes()
            metadata = {
                "schema_version": 1,
                "transport": "source_managed_responses",
                "adapter": str(context["transport_adapter"]),
                "transport_mode": str(context["transport_mode"]),
                "protocol": str(context["transport_protocol"]),
                "observed_model": str(invoked["observed_model"]),
                "actual_model_tier": str(invoked["actual_model_tier"]),
                "tier_selection_verified": bool(invoked["tier_selection_verified"]),
                "model_evidence_description": (
                    "Pinned codex-chatgpt-web Responses metadata plus verified private account capability marker."
                ),
                "source_response_id": str(invoked["response_id"]),
                "source_response_message_id": str(invoked["response_message_id"]),
                "source_thread_id": str(invoked["source_thread_id"]),
                "source_turn_id": str(invoked["source_turn_id"]),
                "dispatch_sha256": dispatch_sha,
                "prompt_sha256": prompt_sha,
                "response_sha256": sha256_bytes(response_bytes),
                "raw_api_response_sha256": sha256_bytes(invoked["response_bytes"]),
                "login_marker_sha256": sha256_bytes(login_marker_bytes),
                "image_count": len(source_images),
                "image_sha256": image_sha256,
                "health": {
                    key: invoked["health"].get(key)
                    for key in ("service", "version", "mode", "pid", "port")
                },
            }
            metadata_bytes = (
                json.dumps(metadata, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            ).encode()
            _write_exact(response_path, response_bytes)
            _write_exact(raw_response_path, invoked["response_bytes"])
            _write_exact(metadata_path, metadata_bytes)
            capture = _validated_source_capture(
                response_path=response_path,
                metadata_path=metadata_path,
                raw_response_path=raw_response_path,
                requested_model=requested_model,
                dispatch_sha=dispatch_sha,
                prompt_sha=prompt_sha,
                image_sha256=image_sha256,
            )
            with session_lock(session_dir):
                transaction = read_json(transaction_path)
                _validate_source_transaction(
                    transaction,
                    session_id=args.session_id,
                    dispatch_sha=dispatch_sha,
                    prompt_sha=prompt_sha,
                )
                if (
                    transaction.get("status") != "dispatching"
                    or transaction.get("attempt_sequence") != transaction_sequence
                ):
                    raise BridgeError(
                        "SOURCE_TRANSACTION_OWNERSHIP_LOST",
                        "another process changed the source transaction before capture",
                    )
                transaction.update(
                    {
                        "status": "recording",
                        "updated_at": utc_now(),
                        "captured_at": utc_now(),
                        "response_sha256": capture["response_sha256"],
                        "metadata_sha256": capture["metadata_sha256"],
                        "raw_api_response_sha256": capture["raw_api_response_sha256"],
                        "record_error": None,
                    }
                )
                write_json(transaction_path, transaction)
        except Exception as exc:
            with session_lock(session_dir):
                transaction = read_json(transaction_path)
                if (
                    transaction.get("status") == "dispatching"
                    and transaction.get("attempt_sequence") == transaction_sequence
                ):
                    transaction.update(
                        {
                            "status": "failed",
                            "updated_at": utc_now(),
                            "last_error": (
                                exc.as_dict()
                                if isinstance(exc, BridgeError)
                                else {
                                    "code": type(exc).__name__,
                                    "message": str(exc),
                                    "retryable": False,
                                }
                            ),
                        }
                    )
                    write_json(transaction_path, transaction)
            raise

    if capture is None:
        raise BridgeError("SOURCE_CAPTURE_INCOMPLETE", "source transaction has no captured response")
    metadata = capture["metadata"]
    record_args = argparse.Namespace(
        session_id=args.session_id,
        round=0,
        from_file=str(response_path),
        observed_model=str(metadata["observed_model"]),
        model_identity_source="api_metadata",
        model_identity_evidence=str(metadata_path),
        conversation_id=f"bridge-source-session:{args.session_id}",
        response_message_id=(
            f"responses:{metadata['source_response_id']}:{metadata['source_response_message_id']}"
        ),
        force=False,
    )
    try:
        result, exit_status = advisory.record_response(record_args)
    except Exception as exc:
        with session_lock(session_dir):
            transaction = read_json(transaction_path)
            if transaction.get("status") == "recording":
                transaction.update(
                    {
                        "status": "captured",
                        "updated_at": utc_now(),
                        "record_error": (
                            exc.as_dict()
                            if isinstance(exc, BridgeError)
                            else {"code": type(exc).__name__, "message": str(exc), "retryable": False}
                        ),
                    }
                )
                write_json(transaction_path, transaction)
        raise
    with session_lock(session_dir):
        manifest = advisory.load_manifest(session_dir)
        manifest["provenance"] = {
            **manifest.get("provenance", {}),
            "transport": "source_managed_response_captured",
            "transport_adapter": str(context["transport_adapter"]),
            "source_response_metadata_sha256": capture["metadata_sha256"],
            "source_raw_api_response_sha256": capture["raw_api_response_sha256"],
        }
        advisory.save_manifest(session_dir, manifest)
        transaction = read_json(transaction_path)
        if transaction.get("status") != "recording":
            raise BridgeError("SOURCE_TRANSACTION_MISMATCH", "source transaction is not recording")
        transaction.update(
            {
                "status": "recorded",
                "updated_at": utc_now(),
                "recorded_at": utc_now(),
                "response_receipt": str(result.get("response_receipt", "")),
                "record_error": None,
            }
        )
        write_json(transaction_path, transaction)
    audit = advisory.build_audit()
    advisory.write_audit(audit)
    return (
        {
            **result,
            "transport": "source_managed_responses",
            "transport_adapter": str(context["transport_adapter"]),
            "metadata": str(metadata_path),
            "metadata_sha256": capture["metadata_sha256"],
            "raw_api_response": str(raw_response_path),
            "raw_api_response_sha256": capture["raw_api_response_sha256"],
            "source_transaction": str(transaction_path),
            "identity_namespace": "bridge_source_responses",
        },
        exit_status,
    )


def _status(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    session_dir = advisory.SESSIONS / args.session_id
    manifest = advisory.load_manifest(session_dir)
    doctor = advisory.advisory_session_doctor(args.session_id)
    return (
        {
            "session_id": args.session_id,
            "context_orchestration": manifest.get("context_orchestration"),
            "provenance": manifest.get("provenance"),
            "advisory_doctor": doctor,
        },
        0 if doctor["overall"] in {"pass", "pending"} else 2,
    )


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="advisory-bridge context",
        description="Freeze local and Nowledge context for an audited native ChatGPT child review.",
    )
    sub = root.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare", help="Create a frozen context selection and native dispatch envelope.")
    prepare.add_argument("--spec", required=True)
    prepare.add_argument("--nmem-bin", default="nmem")
    prepare.set_defaults(func=_prepare)
    record = sub.add_parser(
        "record-native-response",
        help="Validate native child metadata and record the exact response in the Advisory receipt chain.",
    )
    record.add_argument("--session-id", required=True)
    record.add_argument("--response-file", required=True)
    record.add_argument("--metadata-file", required=True)
    record.set_defaults(func=_record_native)
    run_source = sub.add_parser(
        "run-source-response",
        help="Send the frozen prompt through the private source runtime and record its exact response.",
    )
    run_source.add_argument("--session-id", required=True)
    run_source.add_argument("--timeout", type=float, default=900.0)
    run_source.add_argument(
        "--retry-failed",
        action="store_true",
        help="Acknowledge a new external request after a recorded dispatch failure.",
    )
    run_source.set_defaults(func=_run_source)
    status = sub.add_parser("status", help="Show context binding and per-session Advisory verification state.")
    status.add_argument("--session-id", required=True)
    status.set_defaults(func=_status)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        result, exit_status = args.func(args)
    except BridgeError as exc:
        print(json.dumps({"error": exc.as_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_status


if __name__ == "__main__":
    raise SystemExit(main())
