from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import state_root

SCHEMA_VERSION = 2
INDEX_NAME = "migration-index.json"
CONFLICT_CODE = "STATE_MIGRATION_CONFLICT"

_ROUTE_PATHS = {
    "advisory": Path(".agent/chatgpt-advisory/sessions"),
    "relay": Path(".agent/nowledge-chatgpt-relay/sessions"),
}
_DESTINATION_PATHS = {
    "advisory": Path("advisory/sessions"),
    "relay": Path("relay/sessions"),
}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _issue(
    code: str,
    severity: str,
    message: str,
    remediation: str,
    **evidence: Any,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "component": "migration",
        "message": message,
        "remediation": remediation,
        "evidence": evidence,
    }


def _status(issues: Iterable[dict[str, Any]]) -> str:
    severities = {str(item.get("severity", "")) for item in issues}
    if "blocked" in severities:
        return "blocked"
    if "degraded" in severities:
        return "degraded"
    return "pass"


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_bytes(_json_bytes(payload))
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _hash_piece(digest: Any, kind: bytes, relative: str, value: bytes = b"") -> None:
    encoded = relative.encode("utf-8", errors="surrogateescape")
    digest.update(kind)
    digest.update(len(encoded).to_bytes(8, "big"))
    digest.update(encoded)
    digest.update(len(value).to_bytes(8, "big"))
    digest.update(value)


def directory_hash(directory: str | Path) -> str:
    """Hash the logical contents of a directory, independent of mtimes and ownership."""
    root = Path(directory)
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f"session directory is missing, not a directory, or a symlink: {root}")

    digest = hashlib.sha256()
    for current_text, directory_names, file_names in os.walk(root, followlinks=False):
        current = Path(current_text)
        directory_names.sort()
        file_names.sort()

        traversed_directories: list[str] = []
        for name in directory_names:
            path = current / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                _hash_piece(digest, b"L", relative, os.fsencode(os.readlink(path)))
            else:
                _hash_piece(digest, b"D", relative)
                traversed_directories.append(name)
        directory_names[:] = traversed_directories

        for name in file_names:
            path = current / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                _hash_piece(digest, b"L", relative, os.fsencode(os.readlink(path)))
            elif path.is_file():
                _hash_piece(digest, b"F", relative, path.read_bytes())
            else:
                raise ValueError(f"unsupported session entry: {path}")
    return digest.hexdigest()


def _file_count(directory: Path) -> int:
    count = 0
    for current_text, directory_names, file_names in os.walk(directory, followlinks=False):
        current = Path(current_text)
        symlink_directories = [name for name in directory_names if (current / name).is_symlink()]
        count += len(symlink_directories) + len(file_names)
        directory_names[:] = [name for name in directory_names if name not in symlink_directories]
    return count


def _source_session_roots(root: Path) -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = []
    resolved = root.expanduser().resolve()
    for route, relative in _ROUTE_PATHS.items():
        expected_name = relative.parent.name
        if resolved.name == "sessions" and resolved.parent.name == expected_name:
            candidate = resolved
        elif resolved.name == expected_name:
            candidate = resolved / "sessions"
        else:
            candidate = resolved / relative
        roots.append((route, candidate))
    return roots


def _read_old_status(route: str, session: Path) -> tuple[str, list[dict[str, Any]]]:
    metadata = session / ("manifest.json" if route == "advisory" else "session.json")
    if not metadata.is_file():
        if route == "relay":
            packet = session / "task-memory.md"
            prompt = session / "chatgpt-prompt.md"
            try:
                packet_text = packet.read_text(errors="replace")
                prompt_text = prompt.read_text(errors="replace")
            except OSError:
                packet_text = ""
                prompt_text = ""
            task_match = re.search(r"(?m)^TASK_ID:\s*(\S+)\s*$", packet_text)
            key_match = re.search(r"(?m)^RETURN_KEY:\s*(CHATGPT_RETURN_\S+)\s*$", packet_text)
            if task_match and key_match and key_match.group(1) in prompt_text:
                return "awaiting_external", [
                    _issue(
                        "SESSION_METADATA_RECOVERED",
                        "degraded",
                        "Relay metadata is absent but the task packet and RETURN_KEY are intact",
                        "Keep the migration index as provenance; no source artifact was synthesized.",
                        route=route,
                        source=str(session),
                        task_id=task_match.group(1),
                        return_key=key_match.group(1),
                    )
                ]
        return "unknown", [
            _issue(
                "SESSION_CORRUPT",
                "blocked",
                f"{route} session metadata is missing",
                "Restore the legacy metadata file before accepting this migration.",
                route=route,
                source=str(session),
                metadata=str(metadata),
            )
        ]
    try:
        payload = json.loads(metadata.read_text())
        if not isinstance(payload, dict):
            raise ValueError("metadata root is not an object")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return "unknown", [
            _issue(
                "SESSION_CORRUPT",
                "blocked",
                f"{route} session metadata cannot be read",
                "Repair or restore the legacy metadata file, then repeat migration verification.",
                route=route,
                source=str(session),
                metadata=str(metadata),
                error=str(exc),
            )
        ]

    status = payload.get("status")
    if status:
        return str(status), []
    if route == "relay":
        if (session / "imported-return.json").is_file():
            return "response_recorded", []
        if payload.get("dry_run"):
            return "packet_ready", []
        return "awaiting_external", []
    return "unknown", []


def _discover(source_roots: Iterable[str | Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sessions: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    seen_session_roots: set[tuple[str, Path]] = set()
    roots = sorted({Path(item).expanduser().resolve() for item in source_roots}, key=str)

    for root in roots:
        if not root.exists():
            issues.append(
                _issue(
                    "SOURCE_MISSING",
                    "degraded",
                    "An explicit migration source root does not exist",
                    "Confirm the source path or remove it from the migration request.",
                    origin=str(root),
                )
            )
            continue
        for route, session_root in _source_session_roots(root):
            key = (route, session_root)
            if key in seen_session_roots:
                continue
            seen_session_roots.add(key)
            if not session_root.is_dir():
                continue
            for session in sorted(session_root.iterdir(), key=lambda item: item.name):
                if session.name.startswith(".") or not session.is_dir() or session.is_symlink():
                    continue
                file_count = _file_count(session)
                if file_count == 0:
                    issues.append(
                        _issue(
                            "EMPTY_SESSION_IGNORED",
                            "degraded",
                            "An empty legacy session scaffold was ignored",
                            "The private pre-V2 archive remains the authoritative copy of this scaffold.",
                            route=route,
                            source=str(session),
                        )
                    )
                    continue
                try:
                    content_hash = directory_hash(session)
                except (OSError, ValueError) as exc:
                    issues.append(
                        _issue(
                            "SESSION_CORRUPT",
                            "blocked",
                            "A legacy session cannot be hashed",
                            "Repair unreadable or unsupported entries before applying the migration.",
                            route=route,
                            source=str(session),
                            error=str(exc),
                        )
                    )
                    continue
                old_status, status_issues = _read_old_status(route, session)
                issues.extend(status_issues)
                sessions.append(
                    {
                        "origin": str(root),
                        "route": route,
                        "source": str(session.resolve()),
                        "name": session.name,
                        "hash": content_hash,
                        "file_count": file_count,
                        "old_status": old_status,
                    }
                )
    sessions.sort(key=lambda row: (row["route"], row["source"], row["hash"]))
    return sessions, issues


def _existing_destinations(destination_root: Path, route: str) -> dict[str, Path]:
    result: dict[str, Path] = {}
    route_root = destination_root / _DESTINATION_PATHS[route]
    if not route_root.is_dir():
        return result
    for candidate in sorted(route_root.iterdir(), key=lambda item: item.name):
        if candidate.name.startswith(".") or not candidate.is_dir() or candidate.is_symlink():
            continue
        try:
            result.setdefault(directory_hash(candidate), candidate)
        except (OSError, ValueError):
            continue
    return result


def _conflict_destination(base: Path, content_hash: str) -> Path:
    for length in (12, 20, 32, 64):
        candidate = base.with_name(f"{base.name}--{content_hash[:length]}")
        if not candidate.exists():
            return candidate
        try:
            if directory_hash(candidate) == content_hash:
                return candidate
        except (OSError, ValueError):
            pass
    raise RuntimeError(f"cannot allocate a stable conflict destination for {base}")


def _planned_records(
    source_roots: Iterable[str | Path], destination_root: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    discovered, issues = _discover(source_roots)
    known = {route: _existing_destinations(destination_root, route) for route in _ROUTE_PATHS}
    records: list[dict[str, Any]] = []

    for session in discovered:
        route = str(session["route"])
        content_hash = str(session["hash"])
        base = destination_root / _DESTINATION_PATHS[route] / str(session["name"])
        result = "copy"
        destination = known[route].get(content_hash)
        if destination is not None:
            result = "deduplicated"
        elif not base.exists():
            destination = base
            known[route][content_hash] = destination
        else:
            try:
                base_hash = directory_hash(base)
            except (OSError, ValueError):
                base_hash = "unreadable"
            if base_hash == content_hash:
                destination = base
                result = "deduplicated"
                known[route][content_hash] = base
            else:
                destination = _conflict_destination(base, content_hash)
                result = "conflict_preserved"
                known[route][content_hash] = destination
                issues.append(
                    _issue(
                        CONFLICT_CODE,
                        "degraded",
                        "A destination session name already contains different content",
                        "Review both preserved sessions; the imported session uses a stable hash suffix.",
                        route=route,
                        source=session["source"],
                        occupied_destination=str(base),
                        preserved_destination=str(destination),
                        source_hash=content_hash,
                        destination_hash=base_hash,
                    )
                )
        records.append(
            {
                "origin": session["origin"],
                "route": route,
                "name": session["name"],
                "source": session["source"],
                "destination": str(destination.resolve()),
                "hash": content_hash,
                "file_count": session["file_count"],
                "old_status": session["old_status"],
                "imported_at": None,
                "result": result,
            }
        )
    return records, issues


def _summary(records: list[dict[str, Any]], issues: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "source_sessions": len(records),
        "unique_destinations": len({row["destination"] for row in records}),
        "copied": sum(row.get("result") in {"copy", "copied"} for row in records),
        "deduplicated": sum(row.get("result") == "deduplicated" for row in records),
        "conflicts_preserved": sum(row.get("result") == "conflict_preserved" for row in records),
        "errors": sum(row.get("result") == "error" for row in records),
        "issues": len(issues),
    }


def _deduplicate_issues(issues: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for issue in issues:
        key = json.dumps(issue, ensure_ascii=False, sort_keys=True)
        unique.setdefault(key, issue)
    return sorted(
        unique.values(),
        key=lambda row: (str(row.get("code")), json.dumps(row.get("evidence", {}), sort_keys=True)),
    )


def plan(source_roots: Iterable[str | Path], destination_root: str | Path) -> dict[str, Any]:
    """Return a copy-only migration plan without changing source or destination state."""
    destination = Path(destination_root).expanduser().resolve()
    records, issues = _planned_records(source_roots, destination)
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "advisory-bridge-state-migration-plan",
        "destination_root": str(destination),
        "status": _status(issues),
        "records": records,
        "issues": issues,
        "summary": _summary(records, issues),
    }


def _read_index(path: Path) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not path.exists():
        return None, None
    try:
        payload = json.loads(path.read_text())
        if not isinstance(payload, dict) or not isinstance(payload.get("records"), list):
            raise ValueError("migration index has an invalid shape")
        return payload, None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, _issue(
            "SESSION_CORRUPT",
            "blocked",
            "The migration index cannot be read safely",
            "Restore or move the corrupt index before applying another migration.",
            index=str(path),
            error=str(exc),
        )


def _atomic_copy_directory(source: Path, destination: Path, expected_hash: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.{uuid.uuid4().hex}.migration.tmp")
    try:
        shutil.copytree(source, temporary, symlinks=True)
        copied_hash = directory_hash(temporary)
        if copied_hash != expected_hash:
            raise OSError(f"copied session hash mismatch: expected {expected_hash}, got {copied_hash}")
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def apply(
    source_roots: Iterable[str | Path],
    destination_root: str | Path,
    *,
    index_path: str | Path | None = None,
    imported_at: str | None = None,
) -> dict[str, Any]:
    """Copy legacy sessions to external state and atomically update the migration index."""
    destination = Path(destination_root).expanduser().resolve()
    index = Path(index_path).expanduser().resolve() if index_path else destination / INDEX_NAME
    existing, index_issue = _read_index(index)
    if index_issue:
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "advisory-bridge-state-migration-index",
            "destination_root": str(destination),
            "index_path": str(index),
            "status": "blocked",
            "records": [],
            "issues": [index_issue],
            "summary": _summary([], [index_issue]),
        }

    planned_records, issues = _planned_records(source_roots, destination)
    existing_records = list((existing or {}).get("records", []))
    prior_by_key = {(row.get("source"), row.get("hash")): row for row in existing_records if isinstance(row, dict)}
    timestamp = imported_at or _now()
    applied: list[dict[str, Any]] = []

    for planned in planned_records:
        key = (planned["source"], planned["hash"])
        prior = prior_by_key.get(key)
        if prior and prior.get("result") != "error":
            prior_destination = Path(str(prior.get("destination", "")))
            try:
                prior_valid = directory_hash(prior_destination) == planned["hash"]
            except (OSError, ValueError):
                prior_valid = False
            if prior_valid:
                applied.append(dict(prior))
                continue

        source = Path(planned["source"])
        target = Path(planned["destination"])
        result = str(planned["result"])
        try:
            if target.exists():
                if directory_hash(target) == planned["hash"]:
                    if result != "conflict_preserved":
                        result = "deduplicated"
                else:
                    target = _conflict_destination(target, str(planned["hash"]))
                    result = "conflict_preserved"
                    issues.append(
                        _issue(
                            CONFLICT_CODE,
                            "degraded",
                            "The planned destination changed before the session was copied",
                            "Review both preserved sessions; the imported session uses a stable hash suffix.",
                            route=planned["route"],
                            source=planned["source"],
                            preserved_destination=str(target),
                            source_hash=planned["hash"],
                        )
                    )
                    if not target.exists():
                        _atomic_copy_directory(source, target, str(planned["hash"]))
            else:
                _atomic_copy_directory(source, target, str(planned["hash"]))
                if result != "conflict_preserved":
                    result = "copied"
        except (OSError, ValueError, RuntimeError) as exc:
            result = "error"
            issues.append(
                _issue(
                    "MIGRATION_COPY_FAILED",
                    "blocked",
                    "A legacy session could not be copied atomically",
                    "Resolve the filesystem error and repeat apply; successful records are idempotent.",
                    route=planned["route"],
                    source=planned["source"],
                    destination=str(target),
                    error=str(exc),
                )
            )

        record = dict(planned)
        record["destination"] = str(target.resolve())
        record["imported_at"] = timestamp
        record["result"] = result
        applied.append(record)

    successful_keys = {(row.get("source"), row.get("hash")) for row in applied}
    retained = [row for row in existing_records if (row.get("source"), row.get("hash")) not in successful_keys]
    records = sorted(retained + applied, key=lambda row: (str(row.get("source")), str(row.get("hash"))))
    issues = _deduplicate_issues([*(existing or {}).get("issues", []), *issues])
    created_at = str((existing or {}).get("created_at") or timestamp)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "kind": "advisory-bridge-state-migration-index",
        "destination_root": str(destination),
        "index_path": str(index),
        "created_at": created_at,
        "updated_at": timestamp,
        "status": _status(issues),
        "records": records,
        "issues": issues,
        "summary": _summary(records, issues),
    }

    if existing:
        comparable_existing = dict(existing)
        comparable_payload = dict(payload)
        comparable_existing.pop("updated_at", None)
        comparable_payload.pop("updated_at", None)
        if comparable_existing == comparable_payload:
            return existing
    _atomic_write_json(index, payload)
    return payload


def _safe_artifact(session: Path, stored_path: str) -> Path:
    candidate = Path(stored_path)
    if candidate.is_absolute():
        candidate = Path(candidate.name)
    resolved = (session / candidate).resolve()
    try:
        resolved.relative_to(session.resolve())
    except ValueError as exc:
        raise ValueError(f"artifact path escapes session: {stored_path}") from exc
    return resolved


def _artifact_issue(route: str, session: Path, artifact: str, reason: str) -> dict[str, Any]:
    return _issue(
        "SESSION_CORRUPT",
        "blocked",
        f"Migrated {route} session artifact validation failed",
        "Restore the missing/corrupt artifact from the source session and repeat apply/verify.",
        route=route,
        destination=str(session),
        artifact=artifact,
        reason=reason,
    )


def _verify_advisory_artifacts(session: Path) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    manifest_path = session / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text())
        if not isinstance(manifest, dict):
            raise ValueError("manifest root is not an object")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return [_artifact_issue("advisory", session, "manifest.json", str(exc))]

    rounds = manifest.get("rounds", [])
    if not isinstance(rounds, list):
        issues.append(_artifact_issue("advisory", session, "manifest.json", "rounds is not a list"))
        rounds = []
    referenced: dict[str, list[str]] = {"prompt": [], "response": [], "intake": []}
    for row in rounds:
        if not isinstance(row, dict):
            issues.append(_artifact_issue("advisory", session, "manifest.json", "round is not an object"))
            continue
        for kind in referenced:
            value = row.get(kind)
            if value:
                referenced[kind].append(str(value))

    prompt_candidates = referenced["prompt"] or [
        str(path.relative_to(session)) for path in sorted((session / "prompts").glob("*.md"))
    ]
    if not prompt_candidates:
        issues.append(_artifact_issue("advisory", session, "prompt", "no prompt artifact found"))
    for kind, paths in {**referenced, "prompt": prompt_candidates}.items():
        for stored_path in paths:
            try:
                artifact = _safe_artifact(session, stored_path)
            except ValueError as exc:
                issues.append(_artifact_issue("advisory", session, stored_path, str(exc)))
                continue
            if not artifact.is_file():
                issues.append(_artifact_issue("advisory", session, stored_path, f"missing {kind}"))

    status = str(manifest.get("status", "")).lower()
    if ("response" in status or status == "complete") and (not referenced["response"] or not referenced["intake"]):
        issues.append(
            _artifact_issue(
                "advisory",
                session,
                "response/intake",
                "recorded response status lacks response or intake references",
            )
        )
    return issues


def _verify_relay_artifacts(session: Path) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    metadata_path = session / "session.json"
    for artifact in ("task-memory.md", "chatgpt-prompt.md"):
        if not (session / artifact).is_file():
            issues.append(_artifact_issue("relay", session, artifact, "missing required relay artifact"))

    try:
        packet_text = (session / "task-memory.md").read_text(errors="replace")
        prompt_text = (session / "chatgpt-prompt.md").read_text(errors="replace")
    except OSError as exc:
        return [*issues, _artifact_issue("relay", session, "task-memory/prompt", str(exc))]

    if metadata_path.is_file():
        try:
            metadata = json.loads(metadata_path.read_text())
            if not isinstance(metadata, dict):
                raise ValueError("session root is not an object")
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return [*issues, _artifact_issue("relay", session, "session.json", str(exc))]
        return_key = str(metadata.get("return_key", ""))
    else:
        key_match = re.search(r"(?m)^RETURN_KEY:\s*(CHATGPT_RETURN_\S+)\s*$", packet_text)
        return_key = key_match.group(1) if key_match else ""

    if not return_key.startswith("CHATGPT_RETURN_"):
        issues.append(_artifact_issue("relay", session, "session.json", "valid RETURN_KEY is missing"))
        return issues

    combined_packet = f"{packet_text}\n{prompt_text}"
    if return_key not in combined_packet:
        issues.append(_artifact_issue("relay", session, "task-memory/prompt", "RETURN_KEY is absent"))
    for name in ("imported-return.json", "return-search.json"):
        artifact = session / name
        if artifact.is_file() and return_key not in artifact.read_text(errors="replace"):
            issues.append(_artifact_issue("relay", session, name, "RETURN_KEY is absent"))
    return issues


def verify(
    destination_root: str | Path,
    *,
    index_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify indexed source/destination hashes and route-specific session artifacts."""
    destination = Path(destination_root).expanduser().resolve()
    index = Path(index_path).expanduser().resolve() if index_path else destination / INDEX_NAME
    payload, index_issue = _read_index(index)
    if index_issue or payload is None:
        issue = index_issue or _issue(
            "SOURCE_MISSING",
            "blocked",
            "The migration index does not exist",
            "Run migration apply before verification.",
            index=str(index),
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "advisory-bridge-state-migration-verification",
            "destination_root": str(destination),
            "index_path": str(index),
            "status": "blocked",
            "records": [],
            "issues": [issue],
            "summary": _summary([], [issue]),
        }

    issues: list[dict[str, Any]] = [
        dict(issue)
        for issue in payload.get("issues", [])
        if isinstance(issue, dict) and issue.get("code") == CONFLICT_CODE
    ]
    results: list[dict[str, Any]] = []
    verified_destinations: set[str] = set()
    for record in payload.get("records", []):
        if not isinstance(record, dict):
            issues.append(_artifact_issue("unknown", destination, "migration-index", "record is not an object"))
            continue
        source = Path(str(record.get("source", "")))
        target = Path(str(record.get("destination", "")))
        expected_hash = str(record.get("hash", ""))
        route = str(record.get("route", "unknown"))
        result = {
            "source": str(source),
            "destination": str(target),
            "hash": expected_hash,
            "expected_file_count": int(record.get("file_count", -1)),
            "source_file_count": None,
            "destination_file_count": None,
            "source_verified": False,
            "destination_verified": False,
            "file_count_verified": False,
            "artifacts_verified": False,
        }
        try:
            actual_source_hash = directory_hash(source)
            result["source_file_count"] = _file_count(source)
            result["source_verified"] = actual_source_hash == expected_hash
            if actual_source_hash != expected_hash:
                issues.append(
                    _issue(
                        CONFLICT_CODE,
                        "blocked",
                        "A legacy source changed after it was indexed",
                        "Repeat plan/apply and review the newly preserved version.",
                        source=str(source),
                        expected_hash=expected_hash,
                        actual_hash=actual_source_hash,
                    )
                )
        except (OSError, ValueError) as exc:
            issues.append(
                _issue(
                    "SOURCE_MISSING",
                    "blocked",
                    "An indexed legacy source cannot be verified",
                    "Restore the source until migration acceptance is complete.",
                    source=str(source),
                    error=str(exc),
                )
            )

        try:
            actual_destination_hash = directory_hash(target)
            result["destination_file_count"] = _file_count(target)
            result["destination_verified"] = actual_destination_hash == expected_hash
            if actual_destination_hash != expected_hash:
                issues.append(
                    _issue(
                        CONFLICT_CODE,
                        "blocked",
                        "A migrated destination no longer matches its indexed content",
                        "Restore the indexed copy or repeat apply to a preserved conflict destination.",
                        destination=str(target),
                        expected_hash=expected_hash,
                        actual_hash=actual_destination_hash,
                    )
                )

        except (OSError, ValueError) as exc:
            issues.append(
                _issue(
                    "DESTINATION_MISSING",
                    "blocked",
                    "An indexed migrated destination cannot be verified",
                    "Repeat apply; it is copy-only and idempotent for verified records.",
                    destination=str(target),
                    error=str(exc),
                )
            )

        expected_file_count = result["expected_file_count"]
        result["file_count_verified"] = (
            expected_file_count >= 0
            and result["source_file_count"] == expected_file_count
            and result["destination_file_count"] == expected_file_count
        )
        if result["source_verified"] and result["destination_verified"] and not result["file_count_verified"]:
            issues.append(
                _issue(
                    CONFLICT_CODE,
                    "blocked",
                    "A migrated session file count does not match its index",
                    "Repeat plan/apply and inspect unexpected added or missing session files.",
                    source=str(source),
                    destination=str(target),
                    expected_file_count=expected_file_count,
                    source_file_count=result["source_file_count"],
                    destination_file_count=result["destination_file_count"],
                )
            )

        if result["destination_verified"] and str(target) not in verified_destinations:
            if route == "advisory":
                artifact_issues = _verify_advisory_artifacts(target)
            elif route == "relay":
                artifact_issues = _verify_relay_artifacts(target)
            else:
                artifact_issues = [_artifact_issue(route, target, "migration-index", "unknown route")]
            issues.extend(artifact_issues)
            result["artifacts_verified"] = not artifact_issues
            verified_destinations.add(str(target))
        elif result["destination_verified"]:
            result["artifacts_verified"] = True
        results.append(result)

    summary = {
        "indexed_records": len(payload.get("records", [])),
        "verified_sources": sum(row["source_verified"] for row in results),
        "verified_destinations": len({row["destination"] for row in results if row["destination_verified"]}),
        "verified_file_counts": sum(row["file_count_verified"] for row in results),
        "verified_artifacts": len({row["destination"] for row in results if row["artifacts_verified"]}),
        "issues": len(issues),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "advisory-bridge-state-migration-verification",
        "destination_root": str(destination),
        "index_path": str(index),
        "status": _status(issues),
        "records": results,
        "issues": issues,
        "summary": summary,
    }


def _default_sources() -> list[str]:
    configured = os.environ.get("ADVISORY_BRIDGE_LEGACY_ROOTS", "").strip()
    if configured:
        return [item for item in configured.split(os.pathsep) if item]
    return [str(Path.cwd())]


def _print_result(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    summary = payload.get("summary", {})
    print(f"migration: {payload.get('status', 'unknown')}")
    for key, value in summary.items():
        print(f"{key}: {value}")
    for issue in payload.get("issues", []):
        print(f"{issue.get('severity', 'unknown')}: {issue.get('code')} - {issue.get('message')}")


def _result_exit_code(payload: dict[str, Any]) -> int:
    status = payload.get("status", "unknown")
    if status == "pass":
        return 0
    if status == "degraded":
        return 1
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="advisory-bridge migrate")
    subparsers = parser.add_subparsers(dest="action", required=True)

    for action in ("plan", "apply"):
        command = subparsers.add_parser(action)
        command.add_argument("--source", action="append", default=[])
        command.add_argument("--destination", type=Path)
        command.add_argument("--index", type=Path)
        command.add_argument("--json", action="store_true", dest="as_json")

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--destination", type=Path)
    verify_parser.add_argument("--index", type=Path)
    verify_parser.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(list(argv) if argv is not None else None)
    destination = args.destination or state_root()
    if args.action == "plan":
        payload = plan(args.source or _default_sources(), destination)
    elif args.action == "apply":
        payload = apply(
            args.source or _default_sources(),
            destination,
            index_path=args.index,
        )
    else:
        payload = verify(destination, index_path=args.index)
    _print_result(payload, as_json=args.as_json)
    return _result_exit_code(payload)


__all__ = ["apply", "directory_hash", "main", "plan", "verify"]


if __name__ == "__main__":
    sys.exit(main())
