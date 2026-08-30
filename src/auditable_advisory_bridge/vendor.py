"""Exact-source verification for the vendored codex-chatgpt-web snapshot."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
from pathlib import Path
from typing import Any

from .config import repository_root
from .state import BridgeError, atomic_write_text

VENDOR_NAME = "codex-chatgpt-web"
VENDOR_RELATIVE_SOURCE = Path("third_party/codex-chatgpt-web")
VENDOR_RELATIVE_LOCK = Path("third_party/codex-chatgpt-web.vendor-lock.json")
LOCK_FIELDS = frozenset(
    {
        "schema_version",
        "vendor_name",
        "source_repository",
        "source_commit",
        "source_tree",
        "source_version",
        "license",
        "snapshot",
        "files",
    }
)
SNAPSHOT_FIELDS = frozenset(
    {"relative_path", "file_count", "total_bytes", "canonical_sha256"}
)
FILE_FIELDS = frozenset({"path", "mode", "bytes", "sha256"})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_OBJECT_RE = re.compile(r"^[0-9a-f]{40}$")


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def vendor_paths(*, project_root: Path | None = None) -> tuple[Path, Path]:
    root = project_root or repository_root()
    if root is not None:
        resolved = root.expanduser().resolve()
    else:
        resolved = Path(sys.prefix).resolve() / "share/auditable-advisory-bridge"
        installed_source = resolved / VENDOR_RELATIVE_SOURCE
        installed_lock = resolved / VENDOR_RELATIVE_LOCK
        if not installed_source.is_dir() or not installed_lock.is_file():
            raise BridgeError(
                "VENDOR_SOURCE_MISSING",
                "the installed Bridge environment does not contain its locked transport source data",
            )
    return resolved / VENDOR_RELATIVE_SOURCE, resolved / VENDOR_RELATIVE_LOCK


def _safe_relative_path(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BridgeError("VENDOR_LOCK_INVALID", f"{label} must be a non-empty relative path")
    candidate = Path(value)
    if candidate.is_absolute() or value != candidate.as_posix() or any(
        part in {"", ".", ".."} for part in candidate.parts
    ):
        raise BridgeError("VENDOR_LOCK_INVALID", f"{label} is not a canonical relative path: {value}")
    return value


def _file_mode(path: Path) -> str:
    return "100755" if path.stat().st_mode & stat.S_IXUSR else "100644"


def scan_snapshot(source: Path) -> list[dict[str, Any]]:
    root = source.expanduser().resolve()
    if not root.is_dir():
        raise BridgeError("VENDOR_SOURCE_MISSING", f"vendored source directory is missing: {root}")
    rows: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise BridgeError("VENDOR_SOURCE_UNSAFE", f"vendored source contains a symlink: {path}")
        if not path.is_file():
            continue
        data = path.read_bytes()
        rows.append(
            {
                "path": path.relative_to(root).as_posix(),
                "mode": _file_mode(path),
                "bytes": len(data),
                "sha256": _sha256(data),
            }
        )
    if not rows:
        raise BridgeError("VENDOR_SOURCE_MISSING", f"vendored source is empty: {root}")
    return rows


def snapshot_identity(rows: list[dict[str, Any]]) -> str:
    return _sha256(_canonical_bytes(rows))


def build_lock(
    source: Path,
    *,
    source_repository: str,
    source_commit: str,
    source_tree: str,
    source_version: str,
    license_name: str,
) -> dict[str, Any]:
    if not source_repository.startswith("https://github.com/") or not source_repository.endswith(".git"):
        raise BridgeError("VENDOR_LOCK_INVALID", "source_repository must be a canonical GitHub HTTPS clone URL")
    for label, value in (("source_commit", source_commit), ("source_tree", source_tree)):
        if not GIT_OBJECT_RE.fullmatch(value):
            raise BridgeError("VENDOR_LOCK_INVALID", f"{label} must be a 40-character lowercase Git object ID")
    if not source_version.strip() or not license_name.strip():
        raise BridgeError("VENDOR_LOCK_INVALID", "source version and license must be non-empty")
    rows = scan_snapshot(source)
    return {
        "schema_version": 1,
        "vendor_name": VENDOR_NAME,
        "source_repository": source_repository,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "source_version": source_version,
        "license": license_name,
        "snapshot": {
            "relative_path": VENDOR_RELATIVE_SOURCE.as_posix(),
            "file_count": len(rows),
            "total_bytes": sum(int(row["bytes"]) for row in rows),
            "canonical_sha256": snapshot_identity(rows),
        },
        "files": rows,
    }


def write_lock(path: Path, payload: dict[str, Any]) -> None:
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def load_lock(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BridgeError("VENDOR_LOCK_INVALID", f"cannot read vendor lock {path}: {exc}") from exc
    if not isinstance(payload, dict) or set(payload) != LOCK_FIELDS:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock has missing or unknown top-level fields")
    if payload.get("schema_version") != 1 or payload.get("vendor_name") != VENDOR_NAME:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock schema or vendor name is invalid")
    if not isinstance(payload.get("source_repository"), str) or not payload["source_repository"].startswith(
        "https://github.com/"
    ):
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock repository is invalid")
    for label in ("source_commit", "source_tree"):
        if not isinstance(payload.get(label), str) or not GIT_OBJECT_RE.fullmatch(payload[label]):
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock {label} is invalid")
    for label in ("source_version", "license"):
        if not isinstance(payload.get(label), str) or not payload[label].strip():
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock {label} is invalid")
    snapshot = payload.get("snapshot")
    if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_FIELDS:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock snapshot metadata is invalid")
    if snapshot.get("relative_path") != VENDOR_RELATIVE_SOURCE.as_posix():
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock source path is invalid")
    if not isinstance(snapshot.get("file_count"), int) or snapshot["file_count"] < 1:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock file_count is invalid")
    if not isinstance(snapshot.get("total_bytes"), int) or snapshot["total_bytes"] < 1:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock total_bytes is invalid")
    if not isinstance(snapshot.get("canonical_sha256"), str) or not SHA256_RE.fullmatch(
        snapshot["canonical_sha256"]
    ):
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock canonical_sha256 is invalid")
    files = payload.get("files")
    if not isinstance(files, list) or len(files) != snapshot["file_count"]:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock files do not match file_count")
    previous = ""
    for index, row in enumerate(files):
        if not isinstance(row, dict) or set(row) != FILE_FIELDS:
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock files[{index}] is invalid")
        relative = _safe_relative_path(row.get("path"), label=f"files[{index}].path")
        if relative <= previous:
            raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock file paths must be unique and sorted")
        previous = relative
        if row.get("mode") not in {"100644", "100755"}:
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock mode is invalid for {relative}")
        if not isinstance(row.get("bytes"), int) or row["bytes"] < 0:
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock byte count is invalid for {relative}")
        if not isinstance(row.get("sha256"), str) or not SHA256_RE.fullmatch(row["sha256"]):
            raise BridgeError("VENDOR_LOCK_INVALID", f"vendor lock sha256 is invalid for {relative}")
    if sum(int(row["bytes"]) for row in files) != snapshot["total_bytes"]:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock total_bytes does not match files")
    if snapshot_identity(files) != snapshot["canonical_sha256"]:
        raise BridgeError("VENDOR_LOCK_INVALID", "vendor lock canonical identity is invalid")
    return payload


def verify_snapshot(source: Path, lock: dict[str, Any], *, allow_extra: bool = False) -> dict[str, Any]:
    root = source.expanduser().resolve()
    expected = {str(row["path"]): row for row in lock["files"]}
    issues: list[dict[str, str]] = []
    observed_paths: set[str] = set()
    if not root.is_dir():
        issues.append({"code": "VENDOR_SOURCE_MISSING", "path": str(root)})
    else:
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                relative = path.relative_to(root).as_posix()
                if relative in expected or not allow_extra:
                    issues.append({"code": "VENDOR_SYMLINK_PRESENT", "path": relative})
                observed_paths.add(relative)
                continue
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            observed_paths.add(relative)
            row = expected.get(relative)
            if row is None:
                if not allow_extra:
                    issues.append({"code": "VENDOR_UNEXPECTED_FILE", "path": relative})
                continue
            data = path.read_bytes()
            if len(data) != row["bytes"] or _sha256(data) != row["sha256"]:
                issues.append({"code": "VENDOR_FILE_MISMATCH", "path": relative})
            if _file_mode(path) != row["mode"]:
                issues.append({"code": "VENDOR_MODE_MISMATCH", "path": relative})
        for relative in sorted(set(expected) - observed_paths):
            issues.append({"code": "VENDOR_FILE_MISSING", "path": relative})
    return {
        "status": "pass" if not issues else "blocked",
        "vendor_name": lock["vendor_name"],
        "source_repository": lock["source_repository"],
        "source_commit": lock["source_commit"],
        "source_tree": lock["source_tree"],
        "source_version": lock["source_version"],
        "license": lock["license"],
        "source_path": str(root),
        "file_count": lock["snapshot"]["file_count"],
        "total_bytes": lock["snapshot"]["total_bytes"],
        "canonical_sha256": lock["snapshot"]["canonical_sha256"],
        "allow_extra": allow_extra,
        "issues": issues,
    }


def verify_vendored_source(*, project_root: Path | None = None) -> dict[str, Any]:
    source, lock_path = vendor_paths(project_root=project_root)
    return verify_snapshot(source, load_lock(lock_path))
