from __future__ import annotations

import os
from pathlib import Path

from .state import BridgeError

TARGET_MODEL = "gpt-5.6-sol"
SCHEMA_VERSION = 3
LEGACY_SCHEMA_VERSIONS = frozenset({1, 2})


def repository_root() -> Path | None:
    candidate = Path(__file__).resolve().parents[2]
    return candidate if (candidate / "pyproject.toml").is_file() else None


def validate_private_state_root(root: Path, *, project_root: Path | None = None) -> Path:
    resolved = root.expanduser().resolve()
    repository = (project_root or repository_root())
    if repository is not None:
        repository = repository.expanduser().resolve()
        try:
            resolved.relative_to(repository)
        except ValueError:
            pass
        else:
            raise BridgeError(
                "STATE_ROOT_INSIDE_REPOSITORY",
                f"private Bridge runtime state cannot be stored inside the Git repository: {resolved}",
            )
    return resolved


def state_root() -> Path:
    configured = os.environ.get("ADVISORY_BRIDGE_HOME", "").strip()
    if configured:
        return validate_private_state_root(Path(configured))
    return validate_private_state_root(Path.home() / ".local" / "share" / "auditable-advisory-bridge")


def advisory_root() -> Path:
    return state_root() / "advisory"


def relay_root() -> Path:
    return state_root() / "relay"


def migration_root() -> Path:
    return state_root() / "migration"


def benchmark_root() -> Path:
    return state_root() / "benchmark"


def transport_root() -> Path:
    return state_root() / "transports"
