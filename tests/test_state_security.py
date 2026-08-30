from __future__ import annotations

import threading
from pathlib import Path

import pytest

from auditable_advisory_bridge.security import block_reason, read_screened_text
from auditable_advisory_bridge.state import (
    SESSION_STATUSES,
    BridgeError,
    read_json,
    session_lock,
    sha256_tree,
    write_json,
)


def test_json_round_trip_and_tree_hash(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    write_json(path, {"status": "packet_ready"})
    assert read_json(path)["status"] in SESSION_STATUSES
    first = sha256_tree(tmp_path)
    write_json(path, {"status": "complete"})
    assert sha256_tree(tmp_path) != first


def test_corrupt_json_has_stable_error(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(BridgeError, match="cannot read JSON") as captured:
        read_json(path)
    assert captured.value.code == "SESSION_CORRUPT"


def test_session_lock_blocks_concurrent_writer(tmp_path: Path) -> None:
    entered = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with session_lock(tmp_path):
            entered.set()
            release.wait(timeout=2)

    thread = threading.Thread(target=holder)
    thread.start()
    assert entered.wait(timeout=1)
    with pytest.raises(BridgeError) as captured, session_lock(tmp_path, timeout=0.05):
        pass
    release.set()
    thread.join(timeout=2)
    assert captured.value.code == "SESSION_LOCKED"


def test_security_blocks_paths_and_content(tmp_path: Path) -> None:
    secret_path = tmp_path / "credentials.txt"
    secret_path.write_text("ordinary", encoding="utf-8")
    with pytest.raises(BridgeError) as captured:
        read_screened_text(secret_path)
    assert captured.value.code == "SOURCE_BLOCKED"
    assert block_reason(Path("answer.md"), 'api_key="12345678901234567890"')


def test_security_accepts_normal_utf8(tmp_path: Path) -> None:
    path = tmp_path / "source.md"
    path.write_text("safe context\n", encoding="utf-8")
    assert read_screened_text(path) == "safe context\n"
