from __future__ import annotations

import json
from pathlib import Path

from auditable_advisory_bridge.migration import apply, directory_hash, plan, verify


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _advisory(root: Path, name: str, *, objective: str = "review") -> Path:
    session = root / ".agent/chatgpt-advisory/sessions" / name
    _write(session / "prompts/round-01.md", f"prompt: {objective}\n")
    _write(session / "responses/round-01.md", f"response: {objective}\n")
    _write(session / "intake/round-01.md", f"intake: {objective}\n")
    _write(
        session / "manifest.json",
        json.dumps(
            {
                "session_id": name,
                "status": "response_recorded_pending_codex_review",
                "rounds": [
                    {
                        "round": 1,
                        "prompt": "prompts/round-01.md",
                        "response": "responses/round-01.md",
                        "intake": "intake/round-01.md",
                    }
                ],
            }
        ),
    )
    return session


def _relay(root: Path, name: str, *, result: str = "pending") -> Path:
    session = root / ".agent/nowledge-chatgpt-relay/sessions" / name
    return_key = f"CHATGPT_RETURN_{name}"
    _write(session / "task-memory.md", f"RETURN_KEY: {return_key}\nTASK_ID: {name}\n")
    _write(session / "chatgpt-prompt.md", f"Please return {return_key}\n")
    _write(
        session / "session.json",
        json.dumps(
            {
                "task_id": name,
                "return_key": return_key,
                "status": result,
            }
        ),
    )
    return session


def test_apply_copies_both_routes_and_verify_checks_artifacts(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    advisory = _advisory(source, "adv-1")
    relay = _relay(source, "relay-1")
    destination = tmp_path / "state"

    preview = plan([source], destination)
    assert preview["summary"]["source_sessions"] == 2
    assert preview["status"] == "pass"
    assert not destination.exists()

    applied = apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    assert applied["status"] == "pass"
    assert applied["summary"]["copied"] == 2
    assert (destination / "advisory/sessions/adv-1/manifest.json").is_file()
    assert (destination / "relay/sessions/relay-1/session.json").is_file()
    assert directory_hash(advisory) == directory_hash(destination / "advisory/sessions/adv-1")
    assert directory_hash(relay) == directory_hash(destination / "relay/sessions/relay-1")

    checked = verify(destination)
    assert checked["status"] == "pass"
    assert checked["summary"] == {
        "indexed_records": 2,
        "verified_sources": 2,
        "verified_destinations": 2,
        "verified_file_counts": 2,
        "verified_artifacts": 2,
        "issues": 0,
    }


def test_identical_content_is_deduplicated_across_sources(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    _relay(first, "same")
    _relay(second, "same")
    destination = tmp_path / "state"

    result = apply([first, second], destination, imported_at="2026-07-10T00:00:00Z")

    assert len(result["records"]) == 2
    assert result["summary"]["unique_destinations"] == 1
    assert result["summary"]["copied"] == 1
    assert result["summary"]["deduplicated"] == 1
    assert len(list((destination / "relay/sessions").iterdir())) == 1
    assert verify(destination)["status"] == "pass"


def test_name_conflict_preserves_both_with_stable_suffix(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    incoming = _advisory(source, "same", objective="incoming")
    destination = tmp_path / "state"
    occupied_root = tmp_path / "occupied-source"
    occupied = _advisory(occupied_root, "same", objective="occupied")
    occupied_destination = destination / "advisory/sessions/same"
    occupied_destination.parent.mkdir(parents=True)
    occupied.rename(occupied_destination)

    preview = plan([source], destination)
    expected = destination / f"advisory/sessions/same--{directory_hash(incoming)[:12]}"
    assert preview["records"][0]["destination"] == str(expected)
    assert preview["records"][0]["result"] == "conflict_preserved"
    assert any(issue["code"] == "STATE_MIGRATION_CONFLICT" for issue in preview["issues"])

    result = apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    assert result["status"] == "degraded"
    assert occupied_destination.is_dir()
    assert expected.is_dir()
    assert directory_hash(expected) == directory_hash(incoming)
    conflict = next(issue for issue in result["issues"] if issue["code"] == "STATE_MIGRATION_CONFLICT")
    assert conflict["severity"] == "degraded"
    assert conflict["evidence"]["preserved_destination"] == str(expected)
    first_bytes = (destination / "migration-index.json").read_bytes()
    repeated = apply([source], destination, imported_at="2026-07-11T00:00:00Z")
    assert repeated == result
    assert (destination / "migration-index.json").read_bytes() == first_bytes
    assert verify(destination)["status"] == "degraded"


def test_corrupt_manifest_is_copied_but_blocks_verification(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    session = source / ".agent/chatgpt-advisory/sessions/broken"
    _write(session / "manifest.json", "{not-json")
    _write(session / "prompts/round-01.md", "prompt\n")
    destination = tmp_path / "state"

    result = apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    assert (destination / "advisory/sessions/broken/manifest.json").is_file()
    assert result["status"] == "blocked"
    assert any(issue["code"] == "SESSION_CORRUPT" for issue in result["issues"])

    checked = verify(destination)
    assert checked["status"] == "blocked"
    assert any(issue["code"] == "SESSION_CORRUPT" for issue in checked["issues"])


def test_missing_source_and_destination_are_structured_not_exceptions(tmp_path: Path) -> None:
    missing_preview = plan([tmp_path / "missing"], tmp_path / "state")
    assert missing_preview["status"] == "degraded"
    assert missing_preview["issues"][0]["code"] == "SOURCE_MISSING"

    source = tmp_path / "legacy"
    _relay(source, "relay")
    destination = tmp_path / "state"
    apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    migrated = destination / "relay/sessions/relay"
    for path in sorted(migrated.rglob("*"), reverse=True):
        if path.is_file():
            path.unlink()
        else:
            path.rmdir()
    migrated.rmdir()

    checked = verify(destination)
    assert checked["status"] == "blocked"
    assert any(issue["code"] == "DESTINATION_MISSING" for issue in checked["issues"])


def test_apply_is_byte_stable_when_repeated(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    _relay(source, "relay")
    destination = tmp_path / "state"

    first = apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    index_path = destination / "migration-index.json"
    first_bytes = index_path.read_bytes()
    second = apply([source], destination, imported_at="2026-07-11T00:00:00Z")

    assert second == first
    assert index_path.read_bytes() == first_bytes
    assert len(list((destination / "relay/sessions").iterdir())) == 1


def test_missing_return_key_blocks_relay_artifact_verification(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    session = _relay(source, "relay")
    (session / "task-memory.md").write_text("TASK_ID: relay\n")
    (session / "chatgpt-prompt.md").write_text("No key here\n")
    destination = tmp_path / "state"
    apply([source], destination, imported_at="2026-07-10T00:00:00Z")

    checked = verify(destination)
    assert checked["status"] == "blocked"
    assert any("RETURN_KEY" in issue["evidence"].get("reason", "") for issue in checked["issues"])


def test_relay_without_session_json_is_recovered_from_intact_packet(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    session = _relay(source, "relay")
    (session / "session.json").unlink()
    destination = tmp_path / "state"

    applied = apply([source], destination, imported_at="2026-07-10T00:00:00Z")
    assert applied["status"] == "degraded"
    assert any(issue["code"] == "SESSION_METADATA_RECOVERED" for issue in applied["issues"])
    assert verify(destination)["status"] == "pass"


def test_empty_session_scaffold_is_ignored_but_reported(tmp_path: Path) -> None:
    source = tmp_path / "legacy"
    (source / ".agent/chatgpt-advisory/sessions/empty").mkdir(parents=True)

    preview = plan([source], tmp_path / "state")
    assert preview["status"] == "degraded"
    assert preview["records"] == []
    assert preview["issues"][0]["code"] == "EMPTY_SESSION_IGNORED"
