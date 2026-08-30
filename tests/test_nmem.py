from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from auditable_advisory_bridge import nmem

SOURCE_SHARE_URL = "https://chatgpt.com/share/6a70bf3c-fe88-83e8-b5a2-3c87ed6e06b4"
SOURCE_PRIVATE_URL = "https://chatgpt.com/c/source-conversation-id"
TARGET_THREAD_ID = "6a70c2b1-c2d4-83e8-9de3-456fb0f69297"
TARGET_PROJECT_URL = f"https://chatgpt.com/g/g-p-6a6d08bbd42481918894861458d66257/c/{TARGET_THREAD_ID}"
TARGET_ROOT_URL = f"https://chatgpt.com/c/{TARGET_THREAD_ID}"
SECOND_TARGET_ID = "6a70cf1d-5918-83ee-af09-82e86b016a0c"
SECOND_TARGET_URL = f"https://chatgpt.com/g/g-p-other/c/{SECOND_TARGET_ID}"
TARGET_BRANCH_ANCHOR = "54c1f18f-5b95-4a73-8c6e-619ab4bee0f7"
SECOND_BRANCH_ANCHOR = "8a7af94a-91c0-41e2-858c-151202a09016"
RESPONSE_MESSAGE_ID = "assistant-test-message"

FAKE_NMEM = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

db_path = Path(os.environ["FAKE_NMEM_DB"])
if db_path.exists():
    db = json.loads(db_path.read_text())
else:
    db = {"memories": {}, "add_calls": 0, "show_calls": 0}
args = sys.argv[1:]
if args and args[0] == "--json":
    args = args[1:]
if args[:2] == ["memories", "add"]:
    memory_id = args[args.index("--id") + 1]
    title = args[args.index("--title") + 1]
    unit_type = args[args.index("--unit-type") + 1]
    content = sys.stdin.read().rstrip("\n")
    db["add_calls"] += 1
    db["memories"][memory_id] = {
        "id": memory_id,
        "title": title,
        "unit_type": unit_type,
        "content": content,
    }
    db_path.write_text(json.dumps(db, sort_keys=True))
    print(json.dumps({"memory": db["memories"][memory_id], "created": True}))
elif args[:2] == ["memories", "show"]:
    memory_id = args[2]
    db["show_calls"] += 1
    db_path.write_text(json.dumps(db, sort_keys=True))
    memory = db["memories"].get(memory_id)
    if memory is None:
        print(json.dumps({"error": "not found"}))
        raise SystemExit(1)
    print(json.dumps({"memory": memory}))
else:
    print(json.dumps({"error": args}), file=sys.stderr)
    raise SystemExit(2)
"""


def default_asset(asset_id: str = "decision.test.v1") -> dict:
    return {
        "asset_id": asset_id,
        "type": "DECISION",
        "status": "ACTIVE",
        "review_state": "PRO_FROZEN",
        "title": "Test decision",
        "statement": "Stable statement.",
        "scope": "Test only.",
        "source": {
            "conversation_url": SOURCE_SHARE_URL,
            "message_id": "source-message",
        },
        "source_visibility": "PUBLIC",
        "source_turn_id": "conversation-turn-1",
        "source_message_id": "source-message",
        "relations": [{"predicate": "REFINES", "target_asset_id": "decision.parent.v1"}],
        "related_files": ["evidence/test.json"],
    }


class Harness:
    def __init__(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state_root = self.root / "sessions"
        self.spec = self.root / "spec.json"
        self.write_assets([default_asset()])
        self.fake_nmem = self.root / "nmem"
        self.fake_nmem.write_text(FAKE_NMEM, encoding="utf-8")
        self.fake_nmem.chmod(0o700)
        self.db = self.root / "fake-nmem.json"
        self.env = {**os.environ, "FAKE_NMEM_DB": str(self.db)}

    def close(self) -> None:
        self.temp.cleanup()

    def write_assets(self, assets: list[dict]) -> None:
        payload = {"asset": assets[0]} if len(assets) == 1 else {"assets": assets}
        self.spec.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    def run(self, *args: str, expected: int = 0) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [sys.executable, "-m", "auditable_advisory_bridge.nmem", *args],
            text=True,
            capture_output=True,
            env=self.env,
            check=False,
        )
        assert result.returncode == expected, f"stdout={result.stdout}\nstderr={result.stderr}"
        return result

    def ingest(
        self,
        bundle_id: str = "test-bundle-v1",
        source_url: str = SOURCE_SHARE_URL,
        target_url: str = TARGET_PROJECT_URL,
        target_id: str = TARGET_THREAD_ID,
        anchor: str = TARGET_BRANCH_ANCHOR,
        space_id: str = "default",
    ) -> dict:
        result = self.run(*self.ingest_args(bundle_id, source_url, target_url, target_id, anchor, space_id))
        return json.loads(result.stdout)

    def ingest_args(
        self,
        bundle_id: str = "test-bundle-v1",
        source_url: str = SOURCE_SHARE_URL,
        target_url: str = TARGET_PROJECT_URL,
        target_id: str = TARGET_THREAD_ID,
        anchor: str = TARGET_BRANCH_ANCHOR,
        space_id: str = "default",
    ) -> list[str]:
        return [
            "ingest",
            "--source-conversation-url",
            source_url,
            "--target-thread-url",
            target_url,
            "--target-thread-id",
            target_id,
            "--target-branch-anchor-message-id",
            anchor,
            "--bundle-id",
            bundle_id,
            "--request-spec",
            str(self.spec),
            "--space-id",
            space_id,
            "--state-root",
            str(self.state_root),
        ]

    def response_file(self, bundle_id: str, state: dict) -> Path:
        spec = json.loads(self.spec.read_text())
        assets = spec.get("assets") or [spec["asset"]]
        bundle = {
            "schema_version": 1,
            "bundle_id": bundle_id,
            "idempotency_key": state["idempotency_key"],
            "mode": "asset",
            "decision": "ACCEPT",
            "assets": assets,
        }
        path = self.root / f"{bundle_id}.response.md"
        path.write_text(
            "Accepted.\nNMEM_ASSET_BUNDLE\n"
            + json.dumps(bundle, ensure_ascii=False, sort_keys=True)
            + "\nNMEM_ASSET_BUNDLE_END\n",
            encoding="utf-8",
        )
        return path

    def capture_args(
        self,
        bundle_id: str,
        response: Path,
        *,
        requested_url: str = TARGET_PROJECT_URL,
        resolved_url: str = TARGET_PROJECT_URL,
        anchor: str = TARGET_BRANCH_ANCHOR,
        response_message_id: str = RESPONSE_MESSAGE_ID,
    ) -> list[str]:
        return [
            "capture",
            "--bundle-id",
            bundle_id,
            "--requested-target-url",
            requested_url,
            "--resolved-target-url",
            resolved_url,
            "--target-branch-anchor-message-id",
            anchor,
            "--response-message-id",
            response_message_id,
            "--response-file",
            str(response),
            "--state-root",
            str(self.state_root),
        ]

    def record_args(self, bundle_id: str, space_id: str = "default") -> list[str]:
        return [
            "record",
            "--bundle-id",
            bundle_id,
            "--nmem-bin",
            str(self.fake_nmem),
            "--space-id",
            space_id,
            "--state-root",
            str(self.state_root),
        ]

    def complete(
        self,
        bundle_id: str,
        *,
        source_url: str = SOURCE_SHARE_URL,
        target_url: str = TARGET_PROJECT_URL,
        target_id: str = TARGET_THREAD_ID,
        anchor: str = TARGET_BRANCH_ANCHOR,
        response_message_id: str = RESPONSE_MESSAGE_ID,
        space_id: str = "default",
    ) -> dict:
        state = self.ingest(bundle_id, source_url, target_url, target_id, anchor, space_id)
        response = self.response_file(bundle_id, state)
        self.run(
            *self.capture_args(
                bundle_id,
                response,
                requested_url=target_url,
                resolved_url=target_url,
                anchor=anchor,
                response_message_id=response_message_id,
            )
        )
        return json.loads(self.run(*self.record_args(bundle_id, space_id)).stdout)

    def db_state(self) -> dict:
        return json.loads(self.db.read_text())


def test_project_url_capture_receipt_and_exact_readback_complete() -> None:
    harness = Harness()
    try:
        state = harness.ingest("project-url-v1")
        assert state["source_identity_kind"] == "SHARE_PROVENANCE"
        assert state["target_thread_url"] == TARGET_PROJECT_URL
        assert state["target_thread_id"] == TARGET_THREAD_ID
        assert state["target_branch_anchor_message_id"] == TARGET_BRANCH_ANCHOR
        request = Path(state["request_path"]).read_text()
        assert f"TARGET_THREAD_URL (authenticated writable thread): {TARGET_PROJECT_URL}" in request
        response = harness.response_file("project-url-v1", state)
        capture = json.loads(harness.run(*harness.capture_args("project-url-v1", response)).stdout)
        assert capture["requested_target_url"] == TARGET_PROJECT_URL
        assert capture["resolved_target_url"] == TARGET_PROJECT_URL
        assert capture["conversation_id"] == TARGET_THREAD_ID
        assert capture["target_branch_anchor_message_id"] != capture["response_message_id"]
        receipt = json.loads(harness.run(*harness.record_args("project-url-v1")).stdout)
        receipt_path = harness.state_root / "project-url-v1" / nmem.IMPORT_RECEIPT_NAME
        expected = f"{hashlib.sha256(receipt_path.read_bytes()).hexdigest()}  {receipt_path.name}"
        assert receipt_path.with_name(f"{receipt_path.name}.sha256").read_text().strip() == expected
        assert receipt["capture_receipt_detached_hash_equal"] is True
        assert receipt["exact_retrieval_all_equal"] is True
        collaboration = receipt["collaboration_receipt"]
        assert collaboration["schema_version"] == 3
        assert collaboration["route"] == "nmem"
        assert collaboration["scope_id"] == "project-url-v1"
        assert collaboration["input_sha256"] == state["request_spec_sha256"]
        assert collaboration["response_sha256"] == capture["captured_response_sha256"]
        assert collaboration["conversation_id"] == TARGET_THREAD_ID
        assert collaboration["response_message_id"] == RESPONSE_MESSAGE_ID
        assert collaboration["local_verification_status"] == "passed"
        assert collaboration["local_execution_status"] == "verified"
        assert collaboration["route_details"]["source_visibility_counts"] == {"PUBLIC": 1}
        stored = next(iter(harness.db_state()["memories"].values()))["content"]
        assert "REVIEW_STATE: PRO_FROZEN" in stored
        assert "TYPE: DECISION" in stored
        assert "SOURCE_VISIBILITY: PUBLIC" in stored
        assert "TARGET_THREAD_URL" not in stored
        assert "IDEMPOTENCY_KEY" not in stored
        exact_path = Path(receipt["exact_retrieval_path"])
        exact_payload = json.loads(exact_path.read_text())
        exact_payload["assets"][0]["content_equal"] = False
        exact_path.write_text(json.dumps(exact_payload, indent=2) + "\n", encoding="utf-8")
        failed = harness.run(*harness.record_args("project-url-v1"), expected=6)
        assert "COLLABORATION_EVIDENCE_MISMATCH" in failed.stderr
    finally:
        harness.close()


def test_root_private_target_is_accepted_and_share_target_is_rejected() -> None:
    harness = Harness()
    try:
        state = harness.ingest("root-target-v1", target_url=TARGET_ROOT_URL)
        assert state["target_thread_id"] == TARGET_THREAD_ID
        result = harness.run(
            "ingest",
            "--source-conversation-url",
            SOURCE_SHARE_URL,
            "--target-thread-url",
            SOURCE_SHARE_URL,
            "--target-thread-id",
            TARGET_THREAD_ID,
            "--target-branch-anchor-message-id",
            TARGET_BRANCH_ANCHOR,
            "--bundle-id",
            "share-target-v1",
            "--request-spec",
            str(harness.spec),
            "--state-root",
            str(harness.state_root),
            expected=3,
        )
        assert "TARGET_THREAD_NOT_PRIVATE" in result.stderr
    finally:
        harness.close()


def test_primary_idempotency_is_source_url_plus_bundle_and_identity_changes_conflict() -> None:
    harness = Harness()
    try:
        first = harness.ingest()
        second = harness.ingest()
        assert first["idempotency_key"] == second["idempotency_key"]
        assert second["duplicate_preparation_suppressed"] is True
        assert first["idempotency_key"] == nmem.idempotency_key(source_url=SOURCE_SHARE_URL, bundle_id="test-bundle-v1")
        changed = json.loads(harness.spec.read_text())
        changed["asset"]["statement"] = "Changed statement."
        harness.spec.write_text(json.dumps(changed))
        result = harness.run(
            "ingest",
            "--source-conversation-url",
            SOURCE_SHARE_URL,
            "--target-thread-url",
            TARGET_PROJECT_URL,
            "--target-thread-id",
            TARGET_THREAD_ID,
            "--target-branch-anchor-message-id",
            TARGET_BRANCH_ANCHOR,
            "--bundle-id",
            "test-bundle-v1",
            "--request-spec",
            str(harness.spec),
            "--state-root",
            str(harness.state_root),
            expected=2,
        )
        assert "IDEMPOTENCY_CONFLICT" in result.stderr
    finally:
        harness.close()


def test_handoff_mode_is_removed_from_v1() -> None:
    harness = Harness()
    try:
        result = harness.run(
            "ingest",
            "--source-conversation-url",
            SOURCE_SHARE_URL,
            "--target-thread-url",
            TARGET_PROJECT_URL,
            "--target-thread-id",
            TARGET_THREAD_ID,
            "--target-branch-anchor-message-id",
            TARGET_BRANCH_ANCHOR,
            "--bundle-id",
            "handoff-v1",
            "--request-spec",
            str(harness.spec),
            "--state-root",
            str(harness.state_root),
            "--mode",
            "handoff",
            expected=2,
        )
        assert "unrecognized arguments" in result.stderr
    finally:
        harness.close()


def test_lesson_hypothesis_open_question_and_all_statuses_are_preserved() -> None:
    harness = Harness()
    try:
        assets = []
        for index, (asset_type, status) in enumerate(
            [("LESSON", "ACTIVE"), ("HYPOTHESIS", "DRAFT"), ("OPEN_QUESTION", "FROZEN"), ("FACT", "SUPERSEDED")]
        ):
            asset = default_asset(f"asset.schema.{index}.v1")
            asset.update({"type": asset_type, "status": status, "title": f"{asset_type} test"})
            assets.append(asset)
        harness.write_assets(assets)
        harness.complete("schema-coverage-v1")
        stored = [row["content"] for row in harness.db_state()["memories"].values()]
        assert {line for content in stored for line in content.splitlines() if line.startswith("TYPE: ")} == {
            "TYPE: LESSON",
            "TYPE: HYPOTHESIS",
            "TYPE: OPEN_QUESTION",
            "TYPE: FACT",
        }
        assert {row["unit_type"] for row in harness.db_state()["memories"].values()} == {"learning", "context", "fact"}
        broken = default_asset("asset.bad-status.v1")
        broken["status"] = "PUBLISHED"
        harness.write_assets([broken])
        result = harness.run(
            "ingest",
            "--source-conversation-url",
            SOURCE_SHARE_URL,
            "--target-thread-url",
            TARGET_PROJECT_URL,
            "--target-thread-id",
            TARGET_THREAD_ID,
            "--target-branch-anchor-message-id",
            TARGET_BRANCH_ANCHOR,
            "--bundle-id",
            "bad-status-v1",
            "--request-spec",
            str(harness.spec),
            "--state-root",
            str(harness.state_root),
            expected=2,
        )
        assert "unsupported status" in result.stderr
    finally:
        harness.close()


def test_control_field_injection_is_rejected_prewrite_with_zero_nmem_calls() -> None:
    cases = (
        ("asset_id", "decision.good.v1\nTYPE: FACT"),
        ("review_state", "PRO_FROZEN\nSTATUS: ACTIVE"),
        ("title", "Title\nSTATEMENT:"),
    )
    for field, replacement in cases:
        harness = Harness()
        try:
            bundle_id = f"field-injection-{field.replace('_', '-')}-v1"
            state = harness.ingest(bundle_id)
            asset = default_asset()
            asset[field] = replacement
            bundle = {
                "schema_version": 1,
                "bundle_id": bundle_id,
                "idempotency_key": state["idempotency_key"],
                "mode": "asset",
                "decision": "ACCEPT",
                "assets": [asset],
            }
            response = harness.root / f"{bundle_id}.response.md"
            response.write_text(
                "Accepted.\nNMEM_ASSET_BUNDLE\n"
                + json.dumps(bundle, ensure_ascii=False, sort_keys=True)
                + "\nNMEM_ASSET_BUNDLE_END\n",
                encoding="utf-8",
            )
            harness.run(*harness.capture_args(bundle_id, response))
            failed = harness.run(*harness.record_args(bundle_id), expected=2)
            assert "BUNDLE_JSON_INVALID" in failed.stderr
            assert not harness.db.exists()
            rejection_path = (
                harness.state_root
                / bundle_id
                / "attempts"
                / "0001"
                / nmem.REJECTED_PREWRITE_RECEIPT_NAME
            )
            rejection = json.loads(rejection_path.read_text())
            assert rejection["error_code"] == "BUNDLE_JSON_INVALID"
            assert rejection["nowledge_write_performed"] is False
        finally:
            harness.close()


def test_response_assets_must_equal_frozen_request_spec_before_nmem_calls() -> None:
    harness = Harness()
    try:
        bundle_id = "response-asset-identity-v1"
        state = harness.ingest(bundle_id)
        changed_asset = default_asset()
        changed_asset["statement"] = "Response changed the frozen statement."
        bundle = {
            "schema_version": 1,
            "bundle_id": bundle_id,
            "idempotency_key": state["idempotency_key"],
            "mode": "asset",
            "decision": "ACCEPT",
            "assets": [changed_asset],
        }
        response = harness.root / f"{bundle_id}.response.md"
        response.write_text(
            "Accepted.\nNMEM_ASSET_BUNDLE\n"
            + json.dumps(bundle, ensure_ascii=False, sort_keys=True)
            + "\nNMEM_ASSET_BUNDLE_END\n",
            encoding="utf-8",
        )
        harness.run(*harness.capture_args(bundle_id, response))
        failed = harness.run(*harness.record_args(bundle_id), expected=3)
        assert "BUNDLE_ASSET_IDENTITY_MISMATCH" in failed.stderr
        assert not harness.db.exists()
        rejection = json.loads(
            (
                harness.state_root
                / bundle_id
                / "attempts"
                / "0001"
                / nmem.REJECTED_PREWRITE_RECEIPT_NAME
            ).read_text()
        )
        assert rejection["error_code"] == "BUNDLE_ASSET_IDENTITY_MISMATCH"
        assert rejection["nowledge_write_performed"] is False
    finally:
        harness.close()


def test_non_string_durable_text_fields_are_rejected_during_ingest() -> None:
    cases = (("title", {"x": 1}), ("statement", ["not", "text"]), ("scope", 123))
    for field, replacement in cases:
        harness = Harness()
        try:
            asset = default_asset()
            asset[field] = replacement
            harness.write_assets([asset])
            failed = harness.run(
                *harness.ingest_args(f"non-string-{field}-v1"),
                expected=2,
            )
            assert "INVALID_REQUEST_SPEC" in failed.stderr
            assert field in failed.stderr
            assert not harness.db.exists()
        finally:
            harness.close()


def test_private_or_unpublished_source_requires_explicit_disclosure_approval() -> None:
    for visibility in ("PRIVATE", "UNPUBLISHED", "INTERNAL"):
        harness = Harness()
        try:
            asset = default_asset(f"asset.{visibility.lower()}.v1")
            asset["source_visibility"] = visibility
            harness.write_assets([asset])
            failed = harness.run(*harness.ingest_args(f"missing-approval-{visibility.lower()}"), expected=3)
            assert "DISCLOSURE_APPROVAL_REQUIRED" in failed.stderr
            assert not harness.db.exists()

            asset["disclosure_approval_ref"] = f"approval:test:{visibility.lower()}"
            harness.write_assets([asset])
            receipt = harness.complete(f"approved-{visibility.lower()}-v1")
            assert receipt["collaboration_receipt"]["route_details"]["source_visibility_counts"] == {
                visibility: 1
            }
            stored = next(iter(harness.db_state()["memories"].values()))["content"]
            assert f"SOURCE_VISIBILITY: {visibility}" in stored
            assert f"DISCLOSURE_APPROVAL_REF: approval:test:{visibility.lower()}" in stored
        finally:
            harness.close()


def test_source_visibility_is_required_and_runtime_state_cannot_enter_repository() -> None:
    harness = Harness()
    try:
        asset = default_asset()
        del asset["source_visibility"]
        harness.write_assets([asset])
        failed = harness.run(*harness.ingest_args("missing-visibility-v1"), expected=2)
        assert "source_visibility" in failed.stderr

        harness.write_assets([default_asset()])
        repository_state = Path(__file__).resolve().parents[1] / ".runtime-state-test"
        blocked = harness.run(
            *harness.ingest_args("repo-state-v1")[:-1],
            str(repository_state),
            expected=3,
        )
        assert "STATE_ROOT_INSIDE_REPOSITORY" in blocked.stderr
        assert not repository_state.exists()
    finally:
        harness.close()


def test_space_identity_mismatch_fails_before_nmem_calls() -> None:
    harness = Harness()
    try:
        bundle_id = "space-identity-v1"
        state = harness.ingest(bundle_id, space_id="space-a")
        assert state["space_id"] == "space-a"
        response = harness.response_file(bundle_id, state)
        harness.run(*harness.capture_args(bundle_id, response))
        failed = harness.run(*harness.record_args(bundle_id, "space-b"), expected=3)
        assert "SPACE_IDENTITY_MISMATCH" in failed.stderr
        assert not harness.db.exists()
        status = json.loads(
            harness.run(
                "status",
                "--bundle-id",
                bundle_id,
                "--state-root",
                str(harness.state_root),
            ).stdout
        )
        assert status["space_id"] == "space-a"
        assert status["state"]["space_id"] == "space-a"
    finally:
        harness.close()


def test_success_uses_generic_import_receipt_and_event_names() -> None:
    harness = Harness()
    try:
        bundle_id = "generic-import-receipt-v1"
        receipt = harness.complete(bundle_id, space_id="research-space")
        session = harness.state_root / bundle_id
        receipt_path = session / nmem.IMPORT_RECEIPT_NAME
        assert receipt_path.exists()
        assert not (session / nmem.LEGACY_RECEIPT_NAME).exists()
        assert receipt["operation"] == "BRIDGE_NMEM_ASSET_IMPORT"
        assert receipt["verification_status"] == "EXACT_READBACK_PASS"
        assert receipt["space_id"] == "research-space"
        writes = json.loads((session / "write_results.json").read_text())
        exact = json.loads((session / "exact_retrieval.json").read_text())
        assert writes["space_id"] == "research-space"
        assert exact["space_id"] == "research-space"
        assert {row["space_id"] for row in writes["assets"]} == {"research-space"}
        assert {row["space_id"] for row in exact["assets"]} == {"research-space"}
        events = [json.loads(line) for line in (session / "events.jsonl").read_text().splitlines()]
        assert sum(row["event"] == "NMEM_ASSET_IMPORT_COMPLETE" for row in events) == 1
        assert all("A_G1" not in row["event"] for row in events)
    finally:
        harness.close()


def test_valid_final_receipt_repairs_complete_state_without_nmem_calls() -> None:
    harness = Harness()
    try:
        bundle_id = "final-receipt-state-repair-v1"
        receipt = harness.complete(bundle_id)
        session = harness.state_root / bundle_id
        before = harness.db_state()
        state_path = session / "state.json"
        state = json.loads(state_path.read_text())
        state["status"] = "WRITE_VERIFIED"
        state.pop("receipt_path")
        state.pop("receipt_detached_hash_path")
        nmem.write_json(state_path, state)

        repaired = json.loads(harness.run(*harness.record_args(bundle_id)).stdout)
        after = harness.db_state()
        repaired_state = json.loads(state_path.read_text())
        assert repaired["duplicate_suppressed"] is True
        assert repaired["space_id"] == receipt["space_id"]
        assert after["add_calls"] == before["add_calls"]
        assert after["show_calls"] == before["show_calls"]
        assert repaired_state["status"] == "COMPLETE"
        assert repaired_state["receipt_path"] == str((session / nmem.IMPORT_RECEIPT_NAME).resolve())
        assert repaired_state["receipt_detached_hash_path"] == str(
            (session / f"{nmem.IMPORT_RECEIPT_NAME}.sha256").resolve()
        )
        events = [json.loads(line) for line in (session / "events.jsonl").read_text().splitlines()]
        assert sum(row["event"] == "FINAL_RECEIPT_STATE_REPAIRED" for row in events) == 1
        assert sum(row["event"] == "DUPLICATE_RECORD_SUPPRESSED" for row in events) == 1
    finally:
        harness.close()


def test_capture_receipt_mismatch_is_rejected_before_write() -> None:
    harness = Harness()
    try:
        state = harness.ingest("capture-mismatch-v1")
        response = harness.response_file("capture-mismatch-v1", state)
        wrong = harness.run(
            *harness.capture_args("capture-mismatch-v1", response, resolved_url=SECOND_TARGET_URL),
            expected=3,
        )
        assert "CAPTURE_TARGET_MISMATCH" in wrong.stderr
        harness.run(*harness.capture_args("capture-mismatch-v1", response))
        capture_path = harness.state_root / "capture-mismatch-v1" / nmem.CAPTURE_RECEIPT_NAME
        capture = json.loads(capture_path.read_text())
        capture["requested_target_url"] = TARGET_ROOT_URL
        capture["capture_identity_sha256"] = nmem.sha256_bytes(
            nmem.canonical_json(nmem.capture_identity_core(capture)).encode()
        )
        capture_path.write_text(json.dumps(capture, indent=2) + "\n")
        nmem.write_detached_hash(capture_path)
        failed = harness.run(*harness.record_args("capture-mismatch-v1"), expected=3)
        assert "CAPTURE_RECEIPT_IDENTITY_MISMATCH" in failed.stderr
        assert not harness.db.exists()
    finally:
        harness.close()


def test_after_capture_restart_then_record_writes_once() -> None:
    harness = Harness()
    try:
        state = harness.ingest("after-capture-v1")
        response = harness.response_file("after-capture-v1", state)
        args = harness.capture_args("after-capture-v1", response)
        failed = harness.run(*args, "--failpoint", "after-capture", expected=70)
        assert "INJECTED_FAILURE_AFTER_CAPTURE" in failed.stderr
        assert not (harness.state_root / "after-capture-v1" / nmem.CAPTURE_RECEIPT_NAME).exists()
        harness.run(*args)
        receipt = json.loads(harness.run(*harness.record_args("after-capture-v1")).stdout)
        assert receipt["verification_status"] == "EXACT_READBACK_PASS"
        assert harness.db_state()["add_calls"] == 1
    finally:
        harness.close()


def test_before_receipt_restart_and_duplicate_resubmission_do_not_rewrite() -> None:
    harness = Harness()
    try:
        state = harness.ingest("before-receipt-v1")
        response = harness.response_file("before-receipt-v1", state)
        harness.run(*harness.capture_args("before-receipt-v1", response))
        args = harness.record_args("before-receipt-v1")
        failed = harness.run(*args, "--failpoint", "before-receipt", expected=71)
        assert "INJECTED_FAILURE_BEFORE_RECEIPT" in failed.stderr
        assert harness.db_state()["add_calls"] == 1
        receipt = json.loads(harness.run(*args).stdout)
        assert receipt["reused_existing_write"] is True
        duplicate = json.loads(harness.run(*args).stdout)
        assert duplicate["duplicate_suppressed"] is True
        assert harness.db_state()["add_calls"] == 1
    finally:
        harness.close()


def test_invalid_control_character_inside_json_string_fails_closed_then_same_key_retries() -> None:
    harness = Harness()
    try:
        bundle_id = "same-key-retry-v1"
        state = harness.ingest(bundle_id)
        first_response = harness.response_file(bundle_id, state)
        malformed = first_response.read_text().replace("Stable statement.", "Stable\nstatement.")
        first_response.write_text(malformed, encoding="utf-8")
        harness.run(*harness.capture_args(bundle_id, first_response, response_message_id="assistant-attempt-1"))
        session = harness.state_root / bundle_id
        first_raw_sha = hashlib.sha256((session / "raw_capture.md").read_bytes()).hexdigest()

        rejected = harness.run(*harness.record_args(bundle_id), expected=2)
        assert "BUNDLE_JSON_INVALID" in rejected.stderr
        assert not harness.db.exists()
        rejection_path = session / "attempts" / "0001" / nmem.REJECTED_PREWRITE_RECEIPT_NAME
        rejection = json.loads(rejection_path.read_text())
        assert rejection["attempt_sequence"] == 1
        assert rejection["parse_status"] == "REJECTED"
        assert rejection["nowledge_write_performed"] is False
        assert rejection["terminal_for_logical_operation"] is False
        assert nmem.verify_detached_hash(rejection_path) is True

        corrected_response = harness.response_file(bundle_id, state)
        capture = json.loads(
            harness.run(
                *harness.capture_args(
                    bundle_id,
                    corrected_response,
                    anchor=SECOND_BRANCH_ANCHOR,
                    response_message_id="assistant-attempt-2",
                )
            ).stdout
        )
        assert capture["attempt_sequence"] == 2
        assert capture["target_branch_anchor_message_id"] == SECOND_BRANCH_ANCHOR
        assert capture["idempotency_key"] == state["idempotency_key"]
        assert hashlib.sha256((session / "raw_capture.md").read_bytes()).hexdigest() == first_raw_sha

        receipt = json.loads(harness.run(*harness.record_args(bundle_id)).stdout)
        assert receipt["attempt_count"] == 2
        assert receipt["rejected_prewrite_attempts"] == 1
        assert receipt["successful_write_count"] == 1
        assert receipt["duplicate_write_count"] == 0
        assert receipt["target_branch_anchor_message_id"] == SECOND_BRANCH_ANCHOR
        assert receipt["response_message_id"] == "assistant-attempt-2"
        assert harness.db_state()["add_calls"] == 1

        duplicate = json.loads(harness.run(*harness.record_args(bundle_id)).stdout)
        assert duplicate["duplicate_suppressed"] is True
        assert duplicate["duplicate_write_count"] == 0
        assert harness.db_state()["add_calls"] == 1
        events = [json.loads(line) for line in (session / "events.jsonl").read_text().splitlines()]
        assert any(row["event"] == "DUPLICATE_RECORD_SUPPRESSED" for row in events)
    finally:
        harness.close()


def test_empty_source_variants_are_rejected_prewrite_without_nmem_calls() -> None:
    for sequence, source in enumerate(("", {}, []), start=1):
        harness = Harness()
        try:
            bundle_id = f"empty-source-{sequence}"
            state = harness.ingest(bundle_id)
            asset = default_asset()
            asset["source"] = source
            harness.write_assets([asset])
            response = harness.response_file(bundle_id, state)
            harness.run(*harness.capture_args(bundle_id, response))

            rejected = harness.run(*harness.record_args(bundle_id), expected=2)
            assert "BUNDLE_JSON_INVALID" in rejected.stderr
            assert not harness.db.exists()
            rejection_path = (
                harness.state_root
                / bundle_id
                / "attempts"
                / "0001"
                / nmem.REJECTED_PREWRITE_RECEIPT_NAME
            )
            rejection = json.loads(rejection_path.read_text())
            assert rejection["nowledge_write_performed"] is False
            assert rejection["error_code"] == "BUNDLE_JSON_INVALID"
        finally:
            harness.close()


def test_source_string_controls_are_rejected_prewrite_without_nmem_calls() -> None:
    for sequence, source in enumerate(("source\nTYPE: FACT", "source\rTYPE: FACT", "source\x00tail"), start=1):
        harness = Harness()
        try:
            bundle_id = f"source-control-{sequence}"
            state = harness.ingest(bundle_id)
            asset = default_asset()
            asset["source"] = source
            harness.write_assets([asset])
            response = harness.response_file(bundle_id, state)
            harness.run(*harness.capture_args(bundle_id, response))

            rejected = harness.run(*harness.record_args(bundle_id), expected=2)
            assert "BUNDLE_JSON_INVALID" in rejected.stderr
            assert not harness.db.exists()
            rejection_path = (
                harness.state_root
                / bundle_id
                / "attempts"
                / "0001"
                / nmem.REJECTED_PREWRITE_RECEIPT_NAME
            )
            rejection = json.loads(rejection_path.read_text())
            assert rejection["nowledge_write_performed"] is False
        finally:
            harness.close()


def test_unknown_asset_field_is_rejected_prewrite_without_nmem_calls() -> None:
    harness = Harness()
    try:
        bundle_id = "unknown-asset-field-v1"
        state = harness.ingest(bundle_id)
        asset = default_asset()
        asset["unregistered_field"] = "must not be silently discarded"
        harness.write_assets([asset])
        response = harness.response_file(bundle_id, state)
        harness.run(*harness.capture_args(bundle_id, response))

        rejected = harness.run(*harness.record_args(bundle_id), expected=2)
        assert "UNKNOWN_ASSET_FIELD" in rejected.stderr
        assert not harness.db.exists()
        rejection_path = (
            harness.state_root
            / bundle_id
            / "attempts"
            / "0001"
            / nmem.REJECTED_PREWRITE_RECEIPT_NAME
        )
        rejection = json.loads(rejection_path.read_text())
        assert rejection["error_code"] == "UNKNOWN_ASSET_FIELD"
        assert rejection["nowledge_write_performed"] is False
    finally:
        harness.close()


def test_last_verified_at_is_persisted_in_exact_durable_content() -> None:
    harness = Harness()
    try:
        bundle_id = "last-verified-at-v1"
        asset = default_asset()
        asset["last_verified_at"] = "2026-08-04T00:00:00Z"
        harness.write_assets([asset])
        state = harness.ingest(bundle_id)
        response = harness.response_file(bundle_id, state)
        harness.run(*harness.capture_args(bundle_id, response))

        receipt = json.loads(harness.run(*harness.record_args(bundle_id)).stdout)
        assert receipt["exact_retrieval_all_equal"] is True
        stored = next(iter(harness.db_state()["memories"].values()))["content"]
        assert "LAST_VERIFIED_AT: 2026-08-04T00:00:00Z" in stored
    finally:
        harness.close()


def test_last_verified_at_must_be_non_empty_single_line_text() -> None:
    for sequence, value in enumerate(("", "2026-08-04\nTYPE: FACT", "2026-08-04\x00Z"), start=1):
        harness = Harness()
        try:
            bundle_id = f"invalid-last-verified-{sequence}"
            state = harness.ingest(bundle_id)
            asset = default_asset()
            asset["last_verified_at"] = value
            harness.write_assets([asset])
            response = harness.response_file(bundle_id, state)
            harness.run(*harness.capture_args(bundle_id, response))

            rejected = harness.run(*harness.record_args(bundle_id), expected=2)
            assert "BUNDLE_JSON_INVALID" in rejected.stderr
            assert not harness.db.exists()
        finally:
            harness.close()


def test_capture_resumes_attempt_two_after_capture_crash() -> None:
    harness = Harness()
    try:
        bundle_id = "attempt-two-resume-v1"
        state = harness.ingest(bundle_id)
        first_response = harness.response_file(bundle_id, state)
        first_response.write_text(
            first_response.read_text().replace("Stable statement.", "Stable\nstatement."),
            encoding="utf-8",
        )
        harness.run(
            *harness.capture_args(bundle_id, first_response, response_message_id="assistant-attempt-1")
        )
        harness.run(*harness.record_args(bundle_id), expected=2)

        corrected_response = harness.response_file(bundle_id, state)
        second_args = harness.capture_args(
            bundle_id,
            corrected_response,
            anchor=SECOND_BRANCH_ANCHOR,
            response_message_id="assistant-attempt-2",
        )
        failed = harness.run(*second_args, "--failpoint", "after-capture", expected=70)
        assert "INJECTED_FAILURE_AFTER_CAPTURE" in failed.stderr

        session = harness.state_root / bundle_id
        second_attempt = session / "attempts" / "0002"
        raw_path = second_attempt / "raw_capture.md"
        raw_sha = hashlib.sha256(raw_path.read_bytes()).hexdigest()
        interrupted = json.loads((session / "state.json").read_text())
        assert interrupted["status"] == "RAW_CAPTURED"
        assert interrupted["attempt_count"] == 2
        assert interrupted["active_attempt_sequence"] == 2
        assert interrupted["active_attempt_id"] == f"{bundle_id}:attempt-0002"
        assert interrupted["active_target_branch_anchor_message_id"] == SECOND_BRANCH_ANCHOR
        assert interrupted["active_response_message_id"] == "assistant-attempt-2"
        assert interrupted["active_raw_capture_sha256"] == raw_sha
        original_captured_at = interrupted["active_captured_at"]
        assert not (second_attempt / nmem.CAPTURE_RECEIPT_NAME).exists()

        failed_again = harness.run(*second_args, "--failpoint", "after-capture", expected=70)
        assert "INJECTED_FAILURE_AFTER_CAPTURE" in failed_again.stderr
        interrupted_again = json.loads((session / "state.json").read_text())
        assert interrupted_again["active_captured_at"] == original_captured_at
        assert interrupted_again["active_attempt_sequence"] == 2
        assert interrupted_again["active_attempt_id"] == f"{bundle_id}:attempt-0002"
        assert interrupted_again["active_response_message_id"] == "assistant-attempt-2"

        resumed = json.loads(harness.run(*second_args).stdout)
        assert resumed["attempt_sequence"] == 2
        assert resumed["attempt_id"] == f"{bundle_id}:attempt-0002"
        assert resumed["target_branch_anchor_message_id"] == SECOND_BRANCH_ANCHOR
        assert resumed["response_message_id"] == "assistant-attempt-2"
        assert resumed["captured_at"] == original_captured_at
        assert hashlib.sha256(raw_path.read_bytes()).hexdigest() == raw_sha
        assert not (session / "attempts" / "0003").exists()

        receipt = json.loads(harness.run(*harness.record_args(bundle_id)).stdout)
        assert receipt["attempt_count"] == 2
        assert receipt["rejected_prewrite_attempts"] == 1
        assert receipt["successful_write_count"] == 1
        assert receipt["response_message_id"] == "assistant-attempt-2"
        assert harness.db_state()["add_calls"] == 1
        events = [json.loads(line) for line in (session / "events.jsonl").read_text().splitlines()]
        assert sum(row["event"] == "RESPONSE_BYTES_CAPTURED" and row["attempt_sequence"] == 2 for row in events) == 1
        assert sum(row["event"] == "RAW_CAPTURE_RESUMED" and row["attempt_sequence"] == 2 for row in events) == 2
    finally:
        harness.close()


def test_record_binds_receipt_to_durable_active_identity() -> None:
    cases = (
        ("attempt_sequence", 99),
        ("attempt_id", "wrong-attempt-id"),
        ("response_message_id", "wrong-response-message-id"),
        ("captured_at", "1999-01-01T00:00:00Z"),
    )
    for field, replacement in cases:
        harness = Harness()
        try:
            bundle_id = f"receipt-active-binding-{field.replace('_', '-')}-v1"
            state = harness.ingest(bundle_id)
            response = harness.response_file(bundle_id, state)
            harness.run(*harness.capture_args(bundle_id, response))

            receipt_path = harness.state_root / bundle_id / nmem.CAPTURE_RECEIPT_NAME
            receipt = json.loads(receipt_path.read_text())
            receipt[field] = replacement
            receipt["capture_identity_sha256"] = nmem.sha256_bytes(
                nmem.canonical_json(nmem.capture_identity_core(receipt)).encode()
            )
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            nmem.write_detached_hash(receipt_path)

            failed = harness.run(*harness.record_args(bundle_id), expected=3)
            assert "CAPTURE_RECEIPT_IDENTITY_MISMATCH" in failed.stderr
            assert field in failed.stderr
            assert not harness.db.exists()
        finally:
            harness.close()


def test_bundle_preflight_late_conflict_has_zero_writes() -> None:
    harness = Harness()
    try:
        bundle_id = "bundle-preflight-conflict-v1"
        first = default_asset("decision.preflight-first.v1")
        second = default_asset("decision.preflight-second.v1")
        second["statement"] = "Second statement."
        harness.write_assets([first, second])

        conflicting_id = nmem.stable_memory_id(second["asset_id"])
        initial_db = {
            "memories": {
                conflicting_id: {
                    "id": conflicting_id,
                    "title": "Conflicting memory",
                    "unit_type": "decision",
                    "content": "different durable content",
                }
            },
            "add_calls": 0,
            "show_calls": 0,
        }
        harness.db.write_text(json.dumps(initial_db), encoding="utf-8")

        state = harness.ingest(bundle_id)
        response = harness.response_file(bundle_id, state)
        harness.run(*harness.capture_args(bundle_id, response))
        failed = harness.run(*harness.record_args(bundle_id), expected=6)
        assert "STABLE_MEMORY_ID_CONFLICT" in failed.stderr

        db = harness.db_state()
        assert db["add_calls"] == 0
        assert db["show_calls"] == 2
        assert db["memories"] == initial_db["memories"]
        assert nmem.stable_memory_id(first["asset_id"]) not in db["memories"]
        session = harness.state_root / bundle_id
        assert (session / "parsed_bundle.json").exists()
        assert not (session / "write_results.json").exists()
        assert not (session / "exact_retrieval.json").exists()
    finally:
        harness.close()


def test_durable_content_is_invariant_across_transport_and_target() -> None:
    harness = Harness()
    try:
        first = harness.complete("transport-a-v1")
        second = harness.complete(
            "transport-b-v1",
            source_url=SOURCE_PRIVATE_URL,
            target_url=SECOND_TARGET_URL,
            target_id=SECOND_TARGET_ID,
            anchor=SECOND_BRANCH_ANCHOR,
            response_message_id="assistant-second-message",
        )
        assert first["canonical_content_sha256"] == second["canonical_content_sha256"]
        assert harness.db_state()["add_calls"] == 1
        second_writes = json.loads((harness.state_root / "transport-b-v1" / "write_results.json").read_text())
        assert second_writes["assets"][0]["nmem_add_result"]["action"] == "EXISTING_EXACT_REUSED"
        assert first["requested_target_url"] != second["requested_target_url"]
        assert first["response_message_id"] != second["response_message_id"]
    finally:
        harness.close()


def test_record_cli_no_longer_accepts_caller_asserted_target_identity() -> None:
    harness = Harness()
    try:
        result = harness.run(
            "record",
            "--bundle-id",
            "anything-v1",
            "--target-thread-url",
            TARGET_PROJECT_URL,
            "--state-root",
            str(harness.state_root),
            expected=2,
        )
        assert "unrecognized arguments" in result.stderr
    finally:
        harness.close()
