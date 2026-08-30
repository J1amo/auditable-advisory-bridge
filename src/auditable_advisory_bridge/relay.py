#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import LEGACY_SCHEMA_VERSIONS, SCHEMA_VERSION, TARGET_MODEL, relay_root, validate_private_state_root
from .receipts import (
    UNKNOWN_IDENTITY,
    append_event,
    build_attempt_manifest,
    build_evidence_entry,
    build_evidence_manifest,
    build_receipt,
    read_verified_receipt,
    sha256_bytes,
    validate_attempt_manifest,
    validate_evidence_manifest,
    validate_receipt,
    verify_detached_hash,
    verify_receipt_bundle,
    write_identity_manifest,
    write_receipt,
)
from .security import MAX_SOURCE_BYTES, block_reason
from .state import (
    BridgeError,
    atomic_write_bytes,
    atomic_write_text,
    read_json,
    session_lock,
    utc_now,
    write_json,
)

RELAY_ROOT = (
    Path(
        os.environ.get(
            "NOWLEDGE_CHATGPT_RELAY_ROOT",
            str(relay_root()),
        )
    )
    .expanduser()
    .resolve()
)
SESSIONS_DIR = RELAY_ROOT / "sessions"


def ensure_private_relay_root() -> None:
    validate_private_state_root(RELAY_ROOT)


def events_path(directory: Path) -> Path:
    return directory / "events.jsonl"


def request_receipt_path(directory: Path) -> Path:
    return directory / "receipts" / "request_receipt.json"


def final_receipt_path(directory: Path) -> Path:
    return directory / "receipts" / "collaboration_receipt.json"


def append_failure_receipt(
    directory: Path,
    *,
    operation: str,
    code: str,
    message: str,
    retryable: bool,
    details: dict[str, Any] | None = None,
) -> Path:
    failures = directory / "failures"
    sequence = len(list(failures.glob("*.json"))) + 1 if failures.exists() else 1
    path = failures / f"{sequence:04d}.json"
    if path.exists():
        raise BridgeError("FAILURE_RECEIPT_CONFLICT", f"failure receipt already exists: {path}")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "sequence": sequence,
        "operation": operation,
        "code": code,
        "message": message,
        "retryable": retryable,
        "details": dict(details or {}),
        "recorded_at": utc_now(),
    }
    write_json(path, payload)
    atomic_write_text(path.with_name(f"{path.name}.sha256"), f"{sha256_bytes(path.read_bytes())}  {path.name}\n")
    append_event(
        events_path(directory),
        {"event": "RELAY_OPERATION_FAILED", "operation": operation, "code": code, "failure_receipt": str(path)},
    )
    return path


def now_slug() -> str:
    return utc_now().replace("-", "").replace(":", "")[:15]


def safe_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", value.strip()).strip("-")
    return cleaned or f"relay-{now_slug()}"


atomic_write = atomic_write_text
load_json = read_json


def parse_nmem_json(text: str) -> dict[str, Any]:
    # Some nmem search responses include raw control characters in content
    # fields. Accept those while still parsing the overall JSON structure.
    return json.loads(text, strict=False)


def read_context_file(path: str, *, check_path: bool = True) -> tuple[str, str]:
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise SystemExit(f"context file is missing or not a file: {source}")
    data = source.read_bytes()
    if len(data) > MAX_SOURCE_BYTES:
        raise SystemExit(f"context file exceeds {MAX_SOURCE_BYTES} bytes: {source}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"context file is not utf-8 text: {source}") from exc
    reason = block_reason(source, text, check_path=check_path)
    if reason:
        raise SystemExit(f"{source}: {reason}")
    return str(source), text


def run_nmem(args: list[str], stdin: str | None = None) -> dict[str, Any]:
    command = ["nmem", "--json", *args]
    read_only = bool(args and args[0] in {"status", "search"}) or "search" in args
    attempts = 3 if read_only else 1
    completed: subprocess.CompletedProcess[str] | None = None
    for attempt in range(attempts):
        try:
            completed = subprocess.run(
                command,
                input=stdin,
                text=True,
                capture_output=True,
                check=False,
                timeout=20,
            )
        except subprocess.TimeoutExpired as exc:
            if attempt + 1 == attempts:
                raise BridgeError(
                    "RETURN_NOT_FOUND" if read_only else "NMEM_COMMAND_FAILED",
                    f"nmem command timed out after 20 seconds: {' '.join(command)}",
                    retryable=read_only,
                ) from exc
            time.sleep(0.5 * (2**attempt))
            continue
        if completed.returncode == 0 or attempt + 1 == attempts:
            break
        time.sleep(0.5 * (2**attempt))
    if completed is None:
        raise BridgeError("NMEM_COMMAND_FAILED", "nmem command did not execute")
    if completed.returncode != 0:
        raise BridgeError(
            "NMEM_COMMAND_FAILED",
            f"nmem command failed ({completed.returncode}): {' '.join(command)}; stderr={completed.stderr.strip()}",
            retryable=read_only,
        )
    try:
        return parse_nmem_json(completed.stdout)
    except json.JSONDecodeError as exc:
        raise BridgeError("NMEM_COMMAND_FAILED", "nmem returned non-JSON output", retryable=read_only) from exc


def session_dir(task_id: str) -> Path:
    return SESSIONS_DIR / safe_id(task_id)


def session_path(task_id: str) -> Path:
    return session_dir(task_id) / "session.json"


def build_task_memory(
    *,
    task_id: str,
    title: str,
    objective: str,
    context_chunks: list[tuple[str, str]],
) -> str:
    return (
        "\n".join(
            [
                f"TASK_ID: {task_id}",
                f"RETURN_KEY: CHATGPT_RETURN_{task_id}",
                f"TITLE: {title}",
                "",
                "OBJECTIVE:",
                objective.strip(),
                "",
                "CONTEXT:",
                *[
                    "\n".join(
                        [
                            f"--- source: {source}",
                            text.strip(),
                            "--- end source",
                        ]
                    )
                    for source, text in context_chunks
                ],
                "",
                "CHATGPT_RETURN_CONTRACT:",
                f"When asked through @Nowledge Mem, search TASK_ID `{task_id}` and analyze the context.",
                "Then write a new memory back to Nowledge Mem.",
                f"When calling the write tool, set the tool title parameter exactly to: CHATGPT_RETURN_{task_id}",
                "Do not only put TITLE in the content if the tool exposes a title parameter.",
                "Return memory content must include: RETURN_KEY, TASK_ID, conclusion, evidence, "
                "recommendations, risks, and confidence.",
            ]
        ).strip()
        + "\n"
    )


def build_chatgpt_prompt(task_id: str, title: str) -> str:
    return f"""@Nowledge Mem
请调用 Nowledge Mem 的搜索工具，搜索精确任务 ID：`{task_id}`。

读取 `TASK_ID: {task_id}` 的任务上下文后，请完成分析，并把分析结果写回 Nowledge Mem。

写回要求：
- 优先调用写入工具，并在工具支持时把 `title` 参数精确设置为：`CHATGPT_RETURN_{task_id}`
- 如果当前 ChatGPT/connector 没有可靠暴露 `title` 参数，请不要放弃写回；
  正文第一行必须写 `RETURN_KEY: CHATGPT_RETURN_{task_id}`。
- 新 memory 的正文内容必须包含：
  - `RETURN_KEY: CHATGPT_RETURN_{task_id}`
  - `TASK_ID: {task_id}`
  - 总体判断
  - 关键依据
  - 建议
  - 风险与边界
  - 置信度

最后只简短告诉我：是否已读取任务、是否已写回、写回 memory 的标题。

任务标题：{title}
"""


def build_direct_chatgpt_prompt(task_id: str, title: str, memory_content: str) -> str:
    return f"""# Direct ChatGPT fallback for Nowledge Mem Relay

This message is a fallback for cases where the `@Nowledge Mem` connector is not
available or does not expose a write tool in the current ChatGPT conversation.

Please analyze the task packet below directly in this chat. If a Nowledge Mem
write tool is available, also write a new memory with the exact title:

`CHATGPT_RETURN_{task_id}`

If no Nowledge Mem write tool is available, do not stop. Put the full answer in
this chat and start it with:

`RETURN_KEY: CHATGPT_RETURN_{task_id}`
`TASK_ID: {task_id}`
`WRITEBACK_STATUS: unavailable_in_chatgpt`

Codex will import the direct web response back into Nowledge Mem with provenance
if the connector writeback is unavailable.

Task title: {title}

```text
{memory_content.rstrip()}
```
"""


def write_relay_request_receipt(directory: Path, state: dict[str, Any]) -> Path:
    task_memory = Path(str(state["task_memory_path"])).read_bytes()
    prompt = Path(str(state["chatgpt_prompt_path"])).read_bytes()
    path = request_receipt_path(directory)
    receipt = build_receipt(
        operation_id=f"relay:{state['task_id']}",
        route="relay",
        scope_id=str(state["task_id"]),
        input_sha256=sha256_bytes(task_memory),
        input_bytes=len(task_memory),
        prompt_sha256=sha256_bytes(prompt),
        prompt_bytes=len(prompt),
        local_executor_model=str(state.get("local_executor_model", TARGET_MODEL)),
        advisory_requested_model=str(state.get("advisory_requested_model", UNKNOWN_IDENTITY)),
        reasoning_effort=str(state.get("advisory_reasoning_effort", UNKNOWN_IDENTITY)),
        bridge_review_status="awaiting_external",
        local_execution_status="not_authorized",
        receipt_kind="request",
        exchange_status="awaiting_external" if not state.get("dry_run") else "packet_ready",
        assurance_profile=("required_model_match" if state.get("require_model_match", False) else "standard"),
        route_details={
            "task_id": state["task_id"],
            "return_key": state["return_key"],
        },
    )
    write_receipt(path, receipt)
    state["request_receipt_path"] = str(path)
    append_event(
        events_path(directory),
        {
            "event": "RELAY_REQUEST_RECEIPT_READY",
            "operation_id": receipt["operation_id"],
            "receipt_sha256": sha256_bytes(path.read_bytes()),
        },
    )
    return path


def command_new(args: argparse.Namespace) -> int:
    ensure_private_relay_root()
    task_id = safe_id(args.task_id or f"relay-{now_slug()}")
    context_chunks: list[tuple[str, str]] = []
    if args.context:
        reason = block_reason(Path("<inline-context>"), args.context)
        if reason:
            raise SystemExit(reason)
        context_chunks.append(("inline-context", args.context))
    for context_file in args.context_file:
        context_chunks.append(read_context_file(context_file))
    if not context_chunks:
        context_chunks.append(("inline-context", args.objective))

    directory = session_dir(task_id)
    directory.mkdir(parents=True, exist_ok=True)
    memory_content = build_task_memory(
        task_id=task_id,
        title=args.title,
        objective=args.objective,
        context_chunks=context_chunks,
    )
    prompt = build_chatgpt_prompt(task_id, args.title)
    direct_prompt = build_direct_chatgpt_prompt(task_id, args.title, memory_content)

    with session_lock(directory):
        if session_path(task_id).exists():
            existing = load_json(session_path(task_id))
            expected_fields = {
                "task_id": task_id,
                "title": args.title,
                "objective": args.objective,
                "advisory_requested_model": args.advisory_model,
                "advisory_reasoning_effort": args.reasoning_effort,
                "require_model_match": args.require_model_match,
                "dry_run": args.dry_run,
            }
            artifact_matches = (
                Path(str(existing.get("task_memory_path", ""))).read_text(encoding="utf-8") == memory_content
                and Path(str(existing.get("chatgpt_prompt_path", ""))).read_text(encoding="utf-8") == prompt
                and Path(str(existing.get("chatgpt_direct_prompt_path", ""))).read_text(encoding="utf-8")
                == direct_prompt
            )
            mismatches = sorted(field for field, value in expected_fields.items() if existing.get(field) != value)
            if mismatches or not artifact_matches:
                raise BridgeError(
                    "OPERATION_IDEMPOTENCY_CONFLICT",
                    f"Relay task scope was reused with different frozen identity: {mismatches}",
                )
            read_verified_receipt(Path(str(existing["request_receipt_path"])))
            print(
                json.dumps(
                    {**existing, "duplicate_creation_suppressed": True},
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        atomic_write(directory / "task-memory.md", memory_content)
        atomic_write(directory / "chatgpt-prompt.md", prompt)
        atomic_write(directory / "chatgpt-direct-prompt.md", direct_prompt)

        created_at = utc_now()
        session = {
            "schema_version": SCHEMA_VERSION,
            "session_id": task_id,
            "route": "relay",
            "status": "packet_ready",
            "model_target": TARGET_MODEL,
            "local_executor_model": TARGET_MODEL,
            "advisory_requested_model": args.advisory_model,
            "advisory_reasoning_effort": args.reasoning_effort,
            "require_model_match": args.require_model_match,
            "task_id": task_id,
            "return_key": f"CHATGPT_RETURN_{task_id}",
            "title": args.title,
            "objective": args.objective,
            "created_at": created_at,
            "updated_at": created_at,
            "task_memory_path": str(directory / "task-memory.md"),
            "chatgpt_prompt_path": str(directory / "chatgpt-prompt.md"),
            "chatgpt_direct_prompt_path": str(directory / "chatgpt-direct-prompt.md"),
            "nmem_add_result": None,
            "dry_run": args.dry_run,
            "provenance": {"origin": "advisory-bridge-v3", "transport": "nowledge-mem"},
            "artifacts": {"session_root": str(directory)},
            "checksums": {},
            "external": {"return_key": f"CHATGPT_RETURN_{task_id}"},
            "error": None,
        }
        request_path = write_relay_request_receipt(directory, session)
        write_json(session_path(task_id), session)
        if not args.dry_run:
            try:
                add_result = run_nmem(
                    [
                        "m",
                        "add",
                        "--stdin",
                        "-t",
                        f"CHATGPT_TASK_{task_id} - {args.title}",
                        "-l",
                        "auditable-advisory-bridge",
                        "-l",
                        "chatgpt-task",
                        "-l",
                        f"task-id-{task_id}",
                        "-s",
                        "codex-nowledge-chatgpt-relay",
                        "--unit-type",
                        "context",
                        "--when",
                        "present",
                    ],
                    stdin=memory_content,
                )
            except BridgeError as exc:
                session["status"] = "blocked"
                session["updated_at"] = utc_now()
                session["error"] = exc.as_dict()
                failure_path = append_failure_receipt(
                    directory,
                    operation="nmem_task_write",
                    code=exc.code,
                    message=str(exc),
                    retryable=exc.retryable,
                    details={"request_receipt_path": str(request_path)},
                )
                session["error"]["failure_receipt_path"] = str(failure_path)
                write_json(session_path(task_id), session)
                raise
            session["status"] = "awaiting_external"
            session["updated_at"] = utc_now()
            session["nmem_add_result"] = add_result
            write_json(session_path(task_id), session)
            append_event(
                events_path(directory),
                {"event": "RELAY_TASK_WRITE_ACCEPTED", "task_id": task_id, "return_key": session["return_key"]},
            )
    print(json.dumps(session, ensure_ascii=False, indent=2))
    return 0


def ensure_direct_prompt(task_id: str) -> Path:
    ensure_private_relay_root()
    sid = safe_id(task_id)
    directory = session_dir(sid)
    path = directory / "chatgpt-direct-prompt.md"
    with session_lock(directory):
        if path.is_file():
            return path
        state = load_json(session_path(sid))
        memory_path = Path(str(state.get("task_memory_path") or directory / "task-memory.md"))
        if not memory_path.is_file():
            raise SystemExit(f"task memory file is missing: {memory_path}")
        memory_content = memory_path.read_text()
        direct_prompt = build_direct_chatgpt_prompt(
            sid,
            str(state.get("title") or sid),
            memory_content,
        )
        atomic_write(path, direct_prompt)
        state["chatgpt_direct_prompt_path"] = str(path)
        state["updated_at"] = utc_now()
        write_json(session_path(sid), state)
    return path


def exact_return_matches(payload: dict[str, Any], return_key: str) -> list[dict[str, Any]]:
    matches = []
    for memory in payload.get("memories", []):
        title = str(memory.get("title", ""))
        content = str(memory.get("content", ""))
        if title.startswith("CHATGPT_TASK_"):
            continue
        if title == return_key or title.startswith(f"{return_key} "):
            matches.append(memory)
            continue
        if f"RETURN_KEY: {return_key}" in content and "CHATGPT_RETURN_CONTRACT:" not in content:
            matches.append(memory)
    return matches


def normalize_return_titles(matches: list[dict[str, Any]], return_key: str) -> list[dict[str, Any]]:
    normalized = []
    for memory in matches:
        title = str(memory.get("title", ""))
        if title == return_key:
            normalized.append(memory)
            continue
        memory_id = str(memory.get("id", ""))
        if not memory_id:
            normalized.append(memory)
            continue
        run_nmem(["m", "update", memory_id, "-t", return_key])
        updated = dict(memory)
        updated["title_normalized_from"] = title
        updated["title"] = return_key
        normalized.append(updated)
    return normalized


def _relay_identity_evidence(directory: Path, source_value: str) -> tuple[str, str]:
    if not source_value:
        return "", ""
    source = Path(source_value).expanduser().resolve()
    if not source.is_file():
        raise SystemExit(f"model identity evidence is missing or not a file: {source}")
    data = source.read_bytes()
    if len(data) > 10_000_000:
        raise SystemExit(f"model identity evidence exceeds 10000000 bytes: {source}")
    suffix = source.suffix if len(source.suffix) <= 16 else ""
    target = directory / f"model_identity_evidence{suffix}"
    atomic_write_bytes(target, data)
    return str(target), sha256_bytes(data)


def _return_attempt_sequence(directory: Path) -> int:
    attempts = directory / "return_attempts"
    sequences = (
        [int(path.name) for path in attempts.iterdir() if path.is_dir() and path.name.isdigit()]
        if attempts.exists()
        else []
    )
    return max(sequences, default=0) + 1


def _session_bound_relay_path(directory: Path, value: Any, *, code: str, label: str) -> Path:
    path = Path(str(value))
    if not path.resolve().is_relative_to(directory.resolve()):
        raise BridgeError(code, f"{label} is outside the Relay session")
    return path


def _relay_actual_attempts(
    directory: Path,
    state: dict[str, Any],
    *,
    final_receipt: dict[str, Any],
) -> list[dict[str, Any]]:
    rows = state.get("return_attempts", [])
    if not isinstance(rows, list) or not rows:
        raise BridgeError(
            "ATTEMPT_HISTORY_MISSING",
            "Relay final bundle has no recorded return attempts",
        )
    actual_attempts: list[dict[str, Any]] = []
    previous_receipt_sha = ""
    for expected_sequence, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise BridgeError("ATTEMPT_HISTORY_INVALID", "Relay return attempt state is not an object")
        row_path = _session_bound_relay_path(
            directory,
            row.get("response_identity_receipt_path", ""),
            code="ATTEMPT_RECEIPT_PATH_INVALID",
            label="Relay attempt receipt",
        )
        row_receipt = read_verified_receipt(row_path, require_response=True)
        row_sha = sha256_bytes(row_path.read_bytes())
        if (
            row_receipt.get("route") != "relay"
            or row_receipt.get("operation_id") != final_receipt.get("operation_id")
            or row_receipt.get("scope_id") != final_receipt.get("scope_id")
            or row_receipt.get("input_sha256") != final_receipt.get("input_sha256")
            or row_receipt.get("prompt_sha256") != final_receipt.get("prompt_sha256")
        ):
            raise BridgeError(
                "ATTEMPT_HISTORY_IDENTITY_MISMATCH",
                "Relay attempt receipt belongs to another frozen operation",
            )
        if (
            row_receipt.get("attempt_sequence") != expected_sequence
            or row_receipt.get("previous_attempt_receipt_sha256", "") != previous_receipt_sha
        ):
            raise BridgeError(
                "ATTEMPT_CHAIN_INVALID",
                "Relay attempt receipts do not form the recorded ordered hash chain",
            )
        actual_attempts.append(
            {
                "attempt_id": row_receipt["attempt_id"],
                "attempt_sequence": row_receipt["attempt_sequence"],
                "receipt_sha256": row_sha,
                "previous_attempt_receipt_sha256": row_receipt.get(
                    "previous_attempt_receipt_sha256",
                    "",
                ),
                "exchange_status": row_receipt["exchange_status"],
                "response_sha256": row_receipt["response_sha256"],
                "response_bytes": row_receipt["response_bytes"],
                "advisory_observed_model": row_receipt["advisory_observed_model"],
                "conversation_id": row_receipt["conversation_id"],
                "response_message_id": row_receipt["response_message_id"],
            }
        )
        previous_receipt_sha = row_sha
    return actual_attempts


def _verify_relay_final_bundle(
    directory: Path,
    state: dict[str, Any],
    final_receipt: dict[str, Any],
) -> dict[str, Any]:
    if final_receipt.get("receipt_contract_version") != "3.1":
        return verify_receipt_bundle(
            final_receipt,
            require_model_match=bool(state.get("require_model_match", False)),
        )
    route_details = final_receipt.get("route_details", {})
    attempt_manifest_path = _session_bound_relay_path(
        directory,
        route_details.get("attempt_manifest_path", ""),
        code="ATTEMPT_MANIFEST_PATH_INVALID",
        label="Relay attempt manifest",
    )
    evidence_manifest_path = None
    if final_receipt.get("evidence_manifest_sha256"):
        evidence_manifest_path = _session_bound_relay_path(
            directory,
            route_details.get("evidence_manifest_path", ""),
            code="EVIDENCE_MANIFEST_PATH_INVALID",
            label="Relay evidence manifest",
        )
    return verify_receipt_bundle(
        final_receipt,
        evidence_manifest_path=evidence_manifest_path,
        attempt_manifest_path=attempt_manifest_path,
        actual_attempts=_relay_actual_attempts(
            directory,
            state,
            final_receipt=final_receipt,
        ),
        require_model_match=bool(state.get("require_model_match", False)),
    )


def finalize_return(
    directory: Path,
    state: dict[str, Any],
    match: dict[str, Any],
    *,
    origin: str,
    observed_model: str = UNKNOWN_IDENTITY,
    model_identity_source: str = UNKNOWN_IDENTITY,
    model_identity_evidence_sha256: str = "",
    model_identity_evidence_path: str = "",
    conversation_id: str = UNKNOWN_IDENTITY,
    response_message_id: str = UNKNOWN_IDENTITY,
) -> tuple[dict[str, Any], bool, list[str]]:
    content = str(match.get("content", ""))
    response_bytes = content.encode("utf-8")
    response_sha = sha256_bytes(response_bytes)
    final_path = final_receipt_path(directory)
    if final_path.exists():
        final_receipt = read_verified_receipt(final_path, require_response=True)
        _verify_relay_final_bundle(directory, state, final_receipt)
        if final_receipt["response_sha256"] != response_sha:
            raise BridgeError(
                "FINAL_RECEIPT_IDENTITY_MISMATCH",
                "completed Relay session has a different durable return identity",
            )
        state.update(
            {
                "status": "complete",
                "return_receipt_path": str(final_path),
                "updated_at": utc_now(),
                "error": None,
            }
        )
        write_json(directory / "session.json", state)
        append_event(
            events_path(directory),
            {"event": "RELAY_DUPLICATE_RETURN_SUPPRESSED", "response_sha256": response_sha},
        )
        return final_receipt, True, []

    sequence = _return_attempt_sequence(directory)
    attempt = directory / "return_attempts" / f"{sequence:04d}"
    if attempt.exists():
        raise BridgeError(
            "RELAY_ATTEMPT_CONFLICT",
            f"orphaned Relay return attempt requires manual inspection: {attempt}",
        )
    attempt.mkdir(parents=True)
    capture_path = attempt / "return_capture.json"
    content_path = attempt / "return_content.md"
    write_json(capture_path, match)
    atomic_write_text(content_path, content)
    request = read_verified_receipt(Path(str(state["request_receipt_path"])))
    requested_model = str(request["advisory_requested_model"])
    asserted_model = str(observed_model or UNKNOWN_IDENTITY).strip() or UNKNOWN_IDENTITY
    identity_errors: list[str] = []
    if asserted_model != UNKNOWN_IDENTITY and (
        model_identity_source == UNKNOWN_IDENTITY or not model_identity_evidence_sha256
    ):
        identity_errors.append("observed model lacks identity source or evidence")
    required_model = bool(state.get("require_model_match", False))
    if required_model and asserted_model != requested_model:
        identity_errors.append("observed model does not match the required advisory model")
    if required_model and UNKNOWN_IDENTITY in {conversation_id, response_message_id}:
        identity_errors.append("required-model return lacks conversation or message identity")
    receipt_observed = (
        asserted_model
        if model_identity_source != UNKNOWN_IDENTITY and bool(model_identity_evidence_sha256)
        else UNKNOWN_IDENTITY
    )
    receipt_source = model_identity_source if receipt_observed != UNKNOWN_IDENTITY else UNKNOWN_IDENTITY
    operation_id = str(request["operation_id"])
    attempt_id = f"{operation_id}:attempt-{sequence:04d}"
    prior_attempts = state.get("return_attempts", [])
    previous_receipt_sha = ""
    if isinstance(prior_attempts, list) and prior_attempts:
        previous_path = Path(str(prior_attempts[-1]["response_identity_receipt_path"]))
        previous_receipt_sha = sha256_bytes(previous_path.read_bytes())
    evidence_manifest_path = attempt / "evidence_manifest.json"
    evidence_manifest_sha = ""
    evidence_manifest_bytes = 0
    if receipt_observed != UNKNOWN_IDENTITY and model_identity_evidence_path:
        model_evidence = Path(model_identity_evidence_path).read_bytes()
        evidence_entry = build_evidence_entry(
            evidence_role="model_identity",
            data=model_evidence,
            media_type="text/plain",
            source_type=receipt_source,
            operation_id=operation_id,
            attempt_id=attempt_id,
            subject_kind="response",
            subject_sha256=response_sha,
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
        route="relay",
        scope_id=str(request["scope_id"]),
        input_sha256=str(request["input_sha256"]),
        input_bytes=int(request["input_bytes"]),
        prompt_sha256=str(request["prompt_sha256"]),
        prompt_bytes=int(request["prompt_bytes"]),
        local_executor_model=str(request["local_executor_model"]),
        advisory_requested_model=requested_model,
        advisory_observed_model=receipt_observed,
        reasoning_effort=str(request["reasoning_effort"]),
        model_identity_source=receipt_source,
        model_identity_evidence_sha256=(model_identity_evidence_sha256 if receipt_observed != UNKNOWN_IDENTITY else ""),
        conversation_id=conversation_id,
        response_message_id=response_message_id,
        response_sha256=response_sha,
        response_bytes=len(response_bytes),
        disposition="rejected" if identity_errors else "needs_local_verification",
        bridge_review_status="blocked" if identity_errors else "needs_local_verification",
        local_verification_status="not_started" if identity_errors else "pending",
        local_execution_status="not_authorized",
        receipt_kind="attempt",
        exchange_status="blocked" if identity_errors else "awaiting_review",
        assurance_profile="required_model_match" if required_model else "standard",
        attempt_sequence=sequence,
        attempt_id=attempt_id,
        previous_attempt_receipt_sha256=previous_receipt_sha,
        idempotency_key=str(request["idempotency_key"]),
        evidence_manifest_sha256=evidence_manifest_sha,
        evidence_manifest_bytes=evidence_manifest_bytes,
        route_details={
            **dict(request.get("route_details", {})),
            "origin": origin,
            "return_memory_id": str(match.get("id", "")),
            "return_title": str(match.get("title", "")),
            "raw_response_sha256": str(match.get("raw_response_sha256", "")),
            "return_capture_path": str(capture_path),
            "return_content_path": str(content_path),
            "model_identity_evidence_path": model_identity_evidence_path,
            "unverified_observed_model_claim": asserted_model,
            "unverified_model_identity_source_claim": model_identity_source,
            "identity_errors": identity_errors,
            "evidence_manifest_path": str(evidence_manifest_path) if evidence_manifest_sha else "",
        },
    )
    response_receipt_path = attempt / "response_identity_receipt.json"
    write_receipt(response_receipt_path, response_receipt, require_response=True)
    state.setdefault("return_attempts", []).append(
        {
            "sequence": sequence,
            "directory": str(attempt),
            "response_identity_receipt_path": str(response_receipt_path),
            "response_sha256": response_sha,
            "status": response_receipt["exchange_status"],
        }
    )
    if identity_errors:
        state.update(
            {
                "status": "blocked",
                "updated_at": utc_now(),
                "error": {
                    "code": "RELAY_IDENTITY_BLOCKED",
                    "message": "; ".join(identity_errors),
                    "retryable": True,
                },
            }
        )
        failure_path = append_failure_receipt(
            directory,
            operation="return_identity",
            code="RELAY_IDENTITY_BLOCKED",
            message="; ".join(identity_errors),
            retryable=True,
            details={"response_identity_receipt_path": str(response_receipt_path)},
        )
        state["error"]["failure_receipt_path"] = str(failure_path)
        write_json(directory / "session.json", state)
        return response_receipt, False, identity_errors

    receipts_directory = final_path.parent
    attempt_receipts: list[dict[str, Any]] = []
    for row in state["return_attempts"]:
        row_path = Path(str(row["response_identity_receipt_path"]))
        row_receipt = read_verified_receipt(row_path, require_response=True)
        attempt_receipts.append({**row_receipt, "receipt_sha256": sha256_bytes(row_path.read_bytes())})
    attempt_manifest = build_attempt_manifest(
        operation_id=operation_id,
        receipts=attempt_receipts,
        selected_attempt_id=attempt_id,
    )
    attempt_manifest_path = receipts_directory / "attempt_manifest.json"
    attempt_manifest_sha, attempt_manifest_bytes = write_identity_manifest(
        attempt_manifest_path,
        attempt_manifest,
    )
    final_evidence_path = receipts_directory / "evidence_manifest.json"
    final_evidence_sha = ""
    final_evidence_bytes = 0
    if evidence_manifest_sha:
        selected_evidence = load_json(evidence_manifest_path)
        validate_evidence_manifest(selected_evidence, receipt=response_receipt)
        final_evidence_sha, final_evidence_bytes = write_identity_manifest(
            final_evidence_path,
            selected_evidence,
        )
    final_route_details = {
        **dict(response_receipt["route_details"]),
        "evidence_manifest_path": str(final_evidence_path) if final_evidence_sha else "",
        "attempt_manifest_path": str(attempt_manifest_path),
    }
    final_receipt = build_receipt(
        operation_id=operation_id,
        route="relay",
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
        disposition="needs_local_verification",
        bridge_review_status="needs_local_verification",
        local_verification_status="pending",
        local_execution_status="not_authorized",
        execution_authorized=False,
        user_acceptance_required=False,
        user_visible_target_status="not_started",
        receipt_kind="final",
        exchange_status="complete",
        assurance_profile="required_model_match" if required_model else "standard",
        attempt_sequence=sequence,
        attempt_id=attempt_id,
        previous_attempt_receipt_sha256=previous_receipt_sha,
        idempotency_key=str(request["idempotency_key"]),
        evidence_manifest_sha256=final_evidence_sha,
        evidence_manifest_bytes=final_evidence_bytes,
        attempt_manifest_sha256=attempt_manifest_sha,
        attempt_manifest_bytes=attempt_manifest_bytes,
        attempt_count=len(attempt_receipts),
        route_details=final_route_details,
    )
    validate_attempt_manifest(attempt_manifest, receipt=final_receipt)
    if final_evidence_sha:
        validate_evidence_manifest(load_json(final_evidence_path), receipt=final_receipt)
    _verify_relay_final_bundle(directory, state, final_receipt)
    write_receipt(final_path, final_receipt, require_response=True)
    state.update(
        {
            "status": "complete",
            "updated_at": utc_now(),
            "return_receipt_path": str(final_path),
            "external": {
                **state.get("external", {}),
                "return_matches": [str(match.get("id", ""))],
            },
            "error": None,
        }
    )
    write_json(directory / "session.json", state)
    append_event(
        events_path(directory),
        {
            "event": "RELAY_RETURN_RECEIPT_COMPLETE",
            "attempt_sequence": sequence,
            "response_sha256": response_sha,
            "receipt_sha256": sha256_bytes(final_path.read_bytes()),
        },
    )
    return final_receipt, False, []


def check_once(
    task_id: str,
    *,
    normalize_title: bool = False,
    observed_model: str = UNKNOWN_IDENTITY,
    model_identity_source: str = UNKNOWN_IDENTITY,
    model_identity_evidence: str = "",
    conversation_id: str = UNKNOWN_IDENTITY,
    response_message_id: str = UNKNOWN_IDENTITY,
) -> dict[str, Any]:
    ensure_private_relay_root()
    sid = safe_id(task_id)
    directory = session_dir(sid)
    with session_lock(directory):
        state = load_json(session_path(sid))
        return_key = state["return_key"]
        payload = run_nmem(["m", "search", return_key, "-n", "5"])
        matches = exact_return_matches(payload, return_key)
        if len(matches) > 1:
            failure_path = append_failure_receipt(
                directory,
                operation="return_search",
                code="RETURN_IDENTITY_AMBIGUOUS",
                message=f"found {len(matches)} exact Relay returns for {return_key}",
                retryable=False,
                details={"memory_ids": [str(item.get("id", "")) for item in matches]},
            )
            state.update(
                {
                    "status": "blocked",
                    "updated_at": utc_now(),
                    "error": {
                        "code": "RETURN_IDENTITY_AMBIGUOUS",
                        "message": f"found {len(matches)} exact Relay returns",
                        "retryable": False,
                        "failure_receipt_path": str(failure_path),
                    },
                }
            )
            write_json(session_path(sid), state)
        elif matches and normalize_title:
            matches = normalize_return_titles(matches, return_key)
        evidence_path = ""
        evidence_sha = ""
        if len(matches) == 1 and model_identity_evidence:
            evidence_path, evidence_sha = _relay_identity_evidence(
                directory / "return_identity_evidence", model_identity_evidence
            )
        final_receipt: dict[str, Any] | None = None
        duplicate_suppressed = False
        identity_errors: list[str] = []
        if len(matches) == 1:
            final_receipt, duplicate_suppressed, identity_errors = finalize_return(
                directory,
                state,
                matches[0],
                origin="nowledge-exact-return",
                observed_model=observed_model,
                model_identity_source=model_identity_source,
                model_identity_evidence_sha256=evidence_sha,
                model_identity_evidence_path=evidence_path,
                conversation_id=conversation_id,
                response_message_id=response_message_id,
            )
        result = {
            "task_id": sid,
            "return_key": return_key,
            "found": len(matches) == 1,
            "verified": len(matches) == 1 and not identity_errors,
            "ambiguous": len(matches) > 1,
            "matches": matches,
            "raw_total": payload.get("total"),
            "checked_at": utc_now(),
            "normalized_title": bool(len(matches) == 1 and normalize_title),
            "identity_errors": identity_errors,
            "collaboration_receipt": str(final_receipt_path(directory)) if final_receipt else "",
            "response_sha256": final_receipt.get("response_sha256") if final_receipt else None,
            "duplicate_suppressed": duplicate_suppressed,
        }
        if len(matches) == 1 and not (directory / "return-search.json").exists():
            write_json(directory / "return-search.json", result)
        if not matches:
            append_event(
                events_path(directory),
                {"event": "RELAY_RETURN_NOT_FOUND", "return_key": return_key, "raw_total": payload.get("total")},
            )
    return result


def command_check(args: argparse.Namespace) -> int:
    result = check_once(
        args.task_id,
        normalize_title=args.normalize_title and not args.no_normalize_title,
        observed_model=args.observed_model,
        model_identity_source=args.model_identity_source,
        model_identity_evidence=args.model_identity_evidence,
        conversation_id=args.conversation_id,
        response_message_id=args.response_message_id,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["verified"] else 2


def command_wait(args: argparse.Namespace) -> int:
    deadline = time.monotonic() + args.timeout
    last: dict[str, Any] = {}
    while time.monotonic() <= deadline:
        last = check_once(args.task_id, normalize_title=args.normalize_title and not args.no_normalize_title)
        if last["verified"]:
            print(json.dumps(last, ensure_ascii=False, indent=2))
            return 0
        time.sleep(args.interval)
    print(json.dumps(last, ensure_ascii=False, indent=2))
    return 2


def command_prompt(args: argparse.Namespace) -> int:
    ensure_private_relay_root()
    sid = safe_id(args.task_id)
    path = ensure_direct_prompt(sid) if args.direct else session_dir(sid) / "chatgpt-prompt.md"
    if args.path:
        print(path)
    else:
        print(path.read_text())
    return 0


def command_import_return(args: argparse.Namespace) -> int:
    ensure_private_relay_root()
    sid = safe_id(args.task_id)
    source_path, response = read_context_file(args.from_file, check_path=False)
    directory = session_dir(sid)
    with session_lock(directory):
        state = load_json(session_path(sid))
        return_key = state["return_key"]
        raw_response_bytes = response.encode("utf-8")
        raw_response_sha = sha256_bytes(raw_response_bytes)
        content = (
            "\n".join(
                [
                    f"RETURN_KEY: {return_key}",
                    f"TASK_ID: {sid}",
                    "ORIGIN: codex-imported-chatgpt-web-response",
                    f"CHATGPT_WEB_RESPONSE_SHA256: {raw_response_sha}",
                    "",
                    "CHATGPT_WEB_RESPONSE:",
                    response.strip(),
                ]
            ).rstrip()
            + "\n"
        )
        duplicate_write_suppressed = False
        existing_final = final_receipt_path(directory)
        if existing_final.exists():
            existing_receipt = read_verified_receipt(existing_final, require_response=True)
            if existing_receipt["response_sha256"] != sha256_bytes(content.encode("utf-8")):
                raise BridgeError(
                    "RELAY_IMPORT_CONFLICT",
                    "completed Relay receipt differs from the imported durable content",
                )
            match = {
                "id": existing_receipt.get("route_details", {}).get("return_memory_id", ""),
                "title": return_key,
                "content": content,
            }
            payload: dict[str, Any] = {"reused_existing_receipt": True}
            duplicate_write_suppressed = True
        else:
            search_payload = run_nmem(["m", "search", return_key, "-n", "5"])
            matches = exact_return_matches(search_payload, return_key)
            if len(matches) > 1:
                raise BridgeError(
                    "RETURN_IDENTITY_AMBIGUOUS",
                    f"found {len(matches)} exact Relay returns before import",
                )
            if matches:
                if str(matches[0].get("content", "")) != content:
                    raise BridgeError(
                        "RELAY_IMPORT_CONFLICT",
                        "an exact return key already exists with different durable content",
                    )
                match = dict(matches[0])
                payload = {"reused_existing_return": True}
                duplicate_write_suppressed = True
            else:
                try:
                    payload = run_nmem(
                        [
                            "m",
                            "add",
                            content,
                            "-t",
                            return_key,
                            "-l",
                            "auditable-advisory-bridge",
                            "-l",
                            "chatgpt-return",
                            "-l",
                            "codex-imported-web-response",
                            "-l",
                            f"task-id-{sid}",
                            "-s",
                            "codex-nowledge-chatgpt-relay-import",
                            "--unit-type",
                            "context",
                            "--when",
                            "present",
                        ]
                    )
                except BridgeError as exc:
                    failure_path = append_failure_receipt(
                        directory,
                        operation="import_return",
                        code=exc.code,
                        message=str(exc),
                        retryable=exc.retryable,
                        details={"raw_response_sha256": raw_response_sha},
                    )
                    state.update(
                        {
                            "status": "blocked",
                            "updated_at": utc_now(),
                            "error": {**exc.as_dict(), "failure_receipt_path": str(failure_path)},
                        }
                    )
                    write_json(session_path(sid), state)
                    raise
                memory_id = str(payload.get("id") or payload.get("memory_id") or "")
                if not memory_id and isinstance(payload.get("memory"), dict):
                    memory_id = str(payload["memory"].get("id", ""))
                match = {"id": memory_id, "title": return_key, "content": content}
        evidence_path, evidence_sha = _relay_identity_evidence(
            directory / "return_identity_evidence", args.model_identity_evidence
        )
        match["raw_response_sha256"] = raw_response_sha
        receipt, receipt_duplicate, identity_errors = finalize_return(
            directory,
            state,
            match,
            origin="codex-imported-chatgpt-web-response",
            observed_model=args.observed_model,
            model_identity_source=args.model_identity_source,
            model_identity_evidence_sha256=evidence_sha,
            model_identity_evidence_path=evidence_path,
            conversation_id=args.conversation_id,
            response_message_id=args.response_message_id,
        )
        import_result = {
            "task_id": sid,
            "return_key": return_key,
            "source_file": source_path,
            "raw_response_sha256": raw_response_sha,
            "origin": "codex-imported-chatgpt-web-response",
            "imported_at": utc_now(),
            "nmem_add_result": payload,
            "collaboration_receipt": str(final_receipt_path(directory)) if not identity_errors else "",
            "response_sha256": receipt["response_sha256"],
            "identity_errors": identity_errors,
            "duplicate_write_suppressed": duplicate_write_suppressed,
            "duplicate_receipt_suppressed": receipt_duplicate,
        }
        import_path = directory / "imported-return.json"
        if not import_path.exists():
            write_json(import_path, import_result)
        state["status"] = "blocked" if identity_errors else "complete"
        state["updated_at"] = utc_now()
        state["provenance"] = {
            **state.get("provenance", {}),
            "response_origin": "codex-imported-chatgpt-web-response",
        }
        if not identity_errors:
            state["error"] = None
        write_json(session_path(sid), state)
    print(json.dumps(import_result, ensure_ascii=False, indent=2))
    return 2 if identity_errors else 0


def _relay_doctor_issue(code: str, message: str, *, artifact: str = "") -> dict[str, Any]:
    return {"code": code, "message": message, "artifact": artifact}


def relay_session_doctor(task_id: str) -> dict[str, Any]:
    sid = safe_id(task_id)
    if sid != task_id:
        return {
            "schema_version": SCHEMA_VERSION,
            "task_id": task_id,
            "overall": "blocked",
            "return_transaction_complete": False,
            "compatibility": "invalid",
            "issues": [_relay_doctor_issue("TASK_ID_INVALID", "task ID is not in canonical safe form")],
        }
    directory = session_dir(sid)
    state_path = directory / "session.json"
    if not state_path.is_file():
        return {
            "schema_version": SCHEMA_VERSION,
            "task_id": sid,
            "overall": "blocked",
            "return_transaction_complete": False,
            "compatibility": "missing",
            "issues": [_relay_doctor_issue("SESSION_NOT_FOUND", f"missing Relay state: {state_path}")],
        }
    issues: list[dict[str, Any]] = []
    try:
        state = load_json(state_path)
    except BridgeError as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "task_id": sid,
            "overall": "blocked",
            "return_transaction_complete": False,
            "compatibility": "corrupt",
            "issues": [_relay_doctor_issue(exc.code, str(exc))],
        }
    version = state.get("schema_version")
    if version in LEGACY_SCHEMA_VERSIONS:
        return {
            "schema_version": SCHEMA_VERSION,
            "task_id": sid,
            "session_schema_version": version,
            "overall": "pending",
            "return_transaction_complete": state.get("status") == "complete",
            "compatibility": f"legacy_v{version}",
            "bridge_review_status": "unknown",
            "local_verification_status": "unknown",
            "local_execution_status": "unknown",
            "user_visible_target_status": "unknown",
            "issues": [
                _relay_doctor_issue(
                    "LEGACY_SESSION_NO_V3_RECEIPT",
                    "legacy Relay session is readable but has no V3 collaboration receipt",
                )
            ],
        }
    if version != SCHEMA_VERSION:
        issues.append(_relay_doctor_issue("SESSION_SCHEMA_UNSUPPORTED", f"unsupported Relay schema: {version}"))
    request_path = Path(str(state.get("request_receipt_path", "")))
    request: dict[str, Any] | None = None
    try:
        request = read_verified_receipt(request_path)
        task_memory = Path(str(state["task_memory_path"])).read_bytes()
        prompt = Path(str(state["chatgpt_prompt_path"])).read_bytes()
        if request["input_sha256"] != sha256_bytes(task_memory) or request["input_bytes"] != len(task_memory):
            issues.append(_relay_doctor_issue("TASK_PACKET_HASH_MISMATCH", "task memory differs from request receipt"))
        if request["prompt_sha256"] != sha256_bytes(prompt) or request["prompt_bytes"] != len(prompt):
            issues.append(_relay_doctor_issue("PROMPT_HASH_MISMATCH", "ChatGPT prompt differs from request receipt"))
        if request.get("route_details", {}).get("return_key") != state.get("return_key"):
            issues.append(_relay_doctor_issue("RETURN_KEY_MISMATCH", "request receipt return key differs from state"))
    except (OSError, KeyError, BridgeError) as exc:
        issues.append(_relay_doctor_issue(getattr(exc, "code", "REQUEST_RECEIPT_INVALID"), str(exc)))
    for failure_path in sorted((directory / "failures").glob("*.json")):
        if not verify_detached_hash(failure_path):
            issues.append(
                _relay_doctor_issue(
                    "FAILURE_RECEIPT_HASH_MISMATCH",
                    "failure receipt hash differs",
                    artifact=str(failure_path),
                )
            )
    attempts = state.get("return_attempts", [])
    if not isinstance(attempts, list):
        issues.append(_relay_doctor_issue("SESSION_CORRUPT", "return_attempts must be a list"))
        attempts = []
    sequences = [row.get("sequence") for row in attempts if isinstance(row, dict)]
    if len(sequences) != len(set(sequences)):
        issues.append(_relay_doctor_issue("RELAY_ATTEMPT_CONFLICT", "duplicate Relay return attempt sequence"))
    if sequences and sequences != list(range(1, len(sequences) + 1)):
        issues.append(_relay_doctor_issue("RELAY_ATTEMPT_CONFLICT", "Relay attempt sequence is not contiguous"))
    actual_attempts: list[dict[str, Any]] = []
    previous_attempt_sha = ""
    for expected_sequence, row in enumerate(attempts, start=1):
        if not isinstance(row, dict):
            issues.append(_relay_doctor_issue("SESSION_CORRUPT", "Relay attempt row is not an object"))
            continue
        try:
            row_path = Path(str(row["response_identity_receipt_path"]))
            row_receipt = read_verified_receipt(row_path, require_response=True)
            row_sha = sha256_bytes(row_path.read_bytes())
            if (
                row_receipt.get("attempt_sequence") != expected_sequence
                or row_receipt.get("previous_attempt_receipt_sha256", "") != previous_attempt_sha
            ):
                issues.append(
                    _relay_doctor_issue(
                        "ATTEMPT_CHAIN_INVALID",
                        "Relay response receipts do not form the recorded ordered hash chain",
                        artifact=str(row_path),
                    )
                )
            actual_attempts.append(
                {
                    "attempt_id": row_receipt["attempt_id"],
                    "attempt_sequence": row_receipt["attempt_sequence"],
                    "receipt_sha256": row_sha,
                    "previous_attempt_receipt_sha256": row_receipt.get(
                        "previous_attempt_receipt_sha256",
                        "",
                    ),
                    "exchange_status": row_receipt.get("exchange_status", row_receipt.get("status")),
                    "response_sha256": row_receipt["response_sha256"],
                    "response_bytes": row_receipt["response_bytes"],
                    "advisory_observed_model": row_receipt["advisory_observed_model"],
                    "conversation_id": row_receipt["conversation_id"],
                    "response_message_id": row_receipt["response_message_id"],
                }
            )
            previous_attempt_sha = row_sha
            if row_receipt.get("receipt_contract_version") == "3.1" and row_receipt.get("evidence_manifest_sha256"):
                evidence_path = Path(str(row_receipt.get("route_details", {}).get("evidence_manifest_path", "")))
                if not evidence_path.resolve().is_relative_to(directory.resolve()):
                    raise BridgeError(
                        "EVIDENCE_MANIFEST_PATH_INVALID",
                        "Relay evidence manifest is outside the session",
                    )
                if not verify_detached_hash(evidence_path):
                    raise BridgeError(
                        "EVIDENCE_MANIFEST_HASH_MISMATCH",
                        "Relay evidence manifest checksum differs",
                    )
                evidence_bytes = evidence_path.read_bytes()
                if (
                    sha256_bytes(evidence_bytes) != row_receipt["evidence_manifest_sha256"]
                    or len(evidence_bytes) != row_receipt["evidence_manifest_bytes"]
                ):
                    raise BridgeError(
                        "EVIDENCE_MANIFEST_HASH_MISMATCH",
                        "Relay evidence manifest identity differs",
                    )
                validate_evidence_manifest(load_json(evidence_path), receipt=row_receipt)
        except (OSError, KeyError, BridgeError) as exc:
            issues.append(
                _relay_doctor_issue(
                    getattr(exc, "code", "RETURN_RECEIPT_INVALID"),
                    str(exc),
                    artifact=str(row.get("response_identity_receipt_path", "")),
                )
            )
    active_response_receipt: dict[str, Any] | None = None
    if attempts:
        latest = attempts[-1]
        try:
            response_receipt_path = Path(str(latest["response_identity_receipt_path"]))
            active_response_receipt = read_verified_receipt(response_receipt_path, require_response=True)
            content_path = Path(str(active_response_receipt.get("route_details", {}).get("return_content_path", "")))
            content_bytes = content_path.read_bytes()
            if active_response_receipt["response_sha256"] != sha256_bytes(content_bytes) or active_response_receipt[
                "response_bytes"
            ] != len(content_bytes):
                issues.append(_relay_doctor_issue("RETURN_CONTENT_HASH_MISMATCH", "captured Relay return differs"))
            capture_path = Path(str(active_response_receipt.get("route_details", {}).get("return_capture_path", "")))
            capture = load_json(capture_path)
            if not exact_return_matches({"memories": [capture]}, str(state.get("return_key", ""))):
                issues.append(
                    _relay_doctor_issue("RETURN_KEY_MISMATCH", "captured record is not an exact Relay return")
                )
            evidence_sha = str(active_response_receipt.get("model_identity_evidence_sha256", ""))
            evidence_path = str(
                active_response_receipt.get("route_details", {}).get("model_identity_evidence_path", "")
            )
            if evidence_sha and sha256_bytes(Path(evidence_path).read_bytes()) != evidence_sha:
                issues.append(_relay_doctor_issue("MODEL_IDENTITY_EVIDENCE_MISMATCH", "Relay model evidence differs"))
            if state.get("require_model_match"):
                try:
                    validate_receipt(active_response_receipt, require_response=True, require_model_match=True)
                except BridgeError as exc:
                    issues.append(_relay_doctor_issue(exc.code, str(exc)))
                if UNKNOWN_IDENTITY in {
                    active_response_receipt.get("conversation_id"),
                    active_response_receipt.get("response_message_id"),
                }:
                    issues.append(
                        _relay_doctor_issue(
                            "RELAY_MESSAGE_IDENTITY_MISSING",
                            "required-model Relay return lacks conversation or response message identity",
                        )
                    )
        except (OSError, KeyError, BridgeError) as exc:
            issues.append(_relay_doctor_issue(getattr(exc, "code", "RETURN_RECEIPT_INVALID"), str(exc)))
    final_receipt: dict[str, Any] | None = None
    if state.get("status") == "complete":
        try:
            final_path = Path(str(state.get("return_receipt_path", "")))
            if final_path != final_receipt_path(directory):
                raise BridgeError("FINAL_RECEIPT_STATE_MISMATCH", "Relay state points to an unexpected final receipt")
            final_receipt = read_verified_receipt(
                final_path,
                require_response=True,
                require_model_match=bool(state.get("require_model_match", False)),
            )
            if (
                active_response_receipt
                and final_receipt["response_sha256"] != active_response_receipt["response_sha256"]
            ):
                issues.append(_relay_doctor_issue("FINAL_RECEIPT_IDENTITY_MISMATCH", "final response identity differs"))
            if final_receipt.get("receipt_contract_version") == "3.1":
                attempt_manifest_path_value = Path(
                    str(final_receipt.get("route_details", {}).get("attempt_manifest_path", ""))
                )
                if not attempt_manifest_path_value.resolve().is_relative_to(directory.resolve()):
                    raise BridgeError(
                        "ATTEMPT_MANIFEST_PATH_INVALID",
                        "Relay attempt manifest is outside the session",
                    )
                if not verify_detached_hash(attempt_manifest_path_value):
                    raise BridgeError(
                        "ATTEMPT_MANIFEST_HASH_MISMATCH",
                        "Relay attempt manifest checksum differs",
                    )
                attempt_manifest_bytes = attempt_manifest_path_value.read_bytes()
                if (
                    sha256_bytes(attempt_manifest_bytes) != final_receipt["attempt_manifest_sha256"]
                    or len(attempt_manifest_bytes) != final_receipt["attempt_manifest_bytes"]
                ):
                    raise BridgeError(
                        "ATTEMPT_MANIFEST_HASH_MISMATCH",
                        "Relay attempt manifest identity differs",
                    )
                attempt_manifest = load_json(attempt_manifest_path_value)
                validate_attempt_manifest(attempt_manifest, receipt=final_receipt)
                if final_receipt.get("evidence_manifest_sha256"):
                    evidence_manifest_path_value = Path(
                        str(final_receipt.get("route_details", {}).get("evidence_manifest_path", ""))
                    )
                    if not evidence_manifest_path_value.resolve().is_relative_to(directory.resolve()):
                        raise BridgeError(
                            "EVIDENCE_MANIFEST_PATH_INVALID",
                            "Relay final evidence manifest is outside the session",
                        )
                    if not verify_detached_hash(evidence_manifest_path_value):
                        raise BridgeError(
                            "EVIDENCE_MANIFEST_HASH_MISMATCH",
                            "Relay final evidence manifest checksum differs",
                        )
                    evidence_manifest_bytes = evidence_manifest_path_value.read_bytes()
                    if (
                        sha256_bytes(evidence_manifest_bytes) != final_receipt["evidence_manifest_sha256"]
                        or len(evidence_manifest_bytes) != final_receipt["evidence_manifest_bytes"]
                    ):
                        raise BridgeError(
                            "EVIDENCE_MANIFEST_HASH_MISMATCH",
                            "Relay final evidence manifest identity differs",
                        )
                    validate_evidence_manifest(
                        load_json(evidence_manifest_path_value),
                        receipt=final_receipt,
                    )
                else:
                    evidence_manifest_path_value = None
                verify_receipt_bundle(
                    final_receipt,
                    evidence_manifest_path=evidence_manifest_path_value,
                    attempt_manifest_path=attempt_manifest_path_value,
                    actual_attempts=actual_attempts,
                    require_model_match=bool(state.get("require_model_match", False)),
                )
        except (BridgeError, OSError) as exc:
            issues.append(_relay_doctor_issue(getattr(exc, "code", "FINAL_RECEIPT_INVALID"), str(exc)))
    transaction_complete = state.get("status") == "complete" and final_receipt is not None and not issues
    overall = "blocked" if issues else ("pass" if transaction_complete else "pending")
    source = final_receipt or active_response_receipt or request or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "task_id": sid,
        "session_schema_version": version,
        "overall": overall,
        "return_transaction_complete": transaction_complete,
        "compatibility": "v3",
        "bridge_review_status": source.get("bridge_review_status", state.get("status", "unknown")),
        "local_verification_status": source.get("local_verification_status", "not_started"),
        "local_execution_status": source.get("local_execution_status", "not_started"),
        "user_visible_target_status": source.get("user_visible_target_status", "not_started"),
        "issues": issues,
    }


def command_doctor(args: argparse.Namespace) -> int:
    result = relay_session_doctor(args.task_id)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result["overall"] == "pass":
        return 0
    return 2 if result["overall"] == "blocked" else 1


def command_demo_return(args: argparse.Namespace) -> int:
    ensure_private_relay_root()
    sid = safe_id(args.task_id)
    directory = session_dir(sid)
    with session_lock(directory):
        state = load_json(session_path(sid))
        return_key = state["return_key"]
        content = "\n".join(
            [
                f"RETURN_KEY: {return_key}",
                f"TASK_ID: {sid}",
                "总体判断: local demo return created by Codex to verify relay search mechanics.",
                "关键依据: This is not a ChatGPT answer.",
                "建议: Use ChatGPT @Nowledge Mem for the real advisory writeback.",
                "风险与边界: Demo return only validates nmem round-trip.",
                "置信度: high for local mechanics, none for advisory content.",
            ]
        )
        payload = run_nmem(
            [
                "m",
                "add",
                content,
                "-t",
                return_key,
                "-l",
                "auditable-advisory-bridge",
                "-l",
                "chatgpt-return",
                "-l",
                f"task-id-{sid}",
                "-s",
                "codex-nowledge-chatgpt-relay-demo",
                "--unit-type",
                "context",
                "--when",
                "present",
            ]
        )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Codex-side relay for ChatGPT Pro <-> Nowledge Mem task handoff.")
    sub = parser.add_subparsers(dest="command", required=True)

    new = sub.add_parser("new", help="Create a Mem task packet and ChatGPT prompt.")
    new.add_argument("--task-id", default="")
    new.add_argument("--title", required=True)
    new.add_argument("--objective", required=True)
    new.add_argument("--advisory-model", default=UNKNOWN_IDENTITY)
    new.add_argument("--reasoning-effort", default=UNKNOWN_IDENTITY)
    new.add_argument("--require-model-match", action="store_true")
    new.add_argument("--context", default="")
    new.add_argument("--context-file", action="append", default=[])
    new.add_argument("--dry-run", action="store_true")
    new.set_defaults(func=command_new)

    prompt = sub.add_parser("prompt", help="Print a ChatGPT relay prompt.")
    prompt.add_argument("--task-id", required=True)
    prompt.add_argument("--path", action="store_true")
    prompt.add_argument(
        "--direct",
        action="store_true",
        help="Print the direct fallback prompt with task context inlined.",
    )
    prompt.set_defaults(func=command_prompt)

    check = sub.add_parser("check", help="Search for CHATGPT_RETURN_<task-id> once.")
    check.add_argument("--task-id", required=True)
    check.add_argument("--normalize-title", action="store_true")
    check.add_argument("--no-normalize-title", action="store_true")
    check.add_argument("--observed-model", default=UNKNOWN_IDENTITY)
    check.add_argument(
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
    check.add_argument("--model-identity-evidence", default="")
    check.add_argument("--conversation-id", default=UNKNOWN_IDENTITY)
    check.add_argument("--response-message-id", default=UNKNOWN_IDENTITY)
    check.set_defaults(func=command_check)

    wait = sub.add_parser("wait", help="Poll until CHATGPT_RETURN_<task-id> appears.")
    wait.add_argument("--task-id", required=True)
    wait.add_argument("--timeout", type=int, default=300)
    wait.add_argument("--interval", type=int, default=10)
    wait.add_argument("--normalize-title", action="store_true")
    wait.add_argument("--no-normalize-title", action="store_true")
    wait.set_defaults(func=command_wait)

    import_return = sub.add_parser(
        "import-return",
        help="Import a direct ChatGPT web response as a provenance-marked relay return.",
    )
    import_return.add_argument("--task-id", required=True)
    import_return.add_argument("--from-file", required=True)
    import_return.add_argument("--observed-model", default=UNKNOWN_IDENTITY)
    import_return.add_argument(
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
    import_return.add_argument("--model-identity-evidence", default="")
    import_return.add_argument("--conversation-id", default=UNKNOWN_IDENTITY)
    import_return.add_argument("--response-message-id", default=UNKNOWN_IDENTITY)
    import_return.set_defaults(func=command_import_return)

    doctor = sub.add_parser("doctor", help="Verify one Relay task without substituting global route health.")
    doctor.add_argument("--task-id", required=True)
    doctor.set_defaults(func=command_doctor)

    demo = sub.add_parser("demo-return", help="Create a local fake return for script smoke tests.")
    demo.add_argument("--task-id", required=True)
    demo.set_defaults(func=command_demo_return)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
