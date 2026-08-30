# Audited Context Orchestration

Auditable Advisory Bridge 0.1 combines four independent layers without making any one of them
pretend to be another:

```text
Codex local project and Git
  -> current file truth and local execution

Nowledge Mem and KFS
  -> durable historical context and cross-tool knowledge

Auditable Advisory Bridge
  -> selection, screening, frozen identities, review, receipts, and writeback policy

vendored codex-chatgpt-web
  -> optional native-child or private source-managed ChatGPT Web transport
```

The adapter remains transport only. Bridge owns its exact vendored source and a
private lifecycle wrapper instead of reimplementing the browser driver. Browser
login state is never copied into Git, and ChatGPT receives no local execution
authority. This integration rejects Full Mode, tunnel, MCP, launcher autostart,
and implicit global Codex route changes.

## Prepare a context selection

Create a private JSON spec outside Git. A minimal example is:

```json
{
  "schema_version": 1,
  "task_id": "architecture-review-001",
  "objective": "Review the proposed architecture.",
  "question": "Which changes should Codex implement?",
  "project_root": "/absolute/path/to/project",
  "project_map": {
    "path": "project-map.json",
    "version": "map-v5",
    "reason": "Resolve the current canonical files.",
    "required": true
  },
  "local_sources": [
    {
      "path": "docs/architecture.md",
      "reason": "This is the current local architecture source.",
      "map_reference": "architecture",
      "required": true
    }
  ],
  "local_images": [
    {
      "path": "docs/public-architecture.png",
      "reason": "Review the current architecture diagram.",
      "map_reference": "architecture-diagram",
      "required": true,
      "source_visibility": "PUBLIC",
      "disclosure_approval_ref": "",
      "detail": "high"
    }
  ],
  "nowledge": {
    "mode": "optional",
    "space_id": "default",
    "source_visibility": "PUBLIC",
    "disclosure_approval_ref": "",
    "queries": [
      {
        "query": "prior architecture decisions",
        "root": "/memories",
        "limit": 5,
        "reason": "Recover durable decisions that may not exist in current files."
      }
    ]
  },
  "advisory": {
    "model": "chatgpt-web/pro",
    "reasoning_effort": "unknown",
    "require_model_match": true,
    "transport": {
      "adapter": "codex-chatgpt-web",
      "entrypoint": "managed-source",
      "mode": "browser-only",
      "model": "chatgpt-web/pro",
      "protocol": "compatibility-v1"
    },
    "writeback": {
      "policy": "reviewed_candidates",
      "space_id": "default"
    }
  }
}
```

Run:

```bash
advisory-bridge context prepare --spec /absolute/path/to/context-spec.json
```

The command performs these operations:

1. resolves every local path beneath `project_root`;
2. screens each selected UTF-8 file and records project-relative path, byte
   count, SHA-256, selection reason, and map reference;
3. verifies each selected image by signature, size, visibility, disclosure
   reference, byte count, and SHA-256, then freezes its exact bytes in the
   private Advisory session;
4. recalls exact Nowledge KFS paths and reads their full current bodies;
5. records unavailable, blocked, or empty retrievals as explicit gaps;
6. writes a deterministic `context-selection.json` and exact Nowledge snapshot
   under the private Bridge runtime root;
7. creates a normal Advisory request receipt and paste-ready prompt containing
   the screened content; and
8. writes `native/dispatch.json` for the selected transport entrypoint.

The selection identity has no timestamp. The same spec and source bytes produce
the same selection identity even though each Advisory review receives a new
session identity.

## Nowledge failure modes

`nowledge.mode` controls only historical-context completeness:

- `off`: do not query Nowledge;
- `optional`: continue with local truth and record retrieval gaps;
- `required`: stop before Advisory dispatch when any required query cannot be
  completed.

Nowledge never becomes a communication prerequisite. An optional Nowledge
failure does not prove that the transport failed. Conversely, a working
transport does not permit a history-dependent task to claim complete context
when required Nowledge retrieval failed.

The current KFS command surface cannot explicitly bind recall to a non-default
Space, so version 0.1 rejects non-default `space_id` rather than silently searching the
wrong Space. `PRIVATE`, `UNPUBLISHED`, and `INTERNAL` selections require a
non-secret `disclosure_approval_ref`. Images receive no text secret scan; a
non-public image therefore requires its own explicit disclosure reference.

## Dispatch through a native ChatGPT child

`context prepare` does not install or authenticate
[`codex-chatgpt-web`](https://github.com/miuuyy/codex-chatgpt-web). It produces a
closed dispatch contract for a Codex runtime where that adapter and model are
already available.

Set `advisory.transport.entrypoint` to `native-child`, or omit it for V3.2
compatibility. This path preserves the adapter's appearance in the Codex model
selector when that route was separately installed and activated. The dispatch
lists every frozen image path and identity so the owner can attach those exact
files to the child task.

The Codex owner reads `native/dispatch.json`, starts one native child with the
exact `transport.model`, and supplies `input.prompt_path` as the child task.
The child remains advisory-only. It must not receive a local-execution task or a
second unscreened workspace packet.

After the child finishes, save its exact final text at
`output_contract.response_path` and write metadata at
`output_contract.metadata_path`:

```json
{
  "schema_version": 1,
  "transport": "codex_native_subagent",
  "adapter": "codex-chatgpt-web",
  "transport_mode": "browser-only",
  "protocol": "compatibility-v1",
  "observed_model": "chatgpt-web/pro",
  "actual_model_tier": "Pro",
  "tier_selection_verified": true,
  "model_evidence_description": "Direct Codex runtime model metadata.",
  "codex_child_thread_id": "child-thread-id",
  "codex_child_turn_id": "child-turn-id",
  "dispatch_sha256": "<sha256 from context prepare>",
  "prompt_sha256": "<dispatch input prompt sha256>",
  "response_sha256": "<exact response sha256>"
}
```

When the adapter directly exposes provider conversation and message IDs, add
`provider_conversation_id` and `provider_response_message_id`. Otherwise the
receipt uses namespaced Codex child thread and turn IDs. The metadata evidence
states which namespace was available; it must not invent provider IDs.

Record the response with the exact command already embedded in the dispatch:

```bash
advisory-bridge context record-native-response \
  --session-id <session-id> \
  --response-file <response-path> \
  --metadata-file <metadata-path>
```

The command verifies the dispatch, exported prompt, selected model, tier gate,
child identity, and response bytes before creating an immutable Advisory
attempt. It records native runtime metadata as `api_metadata` evidence in the
existing V3.1 receipt contract.

## Dispatch through the integrated source

Set `advisory.transport.entrypoint` to `managed-source`. This route does not
need the upstream desktop App or a global Codex model-selector change. Prepare
the source runtime in separate, observable steps:

```bash
advisory-bridge transport verify
advisory-bridge transport prepare
advisory-bridge transport prepare --execute-third-party-code
advisory-bridge transport login --execute-third-party-code --acknowledge-unofficial
advisory-bridge transport start --execute-third-party-code
advisory-bridge transport status
```

The first `prepare` only copies the locked source outside Git and writes a
browser-only private config. The second command explicitly installs root
production dependencies with Bun's frozen lock, production-only mode, and
package lifecycle scripts disabled. It does not install Electron or the
launcher. `login` opens a dedicated Chrome profile and is the only account step;
it records the account capability marker privately. None of these commands
edits the user's normal `CODEX_HOME`.

After `context prepare`, run the exact command in
`output_contract.record_command`, normally:

```bash
advisory-bridge context run-source-response --session-id <session-id>
```

The command verifies the dispatch, prompt, and every selected image before one
non-streaming loopback Responses request. It stores the exact HTTP response,
the extracted final text, account/model evidence, and all hashes before creating
the normal immutable Advisory attempt. The receipt uses explicit
`bridge-source-session:` and `responses:` namespaces because the loopback API
does not expose ChatGPT's internal conversation ID; it never relabels those IDs
as provider identities. Upstream image upload remains active: frozen PNG, JPEG,
GIF, and WebP bytes are sent as `input_image` data URLs rather than prompt text.

Each managed-source run also owns a digest-bound `source-run.json` transaction.
An overlapping command is rejected before it can send a second request. If the
response files were captured but Advisory recording was interrupted, rerunning
the same command validates those exact files and resumes local recording without
contacting ChatGPT again. A known failed dispatch requires an explicit retry:

```bash
advisory-bridge context run-source-response \
  --session-id <session-id> \
  --retry-failed
```

This flag acknowledges a new external request. An interrupted dispatch with an
uncertain remote outcome remains blocked instead of being guessed or silently
retried.

`transport status` distinguishes source integrity, dependency materialization,
login evidence, process health, and real round-trip evidence. A running and
authenticated daemon still has `round_trip_verified: null` until a specific
Advisory response receipt exists.

## Review and writeback

Continue with the existing Advisory decision workflow:

```bash
advisory-bridge advisory decide --session-id <session-id> --from-file <decision.json>
advisory-bridge advisory doctor --session-id <session-id>
advisory-bridge advisory audit --complete-session <session-id>
```

`writeback.policy=reviewed_candidates` asks ChatGPT only to propose durable
memory candidates. ChatGPT never writes Nowledge directly. Codex checks each
candidate against local truth, gives it provenance, status, scope, source
visibility, and any required disclosure approval, then uses the existing
idempotent `advisory-bridge nmem` route. A completed Advisory receipt is not a
completed NMem write, and a completed NMem write is not local execution or user
acceptance.

Use this command at any point to verify the frozen selection and dispatch plus
the underlying Advisory session:

```bash
advisory-bridge context status --session-id <session-id>
```
