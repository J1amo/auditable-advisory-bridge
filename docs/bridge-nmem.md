# Bridge to Nowledge (opt-in route)

`advisory-bridge nmem` is an explicit, non-default ingestion route. It does not
control a browser, read browser credentials, start a daemon, change global
configuration, or activate at login.

The route is present in the codebase but starts only when a caller runs the
commands below. A merge does not activate it. Durable session state lives at
`~/.local/share/auditable-advisory-bridge/nmem/<bundle-id>/` unless
`ADVISORY_BRIDGE_HOME` or `--state-root` selects another private state root.
The selected root must resolve outside the Git repository or `ingest` stops
with `STATE_ROOT_INSIDE_REPOSITORY` before creating a session.

```bash
advisory-bridge nmem ingest \
  --source-conversation-url SOURCE_URL \
  --target-thread-url PRIVATE_TARGET_URL \
  --target-thread-id TARGET_ID \
  --target-branch-anchor-message-id ANCHOR_MESSAGE_ID \
  --bundle-id BUNDLE_ID \
  --request-spec ASSETS.json \
  --space-id SPACE_ID

advisory-bridge nmem capture \
  --bundle-id BUNDLE_ID \
  --requested-target-url PRIVATE_TARGET_URL \
  --resolved-target-url BROWSER_RESOLVED_URL \
  --target-branch-anchor-message-id OBSERVED_ANCHOR_MESSAGE_ID \
  --response-message-id NEW_RESPONSE_MESSAGE_ID \
  --response-file RESPONSE.md

advisory-bridge nmem record --bundle-id BUNDLE_ID --space-id SPACE_ID
advisory-bridge nmem status --bundle-id BUNDLE_ID
```

The browser interaction between `ingest` and `capture` is deliberately
outside this CLI. The caller must preserve the same `--state-root` on every
step when overriding the default.

The route keeps two URLs separate:

- `--source-conversation-url` is provenance. A ChatGPT share URL is allowed.
- `--target-thread-url` is the authenticated private thread that the browser
  actually opens and writes. Root `/c/<id>` and project `/g/.../c/<id>` URLs
  are supported; share URLs remain invalid writable targets. The URL must
  match `--target-thread-id` and `--target-branch-anchor-message-id` freezes
  the branch position before the new response exists.

The NMem route supports asset bundles only. The incomplete `handoff` mode and the no-op
runtime governance-config existence check were removed. Repository governance
preflight remains a separate integration/merge concern; this route never
creates or bootstraps governance configuration.

`ingest` copies the exact request-spec bytes into the private session, hashes
that copy and the generated prompt, and freezes `space_id` as destination
validation identity. `record` must name the same Space and rejects a mismatch
before any Nowledge command. It also compares the accepted response `assets`
array with the frozen request-spec `assets` using canonical JSON; additions,
deletions, reorderings, or field changes are rejected prewrite.
The primary idempotency key remains normalized source URL plus bundle ID.
State, write results, exact-readback evidence, the final import receipt, and
`status` all report the frozen Space.

After the browser returns a response, `capture` freezes a Bridge-generated
identity receipt containing the requested and resolved URLs, conversation ID,
branch-anchor message ID, new response message ID, capture hash, byte count,
and timestamp. `record` consumes that receipt; it no longer accepts caller-
asserted target or response identity fields.

If marker parsing or bundle validation rejects a capture before any Nowledge
command can run, `record` writes an append-only rejected-prewrite receipt with
`nowledge_write_performed: false`. A corrected browser response may then be
captured as the next attempt under the same bundle and idempotency key. The
original raw capture and identity receipt remain unchanged, while the retry
freezes its own observed branch anchor and response message ID. A successful
receipt reports the attempt count, rejected-prewrite count, successful logical
write count, and zero duplicate writes; resubmitting the completed bundle is
suppressed and appended to the event log.
`import_receipt.json` also embeds the shared V3.1 collaboration receipt, binding
the frozen spec/prompt, conversation/message identity, raw response,
exact-readback result, scope-limited NMem persistence authorization, write results, and the ordered
capture/rejection attempt history.

Automatic restart recovery is intentionally bounded. It resumes an active
attempt after its `RAW_CAPTURED` identity has been written durably, including
the original capture timestamp, and it resumes `record` after `WRITE_VERIFIED`
before the final receipt. If `import_receipt.json` and its detached hash are
already valid but state still says `WRITE_VERIFIED`, the next `record` call
repairs state to `COMPLETE`, records `FINAL_RECEIPT_STATE_REPAIRED`, and
returns duplicate suppression without another Nowledge command.

Two narrower crash windows remain fail-closed and require manual inspection:
an orphaned next-attempt directory created before the new active state is
persisted, and a capture receipt written before its detached hash. Preserve the
session directory, inspect the conflicting artifacts, and retry only after
reconciling them; the CLI does not delete or guess around either window. The
route does not claim automatic recovery from an arbitrary instruction-level
crash.

Durable Nowledge asset content contains semantic fields and durable source
provenance only. Target thread, response ID, raw capture hash, bundle ID,
idempotency data, and execution time remain in import receipts, so importing
the same asset through another transport does not change its stable body. The
primary idempotency identity is normalized source URL plus bundle ID; target,
anchor, and request-spec hashes are frozen validation fields.

`record` uses a closed asset-field schema. Required fields are `asset_id`,
`type`, `status`, `review_state`, `title`, `statement`, `scope`, `source`, and
`source_visibility`. The visibility is one of `PUBLIC`, `PRIVATE`,
`UNPUBLISHED`, or `INTERNAL`. Every private, unpublished, or internal asset
also requires the single-line `disclosure_approval_ref`; omission stops at
ingest or prewrite validation before any Nowledge command. The approval
reference is an audit identity, not a place to store a secret or private source
body.

The optional fields are `disclosure_approval_ref`, `source_turn_id`,
`source_message_id`, `relations`, `related_files`, and `last_verified_at`.
Unknown fields fail closed instead of being accepted and omitted from durable
content. Source provenance must be a non-empty single-line control-free string
or a non-empty object/list rendered as canonical JSON. Source visibility and,
when present, the disclosure approval reference are included in the canonical
durable body, hash, and exact readback. If supplied, `last_verified_at` is
non-empty single-line text and is also included in that identity.

The recorder also validates `DRAFT / ACTIVE / FROZEN / SUPERSEDED`, preserves
`review_state`, relations, related files, and source turn/message provenance,
performs an exact readback, and writes detached hashes for both capture and
`import_receipt.json`.

The route does not authorize push, deployment, OAuth/account changes, browser
credential access, or default activation. Its documented behavior does not
claim that any separate sidecar path has been revalidated.
