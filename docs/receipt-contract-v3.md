# Collaboration Receipt Contract V3.1

V3.1 is the shared audit contract for Advisory, Relay, and NMem. It records one frozen
collaboration operation, every captured response attempt, the selected attempt, the evidence used
to judge it, and the state of work outside the exchange. A receipt is neither an execution permit
nor proof that the user's target is complete.

The canonical machine schema is
`src/auditable_advisory_bridge/schemas/collaboration-receipt-v3.1.schema.json`. Every new receipt embeds
the contract version, validator version, contract descriptor SHA-256, JSON Schema SHA-256, and
assurance-policy SHA-256. `receipts.py` is the executable validator for rules that JSON Schema
cannot express, including reproducible identities and cross-field equality.

## Closed core

Every route emits the same closed top-level object. Unknown top-level fields and unknown or
incorrectly typed route-detail fields fail validation.

| Group | Fields |
| --- | --- |
| Contract | `schema_version`, `receipt_contract_version`, `validator_version`, `contract_sha256`, `json_schema_sha256` |
| Receipt state | `receipt_kind`, `receipt_lifecycle_status`, `exchange_status`, `created_at` |
| Operation | `operation_id`, `route`, `scope_id`, `operation_frozen_identity_sha256`, `idempotency_key` |
| Attempt | `attempt_id`, `attempt_sequence`, `attempt_request_identity_sha256`, `previous_attempt_receipt_sha256` |
| Frozen input | `input_sha256`, `input_bytes`, `prompt_sha256`, `prompt_bytes` |
| Model | `local_executor_model`, `advisory_requested_model`, `advisory_observed_model`, `reasoning_effort`, `model_identity_source`, `model_identity_evidence_sha256` |
| Response | `conversation_id`, `response_message_id`, `response_sha256`, `response_bytes` |
| Outcomes | `disposition`, `bridge_review_status`, `local_verification_status`, `local_execution_status`, `execution_authorized` |
| User target | `user_acceptance_required`, `user_visible_target_status`, `user_visible_target_id`, `user_visible_target_sha256`, `user_acceptance_evidence_sha256` |
| Bound records | `assurance_profile`, `assurance_policy_sha256`, `decision_sha256`, `decision_bytes`, `evidence_manifest_sha256`, `evidence_manifest_bytes`, `attempt_manifest_sha256`, `attempt_manifest_bytes`, `attempt_count` |
| Route extension | `route_details` |

`receipt_lifecycle_status` is `finalized` for every persisted receipt: the JSON object itself is no
longer being edited. `exchange_status` describes the collaboration exchange. New V3.1 receipts use
only the route/kind combinations below; `reviewed` remains readable only on legacy V3.0 envelopes.
Neither term describes local execution or the user-visible target.

| Route | Request | Attempt | Final |
| --- | --- | --- | --- |
| Advisory | `packet_ready`, `blocked` | `awaiting_review`, `blocked` | `complete` |
| Relay | `packet_ready`, `awaiting_external` | `awaiting_review`, `blocked` | `complete` |
| NMem | not supported | not supported | `complete` |

The supported route/kind matrix is closed: Advisory and Relay may emit `request`, `attempt`, and
`final`; NMem emits only `final`. A request must carry its route's frozen routing keys and cannot
carry response, decision, evidence, or attempt-history identity. An attempt must carry the route's
capture paths, identity observations, a nonempty response SHA-256, and a positive response byte
count, but cannot carry a final decision or attempt manifest. A final has the same nonempty response
identity requirement and must carry every route-detail field, including its evidence and attempt-manifest paths;
Advisory also requires the structured-decision path and input digest. One declarative rule set
drives both JSON Schema and runtime stage checks, so request/attempt constants, response-bearing
stage minima, and the route/kind status matrix cannot silently diverge between validators.

`read_verified_receipt()` validates one receipt envelope and its detached checksum. It does not by
itself verify the files named by that envelope. Completion and duplicate-suppression paths call
`verify_receipt_bundle()` (through the route implementation or route doctor), which reads the
decision and manifests, validates their byte identities, compares the attempt manifest with the
actual ordered attempt receipts, and checks that the selected attempt supplies and owns all five
final identity fields: response SHA-256, response byte count, observed model, conversation ID, and
response-message ID. A missing field is invalid attempt history rather than an optional comparison.

## Identity and idempotency

`operation_frozen_identity_sha256` is deterministically recomputed from route, scope, frozen input
hash and byte count, frozen prompt hash and byte count, local executor, requested model, reasoning
effort, assurance profile and policy SHA-256, plus stable request routing keys (Advisory session,
round, and source count; Relay task ID and return key). `attempt_request_identity_sha256` adds the
attempt ID and sequence. `idempotency_key` is independently recomputed from route, scope, and frozen
input; a caller-supplied unrelated key is rejected. Exact reuse compares the complete immutable
request projection as well as the operation ID and idempotency key. The route's private session state
and immutable request receipt are the operation registry: an exact reuse is suppressed, while the
same task, bundle, or request-receipt slot with a different frozen identity is an
`OPERATION_IDEMPOTENCY_CONFLICT`. NMem retains its source-URL-plus-bundle write-deduplication key in
NMem state; the embedded shared collaboration receipt uses the shared route/scope/input identity.

An attempt after sequence one must name the preceding attempt-receipt SHA-256. The final receipt
binds an ordered `attempt_manifest.json` containing every attempt ID, sequence, receipt hash,
previous hash, and exchange status. Deleting, reordering, duplicating, or substituting an attempt
breaks the chain or differs from the session's actual attempt receipts.

## Evidence binding

An evidence manifest does not contain a free-floating file hash. Each entry binds:

- evidence role and exact byte hash;
- operation ID and attempt ID;
- subject kind, subject ID, and subject SHA-256;
- observation/source type and creation time.

Supported roles cover model identity, the structured Advisory decision, local verification,
execution authorization, local execution, user acceptance, and NMem exact readback. A model label,
passed verification, authorized/verified execution, or accepted user target is invalid unless its
required role is present in the bound manifest. Model evidence must match the receipt's evidence
source and exact response/message identity. Advisory verification binds to the reviewed response,
authorization binds to the structured decision, and local execution plus user acceptance bind to
the exact user-visible target. NMem binds all four write-side roles to one immutable
`nmem_write_subject.json`, then separately verifies the exact evidence bytes. Per-session doctors
recompute the referenced bytes and compare the manifests with the actual operation and attempt
history.

## Independent state semantics

- `bridge_review_status` judges the collaboration response.
- `local_verification_status` records Codex-side checks of the proposed result.
- `local_execution_status` records an authorized local action and its verification.
- `user_visible_target_status` records the artifact or outcome the user actually cares about.

The validator rejects forbidden combinations:

- a final receipt without a complete attempt manifest or with an exchange state other than
  `complete`;
- an Advisory final receipt without a byte-bound structured decision;
- a completed exchange with a pending disposition;
- a required-model final receipt whose observed model, conversation ID, response-message ID, or
  model evidence is missing or mismatched;
- `local_verification_status: passed` without bound verification evidence;
- `local_execution_status: verified` without external authorization and bound authorization plus
  execution evidence, or without an exact Advisory target ID and SHA-256;
- `user_visible_target_status: accepted` without target ID, target SHA-256, bound acceptance bytes,
  and a user-acceptance evidence entry.

A failed required-model capture remains a valid immutable `attempt` only when its exchange and
review states are both `blocked`; it can never satisfy the required-model final receipt.

## Assurance profile

`standard` preserves the selected and observed identity without requiring a particular advisory
label. `required_model_match` freezes the policy that captured attempts and final receipts must
match the requested label and carry conversation/message identity. A request receipt may record
the required profile while its observed model is still `unknown`, because no response exists yet.

## Advisory decision

`decision.json` is closed and byte-bound by the final receipt. Its persisted object is parsed again
during completion and doctor checks: the validator rejects missing or extra fields, recomputes
`decision_input_sha256` from the normalized decision plus per-role evidence hashes, and compares the
decision's session, round, attempt, disposition, verification, execution, and user-target states
with the final receipt. The V3.1 input shape is:

```json
{
  "disposition": "accepted",
  "recommended_for_local_execution_review": [],
  "rejected": [],
  "needs_local_verification": ["Run the repository verification suite."],
  "needs_next_round": [],
  "rationale": "Useful advice; no local action is authorized by this decision.",
  "local_verification_status": "pending",
  "local_execution_status": "not_authorized",
  "execution_authorized": false,
  "user_acceptance_required": false,
  "user_visible_target_status": "not_started",
  "user_visible_target_id": "unknown",
  "user_visible_target_sha256": ""
}
```

The former input name `accepted_for_execution` remains readable for V3.0 decision compatibility
and is normalized to `recommended_for_local_execution_review`. It never grants execution authority.
The two names cannot appear together.

## Route requirements

- Advisory requires a structured decision before finalization. `needs_next_round` cannot close the
  session. Optional verification, authorization, execution, and user-acceptance evidence is copied
  into the immutable attempt directory before it is bound. A duplicate `record-response` on an
  already completed session runs the full per-session doctor before it can report suppression.
- Relay accepts exactly one `CHATGPT_RETURN_<task-id>` match. Zero matches remains pending; multiple
  exact matches is blocked. A transport-complete Relay receipt still carries
  `needs_local_verification` and does not claim local execution or user acceptance.
- NMem freezes the request specification, prompt, Space, capture identity, and source visibility.
  The accepted response asset array must be canonically equal to the frozen request-spec asset
  array before any Nowledge command. Private, unpublished, or internal sources require a
  disclosure-approval reference. A final receipt binds exact readback, authorization, write
  results, and all rejected prewrite captures.

## Integrity and threat boundary

Detached SHA-256 files are recomputable checksums. They detect corruption, partial writes, and
uncoordinated edits; they are not signatures and do not stop a process that is authorized to rewrite
both an artifact and its checksum. Cross-artifact binding and doctors catch coordinated changes
that leave the frozen inputs, actual attempt receipts, response bytes, decisions, or evidence
inconsistent. Protection against an authorized writer rewriting the entire private session would
require an independent append-only or signed external anchor; V3.1 does not claim or implement one.

## Compatibility

V1/V2 session manifests and V3.0 receipts remain readable. Compatibility paths do not invent absent
model, conversation, response-message, evidence, execution, or user-acceptance facts. New writes use
receipt schema version `3`, contract version `3.1`, and package version `0.1.0`.
