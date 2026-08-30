# Routing Policy

1. Use local `gpt-5.6-sol` by default.
2. Use Advisory for an explicit internal AI second opinion or when a task contract requires one.
3. Use Relay only when ChatGPT must read or write through Nowledge Mem.
4. Keep local workspace reads, edits, and shell execution in Codex; ChatGPT remains an internal AI
   advisory collaborator rather than a local executor.
5. Never treat an exported prompt or searchable task memory as completed writeback.
6. Sensitive, public, account, credential, payment, destructive, merge, and publish actions retain
   their existing approval boundaries.
7. Treat `core_release_ready` and `selected_route_ready` as different facts. Verify the selected
   Advisory session, Relay task, or NMem bundle before claiming that exchange complete.
8. A Bridge review disposition does not authorize local execution. A local test result does not
   establish user acceptance. Record each state independently in the V3.1 receipt and bind any
   passed/verified/accepted claim to subject-specific evidence.
9. If an exact advisory model is required, record the requested and observed labels, the observation
   source, and evidence hash. Missing or mismatched evidence blocks completion without overwriting
   the failed attempt.
10. Preserve exact `RETURN_KEY` matching by default. Title normalization is an explicit compatibility
    option, and more than one exact return is ambiguous and blocked.
11. Use Context when an Advisory review needs both current local project truth and durable Nowledge
    history. Optional Nowledge failure is a recorded gap; required history failure blocks dispatch.
12. `codex-chatgpt-web` is an optional native transport adapter, not a replacement audit system.
    Prefer browser-only mode for Advisory. Do not maintain a second Bridge-owned browser stack.
13. ChatGPT may propose long-term-memory candidates, but Codex reviews and verifies every selected
    asset before the existing idempotent NMem write. ChatGPT never writes durable memory directly.
