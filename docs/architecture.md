# Architecture

Auditable Advisory Bridge 0.1 has one source package and one command. Runtime state is outside Git.

```text
advisory-bridge
  -> local health and policy core
  -> context selector (local project truth + Nowledge historical context)
  -> source transport owner (locked codex-chatgpt-web, browser-only)
  -> advisory adapter (explicit durable internal AI review)
  -> relay adapter (explicit Nowledge Mem writeback)

~/.local/share/auditable-advisory-bridge/
  advisory/sessions/
  context/packs/
  transports/codex-chatgpt-web/
    releases/<locked-identity>/source/
    profile/
    logs/
  relay/sessions/
  nmem/
  migration/
  benchmark/
```

The routing invariant is local-first: `gpt-5.6-sol` completes ordinary work without an additional
collaboration route. Advisory and Relay are selected only by an explicit task requirement.

Context orchestration freezes one screened selection, then emits either a native-child dispatch or a
source-managed Responses dispatch. Local project files and Git remain current truth; Nowledge
supplies historical context; the existing Advisory route owns response identity, review, and
receipts. Both entrypoints consume the same exact prompt and remain advisory-only.

The source-managed path imports no upstream Git history. `third_party/codex-chatgpt-web` is an exact
source snapshot, and its external lock records repository URL, commit, Git tree, version, license,
every file mode, byte count, and SHA-256. Build and runtime verification fail on missing, changed, or
unexpected snapshot files. Installed wheels place the same locked data under their private Python
environment's `share/auditable-advisory-bridge` directory.

Materialized dependencies, browser cookies, account-capability evidence, daemon configuration,
control tokens, logs, and response state remain beneath the Bridge private state root. Project-owned
commands expose only browser-only setup. They do not run the upstream launcher, installers, system
service setup, global Codex route editor, tunnel, or MCP paths.

Default `status` never probes nmem, plugins, MCP servers, or the ChatGPT advisory route. A selected
`--require` route adds only that route's read-only probes; full `doctor` intentionally checks all
routes. Optional route modules are imported only when their command is dispatched.

Health is evidence-layered. Installation, configuration, reachability, authentication, and real
round-trip completion are distinct facts. `core_release_ready` covers the local core;
`selected_route_ready` covers only an explicitly selected route. The legacy `release_ready` field is
a compatibility alias for core readiness. No global health field substitutes for Advisory
`--session-id`, Relay `--task-id`, or NMem bundle receipt verification.

Advisory, Relay, and NMem use one V3.1 collaboration receipt core. Route-specific facts live only in
`route_details`. The receipt binds frozen input and prompt bytes, local and advisory model identity,
conversation and response-message identity, response bytes, disposition, and independent
Bridge/local/user-visible states. It also binds an ordered attempt manifest and a subject-bound
evidence manifest. See `receipt-contract-v3.md` and the packaged JSON Schema.

New attempts are append-only. A failed response identity or required-model check preserves the raw
bytes and a failure receipt; a corrected response receives the next attempt sequence. All session
artifacts use unique temporary files plus `os.replace`, and state-changing session operations hold a
per-session file lock. Event logs are append-only and flushed to durable storage. Runtime roots that
resolve inside the source repository fail closed.
