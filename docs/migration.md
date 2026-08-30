# State Migration

`advisory-bridge migrate plan` discovers legacy Advisory and Relay sessions. `apply` copies them into
the external state root, and `verify` compares inventories and deterministic tree hashes.
Pass one or more `--source` paths, or set the path-separated `ADVISORY_BRIDGE_LEGACY_ROOTS` variable.

Migration is copy-only and idempotent. Identical sessions deduplicate. Different content with the
same identifier is preserved under a stable conflict suffix and reported as
`STATE_MIGRATION_CONFLICT`. Legacy sources are not deleted by the migration command.

V3.1 readers accept V1/V2 Advisory and Relay manifests and V3.0 receipts for inventory, status, and explicit legacy
completion paths. They never synthesize missing model, conversation, response-message, structured
decision, or user-acceptance evidence. A legacy session therefore remains readable but is reported
as legacy/pending by the V3 per-session doctor unless its original compatibility path can verify the
older contract. New attempts and final receipts use receipt schema 3 and contract 3.1.

The global health JSON retains `release_ready` as a compatibility alias for
`core_release_ready`. New integrations should read `core_release_ready` and, when a route is
selected, `selected_route_ready` separately.
