# Auditable Advisory Bridge

Auditable Advisory Bridge is a local-first control plane for AI-assisted work that needs more than
a chat transcript. It freezes screened context, records collaboration receipts, keeps execution
truth separate from model advice, and supports reviewed long-term-memory writeback.

The project is an alpha release. It is unofficial, is not affiliated with or endorsed by OpenAI,
and does not grant access to any third-party service.

## What it adds

| Capability | Observable result |
| --- | --- |
| Audited collaboration | Immutable request, attempt, evidence, and final receipt identities |
| Independent completion states | Advisory review, local verification, local execution, and user-visible acceptance are recorded separately |
| Deterministic context | Current local files and selected Nowledge KFS history are frozen into a reproducible context pack |
| Reviewed memory | Proposed durable-memory assets pass disclosure, schema, provenance, idempotency, and exact-readback gates |
| Optional web transport | A locked `codex-chatgpt-web` snapshot can run in a private browser-only loopback boundary |

This is not another model-picker integration. The upstream
[`miuuyy/codex-chatgpt-web`](https://github.com/miuuyy/codex-chatgpt-web) project supplies the
optional browser transport, including its context, image, streaming, and conversation behavior.
This repository adds the audit, context-selection, completion-state, and reviewed-memory control
plane around that transport. The exact upstream source and provenance lock are retained under
`third_party/`; see [Third-party notices](THIRD_PARTY_NOTICES.md).

## Quick start

Requirements: Python 3.12 and [uv](https://docs.astral.sh/uv/). Bun is needed only if you explicitly
prepare the optional managed-source transport.

```bash
git clone https://github.com/J1amo/auditable-advisory-bridge.git
cd auditable-advisory-bridge
uv sync --frozen
uv run pytest -q
uv run ruff check .
uv run advisory-bridge transport verify
```

Run the offline receipt demonstration without an account, browser, or network call:

```bash
uv run python examples/audited_collaboration_demo.py
```

Install the CLI in an isolated uv environment if desired:

```bash
uv tool install --force --python 3.12 .
advisory-bridge --version
advisory-bridge status --json
```

## Routes

- `advisory`: screened file-backed model review with append-only attempts, observed-model evidence,
  a structured decision, and per-session verification.
- `context`: deterministic selection of current local files and historical Nowledge KFS content,
  followed by an audited native-child or managed-source dispatch.
- `relay`: exact `RETURN_KEY` matching for explicit Nowledge Mem task and writeback workflows.
- `nmem`: opt-in import of reviewed, provenance-complete assets with exact durable readback.
- `transport`: verification and private lifecycle controls for the locked optional web adapter.

Advisory, Relay, and NMem use the shared collaboration receipt V3.1 contract. A passed transport
check does not prove that a specific model response completed, and an accepted review does not prove
that local code was executed or the user's target was accepted. See
[the receipt contract](docs/receipt-contract-v3.md) and [architecture](docs/architecture.md).

## Private runtime boundary

Runtime state defaults to `~/.local/share/auditable-advisory-bridge` and can be overridden with
`ADVISORY_BRIDGE_HOME`. The CLI rejects a runtime root inside the source repository. Browser cookies,
capability evidence, control tokens, prompts, responses, logs, databases, and real sessions must not
enter Git.

The managed-source route is optional. `transport prepare` never silently authenticates or changes a
global model route. Running third-party code and acknowledging the unofficial browser workflow are
separate explicit steps. Full Mode, tunnel setup, MCP, autostart, and automatic global-route changes
are outside this integration's exposed command surface. See
[context orchestration](docs/context-orchestration.md) and
[the vendored-source boundary](docs/vendor-codex-chatgpt-web.md).

## CLI overview

```text
advisory-bridge status [--json] [--require ROUTE]
advisory-bridge doctor [--json] [--require ROUTE]
advisory-bridge advisory new|export-message|record-response|decide|doctor|next-round|audit
advisory-bridge context prepare|record-native-response|run-source-response|status
advisory-bridge transport verify|status|prepare|login|start|stop
advisory-bridge relay new|prompt|check|wait|import|doctor
advisory-bridge nmem ingest|capture|record|status
advisory-bridge migrate plan|apply|verify
advisory-bridge benchmark run|report
```

## Security, terms, and licensing

Read [SECURITY.md](SECURITY.md) before using the optional browser transport. Open-source code and a
service account are separate things: this license does not authorize scraping, automated extraction,
access-control evasion, usage-limit evasion, or credential sharing. Review the current service terms
and your organization policy before enabling a transport. Details and current source links are in
[Legal and service terms](docs/legal-and-terms.md).

Bridge-owned code is released under the [MIT License](LICENSE). Vendored and bundled material retains
its own copyright and license notices; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
