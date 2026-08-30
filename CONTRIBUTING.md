# Contributing

Contributions are welcome through a fork and pull request. Keep each change scoped and explain the
observable behavior it changes.

Before opening a pull request, run:

```bash
uv sync --frozen
uv run pytest -q
uv run ruff check .
uv run advisory-bridge transport verify
uv run python examples/audited_collaboration_demo.py
```

Do not commit credentials, cookies, private prompts, responses, account evidence, runtime state,
machine-specific paths, databases, or agent/task state. Use synthetic fixtures.

The `third_party/codex-chatgpt-web` directory is an exact locked snapshot. Do not edit files inside it
as part of an ordinary bridge change. Upstream fixes belong in the upstream project; a snapshot update
must pin a reviewed commit and tree, preserve all license notices, regenerate the exact lock, and pass
the repository's security and package checks.

Changes to receipt or recovery logic must retain fail-closed validation, append-only evidence, and
independent review, verification, execution, and user-visible target states.
