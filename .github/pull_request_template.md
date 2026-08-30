## Change

Describe the observable behavior changed and why.

## Verification

- [ ] `uv sync --frozen`
- [ ] `uv run pytest -q`
- [ ] `uv run ruff check .`
- [ ] `uv run advisory-bridge transport verify`
- [ ] No credentials, private data, runtime state, or machine-specific paths were added
- [ ] Third-party source and license notices remain unchanged, or an audited snapshot update is documented
