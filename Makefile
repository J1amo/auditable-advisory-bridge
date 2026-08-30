.PHONY: check test lint smoke

check: lint test smoke

lint:
	uv run ruff check .

test:
	uv run pytest

smoke:
	uv run advisory-bridge --help >/dev/null
	uv run advisory-bridge advisory --help >/dev/null
	uv run advisory-bridge relay --help >/dev/null
