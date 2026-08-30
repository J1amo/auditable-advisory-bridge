from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from . import __version__
from .config import TARGET_MODEL
from .state import BridgeError

ADVISORY_ALIASES = {
    "export": "export-message",
    "record": "record-response",
    "next": "next-round",
}
RELAY_ALIASES = {"import": "import-return", "doctor": "doctor"}


def _root_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="advisory-bridge",
        description="Local-first control plane for optional ChatGPT routes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "command",
        nargs="?",
        choices=[
            "status",
            "doctor",
            "advisory",
            "context",
            "transport",
            "relay",
            "nmem",
            "migrate",
            "benchmark",
        ],
    )
    return parser


def _health_args(argv: Sequence[str], *, command: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=f"advisory-bridge {command}")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument(
        "--require",
        action="append",
        default=[],
        choices=["core", "advisory", "transport", "relay"],
    )
    return parser.parse_args(list(argv))


def _print_human_health(report: dict[str, Any]) -> None:
    print(f"Auditable Advisory Bridge {__version__}: {report['overall']}")
    print(f"target model: {report['target_model']}")
    print(f"observed model: {report.get('observed_model') or 'unknown'}")
    core = report.get("core", {})
    print(f"core: {core.get('status', 'unknown')}")
    for route, row in report.get("routes", {}).items():
        print(f"route/{route}: {row.get('status', 'unknown')}")
    for issue in report.get("issues", []):
        print(f"{issue['severity']}: {issue['code']} - {issue['message']}")


def _run_health(command: str, argv: Sequence[str]) -> int:
    from .health import collect_health, exit_code

    args = _health_args(argv, command=command)
    report = collect_health(
        mode=command,
        required_routes=args.require,
        target_model=TARGET_MODEL,
    )
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human_health(report)
    if not args.require:
        return exit_code(report)
    return max(exit_code(report, require=route) for route in args.require)


def _dispatch_advisory(argv: Sequence[str]) -> int:
    from . import advisory

    mapped = list(argv)
    if mapped:
        mapped[0] = ADVISORY_ALIASES.get(mapped[0], mapped[0])
    return advisory.main(mapped)


def _dispatch_relay(argv: Sequence[str]) -> int:
    from . import relay

    mapped = list(argv)
    if mapped:
        mapped[0] = RELAY_ALIASES.get(mapped[0], mapped[0])
    return relay.main(mapped)


def main(argv: Sequence[str] | None = None) -> int:
    values = list(sys.argv[1:] if argv is None else argv)
    parser = _root_parser()
    if not values or values[0] in {"-h", "--help"}:
        parser.print_help()
        return 0
    if values == ["--version"]:
        print(f"advisory-bridge {__version__}")
        return 0
    command = values.pop(0)
    try:
        if command in {"status", "doctor"}:
            return _run_health(command, values)
        if command == "advisory":
            return _dispatch_advisory(values)
        if command == "context":
            from .context import main as context_main

            return context_main(values)
        if command == "transport":
            from .transport import main as transport_main

            return transport_main(values)
        if command == "relay":
            return _dispatch_relay(values)
        if command == "nmem":
            from .nmem import main as nmem_main

            return nmem_main(values)
        if command == "migrate":
            from .migration import main as migration_main

            return migration_main(values)
        if command == "benchmark":
            from .benchmark import main as benchmark_main

            return benchmark_main(values)
        parser.error(f"unknown command: {command}")
    except BridgeError as exc:
        print(json.dumps({"error": exc.as_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
