#!/usr/bin/env python3
"""Generate or verify the exact codex-chatgpt-web source lock."""

# ruff: noqa: E402, I001

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from auditable_advisory_bridge.state import BridgeError
from auditable_advisory_bridge.vendor import (
    build_lock,
    verify_vendored_source,
    vendor_paths,
    write_lock,
)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser()
    sub = root.add_subparsers(dest="command", required=True)
    lock = sub.add_parser("lock")
    lock.add_argument("--source", default=str(ROOT / "third_party/codex-chatgpt-web"))
    lock.add_argument("--repository", required=True)
    lock.add_argument("--commit", required=True)
    lock.add_argument("--tree", required=True)
    lock.add_argument("--version", required=True)
    lock.add_argument("--license", dest="license_name", required=True)
    lock.add_argument("--out", default=str(ROOT / "third_party/codex-chatgpt-web.vendor-lock.json"))
    sub.add_parser("verify")
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "lock":
            payload = build_lock(
                Path(args.source),
                source_repository=args.repository,
                source_commit=args.commit,
                source_tree=args.tree,
                source_version=args.version,
                license_name=args.license_name,
            )
            write_lock(Path(args.out), payload)
            result = {"status": "written", "lock": str(Path(args.out).resolve()), **payload["snapshot"]}
        else:
            _source, lock_path = vendor_paths(project_root=ROOT)
            result = {**verify_vendored_source(project_root=ROOT), "lock": str(lock_path)}
    except BridgeError as exc:
        print(json.dumps({"error": exc.as_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] in {"written", "pass"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
