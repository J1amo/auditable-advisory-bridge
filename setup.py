"""Setuptools data-file map for the exact vendored source runtime."""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

from setuptools import setup

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from auditable_advisory_bridge.vendor import verify_vendored_source  # noqa: E402

report = verify_vendored_source(project_root=ROOT)
if report["status"] != "pass":
    raise RuntimeError(f"vendored codex-chatgpt-web source failed its lock: {report['issues'][:5]}")

groups: dict[str, list[str]] = defaultdict(list)
for relative_root in (
    Path("third_party/codex-chatgpt-web"),
    Path("third_party/codex-chatgpt-web.vendor-lock.json"),
):
    target = ROOT / relative_root
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.is_file())
    for path in files:
        relative = path.relative_to(ROOT)
        destination = Path("share/auditable-advisory-bridge") / relative.parent
        groups[destination.as_posix()].append(relative.as_posix())

setup(data_files=sorted(groups.items()))
