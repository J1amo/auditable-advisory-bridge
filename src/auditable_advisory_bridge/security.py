from __future__ import annotations

import re
from pathlib import Path

from .state import BridgeError

MAX_SOURCE_BYTES = 750_000
SENSITIVE_PATH_MARKERS = {
    ".env",
    "auth.json",
    "credential",
    "credentials",
    "secret",
    "token",
    "cookie",
    "cookies",
    "session",
    "id_rsa",
    "id_ed25519",
    "private-key",
    "private_key",
    "keychain",
    ".pem",
    ".p12",
    ".pfx",
    ".kdbx",
}
SENSITIVE_CONTENT_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"][^'\"\n]{12,}['\"]?"),
    re.compile(
        r"(?im)^(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)[A-Z0-9_]*)"
        r"\s*=\s*[A-Za-z0-9_./+=:-]{12,}$"
    ),
]


def block_reason(path: Path, text: str, *, check_path: bool = True) -> str:
    if check_path:
        lowered = str(path).lower()
        for marker in SENSITIVE_PATH_MARKERS:
            if marker in lowered:
                return f"sensitive path marker: {marker}"
    for pattern in SENSITIVE_CONTENT_PATTERNS:
        if pattern.search(text):
            return f"sensitive content pattern: {pattern.pattern}"
    return ""


def read_screened_text(path: Path, *, check_path: bool = True) -> str:
    source = path.expanduser().resolve()
    if not source.is_file():
        raise BridgeError("SOURCE_BLOCKED", f"source is missing or not a file: {source}")
    data = source.read_bytes()
    if len(data) > MAX_SOURCE_BYTES:
        raise BridgeError("SOURCE_BLOCKED", f"source exceeds {MAX_SOURCE_BYTES} bytes: {source}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BridgeError("SOURCE_BLOCKED", f"source is not UTF-8 text: {source}") from exc
    reason = block_reason(source, text, check_path=check_path)
    if reason:
        raise BridgeError("SOURCE_BLOCKED", f"{source}: {reason}")
    return text
