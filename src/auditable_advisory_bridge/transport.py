"""Project-private lifecycle for the vendored codex-chatgpt-web source transport."""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import transport_root, validate_private_state_root
from .state import BridgeError, read_json, session_lock, utc_now, write_json
from .vendor import load_lock, vendor_paths, verify_snapshot, verify_vendored_source

ADAPTER = "codex-chatgpt-web"
HOST = "127.0.0.1"
DEFAULT_PORT = 17841
REQUIRED_BUN_VERSION = "1.4.0"
MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_TRANSPORT_PROMPT_BYTES = 3_000_000
MAX_TRANSPORT_IMAGE_BYTES = 15_000_000
MAX_TRANSPORT_TOTAL_IMAGE_BYTES = 30_000_000
MAX_TRANSPORT_IMAGE_COUNT = 10
TURN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$")
LOGIN_RECOVERY_TIMEOUT_SECONDS = 900
LOGIN_RECOVERY_SCRIPT = r"""
import { rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { chromium } from "playwright-core";
import { atomicWriteFile, loadConfig, saveConfig } from "./src/config.ts";
import {
  assertAuthenticatedChatGptPage,
  assertTemporaryChatPage,
  CHATGPT_COMPOSER_SELECTOR,
  CHATGPT_TEMPORARY_CHAT_URL,
  detectChatGptAccountCapabilities,
} from "./src/chatgpt-session.ts";

const config = loadConfig();
const profileDir = join(dirname(config.storageStatePath), "login-profile");
const launchOptions = {
  executablePath: config.chromeExecutablePath,
  headless: false,
  ignoreDefaultArgs: ["--password-store=basic", "--use-mock-keychain"],
  args: ["--no-first-run", "--no-default-browser-check"],
};

async function openVerifiedPage(context) {
  const page = context.pages()[0] ?? await context.newPage();
  await page.goto(CHATGPT_TEMPORARY_CHAT_URL, {
    waitUntil: "domcontentloaded",
    timeout: 60_000,
  });
  await page.locator(CHATGPT_COMPOSER_SELECTOR).filter({ visible: true }).last().waitFor({
    state: "visible",
    timeout: 180_000,
  });
  await assertAuthenticatedChatGptPage(page);
  await assertTemporaryChatPage(page);
  return page;
}

async function inspectStoredState(storageState) {
  const browser = await chromium.launch(launchOptions);
  try {
    const context = await browser.newContext({ storageState });
    try {
      const page = await openVerifiedPage(context);
      return await detectChatGptAccountCapabilities(page, {
        selectorTimeoutMs: 90_000,
        stableAbsenceMs: 15_000,
      });
    } finally {
      await context.close();
    }
  } finally {
    await browser.close();
  }
}

const loginContext = await chromium.launchPersistentContext(profileDir, launchOptions);
let storageState;
try {
  await openVerifiedPage(loginContext);
  storageState = await loginContext.storageState();
} finally {
  await loginContext.close();
}

const firstCapabilities = await inspectStoredState(storageState);
const secondCapabilities = await inspectStoredState(storageState);
if (
  firstCapabilities.solAvailable !== secondCapabilities.solAvailable
  || firstCapabilities.proAvailable !== secondCapabilities.proAvailable
) {
  throw new Error("ChatGPT account capabilities changed between independent verification contexts");
}

const verifiedAt = new Date().toISOString();
atomicWriteFile(config.storageStatePath, `${JSON.stringify(storageState)}\n`);
saveConfig({
  ...config,
  solAvailable: firstCapabilities.solAvailable,
  proAvailable: firstCapabilities.proAvailable,
});
atomicWriteFile(
  `${config.storageStatePath}.verified.json`,
  `${JSON.stringify({
    version: 1,
    authenticated: true,
    verifiedAt,
    ...firstCapabilities,
  })}\n`,
);
rmSync(profileDir, { recursive: true, force: true });
process.stdout.write(`${JSON.stringify({ status: "login_recovered", verifiedAt, ...firstCapabilities })}\n`);
""".strip()


def adapter_root() -> Path:
    return transport_root() / ADAPTER


def _layout() -> dict[str, Path]:
    root = validate_private_state_root(adapter_root())
    return {
        "root": root,
        "releases": root / "releases",
        "profile": root / "profile",
        "config": root / "profile/config.json",
        "login_marker": root / "profile/browser/storage-state.json.verified.json",
        "codex_home": root / "profile/codex-home",
        "bun_cache": root / "cache/bun",
        "process": root / "process/process.json",
        "log": root / "logs/daemon.log",
    }


def _release_path(lock: dict[str, Any]) -> Path:
    identity = str(lock["snapshot"]["canonical_sha256"])
    name = f"{lock['source_version']}-{lock['source_commit'][:12]}-{identity[:12]}"
    return _layout()["releases"] / name / "source"


def _safe_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        path.chmod(0o700)


def _bun_path(value: str = "") -> Path:
    candidate = value.strip() or (shutil.which("bun") or "")
    if not candidate:
        raise BridgeError(
            "TRANSPORT_BUN_MISSING",
            f"Bun {REQUIRED_BUN_VERSION} is required to materialize or run the pinned source",
        )
    path = Path(candidate).expanduser().resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise BridgeError("TRANSPORT_BUN_MISSING", f"Bun executable is missing or not executable: {path}")
    return path


def _run_checked(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float | None = 600,
) -> subprocess.CompletedProcess[str]:
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BridgeError("TRANSPORT_COMMAND_FAILED", f"third-party command failed to run: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().replace("\x00", "")[-1200:]
        raise BridgeError(
            "TRANSPORT_COMMAND_FAILED",
            f"third-party command exited with {completed.returncode}: {detail}",
        )
    return completed


def _verify_bun_version(bun: Path) -> str:
    try:
        completed = subprocess.run(
            [str(bun), "--version"],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BridgeError("TRANSPORT_BUN_VERSION_UNVERIFIED", f"cannot verify Bun version: {exc}") from exc
    version = completed.stdout.strip()
    if completed.returncode != 0 or version != REQUIRED_BUN_VERSION:
        raise BridgeError(
            "TRANSPORT_BUN_VERSION_MISMATCH",
            f"pinned source requires Bun {REQUIRED_BUN_VERSION}; observed {version or 'unknown'}",
        )
    return version


def _observe_bun() -> dict[str, Any]:
    candidate = shutil.which("bun") or ""
    if not candidate:
        return {"path": "", "version": "", "required_version": REQUIRED_BUN_VERSION, "ready": False}
    path = Path(candidate).expanduser().resolve()
    try:
        completed = subprocess.run(
            [str(path), "--version"],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        version = completed.stdout.strip() if completed.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        version = ""
    return {
        "path": str(path),
        "version": version,
        "required_version": REQUIRED_BUN_VERSION,
        "ready": version == REQUIRED_BUN_VERSION,
    }


def _isolated_env(layout: dict[str, Path], bun: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "CODEX_CHATGPT_WEB_HOME": str(layout["profile"]),
            "CODEX_HOME": str(layout["codex_home"]),
            "BUN_INSTALL_CACHE_DIR": str(layout["bun_cache"]),
            "CODEX_CHATGPT_WEB_BUN": str(bun),
            "CODEX_WEB_GPT_BUN": str(bun),
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
    )
    return env


def _read_config(path: Path) -> dict[str, Any]:
    config = read_json(path)
    required = {
        "version",
        "releaseVersion",
        "mode",
        "subagentProtocol",
        "host",
        "port",
        "contextWindow",
        "appName",
        "browserHost",
        "chromeExecutablePath",
        "storageStatePath",
        "brokerSocketPath",
        "headed",
        "solAvailable",
        "proAvailable",
        "experimentalBiggerContext",
        "autoApproveToolCalls",
        "controlToken",
        "runtimeCommand",
    }
    missing = sorted(required - set(config))
    if missing:
        raise BridgeError("TRANSPORT_CONFIG_INVALID", f"transport config is missing fields: {missing}")
    if config["version"] != 3 or config["mode"] != "browser-only":
        raise BridgeError("TRANSPORT_MODE_BLOCKED", "only the pinned browser-only configuration is permitted")
    if config["host"] != HOST or not isinstance(config["port"], int) or not 1 <= config["port"] <= 65535:
        raise BridgeError("TRANSPORT_CONFIG_INVALID", "transport must bind to a valid 127.0.0.1 port")
    if config.get("browserHost") != "managed-chrome" or "tunnel" in config:
        raise BridgeError("TRANSPORT_MODE_BLOCKED", "launcher, tunnel, Full Mode, and MCP state are not permitted")
    if config.get("subagentProtocol") != "compatibility-v1" or config.get("autoApproveToolCalls") is not False:
        raise BridgeError(
            "TRANSPORT_MODE_BLOCKED",
            "the private source route requires compatibility-v1 with automatic tool approval disabled",
        )
    token = config.get("controlToken")
    if not isinstance(token, str) or len(token) < 40:
        raise BridgeError("TRANSPORT_CONFIG_INVALID", "transport control token is invalid")
    if not isinstance(config.get("runtimeCommand"), list) or not config["runtimeCommand"]:
        raise BridgeError("TRANSPORT_CONFIG_INVALID", "transport runtime command is invalid")
    return config


def _write_private_config(path: Path, config: dict[str, Any]) -> None:
    write_json(path, config)
    with contextlib.suppress(OSError):
        path.chmod(0o600)


def _new_config(layout: dict[str, Path], release: Path, lock: dict[str, Any], bun: Path, port: int) -> dict[str, Any]:
    return {
        "version": 3,
        "releaseVersion": lock["source_version"],
        "mode": "browser-only",
        "subagentProtocol": "compatibility-v1",
        "host": HOST,
        "port": port,
        "contextWindow": 256_000,
        "appName": "Codex Native2",
        "browserHost": "managed-chrome",
        "chromeExecutablePath": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "storageStatePath": str(layout["profile"] / "browser/storage-state.json"),
        "brokerSocketPath": str(layout["profile"] / "runtime/turn-broker.sock"),
        "headed": True,
        "solAvailable": False,
        "proAvailable": False,
        "experimentalBiggerContext": False,
        "autoApproveToolCalls": False,
        "controlToken": secrets.token_urlsafe(32),
        "runtimeCommand": [str(bun), str(release / "src/cli.ts"), "serve"],
    }


def _validate_config_binding(config: dict[str, Any], release: Path, lock: dict[str, Any]) -> None:
    if config["releaseVersion"] != lock["source_version"]:
        raise BridgeError("TRANSPORT_CONFIG_STALE", "transport config release version differs from the vendor lock")
    command = config["runtimeCommand"]
    expected_entry = str((release / "src/cli.ts").resolve())
    if len(command) < 2 or str(Path(str(command[1])).expanduser().resolve()) != expected_entry:
        raise BridgeError("TRANSPORT_CONFIG_STALE", "transport config is not bound to the pinned private release")
    private_profile = _layout()["profile"].resolve()
    for key in ("storageStatePath", "brokerSocketPath"):
        candidate = Path(str(config[key])).expanduser().resolve()
        try:
            candidate.relative_to(private_profile)
        except ValueError as exc:
            raise BridgeError(
                "TRANSPORT_CONFIG_INVALID",
                f"transport {key} escapes the private profile: {candidate}",
            ) from exc


def _materialize_source(source: Path, release: Path, lock: dict[str, Any]) -> bool:
    if release.exists():
        report = verify_snapshot(release, lock, allow_extra=True)
        if report["status"] != "pass":
            raise BridgeError(
                "TRANSPORT_RELEASE_MISMATCH",
                f"private materialized release differs from its lock: {report['issues'][:5]}",
            )
        return False
    releases = release.parent.parent
    _safe_mkdir(releases)
    staging_root = Path(tempfile.mkdtemp(prefix=".staging-", dir=releases))
    try:
        staging_source = staging_root / "source"
        shutil.copytree(source, staging_source, copy_function=shutil.copy2)
        report = verify_snapshot(staging_source, lock)
        if report["status"] != "pass":
            raise BridgeError("TRANSPORT_RELEASE_MISMATCH", "materialized source failed exact verification")
        os.replace(staging_root, release.parent)
    except Exception:
        shutil.rmtree(staging_root, ignore_errors=True)
        raise
    return True


def _request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[dict[str, Any], bytes]:
    body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request_headers = {"Accept": "application/json", **(headers or {})}
    if body is not None:
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_HTTP_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", errors="replace").replace("\x00", "")
        raise BridgeError("TRANSPORT_HTTP_ERROR", f"transport returned HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise BridgeError("TRANSPORT_UNREACHABLE", f"transport is unreachable: {exc}", retryable=True) from exc
    if len(data) > MAX_HTTP_RESPONSE_BYTES:
        raise BridgeError("TRANSPORT_RESPONSE_TOO_LARGE", "transport JSON response exceeds the safety limit")
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError as exc:
        raise BridgeError("TRANSPORT_RESPONSE_INVALID", "transport returned non-JSON data") from exc
    if not isinstance(parsed, dict):
        raise BridgeError("TRANSPORT_RESPONSE_INVALID", "transport JSON response must be an object")
    return parsed, data


def _health(config: dict[str, Any], *, timeout: float = 1.0) -> dict[str, Any] | None:
    try:
        payload, _data = _request_json(
            f"http://{config['host']}:{config['port']}/healthz",
            timeout=timeout,
        )
    except BridgeError:
        return None
    if payload.get("service") != ADAPTER:
        raise BridgeError("TRANSPORT_PORT_CONFLICT", "loopback port is occupied by a different service")
    if payload.get("mode") != "browser-only":
        raise BridgeError("TRANSPORT_MODE_BLOCKED", "running transport is not in browser-only mode")
    if payload.get("version") != config.get("releaseVersion"):
        raise BridgeError("TRANSPORT_VERSION_MISMATCH", "running transport version differs from private config")
    return payload


def _login_marker(layout: dict[str, Path]) -> dict[str, Any] | None:
    path = layout["login_marker"]
    if not path.is_file():
        return None
    marker = read_json(path)
    if marker.get("version") != 1 or marker.get("authenticated") is not True:
        raise BridgeError("TRANSPORT_LOGIN_INVALID", "ChatGPT login marker is invalid")
    if not isinstance(marker.get("solAvailable"), bool) or not isinstance(marker.get("proAvailable"), bool):
        raise BridgeError("TRANSPORT_LOGIN_INVALID", "ChatGPT account capability evidence is incomplete")
    if marker["proAvailable"] and not marker["solAvailable"]:
        raise BridgeError("TRANSPORT_LOGIN_INVALID", "ChatGPT account capability evidence is contradictory")
    return marker


def _login_profile(layout: dict[str, Path]) -> Path:
    return layout["profile"] / "browser/login-profile"


def _recover_delayed_login_ui(
    *,
    layout: dict[str, Path],
    release: Path,
    bun: Path,
) -> subprocess.CompletedProcess[str] | None:
    if not _login_profile(layout).is_dir():
        return None
    return _run_checked(
        [str(bun), "--eval", LOGIN_RECOVERY_SCRIPT],
        cwd=release,
        env=_isolated_env(layout, bun),
        timeout=LOGIN_RECOVERY_TIMEOUT_SECONDS,
    )


def verify() -> tuple[dict[str, Any], int]:
    report = verify_vendored_source()
    return report, 0 if report["status"] == "pass" else 2


def prepare(
    *,
    execute_third_party_code: bool,
    bun_value: str = "",
    port: int = DEFAULT_PORT,
) -> tuple[dict[str, Any], int]:
    if not 1 <= port <= 65535:
        raise BridgeError("TRANSPORT_CONFIG_INVALID", "port must be between 1 and 65535")
    source, lock_path = vendor_paths()
    lock = load_lock(lock_path)
    source_report = verify_snapshot(source, lock)
    if source_report["status"] != "pass":
        raise BridgeError(
            "VENDOR_SOURCE_MISMATCH",
            f"vendored source verification failed: {source_report['issues'][:5]}",
        )
    bun = _bun_path(bun_value)
    layout = _layout()
    release = _release_path(lock)
    for path in (layout["root"], layout["profile"], layout["codex_home"], layout["bun_cache"]):
        _safe_mkdir(path)
    with session_lock(layout["root"]):
        materialized = _materialize_source(source, release, lock)
        if layout["config"].exists():
            config = _read_config(layout["config"])
            _validate_config_binding(config, release, lock)
            if config["port"] != port:
                raise BridgeError(
                    "TRANSPORT_CONFIG_CONFLICT",
                    f"existing private transport uses port {config['port']}; refusing to rewrite it implicitly",
                )
        else:
            config = _new_config(layout, release, lock, bun, port)
            _write_private_config(layout["config"], config)
        dependencies_installed = (release / "node_modules").is_dir()
        dependency_action = "not_requested"
        bun_version = _verify_bun_version(bun) if execute_third_party_code else ""
        if execute_third_party_code and not dependencies_installed:
            completed = _run_checked(
                [str(bun), "install", "--frozen-lockfile", "--production", "--ignore-scripts"],
                cwd=release,
                env=_isolated_env(layout, bun),
            )
            dependency_action = "installed"
            dependencies_installed = (release / "node_modules").is_dir()
            if not dependencies_installed:
                raise BridgeError("TRANSPORT_DEPENDENCIES_MISSING", "Bun completed without materializing node_modules")
            install_output = (completed.stdout or completed.stderr).strip()[-600:]
        else:
            install_output = ""
    return (
        {
            "status": "prepared" if dependencies_installed else "source_materialized",
            "adapter": ADAPTER,
            "mode": "browser-only",
            "source_commit": lock["source_commit"],
            "source_canonical_sha256": lock["snapshot"]["canonical_sha256"],
            "source_materialized": True,
            "source_created_this_run": materialized,
            "release": str(release),
            "config": str(layout["config"]),
            "dependencies_installed": dependencies_installed,
            "dependency_action": dependency_action,
            "third_party_code_executed": execute_third_party_code and dependency_action == "installed",
            "bun_version_verified": bun_version,
            "install_output_tail": install_output,
            "global_codex_config_modified": False,
            "app_installed": False,
            "full_mode_enabled": False,
            "tunnel_enabled": False,
            "mcp_enabled": False,
        },
        0,
    )


def login(*, execute_third_party_code: bool, acknowledged_unofficial: bool) -> tuple[dict[str, Any], int]:
    if not execute_third_party_code or not acknowledged_unofficial:
        raise BridgeError(
            "TRANSPORT_EXECUTION_ACK_REQUIRED",
            "login requires both --execute-third-party-code and --acknowledge-unofficial",
        )
    layout = _layout()
    config = _read_config(layout["config"])
    source, lock_path = vendor_paths()
    lock = load_lock(lock_path)
    release = _release_path(lock)
    _validate_config_binding(config, release, lock)
    if _health(config) is not None:
        raise BridgeError("TRANSPORT_BUSY", "stop the private source daemon before changing its login profile")
    runtime_report = verify_snapshot(release, lock, allow_extra=True)
    if runtime_report["status"] != "pass" or not (release / "node_modules").is_dir():
        raise BridgeError("TRANSPORT_NOT_PREPARED", "prepare and verify the private source dependencies first")
    bun = _bun_path(str(config["runtimeCommand"][0]))
    _verify_bun_version(bun)
    config["acknowledgedUnofficialAt"] = utc_now()
    _write_private_config(layout["config"], config)
    recovery_used = False
    try:
        completed = _run_checked(
            [str(bun), str(release / "src/cli.ts"), "login"],
            cwd=release,
            env=_isolated_env(layout, bun),
            timeout=None,
        )
    except BridgeError as upstream_error:
        try:
            recovered = _recover_delayed_login_ui(layout=layout, release=release, bun=bun)
        except BridgeError as recovery_error:
            raise BridgeError(
                "TRANSPORT_LOGIN_RECOVERY_FAILED",
                "upstream login verification failed "
                f"({upstream_error.code}); delayed-interface recovery also failed: {recovery_error}",
            ) from recovery_error
        if recovered is None:
            raise
        completed = recovered
        recovery_used = True
    marker = _login_marker(layout)
    if marker is None:
        raise BridgeError("TRANSPORT_LOGIN_UNVERIFIED", "login command completed without verified account evidence")
    config = _read_config(layout["config"])
    config["solAvailable"] = marker["solAvailable"]
    config["proAvailable"] = marker["proAvailable"]
    _write_private_config(layout["config"], config)
    return (
        {
            "status": "login_verified",
            "adapter": ADAPTER,
            "profile": str(layout["profile"]),
            "verified_at": marker.get("verifiedAt", ""),
            "sol_available": marker["solAvailable"],
            "pro_available": marker["proAvailable"],
            "delayed_interface_recovery_used": recovery_used,
            "command_output_tail": (completed.stdout or completed.stderr).strip()[-600:],
            "global_codex_config_modified": False,
        },
        0,
    )


def status() -> tuple[dict[str, Any], int]:
    layout = _layout()
    source_report = verify_vendored_source()
    config: dict[str, Any] | None = None
    config_issue = ""
    try:
        if layout["config"].is_file():
            config = _read_config(layout["config"])
    except BridgeError as exc:
        config_issue = f"{exc.code}: {exc}"
    runtime_report: dict[str, Any] | None = None
    release: Path | None = None
    dependencies_installed = False
    if source_report["status"] == "pass":
        _source, lock_path = vendor_paths()
        lock = load_lock(lock_path)
        release = _release_path(lock)
        if release.is_dir():
            runtime_report = verify_snapshot(release, lock, allow_extra=True)
            dependencies_installed = (release / "node_modules").is_dir()
    marker: dict[str, Any] | None = None
    marker_issue = ""
    try:
        marker = _login_marker(layout)
    except BridgeError as exc:
        marker_issue = f"{exc.code}: {exc}"
    health = _health(config) if config is not None else None
    issues = []
    if source_report["status"] != "pass":
        issues.append("vendored_source_mismatch")
    if config_issue:
        issues.append("private_config_invalid")
    if runtime_report is not None and runtime_report["status"] != "pass":
        issues.append("private_release_mismatch")
    if marker_issue:
        issues.append("login_evidence_invalid")
    prepared = bool(
        config is not None
        and runtime_report is not None
        and runtime_report["status"] == "pass"
        and dependencies_installed
    )
    return (
        {
            "status": "blocked" if issues else ("running" if health else ("prepared" if prepared else "not_prepared")),
            "adapter": ADAPTER,
            "mode": "browser-only",
            "vendored_source": source_report,
            "private_root": str(layout["root"]),
            "release": str(release) if release else "",
            "private_config_present": layout["config"].is_file(),
            "private_config_issue": config_issue,
            "private_release": runtime_report,
            "dependencies_installed": dependencies_installed,
            "bun": _observe_bun(),
            "login_verified": marker is not None,
            "login_capabilities": (
                {"sol_available": marker["solAvailable"], "pro_available": marker["proAvailable"]}
                if marker
                else None
            ),
            "login_evidence_issue": marker_issue,
            "running_health": health,
            "global_codex_route_connected": False,
            "issues": issues,
        },
        2 if issues else 0,
    )


def _spawn(command: list[str], *, cwd: Path, env: dict[str, str], log_path: Path) -> subprocess.Popen[bytes]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("ab") as log:
        return subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )


def start(*, execute_third_party_code: bool) -> tuple[dict[str, Any], int]:
    if not execute_third_party_code:
        raise BridgeError(
            "TRANSPORT_EXECUTION_ACK_REQUIRED",
            "starting the vendored runtime requires --execute-third-party-code",
        )
    layout = _layout()
    config = _read_config(layout["config"])
    _source, lock_path = vendor_paths()
    lock = load_lock(lock_path)
    release = _release_path(lock)
    _validate_config_binding(config, release, lock)
    runtime_report = verify_snapshot(release, lock, allow_extra=True)
    if runtime_report["status"] != "pass" or not (release / "node_modules").is_dir():
        raise BridgeError("TRANSPORT_NOT_PREPARED", "private source or dependencies are not prepared")
    current = _health(config)
    if current is not None:
        return {"status": "already_running", "health": current, "log": str(layout["log"])}, 0
    bun = _bun_path(str(config["runtimeCommand"][0]))
    _verify_bun_version(bun)
    command = [str(bun), str(release / "src/cli.ts"), "serve"]
    process = _spawn(command, cwd=release, env=_isolated_env(layout, bun), log_path=layout["log"])
    write_json(
        layout["process"],
        {
            "schema_version": 1,
            "pid": process.pid,
            "started_at": utc_now(),
            "command": command,
            "release": str(release),
            "source_commit": lock["source_commit"],
        },
    )
    deadline = time.monotonic() + 20
    health: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        health = _health(config, timeout=0.5)
        if health is not None:
            break
        time.sleep(0.2)
    if health is None:
        if process.poll() is None:
            process.terminate()
        raise BridgeError(
            "TRANSPORT_START_FAILED",
            f"source runtime did not become healthy; inspect {layout['log']}",
        )
    return (
        {
            "status": "running",
            "pid": process.pid,
            "health": health,
            "log": str(layout["log"]),
            "global_codex_route_connected": False,
        },
        0,
    )


def stop() -> tuple[dict[str, Any], int]:
    layout = _layout()
    config = _read_config(layout["config"])
    health = _health(config)
    if health is None:
        layout["process"].unlink(missing_ok=True)
        return {"status": "already_stopped"}, 0
    headers = {"Authorization": f"Bearer {config['controlToken']}"}
    drained, _drain_bytes = _request_json(
        f"http://{config['host']}:{config['port']}/admin/drain",
        method="POST",
        payload={},
        headers=headers,
    )
    if int(drained.get("active_http_turns", 0) or 0) or int(drained.get("active_browser_turns", 0) or 0):
        _request_json(
            f"http://{config['host']}:{config['port']}/admin/resume",
            method="POST",
            payload={},
            headers=headers,
        )
        raise BridgeError("TRANSPORT_BUSY", "transport has an active turn; drain was reverted and it remains running")
    try:
        shutdown, _shutdown_bytes = _request_json(
            f"http://{config['host']}:{config['port']}/admin/shutdown",
            method="POST",
            payload={},
            headers=headers,
        )
    except BridgeError:
        _request_json(
            f"http://{config['host']}:{config['port']}/admin/resume",
            method="POST",
            payload={},
            headers=headers,
        )
        raise
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and _health(config, timeout=0.3) is not None:
        time.sleep(0.2)
    if _health(config, timeout=0.3) is not None:
        raise BridgeError("TRANSPORT_STOP_FAILED", "transport acknowledged shutdown but remains reachable")
    layout["process"].unlink(missing_ok=True)
    return {"status": "stopped", "drain": drained, "shutdown": shutdown}, 0


def extract_response_text(payload: dict[str, Any]) -> tuple[str, str]:
    output = payload.get("output")
    if not isinstance(output, list):
        raise BridgeError("TRANSPORT_RESPONSE_INVALID", "Responses payload has no output list")
    messages: list[tuple[str, str, str]] = []
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message" or item.get("role") != "assistant":
            continue
        item_id = str(item.get("id", "")).strip()
        content = item.get("content")
        if not item_id or not isinstance(content, list):
            continue
        text_parts = [
            str(block.get("text", ""))
            for block in content
            if isinstance(block, dict) and block.get("type") in {"output_text", "text"}
        ]
        text_value = "".join(text_parts).strip()
        if text_value:
            messages.append((str(item.get("phase", "")), item_id, text_value))
    if not messages:
        raise BridgeError("TRANSPORT_RESPONSE_EMPTY", "Responses payload contains no assistant text")
    preferred = [row for row in messages if row[0] == "final_answer"] or messages
    return "\n\n".join(row[2] for row in preferred).strip() + "\n", preferred[-1][1]


def invoke_response(
    *,
    prompt: str,
    model: str,
    thread_id: str,
    turn_id: str,
    images: list[dict[str, Any]] | None = None,
    timeout: float = 900.0,
) -> dict[str, Any]:
    if not prompt.strip():
        raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport prompt must be non-empty")
    if len(prompt.encode("utf-8")) > MAX_TRANSPORT_PROMPT_BYTES:
        raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport prompt exceeds the safety limit")
    if not model.startswith("chatgpt-web/"):
        raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport model must use the chatgpt-web/ namespace")
    if not TURN_ID_RE.fullmatch(thread_id) or not TURN_ID_RE.fullmatch(turn_id):
        raise BridgeError(
            "TRANSPORT_REQUEST_INVALID",
            "transport thread_id and turn_id must be stable native Codex identity strings",
        )
    if not 1 <= timeout <= 3600:
        raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport timeout must be between 1 and 3600 seconds")
    if len(images or []) > MAX_TRANSPORT_IMAGE_COUNT:
        raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport image count exceeds the safety limit")
    layout = _layout()
    config = _read_config(layout["config"])
    health = _health(config)
    if health is None:
        raise BridgeError("TRANSPORT_UNREACHABLE", "source-managed transport is not running", retryable=True)
    marker = _login_marker(layout)
    if marker is None:
        raise BridgeError("TRANSPORT_LOGIN_REQUIRED", "the private ChatGPT browser profile has not been verified")
    if config.get("solAvailable") is not marker["solAvailable"] or config.get("proAvailable") is not marker[
        "proAvailable"
    ]:
        raise BridgeError(
            "TRANSPORT_CONFIG_STALE",
            "private config capabilities differ from the verified login marker; rerun transport login",
        )
    if model == "chatgpt-web/pro" and marker["proAvailable"] is not True:
        raise BridgeError("TRANSPORT_MODEL_UNAVAILABLE", "verified account evidence does not include ChatGPT Pro")
    if model != "chatgpt-web/luna" and marker["solAvailable"] is not True:
        raise BridgeError("TRANSPORT_MODEL_UNAVAILABLE", f"verified account evidence does not include {model}")
    content: list[dict[str, Any]] = [{"type": "input_text", "text": prompt}]
    total_image_bytes = 0
    for index, image in enumerate(images or []):
        data = image.get("data")
        media_type = image.get("media_type")
        detail = image.get("detail", "auto")
        if not isinstance(data, bytes) or media_type not in {
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
        }:
            raise BridgeError("TRANSPORT_REQUEST_INVALID", f"transport image {index} is invalid")
        if detail not in {"auto", "low", "high", "original"}:
            raise BridgeError("TRANSPORT_REQUEST_INVALID", f"transport image {index} detail is invalid")
        if not data or len(data) > MAX_TRANSPORT_IMAGE_BYTES:
            raise BridgeError("TRANSPORT_REQUEST_INVALID", f"transport image {index} exceeds the safety limit")
        total_image_bytes += len(data)
        if total_image_bytes > MAX_TRANSPORT_TOTAL_IMAGE_BYTES:
            raise BridgeError("TRANSPORT_REQUEST_INVALID", "transport image bytes exceed the total safety limit")
        encoded = base64.b64encode(data).decode("ascii")
        content.append(
            {
                "type": "input_image",
                "image_url": f"data:{media_type};base64,{encoded}",
                "detail": detail,
            }
        )
    request_input = [
        {
            "type": "message",
            "id": f"msg_{turn_id}",
            "role": "user",
            "content": content,
            "internal_chat_message_metadata_passthrough": {"turn_id": turn_id},
        }
    ]
    turn_metadata = {
        "thread_id": thread_id,
        "turn_id": turn_id,
        "request_kind": "turn",
        "sandbox": "none",
    }
    payload, response_bytes = _request_json(
        f"http://{config['host']}:{config['port']}/v1/responses",
        method="POST",
        payload={
            "model": model,
            "input": request_input,
            "metadata": {"thread_id": thread_id, "turn_id": turn_id},
            "client_metadata": {
                "x-codex-turn-metadata": json.dumps(turn_metadata, separators=(",", ":"))
            },
            "prompt_cache_key": thread_id,
            "stream": False,
            "store": False,
        },
        timeout=timeout,
    )
    if payload.get("status") != "completed":
        raise BridgeError(
            "TRANSPORT_RESPONSE_INCOMPLETE",
            f"transport response status is {payload.get('status', 'unknown')}: "
            f"{payload.get('error') or payload.get('last_error')}",
        )
    response_id = str(payload.get("id", "")).strip()
    observed_model = str(payload.get("model", "")).strip()
    if not response_id or observed_model != model:
        raise BridgeError("TRANSPORT_RESPONSE_INVALID", "response identity or observed model is missing/mismatched")
    response_text, message_id = extract_response_text(payload)
    return {
        "response": payload,
        "response_bytes": response_bytes,
        "response_text": response_text,
        "response_id": response_id,
        "response_message_id": message_id,
        "source_thread_id": thread_id,
        "source_turn_id": turn_id,
        "observed_model": observed_model,
        "actual_model_tier": "Pro" if model == "chatgpt-web/pro" else "ChatGPT Web",
        "tier_selection_verified": True,
        "health": health,
        "login_marker": marker,
        "login_marker_path": str(layout["login_marker"]),
    }


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="advisory-bridge transport",
        description="Verify and operate the project-private browser-only codex-chatgpt-web source transport.",
    )
    sub = root.add_subparsers(dest="command", required=True)
    verify_parser = sub.add_parser("verify", help="Verify every byte and mode in the vendored source lock.")
    verify_parser.set_defaults(func=lambda _args: verify())
    status_parser = sub.add_parser("status", help="Inspect source, private runtime, login evidence, and health.")
    status_parser.set_defaults(func=lambda _args: status())
    prepare_parser = sub.add_parser("prepare", help="Materialize the pinned source under private runtime state.")
    prepare_parser.add_argument("--execute-third-party-code", action="store_true")
    prepare_parser.add_argument("--bun", default="")
    prepare_parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    prepare_parser.set_defaults(
        func=lambda args: prepare(
            execute_third_party_code=args.execute_third_party_code,
            bun_value=args.bun,
            port=args.port,
        )
    )
    login_parser = sub.add_parser("login", help="Run the upstream login only in the private browser profile.")
    login_parser.add_argument("--execute-third-party-code", action="store_true")
    login_parser.add_argument("--acknowledge-unofficial", action="store_true")
    login_parser.set_defaults(
        func=lambda args: login(
            execute_third_party_code=args.execute_third_party_code,
            acknowledged_unofficial=args.acknowledge_unofficial,
        )
    )
    start_parser = sub.add_parser("start", help="Start the prepared source daemon without connecting a global route.")
    start_parser.add_argument("--execute-third-party-code", action="store_true")
    start_parser.set_defaults(func=lambda args: start(execute_third_party_code=args.execute_third_party_code))
    stop_parser = sub.add_parser("stop", help="Drain and stop the source daemon through its authenticated control API.")
    stop_parser.set_defaults(func=lambda _args: stop())
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        result, exit_status = args.func(args)
    except BridgeError as exc:
        print(json.dumps({"error": exc.as_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_status


if __name__ == "__main__":
    raise SystemExit(main())
