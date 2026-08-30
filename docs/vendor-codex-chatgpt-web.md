# Vendored codex-chatgpt-web Source

Auditable Advisory Bridge 0.1 integrates source from
[`miuuyy/codex-chatgpt-web`](https://github.com/miuuyy/codex-chatgpt-web)
without merging its Git history or installing its desktop App.

## Locked provenance

| Field | Value |
| --- | --- |
| Repository | `https://github.com/miuuyy/codex-chatgpt-web.git` |
| Commit | `34336fb2deb5d17bcf12be74c6573c2fb26ee0ed` |
| Git tree | `fa267931bb203c3c338b3dd971c761477df984b1` |
| Upstream version | `4.0.5` |
| License | MIT |
| Tracked files | 204 |
| Tracked bytes | 12,842,678 |
| Bridge canonical snapshot SHA-256 | `90191e670f08d1275074ca095dcdb18092cdab22b2162aecee4287e4cec14006` |

`third_party/codex-chatgpt-web.vendor-lock.json` records every relative path,
mode, byte count, and SHA-256. `advisory-bridge transport verify`, the Python
package build, and private runtime materialization all check this lock. The
upstream `LICENSE` and third-party notices remain inside the unchanged snapshot.

To review a future local snapshot before changing the lock, use:

```bash
python scripts/vendor_codex_chatgpt_web.py lock \
  --source /path/to/reviewed/checkout \
  --repository https://github.com/miuuyy/codex-chatgpt-web.git \
  --commit <exact-commit> \
  --tree <exact-tree> \
  --version <exact-version> \
  --license MIT \
  --out /path/to/candidate-lock.json
```

Do not overwrite the canonical snapshot or lock before reviewing the upstream
diff, repeating static security scans, and validating the candidate lock.

## Static review boundary

The pinned source uses Bun, Playwright, browser automation, a loopback Responses
listener, and optional Electron/launcher, system-service, Codex-route, Full
Mode, OpenAI tunnel, and MCP code paths. Upstream installer scripts can download
artifacts, write application or user-runtime locations, launch processes, and
change Codex integration settings. This is why Bridge does not run those
installers or the launcher.

The import review found no package-level `preinstall` or `postinstall` scripts.
TruffleHog reported no verified or unverified credentials. Gitleaks found six
generic-token patterns in two upstream test-fixture files; all six are synthetic
turn tokens used by tests, not account secrets. Security closeout must allow
only those exact fingerprints, not the whole test directory.

## Runtime boundary

Bridge materializes the snapshot beneath
`~/.local/share/auditable-advisory-bridge/transports/codex-chatgpt-web` by default.
Only the root Bun production dependencies are needed for the source daemon; the
project wrapper disables package scripts and does not install launcher/Electron
dependencies. Browser cookies, capability markers, the control token, daemon
logs, and response data stay in that private root.

The wrapper permits browser-only mode on `127.0.0.1`. Login and third-party code
execution require explicit command flags. It does not expose Full Mode, tunnel,
MCP, system service, autostart, or global Codex-route commands. Stop uses the
daemon's bearer-protected drain and shutdown endpoints and refuses to stop an
active turn. Managed-source requests use one persistent transaction per frozen
Advisory round, so concurrent calls cannot duplicate the external request and a
captured response can resume local receipt recording after interruption.
