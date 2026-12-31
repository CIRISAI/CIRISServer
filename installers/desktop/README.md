# CIRIS desktop installers

One installer per OS, for the whole stack: agent, server node and client app.
The agent builds the payload; the server wraps it (Eric, 2026-11-27).
Workflow: `.github/workflows/desktop-installers.yml`.

| Target | Shell | Lands at |
|---|---|---|
| windows-x86_64 | Inno Setup (`windows/ciris.iss`), per user, no administrator | `%LOCALAPPDATA%\Programs\CIRIS` |
| macos-arm64, macos-x86_64 | `CIRIS.app` in a `.dmg` (`macos/build_app.sh`) | `/Applications` or `~/Applications` |
| linux-x86_64, linux-aarch64 (headless) | tarball + `linux/install.sh` | `~/.local/share/ciris`, `~/.local/bin/ciris`, user unit `ciris.service` |

## The payload

`CIRISAgent/.github/workflows/desktop-payload.yml` builds, per target,
`ciris-payload-<ver>-<target>.{tar.zst,payload.json,payload.lock,SHA256SUMS}`:
python-build-standalone CPython 3.12 with ciris-agent, ciris-server and
ciris-client from one hash-locked lock, and a jlinked JRE (`jre/`, desktop only).
`stage.py` checks every file against SHA256SUMS and unpacks the archive into the
prefix. `payload.json` is the install's marker: versions, interpreter,
`launch_argv`, `upgrade_argv` (paths relative to the directory holding it).

## Rules every shell follows

1. **Start CIRIS with `launch_argv`** (`python -m ciris_engine.cli`). Never the
   payload's `ciris-agent` console script: pip wrote the build machine's
   interpreter path into it.
2. **Never pass `-I` or `-s`.** The payload's `ciris-no-user-site.pth` keeps the
   user's own site-packages out; without it an upgrade uninstalled packages from
   `~/.local`.
3. **Replace the interpreter tree whole** on reinstall (`python/`, `jre/`): files
   an in-place upgrade added must not mix with an older payload's.
4. **The prefix is the user's to write**, so "Upgrade now" (`upgrade_argv`) works
   without administrator rights.
5. **The user's data is never touched** by install or uninstall: it lives in
   `CIRIS_HOME`, outside the prefix.
6. **Linux headless runs as the unit's main process:**
   `ExecStart=<interp> -m ciris_engine.cli --adapter api`, `Type=exec`, no
   wrapper that forks. The agent's upgrade checks `systemctl --user show -p
   MainPID` and stops and starts `ciris.service` itself.

## Signing

The Windows installer and its uninstaller are signed with Azure Artifact Signing
when the caller passes `sign: true` to `desktop-installers.yml`. The publisher is
CIRIS L3C. The caller grants `id-token: write` and owns the `windows-signing`
environment, which holds the six variables. Without `sign`, Windows shows
SmartScreen's "unknown publisher".

The macOS app and its `.dmg` are signed as CIRIS L3C and notarized by Apple when the
caller passes `sign_mac: true`. The caller owns the `mac-signing` environment and
passes on its three secrets by name: `MAC_CERT_P12` (the Developer ID Application
certificate with its key, exported from Xcode, in base64), `MAC_CERT_PASSWORD` and
`NOTARY_KEY_P8` (an App Store Connect team key, Developer access). Its variables
`NOTARY_KEY_ID` and `NOTARY_ISSUER_ID` belong to that key. In `macos/`:

- `sign_app.py` signs every program and library in the payload, those inside the JARs too.
- `entitlements.plist` is what the hardened runtime leaves allowed; `sign_app.py` says why.
- `notarize.sh` has Apple check the `.dmg` and staples the answer to it.
- `check_signed.sh` starts the signed app and checks that running it changed nothing.

A pull request that touches the shells does all of this ad hoc, without the
certificate and the notary.

Not covered: "Upgrade now" changes files inside the app, so its signature no longer
matches afterwards. The upgraded app goes on running where it is, but macOS may
refuse a copy of it on another Mac.

## Retiring the frozen installers

`installers/windows/` (PyInstaller-frozen server) and the agent's
`build-windows-installer` cannot upgrade in place. They retire once this
workflow passes install, upgrade (2.23.2 to next) and uninstall on Windows.
