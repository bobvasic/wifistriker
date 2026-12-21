# Linux installation

## One-command installation

Run as your normal desktop user:

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh | sh
```

The installer performs the complete setup:

1. Detects x86-64 or ARM64 Linux.
2. Checks for Aircrack-ng, `curl`, `iw`, `ip`, `rfkill`, `setpriv`, `sudo`,
   NetworkManager, and `timeout`.
3. Installs missing packages with `apt`, `dnf`, `pacman`, or `zypper`.
4. Downloads the matching statically linked GitHub Release binary over HTTPS.
5. Verifies the release archive using its SHA-256 checksum.
6. Verifies the archive's build provenance when the GitHub CLI can do so (see
   [Build provenance](#build-provenance)).
7. Installs `wifistriker` under `/usr/local/bin`.
8. Installs a root-owned helper with a per-user, narrowly scoped sudo rule.
9. Adds a terminal-enabled desktop launcher and icon.

The Rust compiler, Cargo, development headers, and a repository checkout are
not required.

The installer displays the authorized-use and sole-user-responsibility notice.
The complete disclaimer is embedded in every release binary and is available
offline after installation:

```bash
wifistriker --legal
```

## Install a specific release

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh |
  sh -s -- --release v1.3.1
```

## Build provenance

From 1.2.0 on, every release archive carries a signed attestation that it was
built by this repository's release workflow from the release tag. The SHA-256
file beside the archive only shows that the download is intact: it comes from
the same place as the archive.

The installer checks the attestation with the GitHub CLI (`gh`):

| Situation | Default | With `--require-attestation` |
|---|---|---|
| `gh` is signed in and the attestation is valid | Installs and says so | Installs and says so |
| `gh` is signed in and the check fails | Stops; nothing is installed | Stops; nothing is installed |
| `gh` is missing, signed out, or older than 2.49 | Says that provenance was not checked, then installs | Stops; nothing is installed |
| The release is older than 1.2.0 | Says that provenance was not checked, then installs | Stops; nothing is installed |

`--no-attestation` skips the check. The environment variable
`WIFISTRIKER_ATTESTATION` takes `auto` (the default), `require` or `skip` and
does the same as the options.

The check names the release tag when `gh` is 2.68 or newer. An older `gh`
verifies the builder only, and the installer says so.

To verify an archive yourself:

```bash
gh attestation verify wifistriker-x86_64-unknown-linux-musl.tar.gz \
  --repo bobvasic/wifistriker \
  --signer-workflow bobvasic/wifistriker/.github/workflows/release.yml \
  --source-ref refs/tags/v1.3.1
```

## Custom prefix

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh |
  sh -s -- --prefix "$HOME/.local" --skip-dependencies
```

With a custom user-writable prefix, installing the application files does not
require root. Ensure `$HOME/.local/bin` is in `PATH`. Dependency installation
still requires administrator privileges unless `--skip-dependencies` is used.
Scoped passwordless runtime privileges are skipped automatically for custom
user-writable prefixes because an elevated helper must never be user-writable.
WiFiStriker then runs the copy of the helper that is built into the program,
through `sudo` when its credentials are cached (run `sudo -v` first) or through
PolicyKit, which may prompt more than once.

To intentionally skip scoped privilege configuration for a system install, use
`--no-privilege-setup`. WiFiStriker then still calls the installed helper
through `sudo`, which works only while your sudo credentials are cached: run
`sudo -v` before starting it.

## Uninstall

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh |
  sh -s -- --uninstall
```

Uninstallation deliberately preserves engagement evidence under
`~/.local/share/wifistriker`. Remove that directory separately only after its
retention obligations have been satisfied.

## Why the application is not containerized

Wi-Fi monitor mode is provided by the host kernel and adapter driver. This
workflow also coordinates with the host's NetworkManager, raw 802.11 interface,
and application-menu session. A Docker image would still
need the host driver and utilities plus broad access such as host networking,
devices, D-Bus, and elevated capabilities. A static native binary with a
root-owned, argument-validating helper has a smaller and clearer privilege
boundary.

## Troubleshooting

- If WiFiStriker reports that scoped privileges are unavailable, re-run the
  default installer as the desktop user. The installer asks once and validates
  the resulting sudo rule before installing it.
- If WiFiStriker reports that its helper speaks another protocol, the
  application and the helper come from different releases. Re-run the installer
  so that both are replaced together.
- If the installer stops with "build provenance check failed", it prints what
  `gh` reported. Do not install that archive unless you have another reason to
  trust it; `--no-attestation` installs it without the check.
- If the program was killed while an adapter was in monitor mode, start it
  again and press `X` on the Adapter step to restore the adapter.
- A soft-blocked selected adapter is unblocked automatically. A hardware radio
  switch must still be enabled physically.
- If no dedicated adapter appears, reconnect it and confirm the kernel driver
  exposes a wireless interface with `iw dev`.
- The application blocks any wireless interface carrying an active connection
  or default route. Disconnect the dedicated audit adapter from managed Wi-Fi
  before selecting it.
- Passive capture waits for a legitimate client to authenticate naturally. A
  timeout without a handshake is a valid outcome; WiFiStriker does not send
  deauthentication frames.
