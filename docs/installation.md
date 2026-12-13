# Linux installation

## One-command installation

Run as your normal desktop user:

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh | sh
```

The installer performs the complete setup:

1. Detects x86-64 or ARM64 Linux.
2. Checks for Aircrack-ng, `iw`, `ip`, `rfkill`, `setpriv`, `sudo`,
   NetworkManager, and `timeout`.
3. Installs missing packages with `apt`, `dnf`, `pacman`, or `zypper`.
4. Downloads the matching statically linked GitHub Release binary.
5. Verifies the release archive using its SHA-256 checksum.
6. Installs `wifistriker` under `/usr/local/bin`.
7. Installs a root-owned helper with a per-user, narrowly scoped sudo rule.
8. Adds a terminal-enabled desktop launcher and icon.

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
  sh -s -- --release v0.2.1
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

To intentionally skip scoped privilege configuration for a system install, use
`--no-privilege-setup`. Runtime operations will then use the interactive
sudo/PolicyKit fallback and may prompt more than once.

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
