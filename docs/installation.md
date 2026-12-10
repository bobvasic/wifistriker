# Linux installation

## One-command installation

Run as your normal desktop user:

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh | sh
```

The installer performs the complete setup:

1. Detects x86-64 or ARM64 Linux.
2. Checks for Aircrack-ng, `iw`, `ip`, NetworkManager, PolicyKit, and
   `timeout`.
3. Installs missing packages with `apt`, `dnf`, `pacman`, or `zypper`.
4. Downloads the matching statically linked GitHub Release binary.
5. Verifies the release archive using its SHA-256 checksum.
6. Installs `wifistriker` under `/usr/local/bin`.
7. Adds a terminal-enabled desktop launcher and icon.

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
workflow also coordinates with the host's NetworkManager, PolicyKit agent, raw
802.11 interface, and application-menu session. A Docker image would still
need the host driver and utilities plus broad access such as host networking,
devices, D-Bus, and elevated capabilities. A static native binary with narrowly
scoped `pkexec` calls has a smaller and clearer privilege boundary.

## Troubleshooting

- If `pkexec` cannot open an authentication prompt, start the application from
  a graphical desktop session with a PolicyKit agent.
- If no dedicated adapter appears, reconnect it and confirm the kernel driver
  exposes a wireless interface with `iw dev`.
- The application blocks any wireless interface carrying an active connection
  or default route. Disconnect the dedicated audit adapter from managed Wi-Fi
  before selecting it.
- Passive capture waits for a legitimate client to authenticate naturally. A
  timeout without a handshake is a valid outcome; WiFiStriker does not send
  deauthentication frames.
