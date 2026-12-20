# WiFiStriker

<p align="center">
  <img src="assets/wifistriker-hero-v3.webp" alt="WiFiStriker native Rust terminal app for authorized Wi-Fi security assessments" width="100%">
</p>

> [!CAUTION]
> **AUTHORIZED USE AND SOLE USER RESPONSIBILITY**
>
> WiFiStriker is intended exclusively for lawful, ethical Wi-Fi security
> testing on networks and devices that the user owns or has explicit written
> authorization to assess. Each user acts independently and bears sole
> responsibility for obtaining authorization, defining scope, complying with
> all applicable laws and agreements, and for every action and consequence
> arising from use or misuse. The author and contributors do not authorize,
> direct, approve, or assume responsibility for unlawful or unauthorized use
> and disclaim liability to the maximum extent permitted by applicable law.
> Read the complete [Authorized Use and Liability Disclaimer](DISCLAIMER.md)
> before downloading, installing, or using the application.

The installed binary includes the same complete notice offline:

```bash
wifistriker --legal
```

WiFiStriker is a native Rust terminal application for repeatable, authorized
Wi-Fi security assessments. It turns the usual sequence of adapter setup,
passive discovery, capture, offline dictionary testing, cleanup, and reporting
into one guided workflow.

It is intentionally receiver-only: WiFiStriker does **not** implement
deauthentication, packet injection, client disconnection, WPS attacks, or
router exploitation.

<p align="center">
  <img src="assets/wifistriker-tui.gif" alt="Animated walkthrough of the WiFiStriker terminal interface: authorization, adapter selection, passive discovery, target selection, handshake capture, offline audit and the assessment report" width="100%">
</p>
<p align="center">
  <sub>The six-step workflow at 120 × 47, opening on the discovery radar. Every frame is drawn by the application's own interface code, with demonstration data.</sub>
</p>

## Install with one command

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/bobvasic/wifistriker/main/install.sh | sh
```

The installer asks for administrator approval during installation, detects
x86-64 or ARM64, installs missing host wireless utilities, downloads and
verifies a prebuilt static binary, and adds WiFiStriker to the application
menu. It also installs a root-owned, argument-validating helper so normal
WiFiStriker sessions do not repeatedly request the administrator password.
Rust and Cargo are not required.

When the GitHub CLI (`gh`) is installed and signed in, the installer also
checks that the archive was built by this repository's release workflow, and
stops if that check fails. See
[Build provenance](docs/installation.md#build-provenance).

After installation:

```bash
wifistriker
```

Supported package-manager families are Debian/Ubuntu/Kali (`apt`), Fedora/RHEL
(`dnf`), Arch/Manjaro (`pacman`), and openSUSE (`zypper`). See
[docs/installation.md](docs/installation.md) for options and uninstallation.

## What it automates

- Records the operator and written-authorization reference, then records the
  selected network automatically after passive discovery.
- Detects Linux wireless interfaces and blocks selection of adapters carrying
  an active connection or the default route.
- Moves a dedicated adapter into monitor mode with visible, argument-safe
  commands.
- Runs bounded passive `airodump-ng` discovery across 2.4 and 5 GHz.
- Lets the operator select an observed BSSID instead of typing arbitrary targets.
- Pins a passive capture to that BSSID and channel while waiting for a natural
  WPA authentication exchange, and ends the capture as soon as a handshake or
  PMKID has been recorded.
- Checks the capture for a handshake or PMKID and reports one of three results:
  found, not found, or inconclusive.
- Runs `aircrack-ng` offline against a plain or gzip-compressed dictionary.
- Offers five managed dictionaries with resumable downloads, pinned versions,
  and SHA-256 verification, and can try all five in turn in one audit.
- Shows the recovered passphrase to the authorized operator (with clipboard copy)
  and records it in `engagement.json` and in the generated reports for
  remediation. Dismissing the pop-up only hides it.
- Restores the adapter to managed mode and returns it to NetworkManager, also
  when the program is interrupted or its terminal is closed.
- Produces a private Markdown/PDF assessment report with scope, evidence hashes,
  validation outcome, recovered credential (when found), and remediation guidance.

## Safety properties

WiFiStriker has several guardrails by design:

1. Every engagement requires an operator, authorization reference, and explicit
   sole-responsibility acknowledgment. No SSID or BSSID is entered in this step;
   both are taken from the access point selected after passive discovery.
2. Targets must come from the current passive discovery table.
3. An interface carrying an active connection or the default route cannot be
   selected for monitor mode.
4. Scans and captures run for a bounded time, can be stopped early, and never
   include deauthentication.
5. Privileged operations go through a root-owned helper that accepts only
   validated monitor, restore, passive-scan, and passive-capture actions.
6. Engagement directories use mode `0700`; state and reports use `0600`.
7. Capture evidence is recorded with size/SHA-256, and the capture is checked
   for a handshake or PMKID before the offline audit. A check that could not
   decide is reported as inconclusive, not as "no handshake".
8. A compressed dictionary is expanded to a private temporary file and removed
   immediately after the audit.
9. Managed dictionaries are stored privately and accepted only after their
   pinned SHA-256 digest matches.
10. Quitting, an interrupt (`SIGINT`, `SIGTERM`) or a closed terminal stops the
    running task and restores the adapter that the session put into monitor
    mode before the program exits.

See [DISCLAIMER.md](DISCLAIMER.md) for the complete legal notice and
[SECURITY.md](SECURITY.md) for the threat model and responsible-use policy.

## Runtime requirements

- Linux
- A dedicated monitor-mode-capable Wi-Fi adapter
- `aircrack-ng`, `airodump-ng`, `curl`, `iw`, `ip`, `rfkill`, `setpriv`,
  `sudo`, `timeout`, and NetworkManager's `nmcli`

The one-command installer handles the software requirements. For manual
installation on Ubuntu/Debian:

```bash
sudo apt update
sudo apt install aircrack-ng curl iw iproute2 network-manager rfkill sudo
```

Do not launch the whole TUI as root. The default installer grants the invoking
user passwordless access only to WiFiStriker's root-owned scoped helper—not to
arbitrary administrator commands. Re-run the installer to repair or refresh
that authorization.

## Build from source

```bash
git clone https://github.com/bobvasic/wifistriker.git
cd wifistriker
cargo build --release
./target/release/wifistriker
```

Or install it for the current user:

```bash
cargo install --path .
wifistriker
```

Building from source requires Rust 1.89 or newer. End users can use the
one-command installer without Rust.

A source build has no installed helper. It runs the same helper script, which
is embedded in the binary, through `sudo` when its credentials are cached (run
`sudo -v` first) or through `pkexec`, which asks for the administrator
password.

By default, engagement evidence is written under
`~/.local/share/wifistriker/engagements`. To use another private location:

```bash
wifistriker --data-dir /secure/path/wifistriker
```

## TUI workflow

The numbered tabs are also keyboard shortcuts:

| Step | Purpose | Main controls |
|---|---|---|
| `1` Authorize | Record operator and approval | `Tab`, `Space`, `Enter` |
| `2` Adapter | Inspect and select the dedicated adapter | `R`, `↑/↓`, `Enter`; `X` restores the highlighted adapter to managed mode |
| `3` Discover | Run a bounded passive AP sweep | `S`, `+/-`, `↑/↓`, `Enter` |
| `4` Capture | Wait passively for a natural handshake | `C`/`Enter`, `+/-`; `V` validates the capture |
| `5` Audit | Download a managed wordlist and test offline | `↑/↓`, `Enter`; `D` caches, `M` uses a manual path, `L` selects the latest capture, `V` validates it |
| `6` Report | Generate evidence and restore adapter | `G`/`Enter` writes Markdown, `P` exports a PDF, `X` restores the adapter |

Use `←/→` to change tabs and `Q` or `Ctrl+C` to quit.

The capture and the audit result in the engagement record belong to the
selected network. Selecting another network on the Discover step takes them out
of the record and the reports; the recorded files and the event history stay.
When an audit result is on record, the selection asks for a second `Enter`, so
generate the report for a network before moving on to the next one.

While a scan, capture, audit or download is running:

- `Esc` twice within five seconds stops it. A stopped scan or capture keeps
  what it recorded, and a stopped download resumes the next time. A stopped
  capture is still checked for a handshake; `Esc` twice again stops that check.
- `Q` twice within five seconds stops it, restores the adapter and quits.

If the program receives `SIGINT` or `SIGTERM`, or its terminal is closed, it
closes the interface, stops the running task (waiting up to 90 seconds for it),
restores the adapter and exits with status 130, 143 or 129. A second `SIGINT`
or `SIGTERM` sent two seconds or more after the first makes it leave at once,
without waiting.

If the program leaves that way, or is killed outright, the adapter can stay in
monitor mode. Start WiFiStriker again and press `X` on the Adapter step to
restore it.

## Managed wordlists

The Audit screen includes a curated five-list catalog: Probable WPA 204K,
SecLists Xato 10M, Ignis 10M, Kali RockYou, and CrackStation Human Only.
Press `Enter` to prepare the selected list and start the audit, or `D` to cache
it without starting. The last row, **All five in turn**, prepares every list
and audits the capture against each in the order shown, stopping at the first
that holds the passphrase; the report names every list that was used. The five
lists hold about 98 million candidates between them, so on a CPU the full run
can take many hours. WiFiStriker resumes interrupted downloads, verifies a
pinned SHA-256 digest on every use, and caches the result under
`~/.local/share/wifistriker/wordlists` with private permissions. The lists are
downloaded on demand because the combined expanded data is close to 1 GiB and
each source has its own attribution terms.

WPA/WPA2 precomputed PMK tables are tied to the network SSID, which is used as
the salt. WiFiStriker therefore uses the portable dictionary workflow for fresh
authorized targets. See [docs/wordlists.md](docs/wordlists.md) for exact pinned
sources, sizes, digests, and license notes.

## Evidence layout

Each engagement gets a separate directory:

```text
engagements/<timestamp>-<id>-<authorization-reference>/
├── engagement.json        # authorization, scope, state, event history
├── scan-...-01.csv        # passive discovery output
├── capture-...-01.cap     # packet capture; treat as sensitive
├── capture-...-01.csv
├── assessment-report.md   # assessment evidence report
└── assessment-report.pdf  # the same report as a PDF, when exported
```

`engagement.json` and both reports contain the recovered passphrase when one
was found.

Packet captures can contain identifiers and network traffic. Retain, transfer,
and delete them according to the written engagement agreement.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
shellcheck install.sh packaging/wifistriker-privileged \
  scripts/test-installer.sh scripts/test-helper.sh
bash scripts/test-helper.sh
bash scripts/test-installer.sh
```

`scripts/test-helper.sh` runs the privileged helper against stand-in wireless
tools. It needs root, passwordless `sudo`, or `bwrap`, and never touches the
host's network stack.

The main modules:

- `main.rs` — terminal setup, keyboard input, and signal handling
- `app.rs` — event-driven workflow state and background tasks
- `ui.rs` — Ratatui rendering only
- `workflow.rs` — bounded system operations
- `command.rs` — shell-free process execution
- `parser.rs` — `iw`, airodump, and Aircrack parsing/sanitization
- `store.rs` / `report.rs` / `pdf.rs` — private state and assessment evidence
- `wordlists.rs` — the managed dictionary catalog and its downloads
- `packaging/wifistriker-privileged` — the root helper, a POSIX shell script
- `tools/readme-gif/` — draws the interface recording at the top of this README

## Limitations

- Passive handshake capture depends on a legitimate client naturally
  authenticating and may take a long time or produce no usable handshake.
- A dictionary miss does not prove a passphrase is strong.
- `pkexec` behavior depends on the desktop/session PolicyKit agent.
- The current release targets Linux and WPA/WPA2-Personal capture workflows.
- The managed catalog is a practical curated set, not an objective global
  ranking, and upstream availability can change.

## License

MIT. See [LICENSE](LICENSE). The license's warranty and liability disclaimer
applies alongside the project's [Authorized Use and Liability
Disclaimer](DISCLAIMER.md), subject to mandatory applicable law.
