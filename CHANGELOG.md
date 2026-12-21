# Changelog

## 1.3.1 — 2026-12-21

- Fixed the activity panel, which could hide its newest entries below its bottom edge when an earlier entry, such as an Aircrack-ng command line, was long enough to wrap. Stopping an **All five in turn** audit was one case: its summary of the whole run was not shown.

## 1.3.0 — 2026-12-21

- The capture step now shows a radar screen while it waits for a handshake: a rotating beam with an afterglow, the target placed by its signal strength, one contact per client seen, and the target, signal, capture window and receiver-only mode beside it. While a capture runs, the radar takes the place of the text panel above it.
- The discovery step now shows the same radar screen while it scans: each network seen so far is a contact, drawn nearer the centre the stronger its signal, and the adapter, bands, contact count, strongest networks, receiver-only mode and scan window are beside it. While a scan runs, the radar takes the place of the key hints above it.
- The Audit step has a sixth choice, **All five in turn**: it prepares every managed dictionary and audits the capture against each in the order listed, stopping at the first that holds the passphrase. The progress bar covers the whole run, and the engagement record and reports name every dictionary that was used, with the candidates and time of all of them.
- Fixed the progress panel's box, whose lines were drawn out of line with each other.
- The README shows an animated walkthrough of the interface.

## 1.2.0 — 2026-12-18

### Results that were wrong

- Fixed handshake validation, which never confirmed a handshake. The capture is now read from Aircrack-ng's network table, and the result is one of: handshake found, PMKID found, no handshake, target not in the capture, or inconclusive. An inconclusive check is no longer recorded as "no handshake detected".
- Fixed audits that failed (missing dictionary, no handshake, target not in the capture, Aircrack-ng error) being reported as "The passphrase was not present in the supplied dictionary." The report now states what happened, and says that a handshake was captured only when one was validated.
- Fixed the audit statistics. The candidates tested and the rate are now taken from Aircrack-ng's last progress report, and the elapsed time is measured. Before, they were the dictionary size, the first rate shown, and Aircrack-ng's "time left". The parser tests use recorded Aircrack-ng 1.7 output instead of invented text.
- Selecting another target now takes the previous target's capture and audit results out of the engagement record. Before, a report could show one network's audit result, and its recovered passphrase, under another network's name. When an audit result is on record, the selection asks for a second `Enter`. The recorded files and the event history are kept.
- The audit record now holds the SHA-256 of the dictionary file that was used, and names a managed dictionary only when that file matches its pinned digest. Before, a file at a managed dictionary's path was recorded with the pinned digest without being read.

### Adapter and task safety

- The adapter is now restored when the program receives `SIGHUP`, `SIGINT` or `SIGTERM`, when its terminal is closed, and after a panic of the interface. A session that a signal ends exits with status 129 (`SIGHUP`, also for a closed terminal), 130 (`SIGINT`) or 143 (`SIGTERM`).
- A running scan, capture, audit or download can be stopped: `Esc` twice stops it, `Q` twice stops it, restores the adapter and quits. Before, no task could be stopped, and the program refused to quit while one ran. A scan or capture that is stopped before anything was recorded is reported as stopped, not as an error.
- Selecting another adapter while one is still in monitor mode is refused until the first is restored. `X` on the Adapter step restores the highlighted adapter.
- A capture ends as soon as a handshake or PMKID has been recorded, and is validated automatically. A capture that the operator stops is validated too; stopping again ends that check, and so does a signal or a closed terminal.
- A large recording gets the time it needs to be copied into the engagement directory: while it keeps arriving, the helper is neither timed out nor killed for being slow to stop.
- A background task works on its own copy of the engagement, so its result no longer overwrites what changed while it ran. `engagement.json` is replaced in one step through a private temporary file.
- A download that stalls below 1 KiB per second for 60 seconds is stopped and can be resumed. What was received is kept; the download starts over only when the server refuses to continue it.

### Privileged helper

- Builds from source now run the same validated helper, embedded in the binary, instead of starting system tools as root directly. The live-connection guard and the argument checks therefore apply there too, and the helper sets its own `PATH`.
- Captures are recorded on disk under `/var/tmp` instead of in memory under `/run`. The application reads them while they are recorded and shows the capture size, and a session that is interrupted keeps its recording.
- `monitor-stop` refuses to reset an interface that is not in monitor mode and carries a live connection. The application takes that refusal to mean that nothing is left to restore, and stops treating the adapter as its own. All actions accept wireless interfaces only.
- The helper no longer stops half-way when its terminal goes away. A recording is ended properly and copied to the engagement directory, a switch back to managed mode is carried through, and an unfinished switch into monitor mode is undone. Before, the hangup could cut any of these short and lose the recording. This also holds when the hangup arrives twice, as it does when a terminal is closed: the second one no longer ends the recorder before it has finished its files, nor the clean-up after the copy, and leaving tries once more to return the adapter when the first attempt is cut short.
- The application and the helper now name the protocol they speak (`protocol-2`). A pair from different releases refuses to act and asks for a reinstall. Installing this release replaces both.

### Secrets and input handling

- The interface no longer says that a recovered passphrase is cleared from memory when its pop-up is dismissed. It says where the passphrase is stored: in `engagement.json` and in the generated reports. A recovered key is no longer copied into the activity log, and a report that contains it is no longer announced as redacted.
- Aircrack-ng output is kept in bounded buffers instead of being held whole in memory.
- Network names that are not valid UTF-8 no longer break discovery, and network names are escaped in the Markdown report.
- A relative `--data-dir` is resolved to an absolute path, which the helper requires.
- In the PDF report a recovered passphrase is printed on an unwrapped line of its own.

### Installer, releases and CI

- The installer restricts downloads, including redirects, to HTTPS when it uses `curl`. (`wget`, the fallback, cannot restrict redirects.)
- The installer verifies the build provenance of the release archive with the GitHub CLI when it can, and stops if that check fails. New options: `--require-attestation`, `--no-attestation` and `WIFISTRIKER_ATTESTATION`. See `docs/installation.md`.
- The release workflow attests every archive, runs the CI checks before building, refuses a tag that does not match the version in `Cargo.toml`, and gives write permissions only to the job that publishes.
- All GitHub Actions are pinned to commit hashes.
- CI now also runs `cargo audit`, the privileged helper's tests against stand-in tools, and a build with the oldest supported Rust version.
- Updated `printpdf` from 0.7 to 0.13, which replaces `lopdf` 0.31 (advisory RUSTSEC-2026-0187) with 0.47.
- Building from source requires Rust 1.89, now declared in `Cargo.toml`. The 1.88 that the README named was already too old for the locked dependencies.

### Other

- A wordlist download that had finished but was never verified is now verified and used, instead of failing on every later attempt.
- Engagement directories are named `<timestamp>-<id>-<authorization-reference>`; before, every one ended in the same placeholder text.
- Removed three engagement fields that were never set or used: operator contact, authorized window, and the adapter's original mode.

## 1.1.4 — 2026-12-13

- Fixed monitor-mode startup when the selected adapter is soft-blocked by unblocking only that adapter and verifying the resulting monitor interface.
- Added a root-owned, argument-validating helper with a per-user scoped sudo rule, configured once during system installation, to eliminate repeated runtime administrator prompts without granting unrestricted root access.
- Batched fallback restoration into one authorization request and now displays complete error chains for actionable diagnostics.

## 1.1.3 — 2026-12-13

- Prevented Step 2 from opening without an engagement and automatically finalizes a valid, confirmed Step 1 when navigating forward.
- Redirects invalid adapter actions to Step 1 with a clear instruction instead of allowing discovery and failing later with a missing-engagement error.

## 1.1.2 — 2026-12-12

- Removed network input from the Authorize step entirely; operators now enter only their identity and authorization reference, while SSID/BSSID details are recorded from the discovered access point they select.

## 1.1.1 — 2026-12-12

- Removed BSSID entry from the first TUI step; operators now enter Wi-Fi names (SSIDs), and the BSSID is taken from the discovered access point they select.

## 1.1.0 — 2026-12-11

- Reduced repeated privilege prompts: reuses cached `sudo` credentials or root when available, and batches the monitor-mode transition into a single authentication prompt.
- Made privilege backend selection explicit in preflight checks (`pkexec`/`sudo`/root) and kept best-effort adapter restoration.

## 1.0.0 — 2026-12-10

- Fixed Authorize form input so digits and symbols (for example in BSSIDs) are entered as text instead of triggering tab shortcuts.

## 0.2.6 — 2026-12-10

- Simplified the Authorize step to three essentials (operator, authorization reference, in-scope targets) plus a single confirmation.
- Kept passive-only rules and scope guardrails enforced while reducing first-step form friction.

## 0.2.5 — 2026-12-10

- Strengthened engagement authorization with operator contact, test window, in-scope targets, and rules of engagement.
- Enforced in-scope target selection and added capture validation (handshake/EAPOL check), capture hashes/sizes, and live capture/scan progress details.
- Made recovered passphrases visible to the authorized operator and recorded them in engagement evidence and Markdown/PDF reports.
- Expanded assessment reports with scope, evidence metadata, audit outcome/tool details, and remediation guidance.

## 0.2.4 — 2026-12-10

- Rendered a premium ASCII `WIFISTRIKER` wordmark with crimson and white accents.
- Refined scan/capture progress animations with clearer staged visuals and accent styling.

## 0.2.1 — 2026-12-10

- Added a prominent authorized-use and sole-user-responsibility notice.
- Added a standalone legal disclaimer with assumption-of-risk, warranty,
  liability, severability, and MIT-license relationship provisions.
- Added explicit responsibility acknowledgment to the TUI, installer, CLI help,
  engagement audit trail, and generated assessment reports.

## 0.2.0 — 2026-12-10

- Added a five-list managed dictionary catalog to the Audit TUI.
- Added resumable downloads, pinned source revisions, SHA-256 verification,
  private caching, and source attribution.
- Preserved manual plain-text and gzip wordlist selection.
- Added `curl` to automatic Linux dependency installation.

## 0.1.0 — 2026-12-10

- Added the authorization-first Ratatui engagement workflow.
- Added active-link and default-route protection for wireless adapters.
- Added live monitor-mode discovery and passive, channel-pinned capture.
- Added offline plain-text and gzip dictionary auditing with secret redaction.
- Added private engagement state, automatic adapter restoration, and reports.
- Added one-command Linux installation with automatic host dependencies.
- Added static x86-64 and ARM64 GitHub Release builds with checksums.
