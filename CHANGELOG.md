# Changelog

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
