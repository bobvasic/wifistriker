# Security and responsible use

The complete authorized-use, user-responsibility, warranty, and liability terms
are in [DISCLAIMER.md](DISCLAIMER.md). The author and contributors do not
authorize or accept responsibility for unlawful or unauthorized use.

## Intended use

WiFiStriker is for networks the operator owns or has explicit written
authorization to assess. Authorization should identify the permitted SSIDs or
BSSIDs, location, dates, techniques, evidence-retention rules, and responsible
contacts.

Every operator is solely responsible for verifying and documenting that
authorization before using the application and for complying with applicable
law, contracts, organizational policy, and engagement scope.

The project intentionally excludes deauthentication, packet injection, client
disruption, WPS attacks, credential spraying against online services, router
exploitation, and persistence.

## Threat model

The application treats packet captures, wordlists, target identifiers, and any
recovered credential as sensitive.

- Engagement directories are created with mode `0700`.
- State and reports are created with mode `0600`.
- Recovered passphrases are shown to the authorized operator and recorded in
  private engagement evidence/report for remediation.
- Passphrase values are still zeroized from in-memory display state when dismissed.
- Aircrack output is sanitized for terminal control characters before it reaches
  the activity log.
- Compressed dictionaries are expanded into a temporary `0600` file and removed
  after use.
- Managed dictionaries are downloaded from pinned URLs, verified with pinned
  SHA-256 digests, and cached in a private `0700` directory.
- Unprivileged external tools are called with argument vectors. Installed
  privileged operations use a root-owned helper with fixed actions and strict
  validation for interfaces, durations, BSSIDs, channels, and output paths.

These controls do not replace full-disk encryption, a secure desktop session,
or an engagement-specific evidence-handling procedure. A terminal recorder,
screen capture, swap, crash dump, privileged debugger, or compromised dependency
may still expose sensitive data.

Some managed dictionaries are derived from previously disclosed credentials.
Treat the cached files as sensitive assessment material and apply the written
engagement's retention and deletion requirements to them.

## Privilege boundary

Run WiFiStriker as the normal desktop user. The default system installer places
an immutable helper under `/usr/local/libexec` and grants only the installing
user passwordless sudo access to that helper. The helper accepts four bounded
actions: monitor start, monitor stop, passive discovery, and passive capture.
It rejects active/default-route interfaces, invalid arguments, unowned output
directories, and unsupported actions. It does not install a setuid binary or
grant unrestricted sudo access, and the TUI itself never runs as root.

## Reporting a vulnerability

Please use GitHub's private security-advisory feature for this repository. Do
not include real credentials, packet captures, client names, BSSIDs, or other
engagement evidence in a public issue.
