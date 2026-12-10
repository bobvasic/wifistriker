# Security and responsible use

## Intended use

WiFiStriker is for networks the operator owns or has explicit written
authorization to assess. Authorization should identify the permitted SSIDs or
BSSIDs, location, dates, techniques, evidence-retention rules, and responsible
contacts.

The project intentionally excludes deauthentication, packet injection, client
disruption, WPS attacks, credential spraying against online services, router
exploitation, and persistence.

## Threat model

The application treats packet captures, wordlists, target identifiers, and any
recovered credential as sensitive.

- Engagement directories are created with mode `0700`.
- State and reports are created with mode `0600`.
- Recovered credentials are held only in a zeroizing Rust value, displayed once,
  and never serialized.
- Aircrack output is redacted before it reaches the activity log.
- Compressed dictionaries are expanded into a temporary `0600` file and removed
  after use.
- Managed dictionaries are downloaded from pinned URLs, verified with pinned
  SHA-256 digests, and cached in a private `0700` directory.
- External tools are called without a shell, reducing command-injection risk.

These controls do not replace full-disk encryption, a secure desktop session,
or an engagement-specific evidence-handling procedure. A terminal recorder,
screen capture, swap, crash dump, privileged debugger, or compromised dependency
may still expose sensitive data.

Some managed dictionaries are derived from previously disclosed credentials.
Treat the cached files as sensitive assessment material and apply the written
engagement's retention and deletion requirements to them.

## Privilege boundary

Run WiFiStriker as the normal desktop user. The program invokes `pkexec` only
for interface-mode changes and raw passive capture. It does not install a setuid
binary or ask users to run the entire TUI as root.

## Reporting a vulnerability

Please use GitHub's private security-advisory feature for this repository. Do
not include real credentials, packet captures, client names, BSSIDs, or other
engagement evidence in a public issue.
