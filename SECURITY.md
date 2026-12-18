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
  `engagement.json` and in the generated Markdown and PDF reports for
  remediation. That is their purpose, so they stay on disk until the operator
  deletes the engagement directory.
- Dismissing the passphrase pop-up only hides it. A copy placed on the
  clipboard stays there until it is cleared or replaced. The program wipes the
  buffers it used for tool output, the record and the reports as it releases
  them, which is a best effort and not a guarantee that no copy remains in
  memory.
- Aircrack output is sanitized for terminal control characters before it reaches
  the activity log, and a recovered key is kept out of that log.
- Network names and other captured text are escaped before they are written
  into the Markdown report, so a hostile SSID cannot add links, images or
  markup to it.
- Compressed dictionaries are expanded into a temporary `0600` file and removed
  after use.
- Managed dictionaries are downloaded from pinned URLs, verified with pinned
  SHA-256 digests, and cached in a private `0700` directory.
- Unprivileged external tools are called with argument vectors. Privileged
  operations use a root-owned helper with fixed actions and strict validation
  for interfaces, durations, BSSIDs, channels, and output paths.

These controls do not replace full-disk encryption, a secure desktop session,
or an engagement-specific evidence-handling procedure. A terminal recorder,
screen capture, swap, crash dump, privileged debugger, or compromised dependency
may still expose sensitive data.

Some managed dictionaries are derived from previously disclosed credentials.
Treat the cached files as sensitive assessment material and apply the written
engagement's retention and deletion requirements to them.

## Privilege boundary

Run WiFiStriker as the normal desktop user. The default system installer places
a root-owned helper under `/usr/local/libexec` and grants only the installing
user passwordless sudo access to that helper. It does not install a setuid
binary or grant unrestricted sudo access, and the TUI itself never runs as
root.

The helper is a POSIX shell script. It sets its own `PATH` to the system
directories, never evaluates its arguments, and accepts four actions: monitor
start, monitor stop, passive discovery, and passive capture.

- It acts only on wireless interfaces, and rejects invalid names, durations,
  BSSIDs, channels and output paths, and anything that is not one of the four
  actions.
- Monitor start refuses an interface that carries the default route or an
  active NetworkManager connection. It also refuses when it cannot find that
  out.
- Monitor stop refuses to reset an interface that is not in monitor mode and
  carries a live connection, so it cannot be used to interrupt the machine's
  own network. The application takes that refusal to mean that nothing is left
  to restore.
- Discovery and capture record into a root-owned directory under `/var/tmp`.
  The recorded files are handed to the calling user for reading. When the
  session ends they are copied into the engagement directory with the calling
  user's own privileges, so root never writes into a directory that the user
  controls. If that copy fails, the recording is kept and its location is
  reported.
- The application and the helper name the protocol they speak. A helper from
  another release refuses to act, and the application then says to reinstall.

A build from source has no installed helper. It runs the same script, embedded
in the binary, through `sudo` when its credentials are cached or through
`pkexec`. Every privileged action goes through that script.

## Interruption and cleanup

The program restores the adapter that it put into monitor mode when it quits,
when it receives `SIGINT`, `SIGTERM` or `SIGHUP`, and when its terminal is
closed. It first stops the running task, waiting up to 90 seconds for it.

A closed terminal also sends a hangup to the helper and to the programs it
started. The helper does not stop half-way: it ends the recording properly and
copies it to the engagement directory, it carries a switch back to managed mode
through, and it undoes a switch into monitor mode that had not finished.

It cannot do so when it is killed outright (`SIGKILL`, power loss), or when a
second `SIGINT` or `SIGTERM` arrives two seconds or more after the first, which
makes it leave at once. The adapter then stays in monitor mode: start
WiFiStriker again and press `X` on the Adapter step.

## Release integrity

Release archives are built by `.github/workflows/release.yml` on GitHub-hosted
runners. From 1.2.0 on, each archive carries a signed build-provenance
attestation that names that workflow and the release tag.

The SHA-256 file published beside an archive shows that the download is intact.
It comes from the same place as the archive, so it does not show who built it.
The attestation does. `install.sh` verifies it when the GitHub CLI is installed
and signed in; see [docs/installation.md](docs/installation.md#build-provenance)
for what the installer does in each case and how to verify an archive by hand.

The one-command installation runs `install.sh` from the `main` branch. To
review it first, download it, read it, and run the copy you read.

## Reporting a vulnerability

Please use GitHub's private security-advisory feature for this repository. Do
not include real credentials, packet captures, client names, BSSIDs, or other
engagement evidence in a public issue.
