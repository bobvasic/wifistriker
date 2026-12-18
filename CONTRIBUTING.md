# Contributing

Contributions are welcome when they preserve the authorization-first,
receiver-only design.

The project will not accept features that automate deauthentication, packet
injection, client disruption, credential attacks against online systems, router
exploitation, persistence, or bypasses of the authorization and scope controls.

Before opening a pull request, run:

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
tools and needs root, passwordless `sudo`, or `bwrap`. CI runs the same checks,
plus `cargo audit` and a build with the oldest supported Rust version.

A change to `packaging/wifistriker-privileged` that alters what the application
and the helper say to each other must also change the protocol tag in both
places (`PROTOCOL` in the helper, `HELPER_PROTOCOL` in `src/command.rs`). A
unit test fails when the two differ.

Never commit packet captures, recovered credentials, wordlists, client data, or
real engagement metadata. The repository `.gitignore` excludes common evidence
formats, but contributors remain responsible for reviewing their staged diff.
