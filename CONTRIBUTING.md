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
```

Never commit packet captures, recovered credentials, wordlists, client data, or
real engagement metadata. The repository `.gitignore` excludes common evidence
formats, but contributors remain responsible for reviewing their staged diff.
