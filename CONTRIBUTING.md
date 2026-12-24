# Contributing to Pactwire

Thank you for contributing to Pactwire!

## Standards

1. **DCO Sign-Off & Conventional Commits:** Sign every commit (`git commit -s`) using Conventional Commits (`feat(crypto): ...`, `fix(relay): ...`, `sec(firewall): ...`).
2. **Zero `unsafe` Code:** `#![forbid(unsafe_code)]` is strictly enforced in `src/lib.rs`, `src/main.rs`, and CI.
3. **Break-It & Fuzz Tests Required:** Every security or protocol claim must include an adversarial test in `src/redteam.rs` or deterministic mutation cases in `tests/fuzz_protocol.rs` actively attempting to break the invariant.
4. **Quality Gate Before Opening a PR:**

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
./target/release/pactwire demo
./target/release/pactwire redteam
```

## Quick 15-Minute Contributions

- Add a new adversarial attack test to `src/redteam.rs` or mutation class to `tests/fuzz_protocol.rs` attempting to bypass E2E crypto, the blind relay, or `DisclosureFirewall`.
- Add a new built-in audited `DisclosureContract` pack to `src/packs.rs`.
- Add MCP client scaffolding recipes in `src/packs.rs` (`pactwire init --client ...`).
