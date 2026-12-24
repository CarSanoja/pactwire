## Summary

Describe the security improvement, protocol/crypto change, adversarial test, contract pack, or bug fix.

## Nomenclature & Scope

- [ ] PR title follows Conventional Commits (`<type>(<scope>): <summary>`)
- [ ] Branch name follows `<type>/<kebab-case-slug>` (`feat/`, `fix/`, `sec/`, `attack/`, `docs/`, `refactor/`, `ci/`, `chore/`)
- [ ] All commits are atomic and DCO-signed (`git commit -s`)

## Verification Evidence

- [ ] `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` pass locally
- [ ] `cargo test --locked --all-targets` (`1,000`-case fuzzer + live `H1`–`H10` red-team) passes locally
- [ ] `cargo audit` reports `0` advisories and `#![forbid(unsafe_code)]` remains untouched
- [ ] New or modified security logic includes an adversarial test (`src/redteam.rs` or `tests/fuzz_protocol.rs`)
- [ ] Documentation updated in both English (`README.md`, `docs/en/`) and Spanish (`README.es.md`, `docs/es/`) if public behavior changed
- [ ] No real secrets, private keys, PII, or live third-party relays included (synthetic fixtures only)

## Threat / Regression Notes

Explain what fails closed on malformed or hostile input, whether RAM zeroization or Double Ratchet sync is affected, and whether an ADR (`docs/adr/`) is included for protocol/crypto changes.
