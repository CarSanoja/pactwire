# Governance & Maintainers

- **Lead Maintainer:** Carlos Eduardo Sanoja (`@CarSanoja`)
- **Decision Process:** Security invariants, cryptographic protocol changes (`pactwire-v1`), and dependency changes require maintainer review and passing CI, CodeQL, Bandit, Gitleaks, and the full H1–H6 red-team suite.
- **Release Integrity:** All tagged releases are built in GitHub Actions with `SHA256SUMS.txt` and SLSA Build Provenance attestations.
