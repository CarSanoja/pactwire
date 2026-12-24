# Contributing to Pactwire

Thank you for contributing to Pactwire!

## Standards

1. **DCO Sign-Off & Conventional Commits:** Sign every commit (`git commit -s`) using Conventional Commits (`feat(crypto): ...`, `fix(relay): ...`, `sec(firewall): ...`).
2. **Minimal audited dependency discipline:** Core runtime dependencies are strictly restricted to PyCA `cryptography`. Do not add web frameworks or LLM SDKs to `[project.dependencies]`.
3. **Break-it tests required:** Every security or protocol claim must include an adversarial test actively attempting to break the invariant.
4. **Quality gate before opening a PR:**

```bash
ruff check src tests
ruff format --check src tests
mypy src
bandit -q -r src
pytest --cov=pactwire --cov-fail-under=80
pactwire redteam
```

## Quick 15-Minute Contributions

- Add a new adversarial attack test to `src/pactwire/redteam.py` attempting to bypass E2E crypto, the blind relay, or `DisclosureFirewall`.
- Add a new built-in benign workflow template (e.g., dataset exchange, SLA negotiation, code-audit escrow).
- Add MCP client integration recipes (OpenClaw, Hermes Agent, Claude Code, Codex, Cursor).
