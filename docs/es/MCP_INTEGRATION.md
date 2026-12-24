# Guía de Integración MCP (OpenClaw, Claude Code, Hermes, Codex, Cursor)

> [Read in English](../en/MCP_INTEGRATION.md)

1. Levanta un relay ciego local o en VPS: `pactwire relay --host 127.0.0.1 --port 8799`.
2. Registra `pactwire mcp --relay <url> --state-dir <ruta>` en tu archivo MCP (`examples/mcp_config.json`).
3. Las herramientas MCP (`pact_create_invite`, `pact_join_invite`, `pact_await_peer`, `pact_send`, `pact_poll`, `pact_propose_agreement`, `pact_status`, `pact_verify_receipt`) nunca cargan `operator.key` ni permiten enviar tramas `SIGNOFF`.
4. Cuando los agentes convergen en una propuesta, el humano inspecciona y firma fuera de banda con `pactwire sign --proposal <archivo> --role initiator|responder --operator-key <operator.key>`.
