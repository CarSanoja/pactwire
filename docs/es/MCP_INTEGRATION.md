# Guía de Integración MCP (OpenClaw, Claude Code, Hermes, Codex, Cursor)

> [Read in English](../en/MCP_INTEGRATION.md)

## 1. Configuración en Un Comando

```bash
pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799
# --client: claude | openclaw | hermes | cursor | codex
# --pack:   scheduling | freelance_sow | pr_review | incident_handoff | dataset_exchange
```

## 2. Levantar el Relay Ciego (`tokio`/`axum`)

```bash
pactwire relay --host 127.0.0.1 --port 8799
```

## 3. Flujo Automático de Firma Humana Fuera de Banda (Sin Copiar JSON)

1. Las 9 herramientas MCP (`pact_create_invite`, `pact_join_invite`, `pact_await_peer`, `pact_send`, `pact_poll`, `pact_propose_agreement`, `pact_await_signoff`, `pact_status`, `pact_verify_receipt`) **nunca** cargan `operator.key` ni permiten enviar tramas `SIGNOFF`.
2. Cuando los agentes convergen, el agente llama a `pact_propose_agreement` y espera en `pact_await_signoff`.
3. Cada humano revisa y firma en otro terminal o usuario OS aislado:
   ```bash
   pactwire sign --state-dir /ruta/.pactwire --pact-id pact-... --operator-key ~/.pactwire-operator/operator.key
   ```
4. El servidor `pactwire mcp` recoge la firma automáticamente desde `signoff_queue.sqlite3` (WAL), la intercambia cifrada E2E, verifica la firma del par y sella `receipt.json` verificable offline.
