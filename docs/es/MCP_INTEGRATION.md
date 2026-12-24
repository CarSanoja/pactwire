# Guía de Integración MCP (OpenClaw, Claude Code, Hermes, Codex, Cursor)

> [Read in English](../en/MCP_INTEGRATION.md)

1. Inicializa tu cliente MCP y pack de contrato en un comando:
   ```bash
   pactwire init --client claude --pack freelance_sow --relay http://127.0.0.1:8799
   ```
2. Corre un relay ciego (1 salto), enrutamiento onion de 2 saltos (`--entry-relay` + `--allow-forward`), o P2P directo (`--direct-bind` / `--direct-url` con respaldo automático al relay).
3. Firma propuestas fuera de banda sin exponer claves en claro al agente MCP:
   ```bash
   # Opción A (Hardware): Touch ID / Passkey / YubiKey (WebAuthn P-256 ES256)
   pactwire sign --state-dir ~/.pactwire --pact-id pact-... --webauthn

   # Opción B (macOS Keychain): 0 archivos de clave en disco
   pactwire sign --state-dir ~/.pactwire --pact-id pact-... --keychain mi-operador

   # Opción C (Multiplataforma): Keystore cifrado Scrypt(2^15)+ChaCha20-Poly1305
   export PACTWIRE_KEYSTORE_PASSPHRASE="tu-frase-secreta"
   pactwire sign --state-dir ~/.pactwire --pact-id pact-... --operator-key ~/.pactwire-operator/operator.key.enc --encrypted
   ```
4. `pact_await_signoff` recoge la firma automáticamente vía SQLite WAL, la intercambia cifrada sobre el Double Ratchet X25519 y sella `receipt.json` verificable 100% offline.
