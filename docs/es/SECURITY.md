# Política de Seguridad

> [Read in English](../../SECURITY.md)

No abras issues públicos para vulnerabilidades criptográficas, de protocolo o bypass del firewall. Usa **Private Vulnerability Reporting** en GitHub (`CarSanoja/pactwire`).

- Toda la criptografía usa exclusivamente PyCA `cryptography` auditada (`Ed25519`, `X25519`, `ChaCha20-Poly1305`, `HKDF-SHA256`, `Scrypt`).
- Cero `eval()`, `exec()`, `pickle` o `shell=True`.
- Mantén `operator.key` aislado del usuario OS o contenedor donde corre el agente MCP.
