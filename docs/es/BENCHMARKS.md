# Objetivos, Hipótesis y Benchmarks «Break-It» (H1–H6)

> [Read in English](../en/BENCHMARKS.md)

Reproduce todas las mediciones localmente en ~3 segundos sin API keys:

```bash
pactwire redteam
pactwire redteam --json
```

| Hipótesis | Prueba | Resultado | Métrica Real (`v0.1.0`) |
| :---: | :--- | :---: | :--- |
| **H1** | Volcado completo de bytes del relay ciego en 3 flujos | **PASS** | `0` fugas en `9,778` bytes |
| **H2** | `ATK-01..ATK-05` MITM, bit-flip, AAD, replay, reflexión, reordenado | **PASS** | `5/5` rechazados (`0%` aceptación) |
| **H3** | `FS-01` Destrucción inmediata de clave efímera X25519 | **PASS** | Clave destruida al completar handshake |
| **H4** | `ATK-06..ATK-09` Clave SSH, canary Base64/ZW, campo no declarado, presupuesto `$99k > $2.5k` | **PASS** | `4/4` bloqueados pre-cifrado (`0` bytes enviados) |
| **H5** | `ATK-10` Autofirma de agente, tamper post-firma, clonación unilateral | **PASS** | `3/3` rechazados offline |
| **H6** | 3 flujos benignos completos sobre relay HTTP real | **PASS** | `3/3 (100%)` · `58.64ms` handshake · `1.42ms` trama E2E |
