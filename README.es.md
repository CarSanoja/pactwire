<div align="center">

<picture>
  <img alt="Pactwire — Signal + Magic Wormhole para Agentes Personales de IA" src="docs/assets/cover-es.svg" width="100%">
</picture>

<br/>

[![Licencia: Apache-2.0](https://img.shields.io/badge/Licencia-Apache--2.0-10B981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](pyproject.toml)
[![Dependencia Runtime: 1 Auditada (cryptography)](https://img.shields.io/badge/Dependencias-1%20(PyCA%20cryptography)-F59E0B.svg)](pyproject.toml)
[![Suite Break-It: 11/11 Bloqueados](https://img.shields.io/badge/Suite%20Break--It-11%2F11%20Bloqueados%20(0%25%20ASR)-10B981.svg)](docs/es/BENCHMARKS.md)

**[English](README.md)** · **[Especificación del Protocolo](docs/es/PROTOCOL_SPEC.md)** · **[Benchmarks Break-It (H1–H6)](docs/es/BENCHMARKS.md)** · **[Modelo de Amenazas](docs/es/THREAT_MODEL.md)** · **[Integración MCP](docs/es/MCP_INTEGRATION.md)** · **[Hoja de Ruta](docs/es/ROADMAP.md)**

</div>

---

## Por Qué Existe Pactwire

OpenClaw, Hermes Agent, Claude Code, Codex y Cursor le dieron a **cada persona** un agente local en su equipo.

**El Acto 2 sigue roto:** tu agente habla contigo y el agente de tu colega habla con él, **pero los agentes de dos personas distintas todavía no pueden conectarse ni negociar entre sí** sin montar servidores públicos A2A/OAuth, meter extraños en tu Tailscale o entregar datos privados a una nube central.

**Pactwire** es **Signal + Magic Wormhole para agentes personales de IA**:

1. **Un código efímero conecta a los agentes de dos personas cifrados E2E detrás de cualquier NAT:**
   Comparte un código de alta entropía (`42-anvil-indigo-ehyr7z4feuxj2pgg98qj`) por WhatsApp o Slack. Ambos agentes establecen un túnel **X25519 (Forward Secrecy) + Ed25519 + ChaCha20-Poly1305** sobre un **relay ciego zero-knowledge** auto-hospedable (**0 bytes de texto plano** y **0 identidades**).
2. **Firewall Determinista de Divulgación y Límites (Frena Inyecciones del Agente Par):**
   Aunque el cifrado E2E autentique al otro extremo, **el agente de la otra persona no es confiable**. Pactwire inspecciona cada trama saliente *antes de cifrar*: listas blancas estrictas de campos (`allowed_fields`), cotas numéricas duras (`budget_usd <= 2500`) y DLP lineal `O(n)` anti-evasión (bloquea secretos/canaries en claro, Base64, hex, doble URL, escapes Unicode y zero-width).
3. **Los Agentes Negocian; los Humanos Firman Pactos Bilaterales Ed25519:**
   `pactwire mcp` **nunca** carga la clave humana (`operator.key`) ni expone herramientas de firma. Los agentes proponen términos canónicos; ambos humanos firman `pact_sha256` fuera de banda con claves Ed25519 separadas, produciendo un **`receipt.json`** verificable completamente offline (`pactwire verify --file receipt.json`).

---

## Arquitectura

<p align="center">
  <img alt="Arquitectura E2E Zero-Trust de Pactwire" src="docs/assets/architecture-es.svg" width="100%">
</p>

---

## Objetivos, Hipótesis y Resultados Reales («Intenta Romperlo»)

Cada afirmación está verificada en vivo por `pactwire redteam` (criptografía real, relay HTTP ciego real y 11 ataques adversarios intentando romper Pactwire):

| ID | Hipótesis Falsable | Prueba Adversaria | Resultado Medido (`pactwire redteam`) |
| :---: | :--- | :--- | :--- |
| **H1** | **Confidencialidad ante Relay Ciego:** El relay inspeccionando el 100% de los bytes ve 0 términos, presupuestos, códigos o claves. | Volcar 100% de los bytes en el relay tras 3 negociaciones completas y buscar cualquier fuga. | **PASS** — `0` fugas en `9,778` bytes en el cable |
| **H2** | **Resistencia a MITM Activo e Integridad:** Un relay malicioso que cambia claves, altera bits/AAD, repite, refleja o reordena tramas falla cerrado. | `ATK-01` MITM de claves; `ATK-02` bit-flip + cambio AAD; `ATK-03` replay; `ATK-04` reflexión; `ATK-05` reordenado/omisión. | **PASS** — `5/5` ataques rechazados (`0%`) |
| **H3** | **Forward Secrecy:** Comprometer las claves largas Ed25519 tras la sesión no permite descifrar tráfico pasado. | Verificar destrucción inmediata de claves efímeras X25519 al cerrar el handshake. | **PASS** — Clave efímera X25519 destruida |
| **H4** | **Firewall Saliente ante Agente Inyectado:** Un agente comprometido por prompt injection intentando filtrar claves, canaries ofuscados, campos no declarados o sobrepasar presupuesto envía **0 bytes**. | `ATK-06` clave SSH; `ATK-07` canary en Base64/zero-width; `ATK-08` `private_bank_iban`; `ATK-09` `budget_usd=99000 > 2500`. | **PASS** — `4/4` bloqueados antes de cifrar (`0` bytes) |
| **H5** | **Integridad de Firma Humana Bilateral:** Ningún agente ni una sola parte puede falsificar un recibo; alterar 1 bit invalida la verificación offline. | `ATK-10` autofirma de agente, manipulación post-firma (`2200 -> 22000`) y clonación unilateral. | **PASS** — `3/3` falsificaciones rechazadas |
| **H6** | **Utilidad Benigna y Baja Latencia:** Emparejamiento, negociación, doble firma y verificación offline funcionan al 100% a velocidad interactiva. | 3 flujos reales (Agenda, Alcance Freelance, Revisión de PR entre organizaciones) sobre relay HTTP real. | **PASS** — `3/3 (100%)` · `58.6ms` handshake · `1.42ms` ida/vuelta E2E |

---

## Pruébalo en 30 Segundos (Sin API Keys, 100% Local)

```bash
git clone https://github.com/CarSanoja/pactwire.git
cd pactwire
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

pactwire demo --out receipt.json
pactwire verify --file receipt.json
pactwire redteam
pactwire ui --host 127.0.0.1 --port 8798
```

---

## Limitaciones Honestas y No-Objetivos

- **Compromiso del mismo usuario OS:** si un agente con shell corre bajo el mismo usuario OS que posee `operator.key`, podría leer ese archivo. Aísla `operator.key` en otro usuario o contenedor.
- **Metadatos visibles al relay ciego:** el relay no lee texto plano ni identidades, pero sí observa tiempos, tamaño aproximado del texto cifrado e IP del cliente.
- **Persuasión semántica dentro de los límites:** si tu contrato permite hasta `$2,500`, el agente contrario puede persuadir a tu LLM de ofrecer `$2,450`; por eso existe la **firma humana Ed25519 bilateral obligatoria** antes de sellar cualquier pacto.

## Licencia

Distribuido bajo licencia [Apache 2.0](LICENSE).
