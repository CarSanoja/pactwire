# Modelo de Amenazas y Análisis Adversario

> [Read in English](../en/THREAT_MODEL.md)

- **Relay ciego curioso (H1):** Nunca ve códigos, identidades ni texto claro (`0` fugas en `9,778` bytes).
- **Relay malicioso / MITM activo (H2):** Rechaza sustitución de claves (`InvalidTag`), alteración de bits/AAD, replay, reflexión y reordenado/omisión (`5/5` bloqueados).
- **Compromiso post-sesión de claves largas (H3):** Claves efímeras `X25519` destruidas al finalizar el handshake (Forward Secrecy).
- **Agente remoto inyectando prompts (H4):** Entradas etiquetadas `UNTRUSTED_REMOTE_PEER`; `DisclosureFirewall` saliente bloquea claves, canaries en claro/Base64/hex/URL/zero-width, campos no declarados y presupuestos fuera de rango antes de cifrar (`4/4` bloqueados, `0` bytes al relay).
- **Falsificación de recibos o autofirma del agente (H5):** `pactwire mcp` jamás carga `operator.key` ni expone firma humana; `verify_receipt()` rechaza alteraciones de 1 bit y firmas unilaterales (`3/3` rechazados).

## Fuera de Alcance

- Agente con shell compartiendo el mismo usuario OS que posee `operator.key`.
- Análisis de tráfico (tiempos, longitud aproximada e IP) en el relay HTTP.
- Persuasión dentro de los límites permitidos por el contrato (mitigado por la revisión y firma humana final).
