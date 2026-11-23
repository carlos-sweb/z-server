# Informe de Auditoría — Fase 1: Transporte, TLS 1.2 y mTLS (`z_server_tls`)

- **Fecha**: 2026-11-23
- **Objetivo**: Verificar el endurecimiento criptográfico de BearSSL (`z_server_tls`), rechazo de protocolos y cifrados débiles, validación mTLS y exposición de puertos pensando en una VPS económica (**1 vCPU / 2 GB RAM**).
- **Herramientas utilizadas**: `openssl s_client`, `curl` (OpenSSL CLI / libcurl locales). *(Nota: `testssl.sh`, `sslscan` y `nmap` no estaban instalados localmente, por lo que las pruebas de protocolo, cifrados y renegociación se ejecutaron directamente con `openssl s_client`).*

---

## 1. Pruebas ejecutadas y resultados

| Prueba | Vector / Comando | Resultado observado | Estado |
| :--- | :--- | :--- | :--- |
| Protocolos obsoletos | `openssl s_client -tls1` / `-tls1_1` | Rechazados (`no protocols available` / solo TLS 1.2 habilitado en servidor) | **PASS** |
| Protocolo TLS 1.2 | `openssl s_client -tls1_2` | Handshake exitoso (`TLSv1.2`) | **PASS** |
| Cifrado CBC (`ECDHE-RSA-AES128-SHA`) | `openssl s_client -tls1_2 -cipher ECDHE-RSA-AES128-SHA` | Rechazado (`SSL alert number 40: handshake failure`) | **PASS** |
| Intercambio RSA sin PFS (`AES256-GCM-SHA384`) | `openssl s_client -tls1_2 -cipher AES256-GCM-SHA384` | Rechazado (`SSL alert number 40: handshake failure`) | **PASS** |
| Cifrados AEAD (`GCM` / `ChaCha20`) | `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-RSA-CHACHA20-POLY1305` | Aceptados con ECDHE | **PASS** |
| TLS estándar sin mTLS (`client_ca_path = null`) | `curl -sk --tlsv1.2 https://127.0.0.1:8443/health` | **Inicialmente FAIL (`401 invalid_client_certificate`) → Corregido → PASS (`200 OK`)** | **CORREGIDO** |
| mTLS estricto sin certificado | `curl -sk https://127.0.0.1:8443/health` | Handshake rechazado (`HTTP:000`) | **PASS** |
| mTLS estricto con CA no confiable | `--cert other_client.crt` | Handshake rechazado (`HTTP:000`) | **PASS** |
| mTLS estricto con certificado válido | `--cert client.crt --key client.key` | `HTTP 200` (`{"ok":true,...}`) | **PASS** |

---

## 2. Hallazgos y vulnerabilidades / bugs detectados

### Hallazgo 1 (Bug Crítico de Disponibilidad — **CORREGIDO**)
- **Archivo**: [src/tls/server.zig](file:///home/sweb/z-server/src/tls/server.zig#L135-L200)
- **Descripción**: Al probar HTTPS estándar (`client_ca_path: null`), `z-server` rechazaba **todas** las peticiones con `401 {"error":"invalid_client_certificate"}` y registraba `warning: Rejecting client cert with x509 error: -1431655766` (`0xAAAAAAAA`, memoria de pila `undefined` en modo Debug).
- **Causa raíz**: `x509_ctx` se declaraba como `undefined` y `initServerConnection` no lo inicializaba cuando `trust_anchors == null`, pero la línea 199 comprobaba `x509_ctx.err != 0` incondicionalmente.
- **Corrección aplicada**: Se inicializó `x509_ctx` con `std.mem.zeroes(c.br_x509_minimal_context)` y se restringió la comprobación a `if (self.tls_ctx.trust_anchors != null and x509_ctx.err != 0 and x509_ctx.err != c.BR_ERR_X509_OK)`.

### Hallazgo 2 (Riesgo Operacional en VPS — **Recomendación**)
- **Descripción**: Cuando `tls.enabled = true`, `z-server` mantiene abierto el listener HTTP plano (`server.bind`, por defecto `0.0.0.0:8080`). Si en una VPS se deja `0.0.0.0:8080` sin firewall, un atacante externo puede conectarse directamente al puerto `8080` y **evitar por completo** el terminador TLS y la validación mTLS.
- **Recomendación**: En producción con `tls.enabled = true`, configurar siempre `"server": { "bind": "127.0.0.1:8080" }` y cerrar el puerto `8080` en el firewall (`ufw` / `nftables`).

### Hallazgo 3 (Modelo de hilos TLS en VPS de 1 vCPU / 2 GB RAM)
- **Descripción**: En [src/tls/server.zig](file:///home/sweb/z-server/src/tls/server.zig), cada conexión TLS entrante reserva buffers en pila (`iobuf` ~33 KB + `req_buf` 64 KB + `resp_buf` 64 KB ≈ **161 KB/conexión**), limitado por `tls.max_conns` (por defecto `256` ≈ ~41 MB, pero configurable a `1024` ≈ ~165 MB + stacks de hilos del SO).
- **Recomendación**: En VPS de 1 vCPU / 2 GB RAM, mantener `tls.max_conns` entre `128` y `256` (o colocar `Caddy`/`Nginx` delante si se esperan miles de conexiones TLS keep-alive simultáneas).

---

## 3. Verificación post-corrección

- `zig build`: compilación exitosa.
- `curl -sk --tlsv1.2 https://127.0.0.1:8443/health` (sin mTLS): `200 OK`.
- `curl -sk --tlsv1.2 --cert loadtest/tls/client.crt --key loadtest/tls/client.key https://127.0.0.1:8443/health` (mTLS estricto): `200 OK`.
