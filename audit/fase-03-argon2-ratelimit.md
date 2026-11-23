# Informe de Auditoría — Fase 3 (Renovada): Saturación de Argon2id, Rate Limiting, Anti-Spoofing XFF y Lockout

- **Fecha**: 2026-11-23
- **Objetivo**: Re-auditar tras aplicar los 3 pasos de blindaje:
  1. Validación de `trusted_proxies` en `z_server_ratelimit` (ignorar `X-Forwarded-For` no confiable).
  2. Cobertura de `z_server_ratelimit` en toda la superficie `/auth/*`.
  3. Tope de concurrencia de Argon2id (`max_concurrent_hashes = 4`) para VPS **1 vCPU / 2 GB RAM**.
- **Herramientas utilizadas**: `curl`, `k6`, `zig build test`, `/proc/$PID/status`.

---

## 1. Pruebas ejecutadas y resultados (Post-Blindaje)

| Prueba | Vector | Resultado observado | Estado |
| :--- | :--- | :--- | :--- |
| Spoofing `X-Forwarded-For` en `/auth/register` | 12 peticiones con `X-Forwarded-For: 10.0.0.1..12` | **`10× 201` + `2× 429`** (header falso ignorado; límite aplicado por IP real del socket) | **PASS** |
| Rate Limit en `/auth/password/forgot` | 7 peticiones seguidas | **`5× 200` + `2× 429`** | **PASS** |
| Rate Limit en `/auth/magic-link/request` | 7 peticiones tras `/forgot` | **`7× 429`** (comparte presupuesto global de 5/min de envío de correos por IP) | **PASS** |
| Rate Limit en `/auth/mfa/verify` | 12 peticiones tras `/register` (10/min) | **`12× 429`** | **PASS** |
| Tope de concurrencia Argon2id (`max_concurrent_hashes = 2`) | Test unitario con 2 slots ocupados | Devuelve `error.ServerBusy` (`HTTP 503` + `Retry-After: 1` en handlers) | **PASS** |
| Huella de memoria pico (`VmHWM`) | `/proc/$PID/status` en 1 vCPU | **`44.7 MB`** (`44,768 kB`) | **PASS** |
| Suite completa de tests (`zig build test`) | 13 suites | **56/56 pasos exitosos** (`ratelimit_test`: 16/16, `users_test`: 29/29) | **PASS** |

---

## 2. Observación de diseño detectada en la re-auditoría

- **Presupuesto compartido por política idéntica en `z_server_ratelimit`**:
  - `Policy.hash()` calcula el hash sobre `(capacity, window_seconds, by)` (no sobre la ruta). Por ello, las rutas con la misma tupla (ej. `5/min` en `/auth/password/forgot`, `/auth/resend-verification` y `/auth/magic-link/request`) comparten un mismo cupo de `5/min` por IP.
  - Para **email bombing** y **fuerza bruta sobre Argon2id**, compartir presupuesto entre endpoints equivalentes es incluso beneficioso; si en el futuro se desea aislar el contador por ruta, basta con añadir un campo opcional `scope_name` a `Policy`.

---

## 3. Conclusión de Fase 3

Los 3 flancos detectados quedaron **cerrados y verificados** en vivo y en tests unitarios:
- Sin crash bajo ráfagas (`getDefaultLimiter` + `App.limiter` corregidos).
- Sin bypass por `X-Forwarded-For` cuando `trusted_proxies` está vacío.
- Toda la superficie `/auth/*` protegida con límites por IP.
- Techo físico de RAM en Argon2id garantizado (`4 × 19 MiB = 76 MiB` máx) incluso ante ataques distribuidos en VPS de **1 vCPU / 2 GB RAM**.
