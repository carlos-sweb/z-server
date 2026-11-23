# Informe de Auditoría — Fase 2: HTTP Core, Parsing, Headers y DoS (`httpz` en 1 vCPU / 2 GB RAM)

- **Fecha**: 2026-11-23
- **Objetivo**: Evaluar la resistencia de `httpz` (`NonBlocking` con `epoll` + `ThreadPool`) frente a payloads gigantes, cabeceras malformadas, *HTTP Request Smuggling*, *Slowloris* y ráfagas de alta concurrencia restringiendo el servidor a **1 vCPU** (`taskset -c 0`).
- **Herramientas utilizadas**: `k6` (carga/estrés), `python3` (sondas TCP crudas para Slowloris, CL.TE smuggling y payloads/headers fuera de límite).

---

## 1. Pruebas ejecutadas y resultados

| Prueba | Vector | Resultado observado | Estado |
| :--- | :--- | :--- | :--- |
| Cuerpo mayor a `max_body_size` (128 KB > 64 KB) | `POST /items` con `Content-Length: 131072` | `HTTP/1.1 413` (rechazo inmediato sin asignar 128 KB) | **PASS** |
| *HTTP Request Smuggling* (`CL + TE`) | `Content-Length: 5` + `Transfer-Encoding: chunked` simultáneos | `HTTP/1.1 400` (rechazo estricto) | **PASS** |
| Método HTTP con byte nulo (`BAD\x00METHOD`) | Sonda TCP cruda | `HTTP/1.1 400` | **PASS** |
| Cabecera gigante (`X-Big: 40 KB`) | `GET /health` con header de 40,000 bytes | `HTTP/1.1 431` (*Request Header Fields Too Large*) | **PASS** |
| *Slowloris* (50 conexiones incompletas abiertas) | 50 sockets TCP sin `\r\n` final + petición legítima `/health` | `/health` respondió `200 OK` en **`2.64 ms`** | **PASS** |
| Ráfaga `k6` (200 VUs × 5s en 1 vCPU) | `taskset -c 0` + `handler_threads: 4` | **3,786.5 req/s** (19,102 req), **0.00% errores**, p95 `136.29 ms` | **PASS** |
| Huella de memoria bajo estrés (`200 VUs`) | `/proc/$PID/status` (`VmHWM` / `VmRSS`) | Pico **`21.3 MB`** (`21,388 kB`), RSS estable `20.4 MB` | **PASS** |

---

## 2. Análisis de comportamiento en VPS económica (1 vCPU / 2 GB RAM)

1. **Inmunidad práctica frente a Slowloris básico**:
   - Gracias al modelo `NonBlocking` (`epoll`) de `httpz`, las conexiones que aún no completaron `\r\n\r\n` no ocupan ninguno de los hilos de `handler_threads`, manteniendo la latencia de `/health` en `2.64 ms`.
   - **Nota operativa**: si un atacante abre miles de sockets incompletos hasta agotar `RLIMIT_NOFILE`, el sistema podría quedarse sin descriptores de archivo. Conviene mantener `LimitNOFILE=65535` y timeouts/límites de conexión en el proxy inverso o firewall (`connlimit`).
2. **Protección nativa contra Smuggling y Desbordamientos**:
   - `httpz` rechaza de fábrica la ambigüedad `Content-Length` + `Transfer-Encoding` (`400`), bytes nulos en el método (`400`), cabeceras sobredimensionadas (`431`) y cuerpos por encima de `max_body_size` (`413`).
3. **Consumo de recursos**:
   - Con 200 usuarios virtuales simultáneos en **1 solo núcleo** (y binario en modo Debug), `z-server` consumió apenas **21.3 MB de RAM** (~1% de los 2 GB de la VPS) sin un solo error HTTP.

---

## 3. Recomendaciones

- En producción con tráfico internet-facing, mantener `max_body_size` acotado (por defecto `65536` bytes) y `LimitNOFILE=65535` en systemd.
- En la **Fase 3** comprobaremos qué ocurre cuando esos mismos cientos de peticiones concurrentes golpean rutas con **Argon2id** (`/auth/login`, `/auth/register`) en **1 vCPU / 2 GB RAM**.
