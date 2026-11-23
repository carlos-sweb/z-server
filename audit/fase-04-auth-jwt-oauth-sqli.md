# Informe de Auditoría — Fase 4: Cookies `HttpOnly`/CSRF, JWT Asimétrico, OAuth 2.0 PKCE y SQLi

- **Fecha**: 2026-11-23
- **Objetivo**: Auditar desde el exterior los controles de autenticación y autorización de la API: Cookies `HttpOnly` + CSRF, JWT (`EdDSA` + JWKS, `alg: none`, *algorithm confusion*), OAuth 2.0 Authorization Code + PKCE (Open Redirect, `plain`, replay) e inyección SQL sobre SQLite/JSON1.
- **Herramientas utilizadas**: `python3` (cliente HTTP con `CookieJar`, generación de JWTs manipulados, pruebas OAuth PKCE y sondas SQLi), `z-server create-oauth-client`.

---

## 1. Pruebas ejecutadas y resultados

| Categoría | Vector probado | Resultado observado | Estado |
| :--- | :--- | :--- | :--- |
| **Cookies** | Atributos tras `POST /auth/login` | `zs_session` con `HttpOnly=True`; `zs_csrf` con `HttpOnly=False` | **PASS** |
| **CSRF** | `POST /items` con cookie sin `X-CSRF-Token` | `403 {"error":"csrf_invalid"}` | **PASS** |
| **CSRF** | `POST /items` con `X-CSRF-Token` manipulado | `403 {"error":"csrf_invalid"}` | **PASS** |
| **CSRF** | `POST /items` con `X-CSRF-Token` válido | `201 {"id":1}` | **PASS** |
| **CSRF** | `POST /auth/logout` sin `X-CSRF-Token` / con token válido | `403` sin CSRF; `200 {"revoked":true}` con CSRF; `/whoami` posterior → `401` | **PASS** |
| **JWKS** | `GET /.well-known/jwks.json` | `200`, `kty: OKP`, `crv: Ed25519`, sin parámetro privado `d` | **PASS** |
| **JWT** | Token manipulado con `{"alg":"none"}` | `401 Unauthorized` | **PASS** |
| **JWT** | *Algorithm Confusion* (`HS256` firmado usando la clave pública `x` de `EdDSA`) | `401 Unauthorized` | **PASS** |
| **JWT** | Token `EdDSA` legítimo en `GET /items` | `200 OK` | **PASS** |
| **OAuth PKCE** | `redirect_uri=https://evil.local/steal` no registrado | `400` sin cabecera `Location` (sin Open Redirect) | **PASS** |
| **OAuth PKCE** | Downgrade a `code_challenge_method=plain` | `302` con `?error=invalid_request&state=s1` | **PASS** |
| **OAuth PKCE** | Canje `authorization_code` (`x-www-form-urlencoded`) + `S256` | `200` con `access_token` | **PASS** |
| **OAuth PKCE** | Reuso (*replay*) del mismo `zs_code_...` | `400 {"error":"invalid_grant"}` | **PASS** |
| **SQLi** | `GET /items/:id` con `' OR '1'='1`, `DROP TABLE`, `UNION SELECT` | `400` en todos (validación estricta `u32`) | **PASS** |
| **SQLi** | `POST /items` con payload SQLi en JSON (`name` / `payload`) | Almacenado como texto/JSON literal (`201 {"id":2}`), sin ejecución SQL | **PASS** |

---

## 2. Conclusión de Fase 4

Todos los controles evaluados en **Cookies `HttpOnly` + CSRF**, **JWT (`EdDSA` / JWKS)**, **OAuth 2.0 + PKCE (`S256`)** y **SQLite parametrizado + JSON1** respondieron conforme al estándar esperado sin vulnerabilidades explotables detectadas.

### Nota operativa
- En esta prueba se usó `cookie_secure: false` por ser `http://127.0.0.1:8080` local. En producción sobre HTTPS debe mantenerse `"cookie_secure": true` y `"require_https": true`.
