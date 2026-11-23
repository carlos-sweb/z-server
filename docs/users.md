# User Authentication (`z_server_users`)

*Introduced in v1.1.0.*

`z_server_users` provides human user authentication and account management for `z-server`. It enables user registration, Argon2id password hashing, session management, and credential validation, forming the foundation of human identity within `z-server`.

---

## Configuration

Enable user authentication under the `users` section of `config.json` (Schema v2):

```json
{
  "$schema_version": 2,
  "users": {
    "enabled": true,
    "password_memory_kib": 19456,
    "password_iterations": 2,
    "password_parallelism": 1,
    "min_password_length": 12,
    "max_password_length": 128,
    "session_ttl_s": 604800
  }
}
```

### Configuration Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `false` | Enables user endpoints and SQLite `users` & `sessions` tables |
| `password_memory_kib` | `u32` | `19456` | Argon2id memory cost in KiB (19 MiB default, OWASP recommended minimum) |
| `password_iterations` | `u32` | `2` | Argon2id time cost (iterations) |
| `password_parallelism` | `u32` | `1` | Argon2id parallelism lanes |
| `min_password_length` | `u8` | `12` | Minimum password length in bytes (NIST SP 800-63B recommendation) |
| `max_password_length` | `u16` | `128` | Maximum password length in bytes (protects against hashing DoS) |
| `session_ttl_s` | `u32` | `604800` | Session lifetime in seconds (default: 7 days) |
| `cookie_enabled` | `bool` | `true` | Emit `HttpOnly` session cookie on login and accept `Cookie` auth |
| `cookie_name` | `string` | `"zs_session"` | Name of the `HttpOnly` session cookie |
| `cookie_path` | `string` | `"/"` | `Path` attribute for session and CSRF cookies |
| `cookie_domain` | `?string` | `null` | Optional `Domain` attribute (avoid broad domains unless required) |
| `cookie_secure` | `bool` | `true` | Sets `Secure` attribute (must be `true` in production HTTPS) |
| `cookie_same_site` | `string` | `"lax"` | `SameSite` policy: `"lax"`, `"strict"`, or `"none"` |
| `csrf_enabled` | `bool` | `true` | Enforces Signed Double-Submit CSRF protection on mutating cookie requests |
| `csrf_cookie_name` | `string` | `"zs_csrf"` | Name of the JS-readable CSRF cookie |
| `csrf_header_name` | `string` | `"x-csrf-token"` | HTTP header name checked against the CSRF cookie |

### Environment Variables

| Variable | Required | Description |
| :--- | :--- | :--- |
| `Z_SERVER_SESSION_PEPPER` | **Yes** (when `users.enabled=true`) | Secret 32-byte pepper for HMAC-SHA256 session token hashing. Must be distinct from `Z_SERVER_AUTH_PEPPER`. Accepted formats: 64 hex chars, 44 base64 chars, 43 base64url chars. |

> **Fail-Fast (C3):** If `users.enabled=true` and `Z_SERVER_SESSION_PEPPER` is unset or empty, `z-server` logs `Z_SERVER_SESSION_PEPPER is required when users.enabled=true. Generate with: openssl rand -hex 32` and exits immediately with code `1`.

---

## Session Architecture & Security

- **Opaque Session Tokens:** Generated using 32 cryptographically secure random bytes encoded with Base64URL (no padding) prefixed with `zs_sess_` (51 chars total).
- **HMAC-SHA256 Hashing:** Raw session IDs are never stored in the database. Only HMAC-SHA256 digests computed with `Z_SERVER_SESSION_PEPPER` are persisted (`session_hash`). A database leak does not expose active session tokens.
- **Session Fixation Prevention (C1):** Every login strictly issues a fresh server-generated `session_id`. Client-provided session identifiers are never reused or accepted.
- **Activity Throttling (C4):** `last_used_at` timestamps in SQLite are throttled to update at most once per 60 seconds per session, avoiding write contention.
- **Global API Protection (`wrapAuth`):** When `users.enabled = true`, protected API endpoints (`/items`, `/items/:id`, and `/metrics` when `require_auth = true`) accept `Authorization: Bearer zs_sess_...` or the `zs_session` `HttpOnly` cookie alongside API Keys and JWTs. Missing, expired, or revoked sessions are rejected with `401 Unauthorized`.
- **Cookie Sessions + Signed Double-Submit CSRF:** When `cookie_enabled = true`, `POST /auth/login` sets `zs_session` (`HttpOnly`, `Secure`, `SameSite=Lax`) and `zs_csrf` (`HttpOnly=false`, bound via HMAC-SHA256 to the active `session_id`). Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated by cookie must include a matching `X-CSRF-Token` header; otherwise `z-server` rejects them with `403 Forbidden` (`{"error": "csrf_invalid"}`).

---

## Using Cookie Sessions & CSRF in Browsers

1. **Login (`POST /auth/login`)**: Include `credentials: "same-origin"` (or `"include"` for cross-origin with CORS). The server sets `zs_session` (`HttpOnly`) and `zs_csrf`.
2. **Safe reads (`GET /auth/whoami`, `GET /items`)**: The browser sends `zs_session` automatically. No `X-CSRF-Token` header is required.
3. **Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`, `POST /auth/logout`)**: Read the `zs_csrf` cookie in JavaScript and send it in the `X-CSRF-Token` header:

```javascript
function getCookie(name) {
  const prefix = name + "=";
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) return decodeURIComponent(trimmed.slice(prefix.length));
  }
  return "";
}

await fetch("/items", {
  method: "POST",
  credentials: "same-origin",
  headers: {
    "Content-Type": "application/json",
    "X-CSRF-Token": getCookie("zs_csrf"),
  },
  body: JSON.stringify({ name: "item", payload: { ok: true } }),
});
```

4. **Refreshing the CSRF token (`GET /auth/csrf`)**: Authenticated clients can call `GET /auth/csrf` to rotate/obtain a fresh CSRF token bound to their active session.

---

## Advantages, Limitations & Security Warnings

### Advantages
- **XSS Token Theft Mitigation:** Because `zs_session` is `HttpOnly`, malicious JavaScript cannot read or exfiltrate the raw session token via `document.cookie` or `localStorage`.
- **CSRF Protection Without Extra DB State:** The CSRF token is cryptographically bound to `session_hash` using `Z_SERVER_SESSION_PEPPER` (HMAC-SHA256) and verified in constant time, preventing subdomain cookie-tossing attacks without extra database writes.
- **Dual Client Support:** Browser apps use `HttpOnly` cookies + CSRF, while CLI/mobile/API clients can continue using `Authorization: Bearer zs_sess_...` without CSRF friction.

### Limitations
- **XSS Still Allows Authenticated Actions:** `HttpOnly` prevents *stealing* the session token, **not** executing requests from within an infected page (an XSS payload can still read `zs_csrf` and issue `fetch()` calls). Always enforce a strict Content Security Policy (CSP) and sanitize HTML output.
- **No Built-in CORS Middleware:** If your frontend is served from a different origin, `SameSite=None; Secure` requires proper CORS headers (`Access-Control-Allow-Credentials: true` and an explicit `Access-Control-Allow-Origin`, never `*`) at your reverse proxy or handler layer.
- **Plaintext HTTP Local Development:** Browsers reject `Secure` cookies on non-HTTPS origins (though most modern browsers treat `127.0.0.1` / `localhost` as trustworthy). Set `cookie_secure: false` only for local HTTP development.

### Security Alerts (Misuse Warnings)
> [!CAUTION]
> - **NEVER set `cookie_secure: false` in production:** Session and CSRF cookies would be transmitted in plaintext over HTTP, exposing active sessions to network sniffing (MitM).
> - **NEVER disable `csrf_enabled: false` when `cookie_enabled: true`:** Without CSRF validation, any third-party site could trigger state-changing requests (`POST`/`PUT`/`DELETE`) using the user's ambient session cookie.
> - **NEVER use `SameSite=None` without `cookie_secure: true`:** Modern browsers reject it, and `z-server` fails startup validation (`SameSiteNoneRequiresSecure`). Prefer `SameSite=Lax` or `SameSite=Strict`.
> - **Avoid setting a broad `cookie_domain` (e.g., `.example.com`)** unless strictly required: untrusted subdomains could otherwise share or overwrite cookies.

---

## Account Lifecycle, Lockout & Rate Limiting

- **Email Verification**: `POST /auth/verify-email` and `POST /auth/resend-verification` (single-use `zs_tok_...` tokens). Set `require_verified_email: true` to block login (`403 email_not_verified`) until confirmed.
- **Password Reset**: `POST /auth/password/forgot` (uniform `200 {"ok":true}` anti-enumeration response) and `POST /auth/password/reset` (atomically consumes token, hashes new password with Argon2id, unlocks account, and **revokes all active sessions**).
- **Brute-Force Protection**:
  - IP rate limiting via `z_server_ratelimit` on `POST /auth/login` (`login_rate_limit_per_min`, default `15`) and `POST /auth/register` (`register_rate_limit_per_min`, default `10`).
  - Progressive account lockout (`lockout_max_attempts`, `lockout_base_seconds`): returns `429 account_locked` with exponential backoff after consecutive failed logins.
- **Related Guides**: [docs/mfa.md](mfa.md) (TOTP 2FA), [docs/passwordless.md](passwordless.md) (WebAuthn & Magic Links), [docs/oidc.md](oidc.md) (OIDC / SSO).

---

## HTTP API

### 1. Register Account

Creates a new user account with normalized email and hashed password.

- **Method:** `POST`
- **Path:** `/auth/register`
- **Auth:** Public
- **Headers:** `Content-Type: application/json`

#### Request Body

```json
{
  "email": "user@example.com",
  "password": "mySecurePassword123"
}
```

#### Response: `201 Created`

```json
{
  "user_id": 1,
  "email": "user@example.com"
}
```

#### Errors

- `400 Bad Request`:
  - `{"error": "invalid_json"}` — Body missing or invalid JSON.
  - `{"error": "missing_email"}` — Email field omitted.
  - `{"error": "missing_password"}` — Password field omitted.
  - `{"error": "invalid_email"}` — Email fails formatting or length checks (>254 chars).
  - `{"error": "invalid_password"}` — Password length < 12 or > 128 bytes.
- `409 Conflict`:
  - `{"error": "email_already_registered"}` — The email is already registered (case-insensitive).

---

### 2. Login

Authenticates user credentials and issues a fresh session token.

- **Method:** `POST`
- **Path:** `/auth/login`
- **Auth:** Public
- **Headers:** `Content-Type: application/json`

#### Request Body

```json
{
  "email": "user@example.com",
  "password": "mySecurePassword123"
}
```

#### Response: `200 OK`

```json
{
  "session_id": "zs_sess_abcdef123456...",
  "user_id": 1,
  "expires_at": 1700604800
}
```

#### Errors

- `400 Bad Request`:
  - `{"error": "invalid_json"}` — Missing body or invalid JSON.
  - `{"error": "missing_email"}` — Missing email field.
  - `{"error": "missing_password"}` — Missing password field.
- `401 Unauthorized`:
  - `{"error": "invalid_credentials"}` — Invalid email or password.
  - `{"error": "account_disabled"}` — The user account is disabled.

---

### 3. Logout

Invalidates an active session token.

- **Method:** `POST`
- **Path:** `/auth/logout`
- **Headers:** `Authorization: Bearer <session_id>`

#### Response: `200 OK`

```json
{
  "revoked": true
}
```

#### Errors

- `401 Unauthorized`:
  - `{"error": "missing_token"}` — Missing `Authorization: Bearer` header.
  - `{"error": "invalid_session"}` — Session not found or already revoked.

---

### 4. Who Am I (`whoami`)

Returns identity details for the authenticated session owner.

- **Method:** `GET`
- **Path:** `/auth/whoami`
- **Headers:** `Authorization: Bearer <session_id>`

#### Response: `200 OK`

```json
{
  "user_id": 1,
  "email": "user@example.com",
  "created_at": 1700000000
}
```

#### Errors

- `401 Unauthorized`:
  - `{"error": "unauthorized"}` — Missing, expired, or revoked session token, or disabled user.

---

## SQLite Database Schema

When `users.enabled = true`, the following tables and indexes are automatically initialized in SQLite WAL mode:

```sql
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_hash TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT (unixepoch()),
    revoked INTEGER NOT NULL DEFAULT 0,
    ip_address TEXT,
    user_agent TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_hash ON sessions(session_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
```
