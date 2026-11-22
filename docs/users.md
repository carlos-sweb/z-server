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
- **Global API Protection (`wrapAuth`):** When `users.enabled = true`, protected API endpoints (`/items`, `/items/:id`, and `/metrics` when `require_auth = true`) accept `Authorization: Bearer zs_sess_...` alongside API Keys and JWTs. Missing, expired, or revoked sessions are rejected with `401 Unauthorized`.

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
