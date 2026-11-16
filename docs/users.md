# User Authentication (`z_server_users`)

*Introduced in v1.1.0.*

`z_server_users` provides human user authentication and account management for `z-server`. It enables user registration, Argon2id password hashing, and user credential validation, forming the foundation of human identity within `z-server`.

> **Note:** Phase 1 implements user registration and Argon2id credential storage. Session management, login (`POST /auth/login`), logout, and token transports (Bearer / Cookie) are introduced in Phase 2.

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
    "max_password_length": 128
  }
}
```

### Configuration Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `false` | Enables user endpoints and SQLite `users` table initialization |
| `password_memory_kib` | `u32` | `19456` | Argon2id memory cost in KiB (19 MiB default, OWASP recommended minimum) |
| `password_iterations` | `u32` | `2` | Argon2id time cost (iterations) |
| `password_parallelism` | `u32` | `1` | Argon2id parallelism lanes |
| `min_password_length` | `u8` | `12` | Minimum password length in bytes (NIST SP 800-63B recommendation) |
| `max_password_length` | `u16` | `128` | Maximum password length in bytes (protects against hashing DoS) |

---

## Password Policy & Cryptography

Following **NIST SP 800-63B** guidelines:
- **No arbitrary composition rules:** Users are not forced to mix uppercase, numbers, or symbols. Length is the primary determinant of entropy.
- **Length limits:** Passwords must be between 12 and 128 characters.
- **Argon2id Hashing:** Uses Zig standard library's `std.crypto.pwhash.argon2` with unique 16-byte CSPRNG salts per password. Hashes are encoded in standard PHC format (`$argon2id$v=19$m=19456,t=2,p=1$...`).

---

## HTTP API

### Register Account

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
  - `{"error": "missing_body"}` — Request body is missing or empty.
  - `{"error": "invalid_json"}` — Body cannot be parsed as JSON.
  - `{"error": "missing_email"}` — Email field omitted.
  - `{"error": "missing_password"}` — Password field omitted.
  - `{"error": "invalid_email"}` — Email fails formatting or length checks (>254 chars).
  - `{"error": "invalid_password"}` — Password length < 12 or > 128 bytes.
- `409 Conflict`:
  - `{"error": "email_already_registered"}` — The email is already registered (case-insensitive).

---

## SQLite Database Schema

When `users.enabled = true`, the following table and unique index are automatically initialized in SQLite WAL mode:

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
```
