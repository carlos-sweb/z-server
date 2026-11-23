# Configuration Guide

`z-server` supports configuration via JSON file, environment variables, or default fallbacks (100% backward-compatible with v0.2.0).

## Usage

Specify the config file path via CLI flag `--config` (or `-c`) or via the `Z_SERVER_CONFIG` environment variable:

```bash
# Using CLI flag
./zig-out/bin/z-server --config /etc/z-server/config.json
./zig-out/bin/z-server -c ./docs/config.dev.json

# Using environment variable
Z_SERVER_CONFIG=/etc/z-server/config.json ./zig-out/bin/z-server
```

If no configuration file is specified, `z-server` operates with built-in v0.2.0 defaults.

## Configuration Schema

The JSON configuration format has the following top-level structure:

```json
{
  "$schema_version": 2,
  "server": {
    "bind": "0.0.0.0:8080",
    "handler_threads": 16,
    "max_body_size": 65536
  },
  "sqlite": {
    "path": "data/app.db",
    "pool_size": 16,
    "synchronous": "NORMAL",
    "busy_timeout_ms": 5000
  },
  "cache": {
    "nshards": 512,
    "default_ttl_s": 60,
    "max_value_bytes": 32768
  },
  "tls": {
    "enabled": false,
    "bind": "0.0.0.0:8443",
    "cert_path": null,
    "key_path": null,
    "client_ca_path": null,
    "require_client_cert": false,
    "alpn": ["http/1.1"],
    "min_version": "1.2",
    "max_conns": 256
  },
  "auth": {
    "enabled": true,
    "require_https": true,
    "trusted_proxies": []
  },
  "jwt": {
    "enabled": false,
    "ttl_seconds": 900,
    "require_https": true,
    "denylist_cache_ttl_seconds": 5,
    "algorithm": "HS256",
    "kid": "default",
    "jwks_enabled": false
  },
  "token": {
    "enabled": false,
    "endpoint_path": "/auth/token",
    "refresh_endpoint_path": "/auth/refresh",
    "rotate_refresh_on_refresh": true,
    "auth_code_enabled": false,
    "authorize_endpoint_path": "/auth/authorize",
    "auth_code_ttl_s": 120,
    "require_pkce": true,
    "allow_plain_pkce": false
  },
  "users": {
    "enabled": false,
    "password_memory_kib": 19456,
    "password_iterations": 2,
    "password_parallelism": 1,
    "min_password_length": 12,
    "max_password_length": 128,
    "session_ttl_s": 604800,
    "cookie_enabled": true,
    "cookie_name": "zs_session",
    "cookie_path": "/",
    "cookie_domain": null,
    "cookie_secure": true,
    "cookie_same_site": "lax",
    "csrf_enabled": true,
    "csrf_cookie_name": "zs_csrf",
    "csrf_header_name": "x-csrf-token"
  },
  "metrics": {
    "enabled": true,
    "path": "/metrics",
    "require_auth": false,
    "allowed_cidrs": ["127.0.0.1/32"]
  },
  "logging": {
    "level": "info"
  }
}
```

### Schema Versioning

- `$schema_version` (or `schema_version`): Version `2` supports modular auth extensions (mTLS, trusted proxies, token refresh rotation).

### Auth-Extend Configuration Fields (v1.0.1)

- `tls.client_ca_path`: Path to PEM certificate authority bundle for verifying client certificates in mutual TLS (mTLS).
- `tls.require_client_cert`: Boolean flag for mTLS. When `false` (optional mode), client certificates are verified if presented; when `true` (strict mode), clients without a valid certificate are rejected.
- `auth.trusted_proxies`: Array of CIDR blocks (e.g. `["127.0.0.1/32"]`) from which `X-Forwarded-For` client IP resolution is trusted to prevent header spoofing.
- `token.refresh_endpoint_path`: Custom URL path for OAuth 2.0 refresh endpoint (defaults to `"/auth/refresh"`).
- `token.rotate_refresh_on_refresh`: Boolean flag (default `true`) enabling automatic refresh token rotation upon token renewal.

### Relative Path Resolution

Relative paths specified for `sqlite.path`, `tls.cert_path`, and `tls.key_path` are automatically resolved relative to the directory containing the configuration file. For example, if `/etc/z-server/config.json` specifies `"cert_path": "certs/server.crt"`, it resolves to `/etc/z-server/certs/server.crt`. Absolute paths remain unchanged.

### Environment Variable Overrides

Environment variables take precedence over settings in the configuration file:

| Setting | Environment Variable | Accepted Values |
| :--- | :--- | :--- |
| `server.bind` | `Z_SERVER_BIND` | `127.0.0.1:PORT` or `0.0.0.0:PORT` |
| `server.handler_threads` | `Z_SERVER_HANDLER_THREADS` | Integer `1..128` |
| `sqlite.pool_size` | `Z_SERVER_SQLITE_POOL` | Integer `1..128` |
| `sqlite.synchronous` | `Z_SERVER_SQLITE_SYNCHRONOUS` | `OFF`, `NORMAL`, `FULL`, `EXTRA` |
| `auth.pepper` | `Z_SERVER_AUTH_PEPPER` | 64 hex chars or 44 base64 chars |
| `auth.trusted_proxies` | `Z_SERVER_TRUSTED_PROXIES` | Comma-separated IP/CIDR list |
| `jwt` secret | `Z_SERVER_JWT_SECRET` | Secret string (>= 32 bytes) |
| `users` session pepper | `Z_SERVER_SESSION_PEPPER` | 64 hex, 44 base64, or 43 base64url chars |

> **Security Note:** `Z_SERVER_TLS_CERT_PATH` and `Z_SERVER_TLS_KEY_PATH` are explicitly **prohibited** in environment variables to prevent certificate/key paths leaking through `/proc/$PID/environ`. Attempting to set them will cause immediate exit with `TlsPathsNotAllowedInEnv`.

### Validation Rules

- `schema_version`: Must be `<= 2`.
- `server.handler_threads`: Must be in range `1..128` if provided.
- `sqlite.pool_size`: Must be in range `1..128` if provided.
- `cache.nshards`: Must be in range `1..65535`.
- If `tls.enabled == true`:
  - `tls.cert_path` and `tls.key_path` are required.
  - The certificate file and private key file must exist and be readable.
  - If the private key file has world-readable permissions (`mode & 0o004 != 0`), a security warning is logged.
