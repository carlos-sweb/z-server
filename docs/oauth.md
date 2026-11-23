# OAuth 2.0 Client Credentials Grant (`POST /auth/token`)

The `z_server_token` module implements the OAuth 2.0 Client Credentials Grant defined in [RFC 6749 §4.4](https://datatracker.ietf.org/doc/html/rfc6749#section-4.4). It allows clients to exchange long-lived API keys for short-lived, signed JWT access tokens (default 900 seconds / 15 minutes).

---

## Architecture & Integration

`z_server_token` orchestrates `z_server_auth` (API key verification) and `z_server_jwt` (HS256 JWT issuance) while remaining cleanly decoupled:

```
+------------------------------------------------------------------------+
| Client Request: POST /auth/token                                      |
| Headers: Authorization: Bearer <api_key> (or X-API-Key)                |
| Body: {"grant_type": "client_credentials", "scope": "..."}             |
+------------------------------------------------------------------------+
                               |
                               v
                     [ Rate Limit by IP ] (30 req/min)
                               |
                               v
               [ Validate API Key (z_server_auth) ]
                               |
                               v
                   [ Rate Limit by API Key ID ] (60 req/min)
                               |
                               v
           [ Validate Downscoping (requested ⊆ granted) ]
                               |
                               v
                 [ Issue HS256 JWT (z_server_jwt) ]
                               |
                               v
+------------------------------------------------------------------------+
| 200 OK                                                                 |
| Cache-Control: no-store, Pragma: no-cache                              |
| {"access_token": "...", "token_type": "Bearer", "expires_in": 900}     |
+------------------------------------------------------------------------+
```

---

## Endpoint Contract

- **Endpoint**: `POST /auth/token` (configurable via `token.endpoint_path`)
- **Authentication**: Accepts API key via:
  1. `Authorization: Bearer <zs_live_... | zs_test_...>`
  2. `X-API-Key: <key>`
  3. JSON body `{"api_key": "<key>", ...}`
- **Request Body (JSON)**:
  - `grant_type` *(string, optional)*: Must be `"client_credentials"`. Defaults to `"client_credentials"` if omitted.
  - `scope` *(string, optional)*: Space- or comma-separated list of scopes to request. Must be a subset of the API key's assigned scopes (downscoping). Defaults to inheriting all scopes of the API key.

---

## RFC 6749 Compliance Notes

1. **Client Credentials Grant (§4.4)**: Authorizes confidential clients directly using client credentials (API keys).
2. **Scope Downscoping (§4.4.2)**: Clients may request a smaller set of permissions than the full set permitted by the API key. If any requested scope exceeds what the key possesses, the server rejects the request with HTTP 400 and `error: invalid_scope`.
3. **Refresh Tokens (§1.5, §4.4.3, §6)**: In addition to the access token, `POST /auth/token` issues an opaque refresh token (7-day default TTL) for token renewal and defensive token rotation via `POST /auth/refresh`.
4. **Cache Prevention (§5.1)**: Responses include `Cache-Control: no-store` and `Pragma: no-cache` headers.
5. **Standardized Error Format (§5.2)**: Error responses return JSON containing `{"error": "<error_code>"}`.

---

## Rate Limiting Behavior

The token endpoint features built-in dual-tier rate limiting:
- **Per IP**: 30 requests per minute.
- **Per API Key**: 60 requests per minute.

### Implementation:
- **Storage**:
  - When `z_server_cache` (Pogocache) is available, counts are tracked in cache with keys formatted as `ratelimit:<scope>:<id>:<bucket>`.
  - When cache is null, an in-memory `std.AutoHashMap` fallback is used with thread-safe locking and periodic cleanup (entries expired past 60s are purged).
- **Algorithm**: Fixed window with 60-second buckets (`window_s = 60`).
- **Limitation**: As with standard fixed window algorithms, a client may burst up to 2x the limit across the boundary of two consecutive windows (e.g., at second 59 and second 61). For higher precision, global sliding window rate limiting is recommended.

When a client exceeds the limit:
- Status: `429 Too Many Requests`
- Header: `Retry-After: 60`
- Body: `{"error":"rate_limited"}`

---

## Curl Examples

### 1. Successful Token Exchange (200 OK)

```bash
curl -s -X POST http://127.0.0.1:8080/auth/token \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"client_credentials"}' | jq .
```

Response:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "items:read items:write"
}
```

### 2. Scope Downscoping (200 OK)

Request a token with only `items:read` when the API key has `items:read items:write`:

```bash
curl -s -X POST http://127.0.0.1:8080/auth/token \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"client_credentials", "scope":"items:read"}' | jq .
```

Response:
```json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "items:read"
}
```

### 3. Invalid Scope (400 Bad Request)

Requesting scopes not granted to the API key:

```bash
curl -si -X POST http://127.0.0.1:8080/auth/token \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"scope":"admin:drop"}'
```

Response:
```http
HTTP/1.1 400 Bad Request
Content-Type: application/json;charset=UTF-8

{"error":"invalid_scope"}
```

### 4. Unsupported Grant Type (400 Bad Request)

```bash
curl -si -X POST http://127.0.0.1:8080/auth/token \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"password"}'
```

Response:
```http
HTTP/1.1 400 Bad Request
Content-Type: application/json;charset=UTF-8

{"error":"unsupported_grant_type"}
```

### 5. Missing or Invalid Client Credentials (401 Unauthorized)

```bash
curl -si -X POST http://127.0.0.1:8080/auth/token \
  -d '{}'
```

Response:
```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="z-server", error="invalid_client"
Content-Type: application/json;charset=UTF-8

{"error":"invalid_client"}
```

### 6. Rate Limit Exceeded (429 Too Many Requests)

```bash
for i in $(seq 1 35); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -X POST http://127.0.0.1:8080/auth/token \
    -H "Authorization: Bearer $KEY"
done
```

Response starting from the 31st request:
```http
HTTP/1.1 429 Too Many Requests
Retry-After: 60
Content-Type: application/json;charset=UTF-8

{"error":"rate_limited"}
```

---

## Refresh Token Rotation (`POST /auth/refresh`)

*Introduced in v1.0.1.* The `POST /auth/refresh` endpoint exchanges a valid refresh token for a newly issued access token and (when rotation is enabled) a new refresh token.

### Lifecycle & Flow:
1. **Initial Grant**: `POST /auth/token` returns both an `access_token` (short-lived, e.g. 15 min) and a `refresh_token` (opaque string, 7-day TTL).
2. **Resource Access**: The client uses `access_token` until expiration.
3. **Token Refresh**: Client calls `POST /auth/refresh` with `{"refresh_token": "..."}` to obtain a new `access_token` and a new rotated `refresh_token`.
4. **Credential Replacement**: The client replaces both stored tokens. The previous `refresh_token` is immediately revoked in SQLite (`revoked = 1`), preventing replay attacks.

### Configuration:
In `config.json`:
```json
"token": {
  "enabled": true,
  "endpoint_path": "/auth/token",
  "refresh_endpoint_path": "/auth/refresh",
  "rotate_refresh_on_refresh": true,
  "rate_limit_ip_per_min": 30,
  "rate_limit_key_per_min": 60
}
```
> **Security Note**: Rotation is enabled by default (`rotate_refresh_on_refresh: true`). If set to `false`, the current refresh token remains valid until expiration and can be reused. Reference: [RFC 6749 §1.5, §6](https://datatracker.ietf.org/doc/html/rfc6749#section-6).

### Curl Example:
```bash
# 1. Obtain initial access + refresh tokens
RESP=$(curl -s -X POST http://127.0.0.1:8080/auth/token \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"client_credentials"}')
REFRESH=$(echo $RESP | jq -r .refresh_token)

# 2. Refresh the session
curl -s -X POST http://127.0.0.1:8080/auth/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}" | jq .
```

Response:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "Q_D14G0b-G5jXkK9mFp...",
  "scope": "items:read items:write"
}
```

---

## Token Revocation via CLI

To immediately revoke a token before its expiration, extract the `jti` from the token and use the `revoke-jwt` subcommand:

```bash
# Decode JWT payload to get jti
JTI=$(echo "$TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq -r .jti)

# Revoke via CLI
./zig-out/bin/z-server revoke-jwt "$JTI"
# Output: revoked jti: <jti>
```

The `jti` is inserted into SQLite table `revoked_jwt` and cached in Pogocache. Subsequent API calls with this token are rejected with `HTTP 401 Unauthorized`.

---

## Authorization Code + PKCE (RFC 7636)

For interactive web apps (SPAs), mobile apps, and native CLIs, `z-server` supports **OAuth 2.0 Authorization Code with PKCE (`S256`)** integrated with `z_server_users` sessions and `z_server_jwt`.

### 1. Configuration

Enable `auth_code_enabled` under `token` (requires `token.enabled`, `jwt.enabled`, and `users.enabled` to be `true`):

```json
"token": {
  "enabled": true,
  "endpoint_path": "/auth/token",
  "refresh_endpoint_path": "/auth/refresh",
  "rotate_refresh_on_refresh": true,
  "auth_code_enabled": true,
  "authorize_endpoint_path": "/auth/authorize",
  "auth_code_ttl_s": 120,
  "require_pkce": true,
  "allow_plain_pkce": false
}
```

### 2. Register an OAuth Client via CLI

```bash
export Z_SERVER_JWT_SECRET="abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

# Public client (SPA / mobile, no client_secret, PKCE required)
./zig-out/bin/z-server create-oauth-client \
  --name "My SPA" \
  --redirect-uri "https://app.example.com/callback" \
  --scopes "items:read items:write"

# Confidential backend client (emits client_secret)
./zig-out/bin/z-server create-oauth-client \
  --name "Backend Web App" \
  --redirect-uri "https://web.example.com/callback" \
  --scopes "items:read" \
  --confidential
```

### 3. Flow Overview

1. **Client generates PKCE pair**:
   - `code_verifier`: 43–128 random chars from `[A-Za-z0-9\-._~]`.
   - `code_challenge = BASE64URL_NOPAD(SHA256(code_verifier))`.
2. **Authorization request (`GET /auth/authorize`)**:
   - Client navigates user to `/auth/authorize?response_type=code&client_id=...&redirect_uri=...&scope=items:read&state=...&code_challenge=...&code_challenge_method=S256`.
   - Requires an active `z_server_users` session (`zs_session` cookie or `Bearer`).
   - Non-trusted clients render an HTML consent form (`POST /auth/authorize` protected by CSRF); `--trusted` clients redirect immediately.
   - Server issues a single-use `zs_code_...` (TTL 120s) and responds `302` to `<redirect_uri>?code=...&state=...`.
3. **Token exchange (`POST /auth/token`)**:
   - Client sends `application/x-www-form-urlencoded` (or JSON) with `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, and `code_verifier`.
   - Server atomically consumes the code, verifies `SHA256(code_verifier) == code_challenge` in constant time, and returns `{ access_token, refresh_token, token_type, expires_in, scope }`.

### Advantages, Limitations & Security Alerts

- **Advantages:** Eliminates `client_secret` exposure in SPAs/mobile apps, prevents authorization code interception via `S256` PKCE, enforces atomic single-use codes, and prevents Open Redirector attacks by rejecting unregistered `redirect_uri` values without redirecting.
- **Limitations:** No dynamic client registration endpoint (`POST /register`); clients are registered via CLI (`create-oauth-client`). No OIDC `id_token` / `/.well-known/openid-configuration` yet.

> [!CAUTION]
> - **NEVER set `allow_plain_pkce: true` in production:** `plain` transmits the verifier in cleartext during authorization and provides no protection against code interception.
> - **NEVER disable `require_pkce: false` for public clients:** Without PKCE, any attacker intercepting the redirect URI can exchange the authorization code.
> - **Always generate and verify `state` on the client:** Omitting `state` exposes your client to Login CSRF attacks.
> - **Register exact `redirect_uri` values:** `z-server` enforces exact string matching; never use broad domains or unencrypted `http://` redirect URIs in production (except loopback `127.0.0.1` for local dev).
