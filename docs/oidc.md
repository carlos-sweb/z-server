# OpenID Connect (OIDC) & Social Login (`z_server_users.oidc`)

`z_server_users.oidc` provides Relying Party primitives for OpenID Connect (Google, GitHub, Microsoft, Keycloak) in pure Zig:

- **Discovery parsing**: `parseDiscoveryJson` parses `/.well-known/openid-configuration`.
- **Anti-CSRF & Anti-Replay**: `beginLogin` generates 32-byte CSPRNG `state`, `nonce`, and PKCE `S256` `code_verifier`/`code_challenge`, stored as HMAC-SHA256 hashes in `oidc_states` (5-minute TTL, single-use `consumeState`).
- **ID Token validation**: `validateIdTokenClaims` enforces `iss`, `aud`, `nonce`, and `exp`.
- **Federated Identity Linking**: `linkOrCreateUser` persists `(provider, subject)` in `user_identities` and only links to an existing local account when `email_verified == true`.

## Security Warnings

> [!CAUTION]
> - **Never link accounts by unverified email:** Linking an OIDC login to an existing local user when `email_verified` is `false` allows account takeover. `linkOrCreateUser` strictly requires `email_verified = true`.
> - **Always validate `state` and `nonce`:** `consumeState` atomically marks `state` as used so callbacks cannot be replayed.
