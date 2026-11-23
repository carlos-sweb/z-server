# Multi-Factor Authentication (TOTP RFC 6238)

`z_server_users` provides built-in TOTP (Time-based One-Time Password, [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)) two-factor authentication and single-use recovery codes in pure Zig.

## Flow

1. **Setup (`POST /auth/mfa/setup`)** — Authenticated user requests setup. Returns:
   - `secret`: Base32 secret
   - `otpauth_uri`: `otpauth://totp/<issuer>:<email>?secret=...` for QR code generation
   - `recovery_codes`: 8 single-use `XXXX-XXXX` backup codes (stored hashed with HMAC-SHA256)
2. **Confirm (`POST /auth/mfa/confirm`)** — User submits `{"code": "123456"}` from their authenticator app to enable 2FA.
3. **Login Challenge (`POST /auth/login`)** — When 2FA is enabled, `/auth/login` does **not** issue a session yet; it returns:
   ```json
   { "mfa_required": true, "mfa_token": "zs_mfa_..." }
   ```
4. **Verify (`POST /auth/mfa/verify`)** — Client submits `{"mfa_token": "zs_mfa_...", "code": "123456"}` (or a recovery code) to receive the `zs_session` cookie/session.
5. **Disable (`POST /auth/mfa/disable`)** — Authenticated user disables TOTP.

## Advantages, Limitations & Security Warnings

- **Advantages:** Pure Zig HMAC-SHA1/Base32, 30-second step replay protection (`last_totp_step`), 5-attempt cap per `mfa_token` (5-minute TTL), and single-use recovery codes.
- **Limitations:** Currently uses `SHA1` (6 digits, 30s period) for maximum compatibility with Google Authenticator, Authy, 1Password, and Bitwarden.

> [!CAUTION]
> - **Store recovery codes safely:** Recovery codes are returned only once during `/auth/mfa/setup` and stored as HMAC hashes.
> - **Protect `Z_SERVER_SESSION_PEPPER`:** Recovery codes and `mfa_token` hashes rely on `Z_SERVER_SESSION_PEPPER`.
