# Passwordless Authentication: Passkeys (WebAuthn) & Magic Links

`z-server` provides pure-Zig passwordless authentication via **WebAuthn / Passkeys (FIDO2)** and **Magic Links**.

## 1. WebAuthn / Passkeys (`ES256` & `EdDSA`)

- `POST /auth/webauthn/register/options` — Authenticated user obtains a single-use 120s `challenge` and `rp_id`.
- `POST /auth/webauthn/register/verify` — Verifies `clientDataJSON` (`type`, `challenge`, `origin`), `authData` (`rpIdHash`, `UP` flag), parses the CBOR COSE public key (`ES256` P-256 or `EdDSA` Ed25519), and stores it in `webauthn_credentials`.
- `POST /auth/webauthn/login/options` — Issues a login `challenge`.
- `POST /auth/webauthn/login/verify` — Verifies `clientDataJSON`, `authData`, signature, and monotonic `sign_count` rollback protection, then issues a `zs_session`.

### Limitations
- Supports `ES256` (COSE `alg=-7`) and `EdDSA` (COSE `alg=-8`) keys (`attestation: "none"`). Hardware-specific attestation formats (`packed`, `tpm`, `apple`) are out of scope in pure Zig.

## 2. Magic Links

- `POST /auth/magic-link/request` — Always returns `200 {"sent": true}` (anti-enumeration) and generates a 10-minute single-use `zs_ml_...` token in `email_tokens`.
- `POST /auth/magic-link/verify` — Atomically consumes the token, marks `email_verified = 1`, and issues a `zs_session`.

## Security Warnings

> [!CAUTION]
> - **Configure `webauthn_rp_id` and `webauthn_origin` accurately:** WebAuthn phishing resistance depends on strict `origin` and `rpIdHash` verification.
> - **Do not downgrade `sign_count` checks:** Decreasing `sign_count` indicates a cloned authenticator and is rejected.
