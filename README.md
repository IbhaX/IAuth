# iAuth — IbhaX Identity Service

Standalone identity provider for the IbhaX ecosystem.

- Canonical user directory in PostgreSQL schema `identity`.
- Google identity linking and ecosystem-wide signed SSO session.
- WebAuthn passkeys stored in PostgreSQL.
- Session revocation and account status enforcement.
- Admin user directory and per-app legacy account links.
- Product data, subscriptions, memberships and app roles remain in each app's own schema.

Run with `uvicorn app.main:app --host 127.0.0.1 --port 8007`.

## Security model (v2)

- **Passwords**: scrypt (32 MiB, memory-hard) with transparent upgrade from legacy PBKDF2 at next sign-in; constant-time dummy verify for unknown accounts; policy + k-anonymity breached-password check (only a 5-char SHA-1 prefix leaves the server).
- **Phishing-resistant**: WebAuthn passkeys (platform or hardware keys), discoverable sign-in with no credential-ID leakage.
- **Second factor**: RFC 6238 TOTP with replay protection, secrets encrypted at rest (key derived from the service secret), single-use hashed recovery codes. Password sign-ins return `401 {mfa_required, ticket}` and only a signed single-use ticket + code yields a session (fail closed).
- **Adaptive risk**: new device, new country, rapid location change, Tor, recent failures -> score; risky sessions get shorter lifetimes, very risky password sign-ins are blocked. Country comes from Cloudflare via `X-Client-Country`.
- **Sessions**: per-device list, revoke one/all, device cookie `ibx_did`, last-seen tracking, step-up ("confirm it's you", 10 min) for passkey/MFA/password changes, other sessions revoked on password change.
- **Abuse limits**: separate per-IP and per-account throttles for password, second-factor and step-up attempts.
- **Web hardening**: strict CSP, HSTS, frame denial, Origin/Sec-Fetch-Site checks on state-changing requests, no-store on API/SSO responses.
- **Sign-in providers**: Google, GitHub (OAuth code flow + PKCE + signed state cookie; enable with `IAUTH_GITHUB_CLIENT_ID` / `IAUTH_GITHUB_CLIENT_SECRET`, callback `https://iauth.ibhax.com/sso/github/callback`), passkeys, password.
- **Tests**: `python tests/test_security.py` (unit, incl. RFC 6238 vectors); `tests/smoke.py` (end-to-end against the live service).
