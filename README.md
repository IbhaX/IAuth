# iAuth — IbhaX Identity Service

Standalone identity provider for the IbhaX ecosystem.

- Canonical user directory in PostgreSQL schema `identity`.
- Google identity linking and ecosystem-wide signed SSO session.
- WebAuthn passkeys stored in PostgreSQL.
- Session revocation and account status enforcement.
- Admin user directory and per-app legacy account links.
- Product data, subscriptions, memberships and app roles remain in each app's own schema.

Run with `uvicorn app.main:app --host 127.0.0.1 --port 8007`.
