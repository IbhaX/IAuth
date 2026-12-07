# iAuth - IbhaX Identity Service

Standalone identity provider for the IbhaX ecosystem.

- Canonical user directory in PostgreSQL schema `identity`.
- Google identity linking and ecosystem-wide signed SSO session.
- WebAuthn passkeys stored in PostgreSQL.
- Session revocation and account status enforcement.
- Administrative identity intelligence console at `/admin`.
- Searchable, filterable and paginated user directory with CSV export.
- User dossiers: profile, email verification, password-configured flag, OAuth identities, passkeys, sessions, linked app accounts and audit history.
- Admin actions: edit display name, promote/demote global role, enable/disable account, revoke individual/all sessions and remove passkeys.
- Global disable revokes central sessions and propagates supported disable operations to linked app accounts.
- Self-lockout and last-active-administrator protections.
- Every administrative mutation is recorded in `identity.audit_events`.
- Product data, subscriptions, memberships and app roles remain in each app's own schema.

## Admin API
- `GET /api/v1/admin/health`
- `GET /api/v1/admin/users?q=&status=&role=&page=&page_size=`
- `GET /api/v1/admin/users/{user_id}`
- `PATCH /api/v1/admin/users/{user_id}`
- `POST /api/v1/admin/users/{user_id}/sessions/revoke`
- `DELETE /api/v1/admin/users/{user_id}/passkeys/{credential_id}`
- `GET /api/v1/admin/sessions`
- `GET /api/v1/admin/apps`
- `GET /api/v1/admin/audit`

All admin routes require an active central session and administrator authorization. Password hashes and private passkey keys are never returned.

Run with `uvicorn app.main:app --host 127.0.0.1 --port 8007`.
