# iAuth rollout and migration

## Ownership

iauth.ibhax.com is the canonical identity provider. It owns verified email identities, Google provider links, shared passkeys, central passwords, global account status, central sessions, and audit events.

PostgreSQL remains a single database (ibhax) with an isolated identity schema. Existing app schemas remain separate. identity.app_accounts maps central identities to app-local profile IDs and preserves each app's local role/status.

## App integration contract

1. Browser redirects to https://iauth.ibhax.com/sso/login?next=<validated-ibhax-url>.
2. iAuth sets the ibhax_sso HttpOnly cookie on .ibhax.com.
3. The app exchanges that cookie at its existing /api/auth/sso or /auth/sso endpoint.
4. Before issuing a local app session, the app calls http://127.0.0.1:8007/api/v1/introspect.
5. Local app data and app-specific authorization remain in the app's own schema.

## Central endpoints

- GET /sso/login
- POST /sso/google
- POST /sso/passkey/auth/options
- POST /sso/passkey/auth/verify
- POST /sso/passkey/register/options
- POST /sso/passkey/register/verify
- POST /api/v1/auth/password/login
- POST /api/v1/password/set
- POST /api/v1/introspect
- GET /api/v1/me
- GET /api/v1/apps
- GET /api/v1/admin/users
- PATCH /api/v1/admin/users/{id}
- GET /admin
- GET /account

## Existing account migration

- Existing accounts were linked by normalized email where an email exists.
- 7 canonical identities and 11 app-account links were imported.
- One iChat legacy account has no email and remains unlinked until its owner adds/verifies one.
- One existing passkey was migrated into PostgreSQL.
- Legacy app password hashes were intentionally not imported: two email identities had different password hashes across services. Existing app-specific password forms remain available as a temporary fallback. Users can sign in with Google or a passkey, then set one shared password in /account; app password forms can be retired after account migration is confirmed.
- App roles were not merged into a global role. App-specific roles remain unchanged.
- Global account disable revokes central sessions and synchronizes the linked local account's disabled/suspended state. Re-enable restores only accounts disabled by iAuth.

## Operations

- source/runtime: /opt/iauth
- systemd: iauth.service (dedicated Linux user iauth)
- PostgreSQL role: iauth via local peer authentication; identity schema is owned by iauth
- loopback listener: 127.0.0.1:8007
- public host: iauth.ibhax.com
- health: /healthz
- admin console: /admin
