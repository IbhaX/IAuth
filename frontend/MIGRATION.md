# iAuth React migration

## Migration rules
- Keep FastAPI routes, database schema, OAuth providers, cookies, CSRF protections, risk checks and session semantics unchanged.
- Migrate one feature slice at a time into React components and reusable hooks.
- Do not remove a legacy page or its bridge until its React replacement passes functional checks against the same API contracts.
- Build with `npm run build`; production serves `frontend/dist` through FastAPI.

## Component status

| Surface | React components | Status |
|---|---|---|
| Sign-in | `Login`, `BrandMark`, `PasswordForm`, `MfaForm`, `ProviderButtons`; `auth-api.js` | Migrated; active route |
| Account security | Profile/score, passkeys, MFA, password, push, linked providers, sessions, activity, notifications, modal | Pending; legacy bridge retained |
| Admin console | Navigation, overview, people, sessions, messages, analytics, activity, security monitor, drawer, command palette | Pending; legacy bridge retained |
| Admin security | Security summary and event list | Pending; legacy bridge retained |

## API compatibility
`auth-api.js` uses the existing `/sso/*` and `/api/v1/*` endpoints. No backend authentication behavior has been changed as part of the sign-in component migration.
