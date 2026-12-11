from __future__ import annotations
import os, json, time, hmac, hashlib, base64, secrets, uuid
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
from pathlib import Path

import asyncpg, httpx
from fastapi import FastAPI, Request, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse, FileResponse
from webauthn import (generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response)
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, AuthenticatorAttachment,
    ResidentKeyRequirement, UserVerificationRequirement, PublicKeyCredentialDescriptor)

BASE = Path(__file__).resolve().parent
FRONTEND_DIST = BASE.parent / "frontend" / "dist"
FRONTEND_PUBLIC = BASE.parent / "frontend" / "public"
DSN = os.environ.get("IAUTH_DATABASE_URL") or os.environ.get("DATABASE_URL") or os.environ.get("database_url", "")
DSN = DSN.replace("postgresql+asyncpg://", "postgresql://", 1)
SECRET = os.environ.get("IBHAX_SSO_SECRET", "")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
ADMIN_EMAILS = {x.strip().lower() for x in os.environ.get("ADMIN_EMAILS", "").split(",") if x.strip()}
COOKIE = "ibhax_sso"
COOKIE_DOMAIN = ".ibhax.com"
RP_ID = "ibhax.com"
RP_ORIGIN = ["https://iauth.ibhax.com", "https://ibhax.com"]
TTL = 14 * 86400
pool: asyncpg.Pool | None = None

app = FastAPI(title="IbhaX Identity", version="1.0.0", docs_url=None, redoc_url=None, openapi_url=None)
GLOBAL_404 = Path("/var/www/ibhax-404/index.html")
app.add_middleware(CORSMiddleware, allow_origins=[
    "https://ibhax.com","https://www.ibhax.com","https://iauth.ibhax.com",
    "https://ichat.ibhax.com","https://iread.ibhax.com","https://idrive.ibhax.com",
    "https://iblog.ibhax.com","https://isurvive.ibhax.com","https://iportfolio.ibhax.com",
    "https://ilearn.ibhax.com","https://imonitor.ibhax.com","https://idroid.ibhax.com",
    "https://istore.ibhax.com","https://iflow.ibhax.com","https://ikids.ibhax.com"
], allow_credentials=True, allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"],
allow_headers=["Content-Type","Authorization"])

SCHEMA = """
CREATE TABLE IF NOT EXISTS identity.users (
 id uuid PRIMARY KEY, email text NOT NULL UNIQUE, name text NOT NULL DEFAULT '',
 password_hash text, role text NOT NULL DEFAULT 'user', status text NOT NULL DEFAULT 'active',
 email_verified boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(), last_login_at timestamptz
);
CREATE TABLE IF NOT EXISTS identity.oauth_accounts (
 id bigserial PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 provider text NOT NULL, provider_subject text NOT NULL, email text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(provider,provider_subject), UNIQUE(user_id,provider)
);
CREATE TABLE IF NOT EXISTS identity.sessions (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 jti_hash text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL, revoked_at timestamptz, user_agent text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_identity_sessions_user ON identity.sessions(user_id);
CREATE TABLE IF NOT EXISTS identity.passkeys (
 credential_id text PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 public_key bytea NOT NULL, sign_count bigint NOT NULL DEFAULT 0, device_type text,
 backed_up boolean NOT NULL DEFAULT false, label text NOT NULL DEFAULT 'This device',
 transports text[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now(),
 last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS ix_identity_passkeys_user ON identity.passkeys(user_id);
CREATE TABLE IF NOT EXISTS identity.challenges (
 id text PRIMARY KEY, challenge bytea NOT NULL, purpose text NOT NULL,
 user_id uuid REFERENCES identity.users(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS identity.app_accounts (
 id bigserial PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 app_key text NOT NULL, local_user_id text NOT NULL, local_email text NOT NULL,
 local_role text NOT NULL DEFAULT 'user', local_status text NOT NULL DEFAULT 'active',
 linked_at timestamptz NOT NULL DEFAULT now(), UNIQUE(app_key,local_user_id)
);
CREATE INDEX IF NOT EXISTS ix_identity_app_accounts_user ON identity.app_accounts(user_id);
CREATE TABLE IF NOT EXISTS identity.audit_events (
 id bigserial PRIMARY KEY, user_id uuid REFERENCES identity.users(id) ON DELETE SET NULL,
 event text NOT NULL, metadata jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS identity.auth_attempts (
 attempt_key text PRIMARY KEY, failures integer NOT NULL DEFAULT 0,
 window_started_at timestamptz NOT NULL DEFAULT now(), locked_until timestamptz
);
"""

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def sign(payload: dict) -> str:
    raw = b64(json.dumps(payload, separators=(",",":"), sort_keys=True).encode())
    sig = b64(hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest())
    return raw + "." + sig

def decode(token: str) -> dict | None:
    if not SECRET or not token or "." not in token: return None
    raw, sig = token.rsplit(".",1)
    expected = b64(hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected): return None
    try:
        p = json.loads(unb64(raw))
        if p.get("iss") != "https://ibhax.com" or int(p.get("exp",0)) < int(time.time()): return None
        if not p.get("sub") or not p.get("email") or p.get("email_verified") is not True: return None
        return p
    except Exception: return None

async def current_identity(request: Request) -> dict:
    claims = decode(request.cookies.get(COOKIE,""))
    if not claims: raise HTTPException(401,"Sign-in required")
    async with pool.acquire() as c:
        row = await c.fetchrow("""SELECT u.id,u.email,u.name,u.role,u.status,s.id session_id,s.created_at session_created,s.reauth_at,s.country session_country,s.risk
          FROM identity.users u JOIN identity.sessions s ON s.user_id=u.id
          WHERE u.id=$1 AND s.jti_hash=$2 AND s.revoked_at IS NULL AND s.expires_at>now()""",
          uuid.UUID(claims["sub"]), hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
        if row: await c.execute("UPDATE identity.sessions SET last_seen_at=now() WHERE id=$1 AND (last_seen_at IS NULL OR last_seen_at<now()-interval '5 minutes')",row["session_id"])
    if not row or row["status"] != "active": raise HTTPException(401,"Session expired or account disabled")
    return {**claims,"id":str(row["id"]),"role":row["role"],"status":row["status"],"session_id":str(row["session_id"]),
      "session_created":row["session_created"],"reauth_at":row["reauth_at"],"session_country":row["session_country"],"risk":row["risk"]}

async def store_challenge(challenge: bytes, purpose: str, user_id=None) -> str:
    cid=secrets.token_urlsafe(24)
    async with pool.acquire() as c:
        await c.execute("DELETE FROM identity.challenges WHERE expires_at<now()")
        await c.execute("INSERT INTO identity.challenges(id,challenge,purpose,user_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '5 minutes')",cid,challenge,purpose,user_id)
    return cid

async def take_challenge(cid: str, purpose: str):
    async with pool.acquire() as c:
        async with c.transaction():
            row=await c.fetchrow("SELECT * FROM identity.challenges WHERE id=$1 AND purpose=$2 AND expires_at>now() FOR UPDATE",cid,purpose)
            if row: await c.execute("DELETE FROM identity.challenges WHERE id=$1",cid)
    if not row: raise HTTPException(400,"Challenge expired. Try again.")
    return row

# ===================================================================== security layer (v2)
import asyncio, re
from app import security as sec

vault = sec.Vault(SECRET)
ALLOWED_ORIGINS = {
    "https://ibhax.com", "https://www.ibhax.com", "https://auth.ibhax.com", "https://iauth.ibhax.com",
    "https://ichat.ibhax.com", "https://iread.ibhax.com", "https://idrive.ibhax.com", "https://iblog.ibhax.com",
    "https://isurvive.ibhax.com", "https://iportfolio.ibhax.com",
    "https://ilearn.ibhax.com", "https://imonitor.ibhax.com", "https://idroid.ibhax.com",
    "https://istore.ibhax.com", "https://iflow.ibhax.com",
}
DEVICE_COOKIE = "ibx_did"
FRESH_SECONDS = 600          # how long a sign-in / re-confirmation counts as "just now" for sensitive actions
BLOCK_SCORE = 100            # password sign-ins scoring at or above this are refused

class ReauthRequired(Exception):
    pass

@app.exception_handler(ReauthRequired)
async def _reauth_handler(request: Request, exc: ReauthRequired):
    return JSONResponse({"detail": "Confirm it's you to continue.", "reauth": True}, status_code=403,
                        headers={"Cache-Control": "no-store"})

@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
        if origin is None and request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail": "Cross-site request refused"}, status_code=403)
    response = await call_next(request)
    # Browser navigations share the ecosystem-wide branded 404; API/fetch
    # clients keep the original JSON response and status code.
    if response.status_code == 404 and "text/html" in request.headers.get("accept", "") and GLOBAL_404.is_file():
        return FileResponse(GLOBAL_404, status_code=404, media_type="text/html",
                            headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"})
    for k, v in sec.SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if request.url.path.startswith("/api/") or request.url.path.startswith("/sso/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

# ---- request context
def client_ip(request: Request) -> str:
    ip = (request.headers.get("x-real-ip") or (request.client.host if request.client else "") or "").strip()
    return ip[:64] or "unknown"

def client_country(request: Request) -> str:
    c = (request.headers.get("x-client-country") or "").strip().upper()
    return c if re.fullmatch(r"[A-Z0-9]{2}", c) else ""

def hkey(prefix: str, value: str) -> str:
    return prefix + ":" + hmac.new(sec.derive_key(SECRET, "throttle"), value.encode(), hashlib.sha256).hexdigest()

def device_label(ua: str) -> str:
    ua = ua or ""
    os_ = ("Android" if "Android" in ua else "iPhone" if "iPhone" in ua else "iPad" if "iPad" in ua else
           "Windows" if "Windows" in ua else "Mac" if "Macintosh" in ua else "Linux" if "Linux" in ua else "Unknown OS")
    br = ("Edge" if "Edg/" in ua else "Opera" if "OPR/" in ua else "Chrome" if "Chrome/" in ua else
          "Firefox" if "Firefox/" in ua else "Safari" if "Safari/" in ua else "Browser")
    if "python" in ua.lower() or "httpx" in ua.lower() or "curl" in ua.lower(): br = "Script / API client"
    return f"{br} on {os_}"

# ---- throttling (per-IP and per-account, so rotating IPs cannot brute-force one account)
async def throttle_locked(c, key: str) -> bool:
    row = await c.fetchrow("SELECT locked_until FROM identity.auth_attempts WHERE attempt_key=$1", key)
    return bool(row and row["locked_until"] and row["locked_until"] > datetime.now(timezone.utc))

async def throttle_fail(c, key: str, limit: int, window_min: int = 15, lock_min: int = 15):
    await c.execute("""INSERT INTO identity.auth_attempts(attempt_key,failures,window_started_at,locked_until)
      VALUES($1,1,now(),NULL) ON CONFLICT(attempt_key) DO UPDATE SET
      failures=CASE WHEN identity.auth_attempts.window_started_at<now()-($3::int*interval '1 minute') THEN 1 ELSE identity.auth_attempts.failures+1 END,
      window_started_at=CASE WHEN identity.auth_attempts.window_started_at<now()-($3::int*interval '1 minute') THEN now() ELSE identity.auth_attempts.window_started_at END,
      locked_until=CASE WHEN (CASE WHEN identity.auth_attempts.window_started_at<now()-($3::int*interval '1 minute') THEN 1 ELSE identity.auth_attempts.failures+1 END)>=$2::int
        THEN now()+($4::int*interval '1 minute') ELSE NULL END""", key, limit, window_min, lock_min)

async def audit(c, user_id, event: str, request: Request | None = None, **meta):
    if request is not None:
        meta.update(ip=client_ip(request), country=client_country(request),
                    ua=request.headers.get("user-agent", "")[:200])
    await c.execute("INSERT INTO identity.audit_events(user_id,event,metadata) VALUES($1,$2,$3::jsonb)",
                    user_id, event, json.dumps(meta, default=str))

# ---- adaptive risk
async def login_context(user, request: Request, method: str):
    ip, country = client_ip(request), client_country(request)
    raw = request.cookies.get(DEVICE_COOKIE, "")
    tok = raw if re.fullmatch(r"[A-Za-z0-9_-]{32,64}", raw) else ""
    dhash = hashlib.sha256(tok.encode()).hexdigest() if tok else ""
    async with pool.acquire() as c:
        dev = await c.fetchrow("SELECT 1 FROM identity.devices WHERE user_id=$1 AND device_hash=$2", user["id"], dhash) if dhash else None
        prev = await c.fetchrow("SELECT country,created_at FROM identity.sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1", user["id"])
        seen = await c.fetch("SELECT DISTINCT country FROM identity.sessions WHERE user_id=$1 AND country<>'' AND created_at>now()-interval '90 days'", user["id"])
        fails = await c.fetchval("SELECT count(*) FROM identity.audit_events WHERE user_id=$1 AND event='login_failed' AND created_at>now()-interval '1 hour'", user["id"])
    risk = sec.assess_risk(
        new_device=dev is None, country=country, known_countries={r["country"] for r in seen},
        last_country=(prev["country"] or None) if prev else None,
        last_login_age_s=(datetime.now(timezone.utc) - prev["created_at"]).total_seconds() if prev else None,
        recent_failures=int(fails or 0), method=method, first_login=prev is None, tor=(country == "T1"))
    return risk, tok, dhash, ip, country

async def issue_session(user: asyncpg.Record, response, request: Request, amr=None, extra=None, ctx=None):
    method = amr or "google"
    risk, tok, dhash, ip, country = ctx or await login_context(user, request, method)
    if not tok:
        tok = secrets.token_urlsafe(32); dhash = hashlib.sha256(tok.encode()).hexdigest()
    ttl = sec.session_ttl_for(risk, TTL)
    now = int(time.time()); jti = secrets.token_urlsafe(24); sid = uuid.uuid4()
    ua = request.headers.get("user-agent", "")[:256]
    methods = [method] + list(extra or [])
    login_app = _features.resolve_app(request.headers.get("referer", ""), APP_HOSTS, getattr(request.state, "login_next", ""))
    async with pool.acquire() as c:
        await c.execute("""INSERT INTO identity.sessions(id,user_id,jti_hash,expires_at,user_agent,ip,country,device_hash,last_seen_at,risk,methods,app)
          VALUES($1,$2,$3,now()+($4::int * interval '1 second'),$5,$6,$7,$8,now(),$9,$10,$11)""",
          sid, user["id"], hashlib.sha256(jti.encode()).hexdigest(), ttl, ua, ip, country, dhash, risk.score, ",".join(methods), login_app)
        await c.execute("""INSERT INTO identity.devices(user_id,device_hash,user_agent,country,ip) VALUES($1,$2,$3,$4,$5)
          ON CONFLICT(user_id,device_hash) DO UPDATE SET last_seen_at=now(),user_agent=EXCLUDED.user_agent,country=EXCLUDED.country,ip=EXCLUDED.ip""",
          user["id"], dhash, ua, country, ip)
        await c.execute("UPDATE identity.users SET last_login_at=now(),updated_at=now() WHERE id=$1", user["id"])
        await audit(c, user["id"], "login", request, method=method, amr=methods, risk=risk.score, level=risk.level, reasons=risk.reasons, app=login_app)
    token = sign({"iss": "https://ibhax.com", "sub": str(user["id"]), "email": user["email"],
      "name": user["name"], "email_verified": True, "iat": now, "exp": now + ttl, "jti": jti, "amr": methods, "rl": risk.level})
    response.set_cookie(COOKIE, token, max_age=ttl, path="/", domain=COOKIE_DOMAIN, secure=True, httponly=True, samesite="lax")
    response.set_cookie(DEVICE_COOKIE, tok, max_age=400 * 86400, path="/", domain=COOKIE_DOMAIN, secure=True, httponly=True, samesite="lax")
    response.headers["Cache-Control"] = "no-store"
    return risk

# ---- step-up ("confirm it's you") for sensitive actions
def is_fresh(u: dict) -> bool:
    now = datetime.now(timezone.utc)
    for k in ("reauth_at", "session_created"):
        t = u.get(k)
        if t and (now - t).total_seconds() < FRESH_SECONDS: return True
    return False

def require_fresh(u: dict):
    if not is_fresh(u): raise ReauthRequired()

# ---- signed, single-use second-factor tickets (separate key from the session cookie)
def ticket_sign(payload: dict) -> str:
    raw = b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    return raw + "." + b64(hmac.new(sec.derive_key(SECRET, "mfa-ticket"), raw.encode(), hashlib.sha256).digest())

def ticket_open(token: str) -> dict | None:
    try:
        raw, sig = token.rsplit(".", 1)
        exp = b64(hmac.new(sec.derive_key(SECRET, "mfa-ticket"), raw.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, exp): return None
        p = json.loads(unb64(raw))
        return p if p.get("typ") == "mfa" and int(p.get("exp", 0)) > time.time() else None
    except Exception:
        return None

async def make_mfa_ticket(user) -> str:
    cid = await store_challenge(secrets.token_bytes(16), "mfa", user["id"])
    return ticket_sign({"typ": "mfa", "sub": str(user["id"]), "cid": cid, "exp": int(time.time()) + 300})

SCHEMA_V2 = """
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS totp_secret_enc text;
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS totp_pending_enc text;
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS totp_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS totp_last_step bigint NOT NULL DEFAULT 0;
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS totp_enabled_at timestamptz;
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS password_changed_at timestamptz;
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS ip text NOT NULL DEFAULT '';
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS country text NOT NULL DEFAULT '';
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS device_hash text NOT NULL DEFAULT '';
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS last_seen_at timestamptz;
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS risk integer NOT NULL DEFAULT 0;
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS methods text NOT NULL DEFAULT '';
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS reauth_at timestamptz;
CREATE TABLE IF NOT EXISTS identity.devices (
 user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE, device_hash text NOT NULL,
 first_seen_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz NOT NULL DEFAULT now(),
 user_agent text NOT NULL DEFAULT '', country text NOT NULL DEFAULT '', ip text NOT NULL DEFAULT '',
 PRIMARY KEY(user_id,device_hash));
CREATE TABLE IF NOT EXISTS identity.mfa_recovery (
 id bigserial PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 code_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), used_at timestamptz, UNIQUE(user_id,code_hash));
CREATE INDEX IF NOT EXISTS ix_identity_audit_user_created ON identity.audit_events(user_id,created_at DESC);
"""

@app.on_event("startup")
async def startup():
    global pool
    if not DSN or not SECRET: raise RuntimeError("DATABASE_URL and IBHAX_SSO_SECRET are required")
    pool=await asyncpg.create_pool(DSN,min_size=1,max_size=10,server_settings={"search_path":"identity,public"})
    async with pool.acquire() as c:
        await c.execute(SCHEMA)
        await c.execute("ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS password_hash text")
        await c.execute("ALTER TABLE identity.app_accounts ADD COLUMN IF NOT EXISTS central_disabled boolean NOT NULL DEFAULT false")
        await c.execute(SCHEMA_V2)
        await c.execute(SCHEMA_NOTIFY)
        await c.execute(SCHEMA_PUSH)
        await c.execute(_features.SCHEMA_FEATURES)

@app.on_event("shutdown")
async def shutdown():
    if pool: await pool.close()

@app.get("/favicon.svg", include_in_schema=False)
@app.get("/brand-icon.svg", include_in_schema=False)
async def brand_icon():
    from fastapi.responses import FileResponse
    return FileResponse(BASE / "favicon.svg", media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

@app.get("/apple-touch-icon.png", include_in_schema=False)
async def apple_touch_icon():
    from fastapi.responses import FileResponse
    candidate=FRONTEND_PUBLIC / "apple-touch-icon.png"
    return FileResponse(candidate if candidate.is_file() else BASE / "apple-touch-icon.png", media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})

@app.get("/push-icon-192.png", include_in_schema=False)
async def push_notification_icon():
    from fastapi.responses import FileResponse
    return FileResponse(BASE / "push-icon-192.png", media_type="image/png", headers={"Cache-Control": "public, max-age=604800"})


@app.get("/assets/{name:path}", include_in_schema=False)
async def frontend_asset(name: str):
    path=(FRONTEND_DIST/"assets"/name).resolve()
    if not path.is_relative_to((FRONTEND_DIST/"assets").resolve()) or not path.is_file(): raise HTTPException(404)
    return FileResponse(path,headers={"Cache-Control":"public, max-age=31536000, immutable"})

@app.get("/favicon.svg", include_in_schema=False)
@app.get("/brand-icon.svg", include_in_schema=False)
async def frontend_brand_asset(request: Request):
    name="favicon.svg" if request.url.path.endswith("favicon.svg") else "brand-icon.svg"
    path=FRONTEND_PUBLIC/name
    if not path.is_file(): path=BASE/name
    return FileResponse(path,media_type="image/svg+xml")

@app.get("/healthz")
async def healthz():
    async with pool.acquire() as c: await c.fetchval("SELECT 1")
    return {"ok":True,"service":"iauth","database":"connected"}

APP_THEME_DEFAULTS = {
    "ibhax": "nova", "ichat": "ember", "iread": "nova", "idrive": "aurora", "iblog": "aurora",
    "isurvive": "forest", "ilearn": "dusk", "imonitor": "telemetry",
    "iflow": "telemetry", "iportfolio": "terminal", "idroid": "aurora",
    "ikids": "daylight", "istore": "daylight", "iphoto": "daylight",
    "idbai": "terminal", "idecision": "stage",
}
THEME_SCHEMES = {
    "aurora":"dark","ember":"dark","nova":"dark","ink":"dark","noir":"dark",
    "stage":"dark","composio":"dark","forest":"dark","dusk":"dark",
    "telemetry":"dark","terminal":"dark","daylight":"light","paper":"light",
    "sepia":"light","mist":"light","dawn":"light","apple":"light","bmw":"light",
    "meta":"light","elevenlabs":"light","dji":"light","expo":"light","figma":"light",
    "slack":"light","notion":"light","field":"light","crayon":"light",
}
THEME_PALETTES = {
    "aurora":("#06080f","#131828","#8b83ff"),
    "ember":("#06080f","#17121b","#e28a79"),
    "nova":("#0a0a0b","#17171a","#46d69a"),
    "ink":("#080e0b","#121f17","#52b27f"),
    "noir":("#0a0a0b","#17171b","#e3b86a"),
    "stage":("#0d0b14","#1b1730","#8b7cf6"),
    "composio":("#0f0f0f","#1e1e1e","#5968ff"),
    "forest":("#0a0e0b","#18211b","#ff6b1a"),
    "dusk":("#17161f","#2a2938","#7b6df0"),
    "telemetry":("#090c11","#161c26","#6fe0ee"),
    "terminal":("#05090b","#101a1e","#48e0a2"),
    "daylight":("#f4f5f8","#ffffff","#4f46e5"),
    "paper":("#fafaf8","#f4f4f1","#0c8a5e"),
    "sepia":("#f3ead6","#f1e6cc","#1c5b3a"),
    "mist":("#edf0f3","#e9edf1","#17636e"),
    "dawn":("#f6ede7","#f3e6dc","#9a4028"),
    "apple":("#ffffff","#f5f5f7","#0066cc"),
    "bmw":("#ffffff","#fafafa","#1c69d4"),
    "meta":("#ffffff","#f0f2f5","#0064e0"),
    "elevenlabs":("#f5f5f5","#f0efed","#292524"),
    "dji":("#ffffff","#f7f9fa","#0070d5"),
    "expo":("#ffffff","#fafafa","#000000"),
    "figma":("#ffffff","#f5f5f5","#000000"),
    "slack":("#ffffff","#faf7f2","#4a154b"),
    "notion":("#ffffff","#f7f7f5","#7c3aed"),
    "field":("#f2f0e6","#fffffd","#d9540a"),
    "crayon":("#fff9f0","#fff6e6","#5b4bdb"),
}
APP_HOSTS = {
    "ichat":"ichat.ibhax.com","iread":"iread.ibhax.com","idrive":"idrive.ibhax.com",
    "iblog":"iblog.ibhax.com","isurvive":"isurvive.ibhax.com","ilearn":"ilearn.ibhax.com",
    "imonitor":"imonitor.ibhax.com","iflow":"iflow.ibhax.com","iportfolio":"iportfolio.ibhax.com",
    "idroid":"idroid.ibhax.com","ikids":"ikids.ibhax.com","istore":"istore.ibhax.com",
    "iphoto":"iphoto.ibhax.com", "idbai":"idbai.ibhax.com",
    "idecision":"idecision.ibhax.com",
}
def _invoker_theme(request: Request, next_url: str):
    app_key = str(request.query_params.get("app") or "").strip().lower()
    if app_key not in APP_HOSTS:
        host = (urlparse(next_url).hostname or "").lower()
        app_key = next((k for k,v in APP_HOSTS.items() if v == host), "")
    if app_key not in APP_HOSTS:
        app_key = "ibhax"
    theme = str(request.query_params.get("theme") or "").strip().lower()
    theme = {"dark": "aurora", "light": "daylight"}.get(theme, theme)
    if theme not in THEME_SCHEMES:
        try:
            prefs = json.loads(request.cookies.get("ibx_prefs", "{}"))
            candidate = str(prefs.get("t") or "").lower()
            theme = candidate if candidate in THEME_SCHEMES else ""
        except Exception:
            theme = ""
    if theme not in THEME_SCHEMES:
        theme = APP_THEME_DEFAULTS.get(app_key, "aurora")
    scheme = THEME_SCHEMES[theme]
    bg, panel, accent = THEME_PALETTES[theme]
    if scheme == "light":
        ink, muted, field = "#18202d", "#657184", "#ffffff"
        border, card, btn_ink = "#dce2eb", "#ffffff", "#18202d"
        on_accent = "#ffffff" if theme in {"elevenlabs","notion"} else "#ffffff"
    else:
        ink, muted, field = "#f6f7fb", "#9ca3b6", "#0b0f1c"
        border, card, btn_ink, on_accent = "#ffffff22", panel, "#f7f8fc", "#10121b"
    style = (
        f":root{{--bg:{bg};--ink:{ink};--mute:{muted};--line:{border};--acc:{accent};"
        f"--acc2:{accent};--card:{card};--field:{field};--btn-ink:{btn_ink};--on-accent:{on_accent};"
        f"--ibx-accent:{accent};--ibx-accent-2:{accent};--ibx-on-accent:{on_accent};--ibx-surface-3:{panel};--ibx-success:{accent};"
        f"color-scheme:{scheme}}}"
        "body{background:var(--bg);color:var(--ink)}"
        ".card,.panel{background:var(--card);border-color:var(--line);box-shadow:0 24px 80px #0002}"
        ".btn{background:var(--card);color:var(--ink);border-color:var(--line);box-shadow:0 8px 24px #0001}"
        ".btn.primary{background:var(--acc);color:var(--on-accent);border-color:transparent}"
        ".btn.passkey{background:color-mix(in srgb,var(--acc) 12%,var(--card));color:var(--ink);border-color:color-mix(in srgb,var(--acc) 35%,transparent)}"
        "input{background:var(--field);color:var(--ink);border-color:var(--line)}"
        ".form label{color:var(--mute)}.link{color:var(--acc)}.eyebrow{color:var(--acc)}"
        ".mark{border-color:color-mix(in srgb,var(--acc) 40%,transparent);background:color-mix(in srgb,var(--acc) 12%,var(--card))}"
        ".mark svg{stroke:var(--acc)}.note{border-color:var(--line);color:var(--mute)}"
        ".note a{color:var(--acc)}.badges span{color:var(--acc);border-color:color-mix(in srgb,var(--acc) 30%,transparent);background:color-mix(in srgb,var(--acc) 8%,transparent)}"
        ".aurora{opacity:" + ("0" if scheme == "light" else ".45") + "}"
    )
    return app_key, theme, scheme, style

@app.get("/sso/login",response_class=HTMLResponse)
async def login(request: Request,next: str="https://ibhax.com/"):
    parsed=urlparse(next)
    if parsed.scheme!="https" or not parsed.hostname or not (parsed.hostname=="ibhax.com" or parsed.hostname.endswith(".ibhax.com")):
        next="https://ibhax.com/"
    claims=decode(request.cookies.get(COOKIE,""))
    if claims:
        try: await current_identity(request); return RedirectResponse(next,303)
        except HTTPException: pass
    app_key, theme, scheme, theme_css = _invoker_theme(request, next)
    if FRONTEND_DIST.joinpath("index.html").is_file():
        html=FRONTEND_DIST.joinpath("index.html").read_text()
        config=("<script>window.IAUTH_GOOGLE_CLIENT_ID="+json.dumps(GOOGLE_CLIENT_ID)+";window.IAUTH_GITHUB_ENABLED="+json.dumps(bool(GH_ID and GH_SECRET))+";window.IAUTH_NEXT="+json.dumps(next)+";window.IAUTH_APP="+json.dumps(app_key)+";window.IAUTH_THEME="+json.dumps(theme)+";</script>")
        html=html.replace("</head>",config+"<style id=\"invoker-theme\">"+theme_css+"</style></head>")
        return HTMLResponse(html,headers={"Cache-Control":"no-store"})
    html=(BASE/"login.html").read_text()
    html=html.replace("__GOOGLE_CLIENT_ID__",GOOGLE_CLIENT_ID).replace("__NEXT__",json.dumps(next)).replace("__GITHUB_ENABLED__","true" if (GH_ID and GH_SECRET) else "false")
    html=html.replace("__INVOKER_APP__",app_key).replace("__INVOKER_THEME__",theme).replace("__INVOKER_SCHEME__",scheme)
    html=html.replace('<meta name="theme-color" content="#090b12">', '<meta name="theme-color" content="'+THEME_PALETTES[theme][0]+'">')
    html=html.replace("</head>", "<style id=" + chr(34) + "invoker-theme" + chr(34) + ">" + theme_css + "</style></head>")
    html=html.replace('href="/account"','href="/account?app='+app_key+'&theme='+theme+'"')
    return HTMLResponse(html,headers={"Cache-Control":"no-store"})

@app.post("/sso/google")
async def google_login(request: Request,body: dict=Body(...)):
    if not GOOGLE_CLIENT_ID: raise HTTPException(503,"Google sign-in is not configured")
    credential=str(body.get("credential") or "")
    if len(credential)<40 or len(credential)>10000: raise HTTPException(401,"Invalid Google credential")
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r=await client.get("https://oauth2.googleapis.com/tokeninfo",params={"id_token":credential})
        if r.status_code!=200: raise HTTPException(401,"Google credential rejected")
        info=r.json()
    except httpx.HTTPError: raise HTTPException(503,"Google verification unavailable")
    if info.get("aud")!=GOOGLE_CLIENT_ID or info.get("iss") not in ("accounts.google.com","https://accounts.google.com") or str(info.get("email_verified","")).lower() not in ("true","1"):
        raise HTTPException(401,"Google identity could not be verified")
    email=str(info.get("email") or "").strip().lower(); subject=str(info.get("sub") or "")
    if not email or not subject: raise HTTPException(401,"Verified Google email is missing")
    async with pool.acquire() as c:
        async with c.transaction():
            oauth=await c.fetchrow("SELECT user_id FROM identity.oauth_accounts WHERE provider='google' AND provider_subject=$1",subject)
            if oauth:
                user=await c.fetchrow("SELECT * FROM identity.users WHERE id=$1 FOR UPDATE",oauth["user_id"])
                if user["email"]!=email: raise HTTPException(409,"Google account email changed; contact support")
            else:
                user=await c.fetchrow("SELECT * FROM identity.users WHERE email=$1 FOR UPDATE",email)
                if user:
                    linked=await c.fetchrow("SELECT provider_subject FROM identity.oauth_accounts WHERE user_id=$1 AND provider='google'",user["id"])
                    if linked and linked["provider_subject"]!=subject: raise HTTPException(409,"A different Google identity is already linked to this account")
                else:
                    uid=uuid.uuid4(); name=str(info.get("name") or email.split("@")[0])[:120]
                    await c.execute("INSERT INTO identity.users(id,email,name,role) VALUES($1,$2,$3,$4)",uid,email,name,"admin" if email in ADMIN_EMAILS else "user")
                    user=await c.fetchrow("SELECT * FROM identity.users WHERE id=$1",uid)
                await c.execute("INSERT INTO identity.oauth_accounts(user_id,provider,provider_subject,email) VALUES($1,'google',$2,$3) ON CONFLICT(provider,provider_subject) DO NOTHING",user["id"],subject,email)
                await c.execute("UPDATE identity.users SET email_verified=true,updated_at=now() WHERE id=$1",user["id"])
                user=await c.fetchrow("SELECT * FROM identity.users WHERE id=$1",user["id"])
            if user["status"]!="active": raise HTTPException(403,"This IbhaX account is disabled")
    response=JSONResponse({"ok":True,"user":{"id":str(user["id"]),"email":user["email"],"name":user["name"]}})
    await issue_session(user,response,request,"google")
    return response

@app.get("/sso/me")
async def sso_me(request: Request):
    try: u=await current_identity(request)
    except HTTPException: return JSONResponse({"authenticated":False},headers={"Cache-Control":"no-store"})
    return JSONResponse({"authenticated":True,"id":u["id"],"email":u["email"],"name":u["name"],"role":u["role"]},headers={"Cache-Control":"no-store"})

@app.post("/api/v1/auth/password/login")
async def password_login(request: Request,body: dict=Body(...)):
    email=str(body.get("email") or "").strip().lower()
    password=str(body.get("password") or "")
    if not email or len(email)>320 or len(password)>256: raise HTTPException(400,"Invalid credentials")
    kip=hkey("pw-ip",client_ip(request)); kacc=hkey("pw-acct",email)
    async with pool.acquire() as c:
        if await throttle_locked(c,kip) or await throttle_locked(c,kacc): raise HTTPException(429,"Too many sign-in attempts. Try again later.")
        user=await c.fetchrow("SELECT * FROM identity.users WHERE email=$1",email)
    valid,rehash=await asyncio.to_thread(sec.verify_password,user["password_hash"] if user else None,password)
    if not (valid and user and user["status"]=="active" and user["email_verified"]):
        async with pool.acquire() as c:
            await throttle_fail(c,kip,40); await throttle_fail(c,kacc,12)
            if user: await audit(c,user["id"],"login_failed",request,method="password")
        raise HTTPException(401,"Invalid email or password")
    if rehash:
        new_hash=await asyncio.to_thread(sec.hash_password,password)
        async with pool.acquire() as c: await c.execute("UPDATE identity.users SET password_hash=$2 WHERE id=$1 AND password_hash=$3",user["id"],new_hash,user["password_hash"])
    async with pool.acquire() as c: await c.execute("DELETE FROM identity.auth_attempts WHERE attempt_key=$1",kacc)
    ctx=await login_context(user,request,"password")
    if ctx[0].score>=BLOCK_SCORE:
        async with pool.acquire() as c: await audit(c,user["id"],"login_blocked",request,method="password",risk=ctx[0].score,reasons=ctx[0].reasons)
        raise HTTPException(403,"This sign-in looks unusual and was blocked. Use a passkey or Google, or try from a device you have used before.")
    if user["totp_enabled"]:
        ticket=await make_mfa_ticket(user)
        return JSONResponse({"detail":"Enter the code from your authenticator app","mfa_required":True,"ticket":ticket},status_code=401,headers={"Cache-Control":"no-store"})
    response=JSONResponse({"ok":True,"user":{"id":str(user["id"]),"email":user["email"],"name":user["name"]}})
    await issue_session(user,response,request,"password",ctx=ctx)
    return response

@app.post("/api/v1/introspect")
async def introspect(request: Request, body: dict=Body(default={})):
    token = request.cookies.get(COOKIE,"")
    auth = request.headers.get("authorization","")
    if not token and auth.lower().startswith("bearer "): token=auth[7:].strip()
    if not token: token=str(body.get("token") or "")
    claims=decode(token)
    if not claims: raise HTTPException(401,"Invalid identity session")
    async with pool.acquire() as c:
        row=await c.fetchrow("""SELECT u.id,u.email,u.name,u.role,u.status,s.reauth_at,s.created_at session_created
          FROM identity.users u JOIN identity.sessions s ON s.user_id=u.id
          WHERE u.id=$1 AND s.jti_hash=$2 AND s.revoked_at IS NULL AND s.expires_at>now()""",
          uuid.UUID(claims["sub"]),hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    if not row or row["status"]!="active": raise HTTPException(401,"Identity session revoked or account disabled")
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.sessions SET last_seen_at=now() WHERE jti_hash=$1 AND (last_seen_at IS NULL OR last_seen_at<now()-interval '5 minutes')",hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    # Seconds since the last passkey / password re-confirmation of this session (None if never). Lets apps gate sensitive actions.
    _t=row["reauth_at"]; _since=int((datetime.now(timezone.utc)-_t).total_seconds()) if _t else None
    return {"active":True,"sub":str(row["id"]),"email":row["email"],"name":row["name"],"role":row["role"],"reauth_age":_since}

@app.post("/api/v1/app/link")
async def link_app_account(request: Request, body: dict = Body(...)):
    supplied = request.headers.get("x-ibhax-app-secret", "")
    if not SECRET or not hmac.compare_digest(supplied, SECRET):
        raise HTTPException(401, "Invalid application service credential")
    app_key = str(body.get("app_key") or "").strip().lower()
    if app_key not in {"ichat", "idrive", "iblog", "iread", "iportfolio", "idbai", "idecision"}:
        raise HTTPException(400, "Unsupported app key")
    token = str(body.get("token") or "")
    claims = decode(token)
    if not claims:
        raise HTTPException(401, "Invalid IAuth session")
    try:
        central_id = uuid.UUID(str(claims["sub"]))
    except (KeyError, ValueError, TypeError):
        raise HTTPException(401, "Invalid IAuth identity")
    local_id = str(body.get("local_user_id") or "").strip()
    local_email = str(body.get("local_email") or "").strip().lower()
    local_role = str(body.get("local_role") or "user").strip()[:64]
    local_status = str(body.get("local_status") or "active").strip().lower()
    if not local_id or len(local_id) > 128 or not local_email or len(local_email) > 254:
        raise HTTPException(400, "A local user ID and email are required")
    if local_status not in {"active", "blocked", "disabled"}:
        raise HTTPException(400, "Invalid local account status")
    async with pool.acquire() as c:
        async with c.transaction():
            identity = await c.fetchrow(
                """SELECT u.id,u.email,u.status
                   FROM identity.users u
                   JOIN identity.sessions s ON s.user_id=u.id
                   WHERE u.id=$1 AND s.jti_hash=$2
                     AND s.revoked_at IS NULL AND s.expires_at>now()""",
                central_id,
                hashlib.sha256(str(claims.get("jti", "")).encode()).hexdigest(),
            )
            if not identity or identity["status"] != "active":
                raise HTTPException(401, "IAuth session expired or account disabled")
            if str(identity["email"]).strip().lower() != local_email:
                raise HTTPException(403, "Local account email does not match the IAuth identity")
            await c.execute(
                """INSERT INTO identity.app_accounts
                   (user_id,app_key,local_user_id,local_email,local_role,local_status)
                   VALUES($1,$2,$3,$4,$5,$6)
                   ON CONFLICT(app_key,local_user_id) DO UPDATE SET
                     user_id=EXCLUDED.user_id,local_email=EXCLUDED.local_email,
                     local_role=EXCLUDED.local_role,local_status=EXCLUDED.local_status""",
                central_id,app_key,local_id,local_email,local_role,local_status,
            )
    return {"ok": True, "app_key": app_key, "linked": True}

@app.post("/api/v1/password/set")
async def set_password(request: Request,body: dict=Body(...)):
    u=await current_identity(request); require_fresh(u)
    password=str(body.get("password") or "")
    problems=sec.password_problems(password,u["email"],u.get("name") or "")
    if problems: raise HTTPException(400," ".join(problems))
    async with httpx.AsyncClient() as client: seen=await sec.breach_count(password,client)
    if seen: raise HTTPException(400,f"That password appears in {seen:,} known data breaches. Choose a different one.")
    encoded=await asyncio.to_thread(sec.hash_password,password)
    uid=uuid.UUID(u["id"])
    async with pool.acquire() as c:
        async with c.transaction():
            await c.execute("UPDATE identity.users SET password_hash=$1,password_changed_at=now(),updated_at=now() WHERE id=$2",encoded,uid)
            n=await _revoke(c,uid,"id<>$2",uuid.UUID(u["session_id"]))
            await audit(c,uid,"password_set",request,other_sessions_revoked=n)
    return {"ok":True,"message":"Password saved. Your other signed-in devices were signed out."}

@app.get("/api/v1/apps")
async def my_apps(request: Request):
    u=await current_identity(request)
    async with pool.acquire() as c:
        rows=await c.fetch("SELECT app_key,local_user_id,local_role,local_status,linked_at FROM identity.app_accounts WHERE user_id=$1 ORDER BY app_key",uuid.UUID(u["id"]))
    return {"accounts":[dict(r) for r in rows]}

@app.get("/api/v1/me")
async def me(request: Request):
    u=await current_identity(request)
    return {"id":u["id"],"email":u["email"],"name":u["name"],"role":u["role"],"status":u["status"],"amr":u.get("amr",[])}

@app.get("/sso/logout",response_class=HTMLResponse)
async def logout_page(request: Request,return_to: str="https://ibhax.com/"):
    target=request.query_params.get("return",return_to)
    parsed=urlparse(target)
    if parsed.scheme!="https" or not parsed.hostname or not (parsed.hostname=="ibhax.com" or parsed.hostname.endswith(".ibhax.com")):
        target="https://ibhax.com/"
    apps=["ichat","iread","idrive","iblog","isurvive","iportfolio","imonitor","iflow","ilearn"]
    frames="".join(f'<iframe hidden src="https://{name}.ibhax.com/sso/logout-frame"></iframe>' for name in apps)
    html="""<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Signing out · IbhaX</title>
    <style>body{margin:0;min-height:100svh;display:grid;place-items:center;background:#090b12;color:#f5f6fb;font:15px system-ui}.card{padding:30px;border:1px solid #ffffff20;border-radius:22px;background:#111522;text-align:center}p{color:#9ca3b6}</style>
    <main class="card"><h2>Signing out everywhere</h2><p>Closing your IbhaX sessions…</p></main>""" + frames + """
    <script>const target="""+json.dumps(target)+""";setTimeout(()=>location.replace(target),1200);</script>"""
    claims=decode(request.cookies.get(COOKIE,""))
    if claims:
        async with pool.acquire() as c:
            await c.execute("UPDATE identity.sessions SET revoked_at=now() WHERE jti_hash=$1 AND revoked_at IS NULL",
                hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    response=HTMLResponse(html,headers={"Cache-Control":"no-store"})
    response.delete_cookie(COOKIE,path="/",domain=COOKIE_DOMAIN,secure=True,httponly=True,samesite="lax")
    return response

@app.post("/api/v1/logout")
@app.post("/sso/logout")
async def logout(request: Request):
    claims=decode(request.cookies.get(COOKIE,""))
    if claims:
        async with pool.acquire() as c:
            await c.execute("UPDATE identity.sessions SET revoked_at=now() WHERE jti_hash=$1 AND revoked_at IS NULL",hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    r=JSONResponse({"ok":True},headers={"Cache-Control":"no-store"})
    r.delete_cookie(COOKIE,path="/",domain=COOKIE_DOMAIN,secure=True,httponly=True,samesite="lax")
    return r

@app.post("/sso/passkey/register/options")
async def passkey_register_options(request: Request):
    u=await current_identity(request); require_fresh(u)
    async with pool.acquire() as c:
        rows=await c.fetch("SELECT credential_id FROM identity.passkeys WHERE user_id=$1",uuid.UUID(u["id"]))
    exclude=[PublicKeyCredentialDescriptor(id=unb64(r["credential_id"])) for r in rows]
    options=generate_registration_options(rp_id=RP_ID,rp_name="IbhaX",
      user_id=uuid.UUID(u["id"]).bytes,user_name=u["email"],user_display_name=u["name"] or u["email"],
      authenticator_selection=AuthenticatorSelectionCriteria(authenticator_attachment=None,
        resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED),
      exclude_credentials=exclude,timeout=60000)
    cid=await store_challenge(options.challenge,"register",uuid.UUID(u["id"]))
    return {"challenge_id":cid,"publicKey":json.loads(options_to_json(options))}

@app.post("/sso/passkey/register/verify")
async def passkey_register_verify(request: Request,body: dict=Body(...)):
    u=await current_identity(request); ch=await take_challenge(str(body.get("challenge_id") or ""),"register")
    if ch["user_id"]!=uuid.UUID(u["id"]): raise HTTPException(403,"Passkey registration session mismatch")
    try:
        v=verify_registration_response(credential=body.get("credential"),expected_challenge=bytes(ch["challenge"]),
            expected_rp_id=RP_ID,expected_origin=RP_ORIGIN,require_user_verification=True)
    except Exception as e: raise HTTPException(400,"Passkey registration could not be verified") from e
    cid=b64(v.credential_id); credential=body.get("credential") or {}
    transports=(credential.get("response") or {}).get("transports") or []
    async with pool.acquire() as c:
        try:
            await c.execute("""INSERT INTO identity.passkeys(credential_id,user_id,public_key,sign_count,device_type,backed_up,label,transports)
              VALUES($1,$2,$3,$4,$5,$6,$7,$8)""",cid,uuid.UUID(u["id"]),v.credential_public_key,v.sign_count,
              str(v.credential_device_type),v.credential_backed_up,str(body.get("label") or "This device")[:80],transports)
        except asyncpg.UniqueViolationError: raise HTTPException(409,"This passkey is already registered")
        await audit(c,uuid.UUID(u["id"]),"passkey_added",request,label=str(body.get("label") or "")[:80])
    return {"ok":True}

@app.post("/sso/passkey/auth/options")
async def passkey_auth_options():
    options=generate_authentication_options(rp_id=RP_ID,user_verification=UserVerificationRequirement.REQUIRED,timeout=60000)
    cid=await store_challenge(options.challenge,"authenticate")
    data=json.loads(options_to_json(options)); data["allowCredentials"]=[]
    return {"challenge_id":cid,"publicKey":data}

@app.post("/sso/passkey/auth/verify")
async def passkey_auth_verify(request: Request,body: dict=Body(...)):
    ch=await take_challenge(str(body.get("challenge_id") or ""),"authenticate")
    cred=body.get("credential") or {}; raw_id=str(cred.get("rawId") or cred.get("id") or "")
    async with pool.acquire() as c:
        row=await c.fetchrow("SELECT * FROM identity.passkeys WHERE credential_id=$1",raw_id)
    if not row: raise HTTPException(401,"This passkey is not registered with IbhaX")
    try:
        v=verify_authentication_response(credential=cred,expected_challenge=bytes(ch["challenge"]),
          expected_rp_id=RP_ID,expected_origin=RP_ORIGIN,credential_public_key=bytes(row["public_key"]),
          credential_current_sign_count=int(row["sign_count"]),require_user_verification=True)
    except Exception as e: raise HTTPException(401,"Passkey verification failed") from e
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.passkeys SET sign_count=$1,last_used_at=now() WHERE credential_id=$2",v.new_sign_count,raw_id)
        user=await c.fetchrow("UPDATE identity.users SET email_verified=true,updated_at=now() WHERE id=$1 RETURNING *",row["user_id"])
    if not user or user["status"]!="active": raise HTTPException(403,"This account is disabled")
    response=JSONResponse({"ok":True,"email":user["email"],"redirect":"https://ibhax.com/"})
    await issue_session(user,response,request,"webauthn",extra=["hwk","mfa"])
    return response

@app.get("/sso/passkeys")
async def passkeys_page(request: Request):
    app_key, theme, _, _ = _invoker_theme(request, request.query_params.get("next", ""))
    return RedirectResponse("/account/security?app="+app_key+"&theme="+theme+"#passkeys",303)

ACCOUNT_PAGES={"profile","security","devices","activity","apps","messages","privacy"}

@app.get("/account",response_class=HTMLResponse)
@app.get("/account/{sub}",response_class=HTMLResponse)
async def account_page(request: Request, sub: str = ""):
    if sub and sub not in ACCOUNT_PAGES: raise HTTPException(404)
    here="/account"+("/"+sub if sub else "")
    try: await current_identity(request)
    except HTTPException:
        app_key, theme, _, _ = _invoker_theme(request, request.query_params.get("next", ""))
        target = "https://iauth.ibhax.com"+here+"?app="+app_key+"&theme="+theme
        return RedirectResponse("/sso/login?app="+app_key+"&theme="+theme+"&next="+quote(target, safe=""),303)
    app_key, theme, scheme, theme_css = _invoker_theme(request, request.query_params.get("next",""))
    if FRONTEND_DIST.joinpath("index.html").is_file():
        html=FRONTEND_DIST.joinpath("index.html").read_text()
        html=html.replace('<html lang="en">','<html lang="en" data-invoker-app="'+app_key+'" data-invoker-theme="'+theme+'" data-invoker-scheme="'+scheme+'">',1)
        html=html.replace('<meta name="theme-color" content="#090b12"/>','<meta name="theme-color" content="'+THEME_PALETTES[theme][0]+'"/>',1)
        html=html.replace("</head>","<style id=\"invoker-theme\">"+theme_css+"</style></head>")
        return HTMLResponse(html,headers={"Cache-Control":"no-store"})
    html=(BASE/"account.html").read_text()
    html=html.replace("__INVOKER_APP__",app_key).replace("__INVOKER_THEME__",theme).replace("__INVOKER_SCHEME__",scheme)
    html=html.replace('<meta name="theme-color" content="#090b12">', '<meta name="theme-color" content="'+THEME_PALETTES[theme][0]+'">')
    html=html.replace("</head>", "<style id=" + chr(34) + "invoker-theme" + chr(34) + ">" + theme_css + "</style></head>")
    return HTMLResponse(html,headers={"Cache-Control":"no-store"})

@app.get("/",response_class=HTMLResponse)
async def admin_console(request: Request):
    """The iAuth administrator console is the canonical site homepage."""
    try:
        u=await current_identity(request)
    except HTTPException as exc:
        if exc.status_code==401:
            from urllib.parse import quote
            return RedirectResponse("/sso/login?next="+quote("https://iauth.ibhax.com/",safe=""),status_code=303)
        raise
    require_admin(u)
    if FRONTEND_DIST.joinpath("index.html").is_file():
        return HTMLResponse(FRONTEND_DIST.joinpath("index.html").read_text(),headers={"Cache-Control":"no-store"})
    return HTMLResponse((BASE/"admin.html").read_text(),headers={"Cache-Control":"no-store"})

@app.get("/admin",include_in_schema=False)
async def legacy_admin_redirect():
    # Keep old bookmarks and links working while moving the console to /.
    return RedirectResponse("/",status_code=308)

@app.delete("/api/v1/passkeys/{credential_id}")
async def delete_passkey(credential_id: str,request: Request):
    u=await current_identity(request); require_fresh(u)
    async with pool.acquire() as c:
        result=await c.execute("DELETE FROM identity.passkeys WHERE credential_id=$1 AND user_id=$2",credential_id,uuid.UUID(u["id"]))
    if not result.endswith("1"): raise HTTPException(404,"Passkey not found")
    async with pool.acquire() as c: await audit(c,uuid.UUID(u["id"]),"passkey_removed",request)
    return {"ok":True}

def _meta(v):
    if isinstance(v, dict): return v
    try: return json.loads(v or "{}")
    except Exception: return {}

def require_admin(u: dict):
    if u.get("role")!="admin" and u.get("email","").lower() not in ADMIN_EMAILS: raise HTTPException(403,"Administrator access required")

@app.get("/api/v1/admin/users")
async def admin_users(request: Request, q: str="", status: str="all", role: str="all", page: int=1, page_size: int=25, strong: str="all"):
    u=await current_identity(request); require_admin(u)
    page=max(1,min(page,10000)); page_size=max(10,min(page_size,100))
    q=q.strip()[:100]
    if status not in {"all","active","disabled"}: raise HTTPException(400,"Invalid status filter")
    if role not in {"all","user","admin"}: raise HTTPException(400,"Invalid role filter")
    if strong not in {"all","none"}: raise HTTPException(400,"Invalid factor filter")
    NOSTRONG="($4='all' OR (NOT u.totp_enabled AND NOT EXISTS(SELECT 1 FROM identity.passkeys p0 WHERE p0.user_id=u.id)))"
    async with pool.acquire() as c:
        total=await c.fetchval("""SELECT count(*) FROM identity.users u
          WHERE ($1='' OR u.email ILIKE '%'||$1||'%' OR u.name ILIKE '%'||$1||'%' OR u.id::text ILIKE '%'||$1||'%')
          AND ($2='all' OR u.status=$2) AND ($3='all' OR u.role=$3) AND """+NOSTRONG,q,status,role,strong)
        rows=await c.fetch("""SELECT u.id,u.email,u.name,u.role,u.status,u.email_verified,u.created_at,u.updated_at,u.last_login_at,u.totp_enabled,
          (SELECT count(*) FROM identity.sessions s WHERE s.user_id=u.id AND s.revoked_at IS NULL AND s.expires_at>now()) active_sessions,
          (SELECT count(*) FROM identity.passkeys p WHERE p.user_id=u.id) passkey_count,
          (SELECT count(*) FROM identity.oauth_accounts o WHERE o.user_id=u.id) oauth_count,
          COALESCE(json_agg(json_build_object('app',a.app_key,'local_id',a.local_user_id,'role',a.local_role,'status',CASE WHEN a.central_disabled THEN 'disabled' ELSE a.local_status END)) FILTER(WHERE a.id IS NOT NULL),'[]') apps
          FROM identity.users u LEFT JOIN identity.app_accounts a ON a.user_id=u.id
          WHERE ($1='' OR u.email ILIKE '%'||$1||'%' OR u.name ILIKE '%'||$1||'%' OR u.id::text ILIKE '%'||$1||'%')
          AND ($2='all' OR u.status=$2) AND ($3='all' OR u.role=$3) AND """+NOSTRONG+"""
          GROUP BY u.id ORDER BY u.created_at DESC LIMIT $5 OFFSET $6""",q,status,role,strong,page_size,(page-1)*page_size)
    return {"users":[{**dict(r),"id":str(r["id"]),"apps":json.loads(r["apps"] or "[]")} for r in rows],
            "total":total,"page":page,"page_size":page_size,"pages":max(1,(total+page_size-1)//page_size)}

@app.patch("/api/v1/admin/users/{user_id}")
async def admin_update_user(user_id: str,request: Request,body: dict=Body(...)):
    actor=await current_identity(request); require_admin(actor); require_fresh(actor)
    try: uid=uuid.UUID(user_id)
    except ValueError: raise HTTPException(400,"Invalid user id")
    updates=[]
    allowed={"status","role","name"}
    if set(body)-allowed: raise HTTPException(400,"Unsupported fields")
    if body.get("status") not in (None,"active","disabled"): raise HTTPException(400,"Invalid status")
    if body.get("role") not in (None,"user","admin"): raise HTTPException(400,"Invalid role")
    async with pool.acquire() as c:
        async with c.transaction():
            row=await c.fetchrow("SELECT * FROM identity.users WHERE id=$1",uid)
            if not row: raise HTTPException(404,"User not found")
            if str(uid)==actor["id"] and (body.get("status")=="disabled" or body.get("role")=="user"):
                raise HTTPException(400,"You cannot disable or demote your own administrator account")
            if row["role"]=="admin" and row["status"]=="active" and (body.get("role")=="user" or body.get("status")=="disabled"):
                await c.execute("SELECT pg_advisory_xact_lock(918273645)")
                remaining=await c.fetchval("SELECT count(*) FROM identity.users WHERE role='admin' AND status='active' AND id<>$1",uid)
                if remaining<1: raise HTTPException(400,"Cannot remove the last active administrator")
            updated=await c.fetchrow("""UPDATE identity.users SET status=COALESCE($2,status),role=COALESCE($3,role),
              name=COALESCE($4,name),updated_at=now() WHERE id=$1 RETURNING id,email,name,role,status""",
              uid,body.get("status"),body.get("role"),str(body["name"])[:120] if body.get("name") is not None else None)
            if body.get("status")=="disabled":
                await c.execute("UPDATE identity.sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",uid)
                links=await c.fetch("SELECT app_key,local_user_id FROM identity.app_accounts WHERE user_id=$1 AND central_disabled=false",uid)
                for link in links:
                    local_id=link["local_user_id"]
                    if link["app_key"]=="ichat":
                        result=await c.execute("UPDATE ichat.users SET disabled=true WHERE id=$1::bigint AND disabled=false",local_id)
                    elif link["app_key"]=="idrive":
                        result=await c.execute("UPDATE idrive.users SET status='blocked' WHERE id=$1::bigint AND status='active'",local_id)
                    elif link["app_key"]=="iblog":
                        result=await c.execute("UPDATE iblog.users SET status='blocked' WHERE id=$1::bigint AND status='active'",local_id)
                    elif link["app_key"]=="iread":
                        result=await c.execute("UPDATE iread.ll_users SET is_suspended=true WHERE id=$1::bigint AND is_suspended=false",local_id)
                    elif link["app_key"]=="iportfolio":
                        result=await c.execute("UPDATE portfolio.users SET status='disabled',updated_at=now() WHERE id=$1::bigint AND status='active'",local_id)
                    else:
                        continue
                    if result.endswith("1"):
                        await c.execute("UPDATE identity.app_accounts SET central_disabled=true WHERE app_key=$1 AND local_user_id=$2",link["app_key"],local_id)
            elif body.get("status")=="active":
                links=await c.fetch("SELECT app_key,local_user_id FROM identity.app_accounts WHERE user_id=$1 AND central_disabled=true",uid)
                for link in links:
                    local_id=link["local_user_id"]
                    if link["app_key"]=="ichat":
                        await c.execute("UPDATE ichat.users SET disabled=false WHERE id=$1::bigint",local_id)
                    elif link["app_key"]=="idrive":
                        await c.execute("UPDATE idrive.users SET status='active' WHERE id=$1::bigint",local_id)
                    elif link["app_key"]=="iblog":
                        await c.execute("UPDATE iblog.users SET status='active' WHERE id=$1::bigint",local_id)
                    elif link["app_key"]=="iread":
                        await c.execute("UPDATE iread.ll_users SET is_suspended=false WHERE id=$1::bigint",local_id)
                    elif link["app_key"]=="iportfolio":
                        await c.execute("UPDATE portfolio.users SET status='active',updated_at=now() WHERE id=$1::bigint",local_id)
                    await c.execute("UPDATE identity.app_accounts SET central_disabled=false WHERE app_key=$1 AND local_user_id=$2",link["app_key"],local_id)
            await c.execute("INSERT INTO identity.audit_events(user_id,event,metadata) VALUES($1,'admin_update',$2::jsonb)",
              uid,json.dumps({"actor":actor["email"],"changes":body}))
    return dict(updated)

@app.get("/api/v1/admin/users/{user_id}")
async def admin_user_details(user_id: str, request: Request):
    actor=await current_identity(request); require_admin(actor)
    try: uid=uuid.UUID(user_id)
    except ValueError: raise HTTPException(400,"Invalid user id")
    async with pool.acquire() as c:
        user=await c.fetchrow("""SELECT id,email,name,role,status,email_verified,(password_hash IS NOT NULL) has_password,
          (password_hash LIKE 'scrypt$%') password_modern,totp_enabled,totp_enabled_at,password_changed_at,
          (SELECT count(*) FROM identity.mfa_recovery r WHERE r.user_id=u0.id AND r.used_at IS NULL) recovery_remaining,
          (SELECT count(*) FROM identity.devices d WHERE d.user_id=u0.id) known_devices,
          created_at,updated_at,last_login_at FROM identity.users u0 WHERE u0.id=$1""",uid)
        if not user: raise HTTPException(404,"User not found")
        oauth=await c.fetch("""SELECT provider,provider_subject,email,created_at FROM identity.oauth_accounts
          WHERE user_id=$1 ORDER BY created_at DESC""",uid)
        passkeys=await c.fetch("""SELECT credential_id,label,device_type,backed_up,transports,created_at,last_used_at
          FROM identity.passkeys WHERE user_id=$1 ORDER BY created_at DESC""",uid)
        sessions=await c.fetch("""SELECT id,created_at,expires_at,revoked_at,user_agent,country,ip,risk,methods,last_seen_at,app,
          (revoked_at IS NULL AND expires_at>now()) active FROM identity.sessions
          WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100""",uid)
        apps=await c.fetch("""SELECT app_key,local_user_id,local_email,local_role,local_status,central_disabled,linked_at
          FROM identity.app_accounts WHERE user_id=$1 ORDER BY app_key""",uid)
        events=await c.fetch("""SELECT id,event,metadata,created_at FROM identity.audit_events
          WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100""",uid)
    return {"user":dict(user),
      "oauth_accounts":[dict(r) for r in oauth],
      "passkeys":[{**dict(r),"credential_id":r["credential_id"]} for r in passkeys],
      "sessions":[{**dict(r),"id":str(r["id"])} for r in sessions],
      "apps":[dict(r) for r in apps],
      "audit_events":[{**dict(r),"metadata":_meta(r["metadata"])} for r in events],
      "current_admin_session":actor.get("session_id")}

@app.post("/api/v1/admin/users/{user_id}/sessions/revoke")
async def admin_revoke_sessions(user_id: str, request: Request, body: dict=Body(default={})):
    actor=await current_identity(request); require_admin(actor); require_fresh(actor)
    try: uid=uuid.UUID(user_id)
    except ValueError: raise HTTPException(400,"Invalid user id")
    session_id=body.get("session_id")
    async with pool.acquire() as c:
        async with c.transaction():
            exists=await c.fetchval("SELECT 1 FROM identity.users WHERE id=$1",uid)
            if not exists: raise HTTPException(404,"User not found")
            if session_id:
                try: sid=uuid.UUID(str(session_id))
                except ValueError: raise HTTPException(400,"Invalid session id")
                if str(uid)==actor["id"] and str(sid)==actor.get("session_id"):
                    raise HTTPException(400,"You cannot revoke the session currently administering this console")
                result=await c.execute("""UPDATE identity.sessions SET revoked_at=now()
                  WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL""",sid,uid)
            else:
                if str(uid)==actor["id"]:
                    result=await c.execute("""UPDATE identity.sessions SET revoked_at=now()
                      WHERE user_id=$1 AND revoked_at IS NULL AND id<>$2""",uid,uuid.UUID(actor["session_id"]))
                else:
                    result=await c.execute("""UPDATE identity.sessions SET revoked_at=now()
                      WHERE user_id=$1 AND revoked_at IS NULL""",uid)
            count=int(result.rsplit(" ",1)[-1])
            await c.execute("""INSERT INTO identity.audit_events(user_id,event,metadata)
              VALUES($1,'admin_revoke_sessions',$2::jsonb)""",uid,json.dumps({
                "actor":actor["email"],"session_id":str(session_id) if session_id else None,"revoked_count":count}))
    return {"ok":True,"revoked_count":count}

@app.delete("/api/v1/admin/users/{user_id}/passkeys/{credential_id}")
async def admin_delete_passkey(user_id: str, credential_id: str, request: Request):
    actor=await current_identity(request); require_admin(actor); require_fresh(actor)
    try: uid=uuid.UUID(user_id)
    except ValueError: raise HTTPException(400,"Invalid user id")
    async with pool.acquire() as c:
        result=await c.execute("DELETE FROM identity.passkeys WHERE user_id=$1 AND credential_id=$2",uid,credential_id)
        if not result.endswith("1"): raise HTTPException(404,"Passkey not found")
        await c.execute("""INSERT INTO identity.audit_events(user_id,event,metadata)
          VALUES($1,'admin_delete_passkey',$2::jsonb)""",uid,json.dumps({"actor":actor["email"]}))
    return {"ok":True}

@app.get("/api/v1/admin/apps")
async def admin_apps(request: Request):
    u=await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        rows=await c.fetch("""SELECT app_key,count(*) accounts,
          count(*) FILTER(WHERE local_status='active' AND NOT central_disabled) active,
          count(*) FILTER(WHERE central_disabled OR local_status<>'active') restricted
          FROM identity.app_accounts GROUP BY app_key ORDER BY app_key""")
    return {"apps":[dict(r) for r in rows]}

@app.get("/api/v1/admin/sessions")
async def admin_sessions(request: Request, limit: int=100):
    u=await current_identity(request); require_admin(u)
    limit=max(10,min(limit,200))
    async with pool.acquire() as c:
        rows=await c.fetch("""SELECT s.id,s.user_id,u.email,u.name,s.created_at,s.expires_at,
          s.revoked_at,s.user_agent,s.country,s.ip,s.risk,s.methods,s.last_seen_at,s.app,(s.revoked_at IS NULL AND s.expires_at>now()) active
          FROM identity.sessions s JOIN identity.users u ON u.id=s.user_id
          ORDER BY s.created_at DESC LIMIT $1""",limit)
    return {"sessions":[{**dict(r),"id":str(r["id"]),"user_id":str(r["user_id"])} for r in rows]}

@app.get("/api/v1/admin/health")
async def admin_health(request: Request):
    u=await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        counts=await c.fetchrow("""SELECT
          (SELECT count(*) FROM identity.users) users,
          (SELECT count(*) FROM identity.users WHERE status='active') active_users,
          (SELECT count(*) FROM identity.users WHERE status='disabled') disabled_users,
          (SELECT count(*) FROM identity.users WHERE role='admin' AND status='active') administrators,
          (SELECT count(*) FROM identity.sessions WHERE revoked_at IS NULL AND expires_at>now()) sessions,
          (SELECT count(*) FROM identity.sessions WHERE created_at>now()-interval '24 hours') sessions_24h,
          (SELECT count(*) FROM identity.passkeys) passkeys,
          (SELECT count(*) FROM identity.oauth_accounts) oauth_accounts,
          (SELECT count(*) FROM identity.app_accounts) linked_app_accounts,
          (SELECT count(*) FROM identity.audit_events WHERE created_at>now()-interval '24 hours') events_24h""")
    return dict(counts)

@app.get("/api/v1/admin/audit")
async def admin_audit(request: Request, limit: int=100):
    u=await current_identity(request); require_admin(u)
    limit=max(10,min(limit,200))
    async with pool.acquire() as c:
        rows=await c.fetch("""SELECT e.id,e.event,e.metadata,e.created_at,e.user_id,
          u.email,u.name FROM identity.audit_events e LEFT JOIN identity.users u ON u.id=e.user_id
          ORDER BY e.created_at DESC LIMIT $1""",limit)
    return {"events":[{**dict(r),"metadata":_meta(r["metadata"])} for r in rows]}


# ===================================================================== security routes (v2)
@app.get("/static/vendor/{name}", include_in_schema=False)
async def vendor_asset(name: str):
    if name not in ("gsap.min.js", "ScrollTrigger.min.js", "offline-fx.js"): raise HTTPException(404, "Not found")
    return PlainTextResponse((BASE / "static" / "vendor" / name).read_text(),
        media_type="application/javascript", headers={"Cache-Control": "no-cache" if name == "offline-fx.js" else "public, max-age=604800, immutable"})

async def _user_row(c, uid: str):
    return await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uuid.UUID(uid))

async def _recovery_remaining(c, uid) -> int:
    return int(await c.fetchval("SELECT count(*) FROM identity.mfa_recovery WHERE user_id=$1 AND used_at IS NULL", uid) or 0)

def _score(has_pw_modern: bool, passkeys: int, totp: bool, recovery: int) -> tuple[int, str]:
    s = (40 if passkeys else 0) + (35 if totp else 0) + (15 if has_pw_modern else 0) + (10 if (totp and recovery > 0) or (passkeys and not totp) else 0)
    return s, ("Fortress" if s >= 90 else "Strong" if s >= 65 else "Fair" if s >= 40 else "Basic")

@app.get("/api/v1/security/overview")
async def security_overview(request: Request):
    u = await current_identity(request); uid = uuid.UUID(u["id"])
    async with pool.acquire() as c:
        user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uid)
        passkeys = int(await c.fetchval("SELECT count(*) FROM identity.passkeys WHERE user_id=$1", uid))
        rec = await _recovery_remaining(c, uid)
        sessions = int(await c.fetchval("SELECT count(*) FROM identity.sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now()", uid))
        devices = int(await c.fetchval("SELECT count(*) FROM identity.devices WHERE user_id=$1", uid))
        google = bool(await c.fetchval("SELECT 1 FROM identity.oauth_accounts WHERE user_id=$1 AND provider='google'", uid))
        github = bool(await c.fetchval("SELECT 1 FROM identity.oauth_accounts WHERE user_id=$1 AND provider='github'", uid))
    modern = bool(user["password_hash"] and user["password_hash"].startswith("scrypt$"))
    score, label = _score(modern, passkeys, bool(user["totp_enabled"]), rec)
    return {"email": user["email"], "name": user["name"], "role": user["role"], "score": score, "label": label,
            "has_password": bool(user["password_hash"]), "password_modern": modern, "google_linked": google, "github_linked": bool(github), "github_enabled": bool(GH_ID and GH_SECRET),
            "totp_enabled": bool(user["totp_enabled"]), "recovery_remaining": rec, "passkeys": passkeys,
            "active_sessions": sessions, "known_devices": devices, "fresh": is_fresh(u),
            "current_risk": (u.get("risk") or 0), "session_country": u.get("session_country") or ""}

@app.get("/api/v1/security/passkeys")
async def security_passkeys(request: Request):
    u = await current_identity(request)
    async with pool.acquire() as c:
        rows = await c.fetch("SELECT credential_id,label,created_at,last_used_at,device_type,backed_up FROM identity.passkeys WHERE user_id=$1 ORDER BY created_at DESC", uuid.UUID(u["id"]))
    return {"passkeys": [{"id": r["credential_id"], "label": r["label"], "created_at": r["created_at"], "last_used_at": r["last_used_at"],
                          "synced": bool(r["backed_up"]), "type": r["device_type"]} for r in rows]}

@app.get("/api/v1/security/sessions")
async def security_sessions(request: Request):
    u = await current_identity(request)
    async with pool.acquire() as c:
        rows = await c.fetch("""SELECT id,created_at,last_seen_at,expires_at,user_agent,ip,country,risk,methods,app FROM identity.sessions
          WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() ORDER BY COALESCE(last_seen_at,created_at) DESC LIMIT 50""", uuid.UUID(u["id"]))
    def mask(ip: str) -> str:
        if ":" in ip: return ip.split(":")[0] + ":…"
        p = ip.split("."); return ".".join(p[:2] + ["•", "•"]) if len(p) == 4 else ""
    return {"sessions": [{"id": str(r["id"]), "current": str(r["id"]) == u["session_id"], "device": device_label(r["user_agent"]), "app": r["app"],
        "country": r["country"], "ip": mask(r["ip"]), "created_at": r["created_at"], "last_seen_at": r["last_seen_at"] or r["created_at"],
        "expires_at": r["expires_at"], "risk": r["risk"], "methods": [m for m in r["methods"].split(",") if m]} for r in rows]}

async def _revoke(c, uid, where: str, *args) -> int:
    res = await c.execute(f"UPDATE identity.sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL AND {where}", uid, *args)
    return int(res.split()[-1])

@app.delete("/api/v1/security/sessions/{session_id}")
async def security_revoke_session(session_id: str, request: Request):
    u = await current_identity(request)
    try: sid = uuid.UUID(session_id)
    except ValueError: raise HTTPException(400, "Invalid session id")
    async with pool.acquire() as c:
        n = await _revoke(c, uuid.UUID(u["id"]), "id=$2", sid)
        if not n: raise HTTPException(404, "Session not found")
        await audit(c, uuid.UUID(u["id"]), "session_revoked", request, session=str(sid))
    r = JSONResponse({"ok": True, "current": str(sid) == u["session_id"]})
    if str(sid) == u["session_id"]: r.delete_cookie(COOKIE, path="/", domain=COOKIE_DOMAIN, secure=True, httponly=True, samesite="lax")
    return r

@app.post("/api/v1/security/sessions/revoke-others")
async def security_revoke_others(request: Request):
    u = await current_identity(request)
    async with pool.acquire() as c:
        n = await _revoke(c, uuid.UUID(u["id"]), "id<>$2", uuid.UUID(u["session_id"]))
        await audit(c, uuid.UUID(u["id"]), "sessions_revoked_others", request, count=n)
    return {"ok": True, "revoked": n}

@app.get("/api/v1/security/activity")
async def security_activity(request: Request, limit: int = 40):
    u = await current_identity(request)
    limit = max(5, min(limit, 100))
    async with pool.acquire() as c:
        rows = await c.fetch("SELECT event,metadata,created_at FROM identity.audit_events WHERE user_id=$1 AND event NOT IN ('admin_update') ORDER BY created_at DESC LIMIT $2", uuid.UUID(u["id"]), limit)
    out = []
    for r in rows:
        m = r["metadata"] if isinstance(r["metadata"], dict) else json.loads(r["metadata"] or "{}")
        out.append({"event": r["event"], "at": r["created_at"], "method": m.get("method"), "level": m.get("level"),
                    "reasons": m.get("reasons") or [], "country": m.get("country") or "", "app": m.get("app") or "", "device": device_label(m.get("ua", "")) if m.get("ua") else ""})
    return {"events": out}

# ---- step-up
@app.post("/api/v1/security/reauth")
async def security_reauth(request: Request, body: dict = Body(...)):
    u = await current_identity(request); uid = uuid.UUID(u["id"])
    kacc = hkey("reauth", u["id"])
    async with pool.acquire() as c:
        if await throttle_locked(c, kacc): raise HTTPException(429, "Too many attempts. Try again later.")
        user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uid)
    ok = False
    code = str(body.get("code") or "").strip()[:32]; password = str(body.get("password") or "")[:256]
    if code and user["totp_enabled"]:
        if sec.looks_like_recovery(code):
            async with pool.acquire() as c:
                res = await c.execute("UPDATE identity.mfa_recovery SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL", uid, sec.recovery_hash(SECRET, code))
            ok = res.endswith("1")
        else:
            s = vault.open(user["totp_secret_enc"] or "")
            step = sec.totp_verify(s, code, int(user["totp_last_step"] or 0)) if s else None
            if step:
                async with pool.acquire() as c:
                    res = await c.execute("UPDATE identity.users SET totp_last_step=$2 WHERE id=$1 AND totp_last_step<$2", uid, step)
                ok = res.endswith("1")
    elif password:
        ok, _ = await asyncio.to_thread(sec.verify_password, user["password_hash"], password)
        if ok and user["totp_enabled"]:
            raise HTTPException(400, "Enter your authenticator code to confirm.")
    async with pool.acquire() as c:
        if not ok:
            await throttle_fail(c, kacc, 8, 10, 15); await audit(c, uid, "reauth_failed", request)
            raise HTTPException(401, "That did not match. Try again.")
        await c.execute("DELETE FROM identity.auth_attempts WHERE attempt_key=$1", kacc)
        await c.execute("UPDATE identity.sessions SET reauth_at=now() WHERE id=$1", uuid.UUID(u["session_id"]))
        await audit(c, uid, "reauth", request)
    return {"ok": True}

@app.post("/api/v1/security/reauth/passkey")
async def security_reauth_passkey(request: Request, body: dict = Body(...)):
    u = await current_identity(request); uid = uuid.UUID(u["id"])
    ch = await take_challenge(str(body.get("challenge_id") or ""), "authenticate")
    cred = body.get("credential") or {}; raw_id = str(cred.get("rawId") or cred.get("id") or "")
    async with pool.acquire() as c:
        row = await c.fetchrow("SELECT * FROM identity.passkeys WHERE credential_id=$1 AND user_id=$2", raw_id, uid)
    if not row: raise HTTPException(401, "That passkey does not belong to this account")
    try:
        v = verify_authentication_response(credential=cred, expected_challenge=bytes(ch["challenge"]), expected_rp_id=RP_ID,
            expected_origin=RP_ORIGIN, credential_public_key=bytes(row["public_key"]),
            credential_current_sign_count=int(row["sign_count"]), require_user_verification=True)
    except Exception as e: raise HTTPException(401, "Passkey verification failed") from e
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.passkeys SET sign_count=$1,last_used_at=now() WHERE credential_id=$2", v.new_sign_count, raw_id)
        await c.execute("UPDATE identity.sessions SET reauth_at=now() WHERE id=$1", uuid.UUID(u["session_id"]))
        await audit(c, uid, "reauth", request, method="passkey")
    return {"ok": True}

REAUTH_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Confirm it's you · IbhaX</title>
<style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100svh;display:grid;place-items:center;background:#090b12;color:#f4f5fb;font:15px/1.5 Inter,ui-sans-serif,system-ui,sans-serif;padding:20px}
.c{width:min(420px,100%);padding:28px;border:1px solid #ffffff1c;border-radius:18px;background:linear-gradient(160deg,#151a2c,#0e1220);box-shadow:0 20px 60px #0009;text-align:center}
h1{font-size:20px;margin:0 0 6px}p{color:#9aa1b5;margin:0 0 20px}button{width:100%;min-height:46px;border:0;border-radius:12px;font:700 15px Inter,ui-sans-serif,system-ui,sans-serif;cursor:pointer;background:linear-gradient(145deg,#cbc8ff,#9d99f4);color:#17152c}button:disabled{opacity:.6}
.e{color:#ff8f9b;min-height:22px;margin-top:14px;font-size:13px}a{color:#b7b3ff}</style></head><body><div class="c"><h1>Confirm it's you</h1><p>__WHO__ needs your passkey before it shows or copies a secret value.</p>
<button id="go">Use passkey</button><div class="e" id="e"></div></div>
<script>const NEXT=__NEXT__;const $=id=>document.getElementById(id);
const dec=s=>{s=s.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(s+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))};
const enc=b=>{let s="";new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")};
const J={"Content-Type":"application/json"};
$("go").onclick=async()=>{const b=$("go"),e=$("e");b.disabled=true;e.textContent="";
 try{const a=await fetch("/sso/passkey/auth/options",{method:"POST",headers:J});const d=await a.json();if(!a.ok)throw Error(d.detail||"Could not start");
  const p=d.publicKey;p.challenge=dec(p.challenge);const c=await navigator.credentials.get({publicKey:p});
  const r={id:c.id,rawId:enc(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment,clientExtensionResults:c.getClientExtensionResults(),response:{authenticatorData:enc(c.response.authenticatorData),clientDataJSON:enc(c.response.clientDataJSON),signature:enc(c.response.signature),userHandle:c.response.userHandle?enc(c.response.userHandle):null}};
  const v=await fetch("/api/v1/security/reauth/passkey",{method:"POST",headers:J,credentials:"same-origin",body:JSON.stringify({challenge_id:d.challenge_id,credential:r})});
  const o=await v.json().catch(()=>({}));if(v.status===401&&!o.ok&&/sign-in/i.test(o.detail||""))location.href="/sso/login?next="+encodeURIComponent(location.href);
  if(!v.ok)throw Error(o.detail||"Passkey check failed");location.replace(NEXT);
 }catch(x){e.textContent=x.name==="NotAllowedError"?"Cancelled or timed out. Try again.":(x.message||"Failed");b.disabled=false}};</script></body></html>"""

@app.get("/sso/reauth", response_class=HTMLResponse)
async def sso_reauth_page(request: Request, next: str = "https://ibhax.com/"):
    nxt = safe_next(next)
    try: await current_identity(request)
    except HTTPException: return RedirectResponse("/sso/login?next=" + quote(str(request.url), safe=""), 303)
    host = urlparse(nxt).hostname or "This app"
    html = REAUTH_PAGE.replace("__NEXT__", json.dumps(nxt)).replace("__WHO__", host.replace("<", ""))
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})

# ---- authenticator app (TOTP) + recovery codes
async def _issue_recovery(c, uid) -> list[str]:
    codes = sec.new_recovery_codes()
    await c.execute("DELETE FROM identity.mfa_recovery WHERE user_id=$1", uid)
    await c.executemany("INSERT INTO identity.mfa_recovery(user_id,code_hash) VALUES($1,$2)", [(uid, sec.recovery_hash(SECRET, x)) for x in codes])
    return codes

@app.post("/api/v1/security/totp/begin")
async def totp_begin(request: Request):
    u = await current_identity(request); require_fresh(u); uid = uuid.UUID(u["id"])
    async with pool.acquire() as c:
        user = await c.fetchrow("SELECT totp_enabled FROM identity.users WHERE id=$1", uid)
        if user["totp_enabled"]: raise HTTPException(409, "Authenticator app is already enabled")
        secret = sec.new_totp_secret()
        await c.execute("UPDATE identity.users SET totp_pending_enc=$2 WHERE id=$1", uid, vault.seal(secret))
    return {"secret": secret, "uri": sec.otpauth_uri(secret, u["email"]), "digits": 6, "period": 30}

@app.post("/api/v1/security/totp/confirm")
async def totp_confirm(request: Request, body: dict = Body(...)):
    u = await current_identity(request); require_fresh(u); uid = uuid.UUID(u["id"])
    async with pool.acquire() as c:
        user = await c.fetchrow("SELECT totp_pending_enc,totp_enabled FROM identity.users WHERE id=$1", uid)
        if user["totp_enabled"]: raise HTTPException(409, "Authenticator app is already enabled")
        secret = vault.open(user["totp_pending_enc"] or "")
        if not secret: raise HTTPException(400, "Start setup again")
        step = sec.totp_verify(secret, str(body.get("code") or ""), 0)
        if not step: raise HTTPException(400, "That code is not right. Check the time on your phone and try again.")
        async with c.transaction():
            await c.execute("""UPDATE identity.users SET totp_secret_enc=totp_pending_enc,totp_pending_enc=NULL,totp_enabled=true,
              totp_last_step=$2,totp_enabled_at=now(),updated_at=now() WHERE id=$1""", uid, step)
            codes = await _issue_recovery(c, uid)
            await audit(c, uid, "mfa_enabled", request, method="totp")
    return {"ok": True, "recovery_codes": codes}

@app.post("/api/v1/security/totp/disable")
async def totp_disable(request: Request):
    u = await current_identity(request); require_fresh(u); uid = uuid.UUID(u["id"])
    async with pool.acquire() as c:
        async with c.transaction():
            await c.execute("UPDATE identity.users SET totp_enabled=false,totp_secret_enc=NULL,totp_pending_enc=NULL,totp_last_step=0,updated_at=now() WHERE id=$1", uid)
            await c.execute("DELETE FROM identity.mfa_recovery WHERE user_id=$1", uid)
            n = await _revoke(c, uid, "id<>$2", uuid.UUID(u["session_id"]))
            await audit(c, uid, "mfa_disabled", request, other_sessions_revoked=n)
    return {"ok": True}

@app.post("/api/v1/security/recovery/regenerate")
async def recovery_regenerate(request: Request):
    u = await current_identity(request); require_fresh(u); uid = uuid.UUID(u["id"])
    async with pool.acquire() as c:
        if not await c.fetchval("SELECT totp_enabled FROM identity.users WHERE id=$1", uid): raise HTTPException(400, "Turn on the authenticator app first")
        async with c.transaction():
            codes = await _issue_recovery(c, uid)
            await audit(c, uid, "recovery_regenerated", request)
    return {"ok": True, "recovery_codes": codes}

# ---- second step of password sign-in
@app.post("/api/v1/auth/mfa/verify")
async def mfa_verify(request: Request, body: dict = Body(...)):
    t = ticket_open(str(body.get("ticket") or ""))
    if not t: raise HTTPException(401, "That sign-in expired. Please start again.")
    code = str(body.get("code") or "").strip()[:32]
    if not code: raise HTTPException(400, "Enter your code")
    uid = uuid.UUID(t["sub"]); kmfa = hkey("mfa", str(uid)); kip = hkey("mfa-ip", client_ip(request))
    async with pool.acquire() as c:
        if await throttle_locked(c, kmfa) or await throttle_locked(c, kip): raise HTTPException(429, "Too many attempts. Try again later.")
        ch = await c.fetchrow("SELECT 1 FROM identity.challenges WHERE id=$1 AND purpose='mfa' AND user_id=$2 AND expires_at>now()", t["cid"], uid)
        user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uid)
    if not ch or not user or user["status"] != "active" or not user["totp_enabled"]:
        raise HTTPException(401, "That sign-in expired. Please start again.")
    ok, used = False, "otp"
    if sec.looks_like_recovery(code):
        used = "recovery"
        async with pool.acquire() as c:
            res = await c.execute("UPDATE identity.mfa_recovery SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL", uid, sec.recovery_hash(SECRET, code))
        ok = res.endswith("1")
    else:
        s = vault.open(user["totp_secret_enc"] or "")
        step = sec.totp_verify(s, code, int(user["totp_last_step"] or 0)) if s else None
        if step:
            async with pool.acquire() as c:
                res = await c.execute("UPDATE identity.users SET totp_last_step=$2 WHERE id=$1 AND totp_last_step<$2", uid, step)
            ok = res.endswith("1")
    async with pool.acquire() as c:
        if not ok:
            await throttle_fail(c, kmfa, 6, 10, 15); await throttle_fail(c, kip, 40, 15, 15)
            await audit(c, uid, "mfa_failed", request)
            raise HTTPException(401, "That code did not work")
        await c.execute("DELETE FROM identity.challenges WHERE id=$1", t["cid"])
        await c.execute("DELETE FROM identity.auth_attempts WHERE attempt_key=$1", kmfa)
        remaining = await _recovery_remaining(c, uid)
    response = JSONResponse({"ok": True, "user": {"id": str(user["id"]), "email": user["email"], "name": user["name"]},
                             "recovery_used": used == "recovery", "recovery_remaining": remaining})
    await issue_session(user, response, request, "password", extra=["otp" if used == "otp" else "recovery", "mfa"])
    return response

# ---- admin
@app.get("/api/v1/admin/security")
async def admin_security(request: Request):
    u = await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        stats = await c.fetchrow("""SELECT count(*) users,
          count(*) FILTER (WHERE totp_enabled) mfa_users,
          count(*) FILTER (WHERE password_hash LIKE 'pbkdf2_sha256$%') legacy_hashes,
          (SELECT count(DISTINCT user_id) FROM identity.passkeys) passkey_users FROM identity.users""")
        events = await c.fetch("""SELECT a.event,a.metadata,a.created_at,u.email FROM identity.audit_events a LEFT JOIN identity.users u ON u.id=a.user_id
          WHERE a.event IN ('login_failed','login_blocked','mfa_failed','reauth_failed','mfa_enabled','mfa_disabled','mfa_reset','password_set','sessions_revoked_others')
             OR (a.event='login' AND (a.metadata->>'level') IN ('medium','high'))
          ORDER BY a.created_at DESC LIMIT 60""")
        locked = await c.fetchval("SELECT count(*) FROM identity.auth_attempts WHERE locked_until>now()")
        fails24 = await c.fetchval("SELECT count(*) FROM identity.audit_events WHERE event='login_failed' AND created_at>now()-interval '24 hours'")
    def meta(r): return r["metadata"] if isinstance(r["metadata"], dict) else json.loads(r["metadata"] or "{}")
    return {"stats": dict(stats), "locked_now": int(locked or 0), "failed_24h": int(fails24 or 0),
            "events": [{"event": r["event"], "email": r["email"], "at": r["created_at"], "country": meta(r).get("country", ""),
                        "level": meta(r).get("level"), "reasons": meta(r).get("reasons") or [], "ip": meta(r).get("ip", "")} for r in events]}

@app.post("/api/v1/admin/users/{user_id}/mfa-reset")
async def admin_mfa_reset(user_id: str, request: Request):
    actor = await current_identity(request); require_admin(actor); require_fresh(actor)
    try: uid = uuid.UUID(user_id)
    except ValueError: raise HTTPException(400, "Invalid user id")
    async with pool.acquire() as c:
        async with c.transaction():
            res = await c.execute("UPDATE identity.users SET totp_enabled=false,totp_secret_enc=NULL,totp_pending_enc=NULL,totp_last_step=0 WHERE id=$1", uid)
            if not res.endswith("1"): raise HTTPException(404, "User not found")
            await c.execute("DELETE FROM identity.mfa_recovery WHERE user_id=$1", uid)
            n = await _revoke(c, uid, "true")
            await audit(c, uid, "mfa_reset", request, actor=actor["email"], sessions_revoked=n)
    return {"ok": True, "sessions_revoked": n}

@app.get("/admin/security")
async def admin_security_page():
    return RedirectResponse("/#monitor", 303)


# ===================================================================== analytics
def _ua_browser(s: str) -> str:
    s = s or ""
    if not s: return "Not reported"
    return ("Edge" if "Edg/" in s else "Opera" if "OPR/" in s else "Firefox" if "Firefox/" in s else
            "Chrome" if "Chrome/" in s else "Safari" if "Safari/" in s else "Other")

def _ua_os(s: str) -> str:
    s = s or ""
    if not s: return "Not reported"
    return ("Windows" if "Windows" in s else "Android" if "Android" in s else "iOS" if ("iPhone" in s or "iPad" in s) else
            "macOS" if "Mac OS" in s else "Linux" if "Linux" in s else "Other")

@app.get("/api/v1/admin/analytics")
async def admin_analytics(request: Request, days: int = 30):
    u = await current_identity(request); require_admin(u)
    days = days if days in (7, 30, 90) else 30
    async with pool.acquire() as c:
        series = await c.fetch("""
          WITH d AS (SELECT generate_series((now() AT TIME ZONE 'UTC')::date-($1::int-1),(now() AT TIME ZONE 'UTC')::date,'1 day')::date AS dy)
          SELECT d.dy,
            (SELECT count(*) FROM identity.users x WHERE (x.created_at AT TIME ZONE 'UTC')::date=d.dy) signups,
            (SELECT count(*) FROM identity.audit_events a WHERE a.event='login' AND (a.created_at AT TIME ZONE 'UTC')::date=d.dy) logins,
            (SELECT count(*) FROM identity.audit_events a WHERE a.event IN ('login_failed','mfa_failed') AND (a.created_at AT TIME ZONE 'UTC')::date=d.dy) failed,
            (SELECT count(DISTINCT a.user_id) FROM identity.audit_events a WHERE a.event='login' AND (a.created_at AT TIME ZONE 'UTC')::date=d.dy) active
          FROM d ORDER BY d.dy""", days)
        cur = await c.fetchrow("""SELECT
          count(*) FILTER (WHERE event='login') logins, count(*) FILTER (WHERE event IN ('login_failed','mfa_failed')) failed,
          count(*) FILTER (WHERE event='login_blocked') blocked FROM identity.audit_events
          WHERE created_at>now()-make_interval(days=>$1)""", days)
        prev = await c.fetchrow("""SELECT
          count(*) FILTER (WHERE event='login') logins, count(*) FILTER (WHERE event IN ('login_failed','mfa_failed')) failed
          FROM identity.audit_events WHERE created_at>now()-make_interval(days=>$1*2) AND created_at<=now()-make_interval(days=>$1)""", days)
        signups = await c.fetchrow("""SELECT count(*) FILTER (WHERE created_at>now()-make_interval(days=>$1)) cur,
          count(*) FILTER (WHERE created_at>now()-make_interval(days=>$1*2) AND created_at<=now()-make_interval(days=>$1)) prev FROM identity.users""", days)
        eng = await c.fetchrow("""SELECT
          count(DISTINCT user_id) FILTER (WHERE created_at>now()-interval '1 day') dau,
          count(DISTINCT user_id) FILTER (WHERE created_at>now()-interval '7 days') wau,
          count(DISTINCT user_id) FILTER (WHERE created_at>now()-interval '30 days') mau
          FROM identity.audit_events WHERE event='login' AND created_at>now()-interval '30 days'""")
        users = await c.fetchrow("""SELECT count(*) total,
          count(*) FILTER (WHERE status='disabled') disabled,
          count(*) FILTER (WHERE last_login_at IS NULL OR last_login_at<now()-interval '30 days') dormant,
          count(*) FILTER (WHERE password_hash IS NOT NULL) with_password,
          count(*) FILTER (WHERE totp_enabled) totp,
          count(*) FILTER (WHERE EXISTS(SELECT 1 FROM identity.passkeys p WHERE p.user_id=users.id)) passkey,
          count(*) FILTER (WHERE EXISTS(SELECT 1 FROM identity.oauth_accounts o WHERE o.user_id=users.id AND o.provider='google')) google,
          count(*) FILTER (WHERE EXISTS(SELECT 1 FROM identity.oauth_accounts o WHERE o.user_id=users.id AND o.provider='github')) github,
          count(*) FILTER (WHERE totp_enabled OR EXISTS(SELECT 1 FROM identity.passkeys p WHERE p.user_id=users.id)) strong
          FROM identity.users""")
        hourly = await c.fetch("""SELECT extract(hour FROM created_at AT TIME ZONE 'UTC')::int h, count(*) n FROM identity.audit_events
          WHERE event='login' AND created_at>now()-make_interval(days=>$1) GROUP BY 1""", days)
        methods = await c.fetch("""SELECT COALESCE(metadata->>'method','unknown') k, count(*) n FROM identity.audit_events
          WHERE event='login' AND created_at>now()-make_interval(days=>$1) GROUP BY 1 ORDER BY 2 DESC""", days)
        countries = await c.fetch("""SELECT COALESCE(NULLIF(metadata->>'country',''),'Unknown') k, count(*) n FROM identity.audit_events
          WHERE event='login' AND created_at>now()-make_interval(days=>$1) GROUP BY 1 ORDER BY 2 DESC LIMIT 8""", days)
        levels = await c.fetch("""SELECT COALESCE(metadata->>'level','low') k, count(*) n FROM identity.audit_events
          WHERE event='login' AND created_at>now()-make_interval(days=>$1) GROUP BY 1""", days)
        uas = await c.fetch("""SELECT metadata->>'ua' ua FROM identity.audit_events WHERE event='login' AND created_at>now()-make_interval(days=>$1)
          ORDER BY created_at DESC LIMIT 5000""", days)
        apps = await c.fetch("""SELECT app_key k, count(*) n FROM identity.app_accounts GROUP BY 1 ORDER BY 2 DESC""")
        evs = await c.fetch("""SELECT event k, count(*) n FROM identity.audit_events WHERE created_at>now()-make_interval(days=>$1)
          GROUP BY 1 ORDER BY 2 DESC LIMIT 12""", days)
        top = await c.fetch("""SELECT u.email,u.name,count(*) n FROM identity.audit_events a JOIN identity.users u ON u.id=a.user_id
          WHERE a.event='login' AND a.created_at>now()-make_interval(days=>$1) GROUP BY u.id ORDER BY n DESC LIMIT 5""", days)
    hrs = [0] * 24
    for r in hourly: hrs[r["h"]] = int(r["n"])
    def tally(fn):
        d = {}
        for r in uas:
            k = fn(r["ua"]); d[k] = d.get(k, 0) + 1
        return [{"k": k, "n": n} for k, n in sorted(d.items(), key=lambda x: -x[1])]
    L = lambda rows: [{"k": r["k"], "n": int(r["n"])} for r in rows]
    return {"days": days,
            "series": [{"day": r["dy"].isoformat(), "signups": int(r["signups"]), "logins": int(r["logins"]), "failed": int(r["failed"]), "active": int(r["active"])} for r in series],
            "totals": {"logins": int(cur["logins"]), "failed": int(cur["failed"]), "blocked": int(cur["blocked"]), "signups": int(signups["cur"]),
                       "prev_logins": int(prev["logins"]), "prev_failed": int(prev["failed"]), "prev_signups": int(signups["prev"])},
            "engagement": {k: int(v or 0) for k, v in dict(eng).items()},
            "users": {k: int(v or 0) for k, v in dict(users).items()},
            "hourly_utc": hrs, "methods": L(methods), "countries": L(countries), "levels": L(levels),
            "browsers": tally(_ua_browser)[:6], "systems": tally(_ua_os)[:6], "apps": L(apps), "events": L(evs),
            "top_users": [{"email": r["email"], "name": r["name"], "n": int(r["n"])} for r in top]}


# ===================================================================== notifications (in-app + email)
import smtplib, ssl, time as _time, html as _html
from email.message import EmailMessage
from email.utils import formatdate

SCHEMA_NOTIFY = """
CREATE TABLE IF NOT EXISTS identity.notifications (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), title text NOT NULL, body text NOT NULL,
 level text NOT NULL DEFAULT 'info', link text, audience text NOT NULL, channel text NOT NULL,
 created_by uuid REFERENCES identity.users(id) ON DELETE SET NULL, created_at timestamptz NOT NULL DEFAULT now(),
 recipients int NOT NULL DEFAULT 0, email_state text NOT NULL DEFAULT 'none',
 emails_sent int NOT NULL DEFAULT 0, emails_failed int NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS identity.notification_receipts (
 notification_id uuid NOT NULL REFERENCES identity.notifications(id) ON DELETE CASCADE,
 user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 read_at timestamptz, PRIMARY KEY (notification_id, user_id)
);
CREATE INDEX IF NOT EXISTS notif_receipts_user ON identity.notification_receipts (user_id, read_at);
CREATE TABLE IF NOT EXISTS identity.app_welcome_templates (
 app_key text PRIMARY KEY, title text NOT NULL, body text NOT NULL,
 enabled boolean NOT NULL DEFAULT true, updated_by uuid REFERENCES identity.users(id) ON DELETE SET NULL,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS identity.app_welcome_sent (
 app_key text NOT NULL, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 notification_id uuid REFERENCES identity.notifications(id) ON DELETE SET NULL,
 sent_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(app_key,user_id)
);
"""

SMTP = {k: os.environ.get("SMTP_" + k, "").strip() for k in ("HOST", "PORT", "USERNAME", "PASSWORD", "FROM", "USE_TLS", "TIMEOUT")}
def smtp_ready() -> bool: return bool(SMTP["HOST"] and SMTP["USERNAME"] and SMTP["PASSWORD"] and SMTP["FROM"])
NOTIFY_LEVELS = ("info", "success", "warning", "critical")
EMAIL_DAILY_CAP = 450          # Gmail allows ~500 recipients a day
_last_send: dict[str, float] = {}
_bg: set = set()

def _line(s, n) -> str: return re.sub(r"[\r\n\t]+", " ", str(s or "")).strip()[:n]

def _safe_link(v) -> str | None:
    v = _line(v, 300)
    if not v: return None
    p = urlparse(v)
    if p.scheme != "https" or not p.hostname or not (p.hostname == "ibhax.com" or p.hostname.endswith(".ibhax.com")):
        raise HTTPException(400, "Links must be https addresses on ibhax.com")
    return v

def _build_email(to_email: str, name: str, title: str, body: str, link: str | None, level: str) -> EmailMessage:
    first = (name or to_email.split("@")[0]).split(" ")[0]
    accent = {"info": "#7c6cff", "success": "#2fbfa5", "warning": "#e0a43a", "critical": "#e5586b"}.get(level, "#7c6cff")
    msg = EmailMessage(); msg["Subject"] = title; msg["From"] = SMTP["FROM"]; msg["To"] = to_email; msg["Date"] = formatdate(localtime=False)
    msg.set_content(f"Hi {first},\n\n{body}\n\n" + (f"{link}\n\n" if link else "") + "-- IbhaX\nYou are receiving this because you have an IbhaX account.")
    esc = _html.escape(body).replace("\n", "<br>")
    btn = (f'<p style="margin:22px 0 0"><a href="{_html.escape(link)}" style="background:{accent};color:#fff;text-decoration:none;padding:11px 20px;border-radius:10px;display:inline-block;font-weight:600">Open</a></p>' if link else "")
    msg.add_alternative(f"""<!doctype html><html><body style="margin:0;background:#0d1020;padding:28px 12px;font-family:-apple-system,Segoe UI,Roboto,sans-serif">
<div style="max-width:520px;margin:auto;background:#151a2c;border:1px solid #2a3050;border-radius:18px;overflow:hidden">
<div style="height:5px;background:{accent}"></div><div style="padding:26px 26px 22px;color:#e9ebf5;line-height:1.6;font-size:15px">
<div style="font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:#9aa1b5;margin-bottom:10px">IbhaX</div>
<h2 style="margin:0 0 14px;font-size:20px;color:#fff">{_html.escape(title)}</h2><p style="margin:0 0 6px;color:#9aa1b5">Hi {_html.escape(first)},</p><p style="margin:0">{esc}</p>{btn}</div>
<div style="padding:14px 26px;border-top:1px solid #2a3050;color:#7d849b;font-size:12px">You are receiving this because you have an IbhaX account.</div></div></body></html>""", subtype="html")
    return msg

def _smtp_send_all(msgs: list) -> tuple[int, int]:
    ok = failed = 0
    port = int(SMTP["PORT"] or 587); timeout = int(SMTP["TIMEOUT"] or 30); ctx = ssl.create_default_context()
    try:
        s = smtplib.SMTP_SSL(SMTP["HOST"], port, timeout=timeout, context=ctx) if port == 465 else smtplib.SMTP(SMTP["HOST"], port, timeout=timeout)
        s.ehlo()
        if port != 465 and SMTP["USE_TLS"].lower() != "false": s.starttls(context=ctx); s.ehlo()
        s.login(SMTP["USERNAME"], SMTP["PASSWORD"])
    except Exception:
        return 0, len(msgs)
    try:
        for m in msgs:
            try: s.send_message(m); ok += 1
            except Exception: failed += 1
            _time.sleep(0.35)
    finally:
        try: s.quit()
        except Exception: pass
    return ok, failed

async def _deliver(nid, msgs: list):
    ok, failed = await asyncio.to_thread(_smtp_send_all, msgs)
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.notifications SET email_state='done',emails_sent=$2,emails_failed=$3 WHERE id=$1", nid, ok, failed)

async def _audience(c, audience: str, ids, actor_id: str):
    base = "SELECT id,email,name FROM identity.users WHERE status='active'"
    if audience == "all": return await c.fetch(base)
    if audience == "idrive": return await c.fetch(base + " AND EXISTS(SELECT 1 FROM identity.app_accounts a WHERE a.user_id=users.id AND a.app_key='idrive' AND a.central_disabled=false)")
    if audience == "admins": return await c.fetch(base + " AND role='admin'")
    if audience == "no_strong": return await c.fetch(base + " AND NOT totp_enabled AND NOT EXISTS(SELECT 1 FROM identity.passkeys p WHERE p.user_id=users.id)")
    if audience == "dormant": return await c.fetch(base + " AND (last_login_at IS NULL OR last_login_at<now()-interval '30 days')")
    if audience == "me": return await c.fetch(base + " AND id=$1", uuid.UUID(actor_id))
    if audience == "users":
        try: u = list({uuid.UUID(str(x)) for x in (ids or [])[:200]})
        except ValueError: raise HTTPException(400, "Invalid person selected")
        if not u: raise HTTPException(400, "Choose at least one person")
        return await c.fetch(base + " AND id=ANY($1::uuid[])", u)
    raise HTTPException(400, "Unknown audience")

@app.post("/api/v1/admin/notifications/audience")
async def notify_audience(request: Request, body: dict = Body(...)):
    u = await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        rows = await _audience(c, str(body.get("audience") or ""), body.get("user_ids"), u["id"])
        devs = int(await c.fetchval("SELECT count(*) FROM identity.push_subscriptions WHERE user_id=ANY($1::uuid[])", [r["id"] for r in rows]) or 0)
    return {"count": len(rows), "sample": [r["name"] or r["email"] for r in rows[:5]], "email_ready": smtp_ready(), "push_devices": devs}

@app.post("/api/v1/admin/notifications")
async def notify_send(request: Request, body: dict = Body(...)):
    u = await current_identity(request); require_admin(u); require_fresh(u)
    title = _line(body.get("title"), 120); text = str(body.get("body") or "").replace("\r", "").strip()[:2000]
    level = str(body.get("level") or "info"); channel = str(body.get("channel") or "inapp"); audience = str(body.get("audience") or "")
    if not title or not text: raise HTTPException(400, "Add a title and a message")
    if level not in NOTIFY_LEVELS: raise HTTPException(400, "Unknown level")
    if channel not in ("inapp", "email", "both"): raise HTTPException(400, "Unknown channel")
    link = _safe_link(body.get("link")); push = bool(body.get("push"))
    now = _time.time()
    if now - _last_send.get(u["id"], 0) < 5: raise HTTPException(429, "Please wait a few seconds before sending another message")
    want_email = channel in ("email", "both")
    if want_email and not smtp_ready(): raise HTTPException(400, "Email isn't set up on the server yet")
    async with pool.acquire() as c:
        rows = await _audience(c, audience, body.get("user_ids"), u["id"])
        if not rows: raise HTTPException(400, "That audience has no active people")
        if push:
            push_devices = int(await c.fetchval(
                "SELECT count(*) FROM identity.push_subscriptions WHERE user_id=ANY($1::uuid[])",
                [r["id"] for r in rows]) or 0)
            if push_devices == 0:
                raise HTTPException(409, "No devices are subscribed to push for this audience. Each person must open iAuth → Account → Push notifications → Turn on, then allow notifications in their browser.")
        if want_email:
            if len(rows) > EMAIL_DAILY_CAP: raise HTTPException(400, f"Email is limited to {EMAIL_DAILY_CAP} people at a time")
            used = int(await c.fetchval("SELECT COALESCE(sum(recipients),0) FROM identity.notifications WHERE channel IN ('email','both') AND created_at>now()-interval '24 hours'") or 0)
            if used + len(rows) > EMAIL_DAILY_CAP: raise HTTPException(429, f"Daily email limit reached ({used} of {EMAIL_DAILY_CAP} used in the last 24 hours)")
        _last_send[u["id"]] = now
        async with c.transaction():
            nid = await c.fetchval("""INSERT INTO identity.notifications(title,body,level,link,audience,channel,created_by,recipients,email_state,push)
              VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id""", title, text, level, link, audience, channel, uuid.UUID(u["id"]), len(rows), "sending" if want_email else "none", push)
            if channel in ("inapp", "both"):
                await c.executemany("INSERT INTO identity.notification_receipts(notification_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [(nid, r["id"]) for r in rows])
            await audit(c, uuid.UUID(u["id"]), "admin_notify", request, notification_id=str(nid), audience=audience, channel=channel, recipients=len(rows))
    if want_email:
        msgs = [_build_email(r["email"], r["name"], title, text, link, level) for r in rows]
        t = asyncio.create_task(_deliver(nid, msgs)); _bg.add(t); t.add_done_callback(_bg.discard)
    if push:
        t = asyncio.create_task(_deliver_push(nid, [r["id"] for r in rows], {"id": str(nid), "title": title, "body": text[:140], "url": link or "https://iauth.ibhax.com/account"})); _bg.add(t); t.add_done_callback(_bg.discard)
    return {"ok": True, "id": str(nid), "recipients": len(rows), "emailing": want_email, "pushing": push}

@app.get("/api/v1/admin/notifications")
async def notify_history(request: Request, limit: int = 30):
    u = await current_identity(request); require_admin(u)
    limit = max(5, min(limit, 100))
    async with pool.acquire() as c:
        rows = await c.fetch("""SELECT n.id,n.title,n.body,n.level,n.link,n.audience,n.channel,n.created_at,n.recipients,n.email_state,n.emails_sent,n.emails_failed,n.push,n.push_sent,n.push_failed,
          (SELECT count(*) FROM identity.notification_receipts r WHERE r.notification_id=n.id AND r.read_at IS NOT NULL) read_count,
          x.email sender FROM identity.notifications n LEFT JOIN identity.users x ON x.id=n.created_by ORDER BY n.created_at DESC LIMIT $1""", limit)
        used = int(await c.fetchval("SELECT COALESCE(sum(recipients),0) FROM identity.notifications WHERE channel IN ('email','both') AND created_at>now()-interval '24 hours'") or 0)
    return {"items": [{**dict(r), "id": str(r["id"])} for r in rows],
            "email": {"ready": smtp_ready(), "from": SMTP["FROM"] if smtp_ready() else "", "used_24h": used, "cap": EMAIL_DAILY_CAP}}

@app.delete("/api/v1/admin/notifications/{nid}")
async def notify_delete(nid: str, request: Request):
    u = await current_identity(request); require_admin(u); require_fresh(u)
    try: n = uuid.UUID(nid)
    except ValueError: raise HTTPException(400, "Invalid id")
    async with pool.acquire() as c:
        res = await c.execute("DELETE FROM identity.notifications WHERE id=$1", n)
        if not res.endswith("1"): raise HTTPException(404, "Not found")
        await audit(c, uuid.UUID(u["id"]), "admin_notify_delete", request, notification_id=nid)
    return {"ok": True}

# ---- the signed-in person's own inbox
@app.get("/api/v1/notifications")
async def my_notifications(request: Request, limit: int = 30):
    u = await current_identity(request); uid = uuid.UUID(u["id"]); limit = max(5, min(limit, 100))
    async with pool.acquire() as c:
        rows = await c.fetch("""SELECT n.id,n.title,n.body,n.level,n.link,n.created_at,(r.read_at IS NOT NULL) read
          FROM identity.notification_receipts r JOIN identity.notifications n ON n.id=r.notification_id
          WHERE r.user_id=$1 ORDER BY n.created_at DESC LIMIT $2""", uid, limit)
        unread = int(await c.fetchval("SELECT count(*) FROM identity.notification_receipts WHERE user_id=$1 AND read_at IS NULL", uid) or 0)
    return {"unread": unread, "items": [{**dict(r), "id": str(r["id"])} for r in rows]}

@app.post("/api/v1/notifications/read-all")
async def my_notifications_read_all(request: Request):
    u = await current_identity(request)
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.notification_receipts SET read_at=now() WHERE user_id=$1 AND read_at IS NULL", uuid.UUID(u["id"]))
    return {"ok": True}

@app.post("/api/v1/notifications/{nid}/read")
async def my_notification_read(nid: str, request: Request):
    u = await current_identity(request)
    try: n = uuid.UUID(nid)
    except ValueError: raise HTTPException(400, "Invalid id")
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.notification_receipts SET read_at=COALESCE(read_at,now()) WHERE notification_id=$1 AND user_id=$2", n, uuid.UUID(u["id"]))
    return {"ok": True}


# ===================================================================== app notifications bridge (service-to-service; app identity only)
def _require_app_secret(request: Request) -> None:
    supplied = request.headers.get("x-ibhax-app-secret", "")
    if not SECRET or not hmac.compare_digest(supplied, SECRET):
        raise HTTPException(401, "Invalid application service credential")

@app.get("/api/v1/admin/apps/idrive/welcome")
async def idrive_welcome_template_get(request: Request):
    actor = await current_identity(request); require_admin(actor)
    async with pool.acquire() as c:
        row = await c.fetchrow("SELECT title,body,enabled,updated_at FROM identity.app_welcome_templates WHERE app_key='idrive'")
    return dict(row) if row else {"title":"Welcome to iDrive, {{first_name}}!", "body":"We're delighted to have you here. Your journey towards becoming a safer, more confident driver starts today.\n\nExplore interactive driving lessons, road signs, hazard scenarios and realistic vehicle simulations. Learn at your own pace, keep exploring and celebrate every milestone.\n\nHappy learning!\nTeam iDrive", "enabled":True, "updated_at":None}

@app.put("/api/v1/admin/apps/idrive/welcome")
async def idrive_welcome_template_put(request: Request, body: dict = Body(...)):
    actor = await current_identity(request); require_admin(actor); require_fresh(actor)
    title = _line(body.get("title"), 120)
    message = str(body.get("body") or "").replace("\r", "").strip()[:2000]
    enabled = bool(body.get("enabled", True))
    if not title or not message: raise HTTPException(400, "Add a welcome title and message")
    if any(x not in ("first_name", "name", "app_name") for x in re.findall(r"{{\s*([a-z_]+)\s*}}", title+message)):
        raise HTTPException(400, "Unsupported welcome-message variable")
    async with pool.acquire() as c:
        await c.execute("""INSERT INTO identity.app_welcome_templates(app_key,title,body,enabled,updated_by,updated_at)
          VALUES('idrive',$1,$2,$3,$4,now()) ON CONFLICT(app_key) DO UPDATE SET title=EXCLUDED.title,body=EXCLUDED.body,enabled=EXCLUDED.enabled,updated_by=EXCLUDED.updated_by,updated_at=now()""", title, message, enabled, uuid.UUID(actor["id"]))
    return {"ok":True,"title":title,"body":message,"enabled":enabled}

@app.post("/api/v1/apps/idrive/welcome")
async def idrive_send_welcome(request: Request, body: dict = Body(...)):
    _require_app_secret(request)
    local_id = str(body.get("local_user_id") or "").strip()
    if not local_id or len(local_id)>128: raise HTTPException(400,"Invalid local user id")
    async with pool.acquire() as c:
        async with c.transaction():
            identity = await c.fetchrow("""SELECT u.id,u.name,u.email FROM identity.users u
              JOIN identity.app_accounts a ON a.user_id=u.id
              WHERE a.app_key='idrive' AND a.local_user_id=$1 AND a.central_disabled=false AND u.status='active'""", local_id)
            if not identity: raise HTTPException(404,"Active iDrive identity link not found")
            template = await c.fetchrow("SELECT title,body,enabled FROM identity.app_welcome_templates WHERE app_key='idrive'")
            if template and not template["enabled"]: return {"ok":True,"sent":False,"reason":"disabled"}
            claimed = await c.fetchval("INSERT INTO identity.app_welcome_sent(app_key,user_id) VALUES('idrive',$1) ON CONFLICT DO NOTHING RETURNING user_id", identity["id"])
            if not claimed: return {"ok":True,"sent":False,"reason":"already_sent"}
            title = template["title"] if template else "Welcome to iDrive, {{first_name}}!"
            message = template["body"] if template else "We're delighted to have you here. Your journey towards becoming a safer, more confident driver starts today.\n\nExplore interactive driving lessons, road signs, hazard scenarios and realistic vehicle simulations. Learn at your own pace, keep exploring and celebrate every milestone.\n\nHappy learning!\nTeam iDrive"
            name = (identity["name"] or identity["email"].split('@')[0]).strip()
            first = name.split()[0] if name else "there"
            def fill(value: str) -> str:
                return re.sub(r"{{\s*(first_name|name|app_name)\s*}}", lambda m: {"first_name":first,"name":name,"app_name":"iDrive"}[m.group(1)], value)
            title, message = fill(title), fill(message)
            nid = await c.fetchval("""INSERT INTO identity.notifications(title,body,level,link,audience,channel,created_by,recipients,email_state,push)
              VALUES($1,$2,'success','https://idrive.ibhax.com/','idrive','inapp',NULL,1,'none',true) RETURNING id""", title, message)
            await c.execute("INSERT INTO identity.notification_receipts(notification_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", nid, identity["id"])
            await c.execute("UPDATE identity.app_welcome_sent SET notification_id=$2 WHERE app_key='idrive' AND user_id=$1", identity["id"], nid)
    task = asyncio.create_task(_deliver_push(nid, [identity["id"]], {"id":str(nid),"title":title,"body":message[:140],"url":"https://idrive.ibhax.com/"}))
    _bg.add(task); task.add_done_callback(_bg.discard)
    return {"ok":True,"sent":True,"notification_id":str(nid)}

@app.get("/api/v1/apps/idrive/notifications")
async def idrive_notifications(request: Request, local_user_id: str):
    _require_app_secret(request)
    async with pool.acquire() as c:
        uid = await c.fetchval("""SELECT u.id FROM identity.users u JOIN identity.app_accounts a ON a.user_id=u.id
          WHERE a.app_key='idrive' AND a.local_user_id=$1 AND a.central_disabled=false AND u.status='active'""", local_user_id)
        if not uid: raise HTTPException(404,"Active iDrive identity link not found")
        rows = await c.fetch("""SELECT n.id,n.title,n.body,n.level,n.link,n.created_at,(r.read_at IS NOT NULL) read
          FROM identity.notification_receipts r JOIN identity.notifications n ON n.id=r.notification_id
          WHERE r.user_id=$1 AND n.audience IN ('idrive','all') ORDER BY n.created_at DESC LIMIT 30""", uid)
        unread = int(await c.fetchval("""SELECT count(*) FROM identity.notification_receipts r
          JOIN identity.notifications n ON n.id=r.notification_id
          WHERE r.user_id=$1 AND r.read_at IS NULL AND n.audience IN ('idrive','all')""",uid) or 0)
    return {"unread":unread,"items":[{**dict(r),"id":str(r["id"])} for r in rows]}

@app.post("/api/v1/apps/idrive/notifications/{nid}/read")
async def idrive_notification_read(nid: str, request: Request, body: dict = Body(default={})):
    _require_app_secret(request)
    local_id = str(body.get("local_user_id") or "").strip()
    try: notification_id = uuid.UUID(nid)
    except ValueError: raise HTTPException(400,"Invalid notification id")
    async with pool.acquire() as c:
        uid = await c.fetchval("""SELECT u.id FROM identity.users u JOIN identity.app_accounts a ON a.user_id=u.id
          WHERE a.app_key='idrive' AND a.local_user_id=$1 AND a.central_disabled=false AND u.status='active'""", local_id)
        if not uid: raise HTTPException(404,"Active iDrive identity link not found")
        await c.execute("""UPDATE identity.notification_receipts SET read_at=COALESCE(read_at,now())
          WHERE notification_id=$1 AND user_id=$2 AND notification_id IN
          (SELECT id FROM identity.notifications WHERE audience IN ('idrive','all'))""",notification_id,uid)
    return {"ok":True}

@app.post("/api/v1/apps/idrive/notifications/read-all")
async def idrive_notifications_read_all(request: Request, body: dict = Body(default={})):
    _require_app_secret(request)
    local_id = str(body.get("local_user_id") or "").strip()
    async with pool.acquire() as c:
        uid = await c.fetchval("""SELECT u.id FROM identity.users u JOIN identity.app_accounts a ON a.user_id=u.id
          WHERE a.app_key='idrive' AND a.local_user_id=$1 AND a.central_disabled=false AND u.status='active'""", local_id)
        if not uid: raise HTTPException(404,"Active iDrive identity link not found")
        await c.execute("""UPDATE identity.notification_receipts SET read_at=COALESCE(read_at,now())
          WHERE user_id=$1 AND read_at IS NULL AND notification_id IN
          (SELECT id FROM identity.notifications WHERE audience IN ('idrive','all'))""",uid)
    return {"ok":True}

# ===================================================================== web push (VAPID + RFC 8291 aes128gcm, no extra packages)
import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCHEMA_PUSH = """
CREATE TABLE IF NOT EXISTS identity.push_subscriptions (
 id bigserial PRIMARY KEY, user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
 endpoint text NOT NULL UNIQUE, p256dh text NOT NULL, auth text NOT NULL, user_agent text,
 created_at timestamptz NOT NULL DEFAULT now(), last_ok_at timestamptz, fail_count int NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS push_subs_user ON identity.push_subscriptions (user_id);
ALTER TABLE identity.notifications ADD COLUMN IF NOT EXISTS push boolean NOT NULL DEFAULT false;
ALTER TABLE identity.notifications ADD COLUMN IF NOT EXISTS push_sent int NOT NULL DEFAULT 0;
ALTER TABLE identity.notifications ADD COLUMN IF NOT EXISTS push_failed int NOT NULL DEFAULT 0;
"""
PUSH_HOSTS = ("fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com", ".push.apple.com", "web.push.apple.com")
VAPID_FILE = BASE.parent / "vapid_private.pem"
_vapid_key = None

def _b64u(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def _unb64u(s: str) -> bytes: return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def vapid_key() -> ec.EllipticCurvePrivateKey:
    global _vapid_key
    if _vapid_key is None:
        if VAPID_FILE.exists():
            _vapid_key = serialization.load_pem_private_key(VAPID_FILE.read_bytes(), None)
        else:
            _vapid_key = ec.generate_private_key(ec.SECP256R1())
            VAPID_FILE.write_bytes(_vapid_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            os.chmod(VAPID_FILE, 0o600)
    return _vapid_key

def _pub_bytes(k) -> bytes: return k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
def vapid_public() -> str: return _b64u(_pub_bytes(vapid_key()))

def _vapid_header(endpoint: str) -> str:
    p = urlparse(endpoint); aud = f"{p.scheme}://{p.netloc}"
    adm = (os.environ.get("ADMIN_EMAILS", "").split(",")[0] or "").strip()
    seg = lambda o: _b64u(json.dumps(o, separators=(",", ":")).encode())
    signing = seg({"typ": "JWT", "alg": "ES256"}) + "." + seg({"aud": aud, "exp": int(time.time()) + 12 * 3600, "sub": ("mailto:" + adm) if adm else "https://iauth.ibhax.com"})
    r, s_ = decode_dss_signature(vapid_key().sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
    return f"vapid t={signing}.{_b64u(r.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))}, k={vapid_public()}"

def push_encrypt(payload: bytes, p256dh: str, auth: str) -> bytes:
    ua_pub = _unb64u(p256dh); auth_secret = _unb64u(auth)
    asp = ec.generate_private_key(ec.SECP256R1()); as_pub = _pub_bytes(asp)
    shared = asp.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub))
    prk = HKDF(hashes.SHA256(), 32, auth_secret, b"WebPush: info\x00" + ua_pub + as_pub).derive(shared)
    salt = os.urandom(16)
    cek = HKDF(hashes.SHA256(), 16, salt, b"Content-Encoding: aes128gcm\x00").derive(prk)
    nonce = HKDF(hashes.SHA256(), 12, salt, b"Content-Encoding: nonce\x00").derive(prk)
    ct = AESGCM(cek).encrypt(nonce, payload + b"\x02", None)
    return salt + (4096).to_bytes(4, "big") + bytes([len(as_pub)]) + as_pub + ct

def _push_endpoint_ok(ep: str) -> bool:
    p = urlparse(ep); h = p.hostname or ""
    return p.scheme == "https" and len(ep) < 1000 and any(h == x.lstrip(".") or (x.startswith(".") and h.endswith(x)) for x in PUSH_HOSTS)

async def _push_one(client, row, payload: bytes) -> bool | None:
    """True = delivered, False = failed (keep), None = subscription gone (delete)."""
    try:
        r = await client.post(row["endpoint"], content=push_encrypt(payload, row["p256dh"], row["auth"]), headers={
            "Authorization": _vapid_header(row["endpoint"]), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", "TTL": "86400", "Urgency": "normal"})
    except Exception:
        return False
    if r.status_code in (200, 201, 202): return True
    if r.status_code in (404, 410): return None
    return False

async def push_to_users(user_ids: list, data: dict) -> tuple[int, int]:
    payload = json.dumps(data, separators=(",", ":")).encode()[:3000]
    async with pool.acquire() as c:
        subs = await c.fetch("SELECT id,user_id,endpoint,p256dh,auth FROM identity.push_subscriptions WHERE user_id=ANY($1::uuid[])", user_ids)
    ok = failed = 0; gone = []; good = []; bad = []
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        sem = asyncio.Semaphore(8)
        async def go(s):
            async with sem: return s, await _push_one(client, s, payload)
        for s, res in await asyncio.gather(*[go(s) for s in subs]):
            if res is True: ok += 1; good.append(s["id"])
            elif res is None: gone.append(s["id"])
            else: failed += 1; bad.append(s["id"])
    async with pool.acquire() as c:
        if good: await c.execute("UPDATE identity.push_subscriptions SET last_ok_at=now(),fail_count=0 WHERE id=ANY($1::bigint[])", good)
        if bad: await c.execute("UPDATE identity.push_subscriptions SET fail_count=fail_count+1 WHERE id=ANY($1::bigint[])", bad)
        await c.execute("DELETE FROM identity.push_subscriptions WHERE id=ANY($1::bigint[]) OR fail_count>=8", gone)
    return ok, failed + len(gone)

async def _deliver_push(nid, user_ids: list, data: dict):
    ok, failed = await push_to_users(user_ids, data)
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.notifications SET push_sent=$2,push_failed=$3 WHERE id=$1", nid, ok, failed)

SW_JS = """self.addEventListener("install",e=>self.skipWaiting());
self.addEventListener("activate",e=>e.waitUntil(self.clients.claim()));
self.addEventListener("push",e=>{let d={};try{d=e.data.json()}catch(_){d={title:"IbhaX",body:e.data?e.data.text():""}}
  e.waitUntil(self.registration.showNotification(d.title||"IbhaX",{body:d.body||"",icon:"/push-icon-192.png?v=2",badge:"/push-icon-192.png?v=2",tag:d.id||undefined,data:{url:d.url||"/account"}}))});
self.addEventListener("notificationclick",e=>{e.notification.close();let u;try{u=new URL((e.notification.data&&e.notification.data.url)||"/account",self.location.origin)}catch(_){u=new URL("/account",self.location.origin)}
  if(u.protocol!=="https:"||!(u.hostname==="ibhax.com"||u.hostname.endsWith(".ibhax.com")))u=new URL("/account",self.location.origin);
  e.waitUntil(self.clients.matchAll({type:"window",includeUncontrolled:true}).then(cs=>{for(const c of cs){if(c.url===u.href&&"focus" in c)return c.focus()}return self.clients.openWindow(u.href)}))});
"""

SW_JS += (BASE / "sw_core.js").read_text()

@app.get("/offline.html", include_in_schema=False)
async def pwa_offline():
    return FileResponse(FRONTEND_PUBLIC / "offline.html", media_type="text/html", headers={"Cache-Control": "no-cache"})

@app.get("/sw.js", include_in_schema=False)
async def service_worker():
    return PlainTextResponse(SW_JS, media_type="application/javascript", headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})

@app.get("/api/v1/push/key")
async def push_key(request: Request):
    u = await current_identity(request)
    async with pool.acquire() as c:
        n = int(await c.fetchval("SELECT count(*) FROM identity.push_subscriptions WHERE user_id=$1", uuid.UUID(u["id"])) or 0)
    return {"key": vapid_public(), "devices": n}

@app.post("/api/v1/push/subscribe")
async def push_subscribe(request: Request, body: dict = Body(...)):
    u = await current_identity(request); uid = uuid.UUID(u["id"])
    ep = str(body.get("endpoint") or ""); k = body.get("keys") or {}
    p256, auth = str(k.get("p256dh") or ""), str(k.get("auth") or "")
    if not _push_endpoint_ok(ep): raise HTTPException(400, "Unsupported push service")
    try:
        if len(_unb64u(p256)) != 65 or len(_unb64u(auth)) != 16: raise ValueError
    except Exception: raise HTTPException(400, "Invalid subscription keys")
    async with pool.acquire() as c:
        if int(await c.fetchval("SELECT count(*) FROM identity.push_subscriptions WHERE user_id=$1 AND endpoint<>$2", uid, ep) or 0) >= 10:
            raise HTTPException(400, "Too many devices. Turn push off on one you no longer use.")
        await c.execute("""INSERT INTO identity.push_subscriptions(user_id,endpoint,p256dh,auth,user_agent) VALUES($1,$2,$3,$4,$5)
          ON CONFLICT (endpoint) DO UPDATE SET user_id=$1,p256dh=$3,auth=$4,user_agent=$5,fail_count=0""", uid, ep, p256, auth, _line(request.headers.get("user-agent"), 300))
    return {"ok": True}

@app.post("/api/v1/push/unsubscribe")
async def push_unsubscribe(request: Request, body: dict = Body(...)):
    u = await current_identity(request)
    async with pool.acquire() as c:
        await c.execute("DELETE FROM identity.push_subscriptions WHERE user_id=$1 AND endpoint=$2", uuid.UUID(u["id"]), str(body.get("endpoint") or ""))
    return {"ok": True}

@app.post("/api/v1/push/test")
async def push_test(request: Request):
    u = await current_identity(request)
    now = time.time()
    if now - _last_send.get("t" + u["id"], 0) < 5: raise HTTPException(429, "Please wait a few seconds")
    _last_send["t" + u["id"]] = now
    async with pool.acquire() as c:
        devices = int(await c.fetchval("SELECT count(*) FROM identity.push_subscriptions WHERE user_id=$1", uuid.UUID(u["id"])) or 0)
    if not devices:
        raise HTTPException(409, "This account has no registered push device. Open Account → Push notifications → Turn on, and allow notifications in your browser.")
    ok, failed = await push_to_users([uuid.UUID(u["id"])], {"id": "test", "title": "Push notifications are on", "body": "You'll get important IbhaX messages here.", "url": "https://iauth.ibhax.com/account"})
    if not ok: raise HTTPException(502, "The push service rejected this device. Turn push off and on again, then retry.")
    return {"ok": True, "delivered": ok}


# ===================================================================== shared IbhaX design system (theme picker)
from fastapi.responses import FileResponse
_DS = Path(__file__).parent / "static" / "ds"
@app.get("/ds/{name}", include_in_schema=False)
async def ds_file(name: str):
    if name not in ("ibhax-ds.js", "ibhax-ds.css"): raise HTTPException(404)
    return FileResponse(_DS / name, media_type="text/javascript" if name.endswith(".js") else "text/css",
                        headers={"Cache-Control": "public, max-age=3600"})

# ===================================================================== GitHub sign-in (OAuth 2.0 code flow + PKCE + signed state)
GH_ID = os.environ.get("IAUTH_GITHUB_CLIENT_ID", "").strip()
GH_SECRET = os.environ.get("IAUTH_GITHUB_CLIENT_SECRET", "").strip()
GH_CALLBACK = "https://iauth.ibhax.com/sso/github/callback"
GH_COOKIE = "ibx_gh"

def safe_next(nxt: str) -> str:
    p = urlparse(nxt or "")
    if p.scheme != "https" or not p.hostname or not (p.hostname == "ibhax.com" or p.hostname.endswith(".ibhax.com")):
        return "https://ibhax.com/"
    return nxt

def _state_sign(payload: dict) -> str:
    raw = b64(json.dumps(payload, separators=(",", ":")).encode())
    return raw + "." + b64(hmac.new(sec.derive_key(SECRET, "oauth-state"), raw.encode(), hashlib.sha256).digest())

def _state_open(token: str) -> dict | None:
    try:
        raw, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, b64(hmac.new(sec.derive_key(SECRET, "oauth-state"), raw.encode(), hashlib.sha256).digest())): return None
        p = json.loads(unb64(raw))
        return p if int(p.get("exp", 0)) > time.time() else None
    except Exception:
        return None

@app.get("/sso/github/start")
async def github_start(request: Request, next: str = "https://ibhax.com/"):
    if not (GH_ID and GH_SECRET): raise HTTPException(503, "GitHub sign-in is not configured")
    state = secrets.token_urlsafe(24); verifier = secrets.token_urlsafe(48)
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    from urllib.parse import urlencode
    url = "https://github.com/login/oauth/authorize?" + urlencode({
        "client_id": GH_ID, "redirect_uri": GH_CALLBACK, "scope": "read:user user:email", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "allow_signup": "true"})
    r = RedirectResponse(url, 303)
    r.set_cookie(GH_COOKIE, _state_sign({"st": state, "cv": verifier, "nx": safe_next(next), "exp": int(time.time()) + 600}),
                 max_age=600, path="/sso/github", secure=True, httponly=True, samesite="lax")
    r.headers["Cache-Control"] = "no-store"
    return r

def _gh_fail(message: str) -> RedirectResponse:
    from urllib.parse import quote
    r = RedirectResponse("/sso/login?error=" + quote(message), 303)
    r.delete_cookie(GH_COOKIE, path="/sso/github", secure=True, httponly=True, samesite="lax")
    return r

@app.get("/sso/github/callback")
async def github_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if not (GH_ID and GH_SECRET): raise HTTPException(503, "GitHub sign-in is not configured")
    st = _state_open(request.cookies.get(GH_COOKIE, ""))
    if error or not code or not st or not hmac.compare_digest(str(st.get("st", "")), state):
        return _gh_fail("GitHub sign-in was cancelled or expired. Please try again.")
    try:
        async with httpx.AsyncClient(timeout=10, headers={"Accept": "application/json", "User-Agent": "iauth"}) as client:
            tok = await client.post("https://github.com/login/oauth/access_token", data={
                "client_id": GH_ID, "client_secret": GH_SECRET, "code": code, "redirect_uri": GH_CALLBACK, "code_verifier": st["cv"]})
            access = (tok.json() or {}).get("access_token")
            if not access: return _gh_fail("GitHub did not accept that sign-in. Please try again.")
            h = {"Authorization": f"Bearer {access}", "X-GitHub-Api-Version": "2022-11-28"}
            me = (await client.get("https://api.github.com/user", headers=h)).json()
            emails = (await client.get("https://api.github.com/user/emails", headers=h)).json()
    except (httpx.HTTPError, ValueError):
        return _gh_fail("GitHub is unavailable right now. Please try again.")
    verified = [e for e in emails if isinstance(e, dict) and e.get("verified")] if isinstance(emails, list) else []
    primary = next((e for e in verified if e.get("primary")), verified[0] if verified else None)
    subject = str(me.get("id") or "") if isinstance(me, dict) else ""
    if not primary or not subject:
        return _gh_fail("Your GitHub account needs a verified email address.")
    email = str(primary["email"]).strip().lower()
    async with pool.acquire() as c:
        async with c.transaction():
            oauth = await c.fetchrow("SELECT user_id FROM identity.oauth_accounts WHERE provider='github' AND provider_subject=$1", subject)
            if oauth:
                user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1 FOR UPDATE", oauth["user_id"])
            else:
                user = await c.fetchrow("SELECT * FROM identity.users WHERE email=$1 FOR UPDATE", email)
                if user:
                    if await c.fetchval("SELECT 1 FROM identity.oauth_accounts WHERE user_id=$1 AND provider='github'", user["id"]):
                        return _gh_fail("A different GitHub account is already linked to this IbhaX account.")
                else:
                    uid = uuid.uuid4(); name = str(me.get("name") or me.get("login") or email.split("@")[0])[:120]
                    await c.execute("INSERT INTO identity.users(id,email,name,role) VALUES($1,$2,$3,$4)", uid, email, name, "admin" if email in ADMIN_EMAILS else "user")
                    user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uid)
                await c.execute("INSERT INTO identity.oauth_accounts(user_id,provider,provider_subject,email) VALUES($1,'github',$2,$3) ON CONFLICT DO NOTHING", user["id"], subject, email)
                await c.execute("UPDATE identity.users SET email_verified=true,updated_at=now() WHERE id=$1", user["id"])
                user = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", user["id"])
    if user["status"] != "active": return _gh_fail("This IbhaX account is disabled.")
    response = RedirectResponse(safe_next(st.get("nx", "")), 303)
    response.delete_cookie(GH_COOKIE, path="/sso/github", secure=True, httponly=True, samesite="lax")
    request.state.login_next = safe_next(st.get("nx", ""))
    await issue_session(user, response, request, "github")
    return response


# ===================================================================== account features (profile, analytics, devices, export)
from types import SimpleNamespace as _NS
from app import features as _features
_features.register(app, _NS(pool=lambda: pool, current_identity=current_identity, require_admin=require_admin, require_fresh=require_fresh,
    audit=audit, device_label=device_label, ua_browser=_ua_browser, ua_os=_ua_os, device_cookie=DEVICE_COOKIE, app_hosts=APP_HOSTS))
