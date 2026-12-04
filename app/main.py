from __future__ import annotations
import os, json, time, hmac, hashlib, base64, secrets, uuid
from datetime import datetime, timezone
from urllib.parse import urlparse
from pathlib import Path

import asyncpg, httpx
from fastapi import FastAPI, Request, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from webauthn import (generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response)
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, AuthenticatorAttachment,
    ResidentKeyRequirement, UserVerificationRequirement, PublicKeyCredentialDescriptor)

BASE = Path(__file__).resolve().parent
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
app.add_middleware(CORSMiddleware, allow_origins=[
    "https://ibhax.com","https://www.ibhax.com","https://iauth.ibhax.com",
    "https://ichat.ibhax.com","https://iread.ibhax.com","https://idrive.ibhax.com",
    "https://iblog.ibhax.com","https://isurvive.ibhax.com","https://iportfolio.ibhax.com"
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
    async with pool.acquire() as c:
        await c.execute("""INSERT INTO identity.sessions(id,user_id,jti_hash,expires_at,user_agent,ip,country,device_hash,last_seen_at,risk,methods)
          VALUES($1,$2,$3,now()+($4::int * interval '1 second'),$5,$6,$7,$8,now(),$9,$10)""",
          sid, user["id"], hashlib.sha256(jti.encode()).hexdigest(), ttl, ua, ip, country, dhash, risk.score, ",".join(methods))
        await c.execute("""INSERT INTO identity.devices(user_id,device_hash,user_agent,country,ip) VALUES($1,$2,$3,$4,$5)
          ON CONFLICT(user_id,device_hash) DO UPDATE SET last_seen_at=now(),user_agent=EXCLUDED.user_agent,country=EXCLUDED.country,ip=EXCLUDED.ip""",
          user["id"], dhash, ua, country, ip)
        await c.execute("UPDATE identity.users SET last_login_at=now(),updated_at=now() WHERE id=$1", user["id"])
        await audit(c, user["id"], "login", request, method=method, amr=methods, risk=risk.score, level=risk.level, reasons=risk.reasons)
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

@app.on_event("shutdown")
async def shutdown():
    if pool: await pool.close()

@app.get("/healthz")
async def healthz():
    async with pool.acquire() as c: await c.fetchval("SELECT 1")
    return {"ok":True,"service":"iauth","database":"connected"}

@app.get("/sso/login",response_class=HTMLResponse)
async def login(request: Request,next: str="https://ibhax.com/"):
    parsed=urlparse(next)
    if parsed.scheme!="https" or not parsed.hostname or not (parsed.hostname=="ibhax.com" or parsed.hostname.endswith(".ibhax.com")):
        next="https://ibhax.com/"
    claims=decode(request.cookies.get(COOKIE,""))
    if claims:
        try: await current_identity(request); return RedirectResponse(next,303)
        except HTTPException: pass
    html=(BASE/"login.html").read_text()
    html=html.replace("__GOOGLE_CLIENT_ID__",GOOGLE_CLIENT_ID).replace("__NEXT__",json.dumps(next)).replace("__GITHUB_ENABLED__","true" if (GH_ID and GH_SECRET) else "false")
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
        row=await c.fetchrow("""SELECT u.id,u.email,u.name,u.role,u.status
          FROM identity.users u JOIN identity.sessions s ON s.user_id=u.id
          WHERE u.id=$1 AND s.jti_hash=$2 AND s.revoked_at IS NULL AND s.expires_at>now()""",
          uuid.UUID(claims["sub"]),hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    if not row or row["status"]!="active": raise HTTPException(401,"Identity session revoked or account disabled")
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.sessions SET last_seen_at=now() WHERE jti_hash=$1 AND (last_seen_at IS NULL OR last_seen_at<now()-interval '5 minutes')",hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    return {"active":True,"sub":str(row["id"]),"email":row["email"],"name":row["name"],"role":row["role"]}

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
    apps=["ichat","iread","idrive","iblog","isurvive","iportfolio","imonitor","iflow"]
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
    return RedirectResponse("/account#passkeys",303)

@app.get("/account",response_class=HTMLResponse)
async def account_page(request: Request):
    try: await current_identity(request)
    except HTTPException:
        return RedirectResponse("/sso/login?next=https%3A%2F%2Fiauth.ibhax.com%2Faccount",303)
    return HTMLResponse((BASE/"account.html").read_text(),headers={"Cache-Control":"no-store"})

@app.get("/admin",response_class=HTMLResponse)
async def admin_console(request: Request):
    try:
        u=await current_identity(request)
    except HTTPException as exc:
        if exc.status_code==401:
            from urllib.parse import quote
            return RedirectResponse("/sso/login?next="+quote("https://iauth.ibhax.com/admin",safe=""),status_code=303)
        raise
    require_admin(u)
    return HTMLResponse((BASE/"admin.html").read_text(),headers={"Cache-Control":"no-store"})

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
        sessions=await c.fetch("""SELECT id,created_at,expires_at,revoked_at,user_agent,country,ip,risk,methods,last_seen_at,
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
          s.revoked_at,s.user_agent,s.country,s.ip,s.risk,s.methods,s.last_seen_at,(s.revoked_at IS NULL AND s.expires_at>now()) active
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
    if name not in ("gsap.min.js", "ScrollTrigger.min.js"): raise HTTPException(404, "Not found")
    return PlainTextResponse((BASE / "static" / "vendor" / name).read_text(),
        media_type="application/javascript", headers={"Cache-Control": "public, max-age=604800, immutable"})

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
        rows = await c.fetch("""SELECT id,created_at,last_seen_at,expires_at,user_agent,ip,country,risk,methods FROM identity.sessions
          WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() ORDER BY COALESCE(last_seen_at,created_at) DESC LIMIT 50""", uuid.UUID(u["id"]))
    def mask(ip: str) -> str:
        if ":" in ip: return ip.split(":")[0] + ":…"
        p = ip.split("."); return ".".join(p[:2] + ["•", "•"]) if len(p) == 4 else ""
    return {"sessions": [{"id": str(r["id"]), "current": str(r["id"]) == u["session_id"], "device": device_label(r["user_agent"]),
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
                    "reasons": m.get("reasons") or [], "country": m.get("country") or "", "device": device_label(m.get("ua", "")) if m.get("ua") else ""})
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
    return RedirectResponse("/admin#monitor", 303)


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
    await issue_session(user, response, request, "github")
    return response
