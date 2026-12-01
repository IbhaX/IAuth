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
RP_ORIGIN = ["https://auth.ibhax.com", "https://ibhax.com"]
TTL = 14 * 86400
pool: asyncpg.Pool | None = None

app = FastAPI(title="IbhaX Identity", version="1.0.0", docs_url="/docs")
app.add_middleware(CORSMiddleware, allow_origins=[
    "https://ibhax.com","https://www.ibhax.com","https://auth.ibhax.com",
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
        row = await c.fetchrow("""SELECT u.id,u.email,u.name,u.role,u.status,s.id session_id
          FROM identity.users u JOIN identity.sessions s ON s.user_id=u.id
          WHERE u.id=$1 AND s.jti_hash=$2 AND s.revoked_at IS NULL AND s.expires_at>now()""",
          uuid.UUID(claims["sub"]), hashlib.sha256(str(claims.get("jti","")).encode()).hexdigest())
    if not row or row["status"] != "active": raise HTTPException(401,"Session expired or account disabled")
    return {**claims,"id":str(row["id"]),"role":row["role"],"status":row["status"]}

async def issue_session(user: asyncpg.Record, response, request: Request, amr=None):
    now=int(time.time()); jti=secrets.token_urlsafe(24); sid=uuid.uuid4()
    async with pool.acquire() as c:
        await c.execute("""INSERT INTO identity.sessions(id,user_id,jti_hash,expires_at,user_agent)
          VALUES($1,$2,$3,now()+($4::int * interval '1 second'),$5)""",
          sid,user["id"],hashlib.sha256(jti.encode()).hexdigest(),TTL,request.headers.get("user-agent","")[:256])
        await c.execute("UPDATE identity.users SET last_login_at=now(),updated_at=now() WHERE id=$1",user["id"])
        await c.execute("INSERT INTO identity.audit_events(user_id,event,metadata) VALUES($1,'login',$2::jsonb)",
          user["id"],json.dumps({"method":amr or "google"}))
    token=sign({"iss":"https://ibhax.com","sub":str(user["id"]),"email":user["email"],
      "name":user["name"],"email_verified":True,"iat":now,"exp":now+TTL,"jti":jti,"amr":[amr or "google"]})
    response.set_cookie(COOKIE,token,max_age=TTL,path="/",domain=COOKIE_DOMAIN,secure=True,httponly=True,samesite="lax")
    response.headers["Cache-Control"]="no-store"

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

@app.on_event("startup")
async def startup():
    global pool
    if not DSN or not SECRET: raise RuntimeError("DATABASE_URL and IBHAX_SSO_SECRET are required")
    pool=await asyncpg.create_pool(DSN,min_size=1,max_size=10,server_settings={"search_path":"identity,public"})
    async with pool.acquire() as c:
        await c.execute(SCHEMA)
        await c.execute("ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS password_hash text")
        await c.execute("ALTER TABLE identity.app_accounts ADD COLUMN IF NOT EXISTS central_disabled boolean NOT NULL DEFAULT false")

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
    html=html.replace("__GOOGLE_CLIENT_ID__",GOOGLE_CLIENT_ID).replace("__NEXT__",json.dumps(next))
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
    ip=request.client.host if request.client else "unknown"
    key=hmac.new(SECRET.encode(),(ip+"|"+email).encode(),hashlib.sha256).hexdigest()
    async with pool.acquire() as c:
        attempt=await c.fetchrow("SELECT failures,locked_until,window_started_at FROM identity.auth_attempts WHERE attempt_key=$1",key)
        if attempt and attempt["locked_until"] and attempt["locked_until"]>datetime.now(timezone.utc):
            raise HTTPException(429,"Too many sign-in attempts. Try again later.")
        user=await c.fetchrow("SELECT * FROM identity.users WHERE email=$1",email)
        valid=False
        if user and user["status"]=="active" and user["email_verified"] and user["password_hash"]:
            try:
                scheme,iterations,salt,digest=user["password_hash"].split("$",3)
                valid=(scheme=="pbkdf2_sha256" and hmac.compare_digest(
                    b64(hashlib.pbkdf2_hmac("sha256",password.encode(),unb64(salt),int(iterations))),digest))
            except Exception: valid=False
        if not valid:
            async with c.transaction():
                await c.execute("""INSERT INTO identity.auth_attempts(attempt_key,failures,window_started_at,locked_until)
                  VALUES($1,1,now(),NULL) ON CONFLICT(attempt_key) DO UPDATE SET
                  failures=CASE WHEN identity.auth_attempts.window_started_at<now()-interval '15 minutes' THEN 1 ELSE identity.auth_attempts.failures+1 END,
                  window_started_at=CASE WHEN identity.auth_attempts.window_started_at<now()-interval '15 minutes' THEN now() ELSE identity.auth_attempts.window_started_at END,
                  locked_until=CASE WHEN identity.auth_attempts.window_started_at<now()-interval '15 minutes' THEN NULL WHEN identity.auth_attempts.failures+1>=8 THEN now()+interval '15 minutes' ELSE identity.auth_attempts.locked_until END""",key)
            raise HTTPException(401,"Invalid email or password")
        await c.execute("DELETE FROM identity.auth_attempts WHERE attempt_key=$1",key)
    response=JSONResponse({"ok":True,"user":{"id":str(user["id"]),"email":user["email"],"name":user["name"]}})
    await issue_session(user,response,request,"password")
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
    return {"active":True,"sub":str(row["id"]),"email":row["email"],"name":row["name"],"role":row["role"]}

@app.post("/api/v1/password/set")
async def set_password(request: Request,body: dict=Body(...)):
    u=await current_identity(request)
    password=str(body.get("password") or "")
    if len(password)<12 or len(password)>256: raise HTTPException(400,"Password must be between 12 and 256 characters")
    salt=secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,310000)
    encoded="pbkdf2_sha256$310000$"+b64(salt)+"$"+b64(digest)
    async with pool.acquire() as c:
        await c.execute("UPDATE identity.users SET password_hash=$1,updated_at=now() WHERE id=$2",encoded,uuid.UUID(u["id"]))
        await c.execute("INSERT INTO identity.audit_events(user_id,event,metadata) VALUES($1,'password_set','{}'::jsonb)",uuid.UUID(u["id"]))
    return {"ok":True,"message":"Central password set. You can use it on supported IbhaX sign-in screens."}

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
    apps=["ichat","iread","idrive","iblog","isurvive"]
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
    u=await current_identity(request)
    async with pool.acquire() as c:
        rows=await c.fetch("SELECT credential_id FROM identity.passkeys WHERE user_id=$1",uuid.UUID(u["id"]))
    exclude=[PublicKeyCredentialDescriptor(id=unb64(r["credential_id"])) for r in rows]
    options=generate_registration_options(rp_id=RP_ID,rp_name="IbhaX",
      user_id=uuid.UUID(u["id"]).bytes,user_name=u["email"],user_display_name=u["name"] or u["email"],
      authenticator_selection=AuthenticatorSelectionCriteria(authenticator_attachment=AuthenticatorAttachment.PLATFORM,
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
    return {"ok":True}

@app.post("/sso/passkey/auth/options")
async def passkey_auth_options():
    options=generate_authentication_options(rp_id=RP_ID,user_verification=UserVerificationRequirement.REQUIRED,timeout=60000)
    cid=await store_challenge(options.challenge,"authenticate")
    async with pool.acquire() as c:
        rows=await c.fetch("SELECT credential_id,transports FROM identity.passkeys")
    data=json.loads(options_to_json(options)); data["allowCredentials"]=[{"type":"public-key","id":r["credential_id"],"transports":r["transports"]} for r in rows]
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
    await issue_session(user,response,request,"webauthn")
    return response

@app.get("/sso/passkeys")
async def passkeys_page(request: Request):
    u=await current_identity(request)
    async with pool.acquire() as c:
        rows=await c.fetch("SELECT credential_id,label,created_at,last_used_at FROM identity.passkeys WHERE user_id=$1 ORDER BY created_at DESC",uuid.UUID(u["id"]))
    items="".join("<li>"+__import__("html").escape(r["label"])+" · "+r["created_at"].strftime("%d %b %Y")+" <button data-id='"+r["credential_id"]+"'>Remove</button></li>" for r in rows) or "<li>No passkeys registered.</li>"
    html="<!doctype html><meta name='viewport' content='width=device-width,initial-scale=1'><title>IbhaX passkeys</title><main><h1>Your IbhaX passkeys</h1><p>"+__import__("html").escape(u["email"])+"</p><ul>"+items+"</ul><a href='/account'>Account settings</a><p id='status'></p></main><style>body{background:#090b12;color:#f5f6fb;font:16px system-ui;display:grid;place-items:center;min-height:90vh}main{background:#111522;padding:32px;border-radius:20px;max-width:520px}li{padding:10px}button{margin-left:10px;border:1px solid #ffffff33;background:#30202a;color:#ffb8c1;border-radius:8px;padding:6px 10px}</style><script>document.querySelectorAll('[data-id]').forEach(b=>b.onclick=async()=>{if(!confirm('Remove this passkey?'))return;const r=await fetch('/api/v1/passkeys/'+encodeURIComponent(b.dataset.id),{method:'DELETE'});if(r.ok)location.reload();else document.getElementById('status').textContent='Could not remove passkey.'})</script>"
    return HTMLResponse(html,headers={"Cache-Control":"no-store"})

@app.get("/account",response_class=HTMLResponse)
async def account_page(request: Request):
    await current_identity(request)
    return HTMLResponse((BASE/"account.html").read_text(),headers={"Cache-Control":"no-store"})

@app.get("/admin",response_class=HTMLResponse)
async def admin_console(request: Request):
    u=await current_identity(request)
    require_admin(u)
    return HTMLResponse((BASE/"admin.html").read_text(),headers={"Cache-Control":"no-store"})

@app.delete("/api/v1/passkeys/{credential_id}")
async def delete_passkey(credential_id: str,request: Request):
    u=await current_identity(request)
    async with pool.acquire() as c:
        result=await c.execute("DELETE FROM identity.passkeys WHERE credential_id=$1 AND user_id=$2",credential_id,uuid.UUID(u["id"]))
    if not result.endswith("1"): raise HTTPException(404,"Passkey not found")
    return {"ok":True}

def require_admin(u: dict):
    if u.get("role")!="admin" and u.get("email","").lower() not in ADMIN_EMAILS: raise HTTPException(403,"Administrator access required")

@app.get("/api/v1/admin/users")
async def admin_users(request: Request,q: str=""):
    u=await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        rows=await c.fetch("""SELECT u.id,u.email,u.name,u.role,u.status,u.created_at,u.last_login_at,
          COALESCE(json_agg(json_build_object('app',a.app_key,'local_id',a.local_user_id,'role',a.local_role,'status',a.local_status)) FILTER(WHERE a.id IS NOT NULL),'[]') apps
          FROM identity.users u LEFT JOIN identity.app_accounts a ON a.user_id=u.id
          WHERE ($1='' OR u.email ILIKE '%'||$1||'%' OR u.name ILIKE '%'||$1||'%')
          GROUP BY u.id ORDER BY u.created_at DESC LIMIT 200""",q[:100])
    return {"users":[{**dict(r),"apps":json.loads(r["apps"] or "[]")} for r in rows]}

@app.patch("/api/v1/admin/users/{user_id}")
async def admin_update_user(user_id: str,request: Request,body: dict=Body(...)):
    actor=await current_identity(request); require_admin(actor)
    try: uid=uuid.UUID(user_id)
    except ValueError: raise HTTPException(400,"Invalid user id")
    updates=[]
    allowed={"status","role","name"}
    if set(body)-allowed: raise HTTPException(400,"Unsupported fields")
    if body.get("status") not in (None,"active","disabled"): raise HTTPException(400,"Invalid status")
    if body.get("role") not in (None,"user","admin"): raise HTTPException(400,"Invalid role")
    async with pool.acquire() as c:
        row=await c.fetchrow("SELECT * FROM identity.users WHERE id=$1",uid)
        if not row: raise HTTPException(404,"User not found")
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
                    await c.execute("UPDATE idrive.users SET status='active' WHERE id=$1::bigint")
                elif link["app_key"]=="iblog":
                    await c.execute("UPDATE iblog.users SET status='active' WHERE id=$1::bigint")
                elif link["app_key"]=="iread":
                    await c.execute("UPDATE iread.ll_users SET is_suspended=false WHERE id=$1::bigint",local_id)
                await c.execute("UPDATE identity.app_accounts SET central_disabled=false WHERE app_key=$1 AND local_user_id=$2",link["app_key"],local_id)
        await c.execute("INSERT INTO identity.audit_events(user_id,event,metadata) VALUES($1,'admin_update',$2::jsonb)",
          uid,json.dumps({"actor":actor["email"],"changes":body}))
    return dict(updated)

@app.get("/api/v1/admin/health")
async def admin_health(request: Request):
    u=await current_identity(request); require_admin(u)
    async with pool.acquire() as c:
        counts=await c.fetchrow("SELECT (SELECT count(*) FROM identity.users) users,(SELECT count(*) FROM identity.sessions WHERE revoked_at IS NULL AND expires_at>now()) sessions,(SELECT count(*) FROM identity.passkeys) passkeys,(SELECT count(*) FROM identity.app_accounts) linked_app_accounts")
    return dict(counts)
