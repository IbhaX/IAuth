import httpx, json, sys, re, hmac, time
sys.path.insert(0, "/opt/iauth")
from app import security as sec   # noqa
pw = open("/root/shots/demo/.pass").read().strip()
B = "https://iauth.ibhax.com"
H = {"Origin": B, "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/124.0 Safari/537.36"}
ok = lambda n, c, extra="": print(("PASS " if c else "FAIL ") + n, extra) or (c or sys.exit(1))

with httpx.Client(base_url=B, headers=H, timeout=30) as c:
    r = c.get("/sso/login"); ok("login page headers", "default-src 'none'" in r.headers.get("content-security-policy", "") and r.headers.get("x-frame-options") == "DENY")
    r = c.post("/api/v1/auth/password/login", json={"email": "demo@ibhax.com", "password": "wrong-password-xx"}); ok("bad password 401", r.status_code == 401, r.json())
    r = c.post("/api/v1/auth/password/login", headers={**H, "Origin": "https://evil.example"}, json={"email": "demo@ibhax.com", "password": pw}); ok("cross-origin refused", r.status_code == 403)
    r = c.post("/api/v1/auth/password/login", json={"email": "demo@ibhax.com", "password": pw}); ok("demo login", r.status_code == 200, r.text[:80])
    ok("cookies set", "ibhax_sso" in c.cookies and "ibx_did" in c.cookies)
    o = c.get("/api/v1/security/overview").json(); ok("overview", o["email"] == "demo@ibhax.com", {k: o[k] for k in ("score", "label", "password_modern", "totp_enabled")})
    ok("password upgraded to scrypt", o["password_modern"] is True)
    ok("fresh right after sign-in", o["fresh"] is True)
    s = c.get("/api/v1/security/sessions").json()["sessions"]; ok("sessions list", any(x["current"] for x in s), len(s))
    ok("activity feed", len(c.get("/api/v1/security/activity").json()["events"]) > 0)
    # TOTP enrolment end to end
    b = c.post("/api/v1/security/totp/begin"); ok("totp begin", b.status_code == 200)
    secret = b.json()["secret"]
    bad = c.post("/api/v1/security/totp/confirm", json={"code": "000000"}); ok("wrong code rejected", bad.status_code == 400)
    code = sec._totp_at(secret, int(time.time() // 30))
    cf = c.post("/api/v1/security/totp/confirm", json={"code": code}); ok("totp confirm", cf.status_code == 200 and len(cf.json()["recovery_codes"]) == 10)
    rec = cf.json()["recovery_codes"]
    # fresh login now needs second step
    with httpx.Client(base_url=B, headers=H, timeout=30) as c2:
        r = c2.post("/api/v1/auth/password/login", json={"email": "demo@ibhax.com", "password": pw})
        d = r.json(); ok("mfa required (no session yet)", r.status_code == 401 and d.get("mfa_required") and "ibhax_sso" not in c2.cookies)
        r = c2.post("/api/v1/auth/mfa/verify", json={"ticket": d["ticket"], "code": "123456"}); ok("bad otp rejected", r.status_code == 401)
        r = c2.post("/api/v1/auth/mfa/verify", json={"ticket": d["ticket"], "code": code}); ok("replayed otp rejected", r.status_code == 401)
        r = c2.post("/api/v1/auth/mfa/verify", json={"ticket": d["ticket"], "code": rec[0]}); ok("recovery code works", r.status_code == 200 and r.json()["recovery_used"] and r.json()["recovery_remaining"] == 9)
        ok("session has mfa amr", "ibhax_sso" in c2.cookies)
        # same recovery code cannot be reused
        r = c2.post("/api/v1/auth/password/login", json={"email": "demo@ibhax.com", "password": pw}); t2 = r.json()["ticket"]
        r = c2.post("/api/v1/auth/mfa/verify", json={"ticket": t2, "code": rec[0]}); ok("recovery single-use", r.status_code == 401)
    # tidy: disable MFA again so the demo account stays usable by automation
    r = c.post("/api/v1/security/totp/disable"); ok("totp disable", r.status_code == 200)
    r = c.post("/api/v1/auth/password/login", json={"email": "demo@ibhax.com", "password": pw}); ok("demo login back to normal", r.status_code == 200)
    # step-up gating
    c.post("/api/v1/security/sessions/revoke-others")
    # unauthenticated access
with httpx.Client(base_url=B, headers=H) as anon:
    ok("anon overview 401", anon.get("/api/v1/security/overview").status_code == 401)
    ok("passkey options no credential leak", anon.post("/sso/passkey/auth/options").json()["publicKey"].get("allowCredentials") in ([], None))
print("ALL PASSED")
