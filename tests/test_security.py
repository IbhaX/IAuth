import sys, asyncio, hashlib
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), "..", "app"))
import security as s

def test_password_roundtrip_and_upgrade():
    h = s.hash_password("correct horse battery staple")
    assert h.startswith("scrypt$")
    assert s.verify_password(h, "correct horse battery staple") == (True, False)
    assert s.verify_password(h, "wrong")[0] is False
    salt = s.b64(b"0123456789abcdef")
    legacy = "pbkdf2_sha256$1000$" + salt + "$" + s.b64(hashlib.pbkdf2_hmac("sha256", b"pw-legacy-1234", b"0123456789abcdef", 1000))
    assert s.verify_password(legacy, "pw-legacy-1234") == (True, True)
    assert s.verify_password(legacy, "nope")[0] is False
    assert s.verify_password(None, "x") == (False, False)
    assert s.verify_password("garbage", "x") == (False, False)

def test_totp_rfc6238_vectors():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # ASCII "12345678901234567890"
    assert s._totp_at(secret, 59 // 30) == "287082"
    assert s._totp_at(secret, 1111111109 // 30) == "081804"
    assert s._totp_at(secret, 20000000000 // 30) == "353130"

def test_totp_window_and_replay():
    sec = s.new_totp_secret(); now = 1_700_000_000
    code = s._totp_at(sec, int(now // 30))
    step = s.totp_verify(sec, code, 0, now)
    assert step == int(now // 30)
    assert s.totp_verify(sec, code, step, now) is None              # replay blocked
    assert s.totp_verify(sec, s._totp_at(sec, int(now // 30) - 1), 0, now) is not None   # drift ok
    assert s.totp_verify(sec, s._totp_at(sec, int(now // 30) - 3), 0, now) is None
    assert s.totp_verify(sec, "12345", 0, now) is None
    assert s.totp_verify(sec, "abcdef", 0, now) is None

def test_vault_and_recovery():
    v = s.Vault("secret-A"); t = v.seal("JBSWY3DP")
    assert v.open(t) == "JBSWY3DP" and s.Vault("secret-B").open(t) is None and "JBSWY3DP" not in t
    codes = s.new_recovery_codes(); assert len(set(codes)) == 10
    assert s.recovery_hash("k", codes[0]) == s.recovery_hash("k", codes[0].lower().replace("-", " "))
    assert s.recovery_hash("k", codes[0]) != s.recovery_hash("k2", codes[0])
    assert s.looks_like_recovery(codes[0]) and not s.looks_like_recovery("123456")

def test_policy():
    assert s.password_problems("short")
    assert s.password_problems("aaaaaaaaaaaaaa")
    assert s.password_problems("albi-secure-2026!", email="albi@ibhax.com")
    assert not s.password_problems("tangerine-orbit-quartz-91", email="albi@ibhax.com")

def test_breach_fail_open():
    class Boom:
        async def get(self, *a, **k): raise RuntimeError("down")
    assert asyncio.run(s.breach_count("password", Boom())) == 0
    class Fake:
        async def get(self, url, **k):
            sha = hashlib.sha1(b"hunter2").hexdigest().upper()
            class R: status_code = 200; text = "0000000000000000000000000000000000A:1\r\n" + sha[5:] + ":42\r\n"
            assert url.endswith(sha[:5]); return R()
    assert asyncio.run(s.breach_count("hunter2", Fake())) == 42

def test_risk():
    base = dict(new_device=False, country="IN", known_countries={"IN"}, last_country="IN", last_login_age_s=86400,
                recent_failures=0, method="passkey", first_login=False, tor=False)
    assert s.assess_risk(**base).level == "low"
    assert s.assess_risk(**{**base, "first_login": True, "new_device": True}).score == 0
    r = s.assess_risk(**{**base, "new_device": True, "country": "RU", "last_login_age_s": 600})
    assert r.level == "high" and len(r.reasons) == 3
    assert s.assess_risk(**{**base, "new_device": True}).level == "low"
    assert s.assess_risk(**{**base, "new_device": True, "country": "DE"}).level == "medium"
    assert s.session_ttl_for(r, 14 * 86400) == 12 * 3600

if __name__ == "__main__":
    n = 0
    for k, f in list(globals().items()):
        if k.startswith("test_"): f(); n += 1; print("ok", k)
    print(n, "passed")
