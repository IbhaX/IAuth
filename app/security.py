"""iAuth security primitives.

Pure helpers (no database, no FastAPI) so they can be unit-tested in isolation:
  * memory-hard password hashing (scrypt) with transparent upgrade from legacy PBKDF2
  * RFC 6238 TOTP with replay protection, encrypted-at-rest secrets, hashed recovery codes
  * password policy + k-anonymity breached-password check (Have I Been Pwned range API)
  * adaptive risk scoring for sign-ins
  * security headers
"""
from __future__ import annotations
import base64, hashlib, hmac, secrets, struct, time
from dataclasses import dataclass, field
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

# ---------------------------------------------------------------- encoding
def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

# ---------------------------------------------------------------- key derivation
def derive_key(secret: str, purpose: str, length: int = 32) -> bytes:
    """HKDF-style (RFC 5869, SHA-256) key separation from the service secret."""
    prk = hmac.new(b"iauth-v2-salt", secret.encode(), hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + purpose.encode() + bytes([i]), hashlib.sha256).digest()
        okm += t; i += 1
    return okm[:length]

class Vault:
    """Authenticated encryption (Fernet: AES-128-CBC + HMAC-SHA256) for secrets at rest."""
    def __init__(self, secret: str):
        self._f = Fernet(base64.urlsafe_b64encode(derive_key(secret, "totp-at-rest")))
    def seal(self, plaintext: str) -> str:
        return self._f.encrypt(plaintext.encode()).decode()
    def open(self, token: str) -> str | None:
        try: return self._f.decrypt(token.encode()).decode()
        except (InvalidToken, ValueError): return None

# ---------------------------------------------------------------- passwords
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1      # 32 MiB, ~60-100 ms per hash
SCRYPT_MAXMEM = 128 * 1024 * 1024

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                        maxmem=SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(dk)}"

def _verify_scrypt(stored: str, password: str) -> bool:
    _, n, r, p, salt, digest = stored.split("$")
    dk = hashlib.scrypt(password.encode(), salt=unb64(salt), n=int(n), r=int(r), p=int(p),
                        maxmem=SCRYPT_MAXMEM, dklen=32)
    return hmac.compare_digest(b64(dk), digest)

def _verify_pbkdf2(stored: str, password: str) -> bool:
    scheme, iterations, salt, digest = stored.split("$", 3)
    if scheme != "pbkdf2_sha256": return False
    return hmac.compare_digest(
        b64(hashlib.pbkdf2_hmac("sha256", password.encode(), unb64(salt), int(iterations))), digest)

_DUMMY_HASH = None
def _dummy_verify(password: str) -> None:
    """Equalise timing for unknown accounts so response time does not reveal existence."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None: _DUMMY_HASH = hash_password("iauth-dummy-password")
    try: _verify_scrypt(_DUMMY_HASH, password)
    except Exception: pass

def verify_password(stored: str | None, password: str) -> tuple[bool, bool]:
    """Return (valid, needs_rehash). Always spends comparable time, even with no stored hash."""
    if not stored:
        _dummy_verify(password); return False, False
    try:
        if stored.startswith("scrypt$"):
            ok = _verify_scrypt(stored, password)
            _, n, r, p, *_ = stored.split("$")
            return ok, ok and (int(n), int(r), int(p)) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)
        if stored.startswith("pbkdf2_sha256$"):
            ok = _verify_pbkdf2(stored, password)
            return ok, ok          # legacy hash: upgrade as soon as it verifies
    except Exception:
        return False, False
    return False, False

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop12", "letmein12345",
    "iloveyou1234", "admin1234567", "welcome12345", "changeme1234", "passw0rd1234",
    "ibhax123456", "ibhaxibhax12", "qwerty123456", "1q2w3e4r5t6y", "abcdefghijkl",
}

def password_problems(password: str, email: str = "", name: str = "") -> list[str]:
    out = []
    if len(password) < 12: out.append("Use at least 12 characters.")
    if len(password) > 256: out.append("Use at most 256 characters.")
    low = password.lower()
    if low in COMMON_PASSWORDS: out.append("This password is far too common.")
    if len(set(password)) < 5: out.append("Use a wider variety of characters.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in low: out.append("Do not include your email name in the password.")
    first = (name.split() or [""])[0].lower()
    if len(first) >= 4 and first in low: out.append("Do not include your name in the password.")
    return out

async def breach_count(password: str, client) -> int:
    """k-anonymity lookup: only the first 5 hex chars of SHA-1 ever leave the server.
    Fails open (returns 0) if the service is unreachable so sign-in is never blocked by it."""
    sha = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha[:5], sha[5:]
    try:
        r = await client.get(f"https://api.pwnedpasswords.com/range/{prefix}",
                             headers={"Add-Padding": "true", "User-Agent": "iauth-breach-check"}, timeout=3)
        if r.status_code != 200: return 0
        for line in r.text.splitlines():
            h, _, n = line.partition(":")
            if h.strip() == suffix: return int(n.strip() or 0)
    except Exception:
        return 0
    return 0

# ---------------------------------------------------------------- TOTP (RFC 6238)
TOTP_PERIOD, TOTP_DIGITS = 30, 6

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def _totp_at(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return str(code).zfill(TOTP_DIGITS)

def totp_verify(secret_b32: str, code: str, last_step: int = 0, now: float | None = None) -> int | None:
    """Return the accepted time-step (store it to block replay) or None. Accepts +/-1 step of clock drift."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != TOTP_DIGITS: return None
    cur = int((now if now is not None else time.time()) // TOTP_PERIOD)
    for step in (cur, cur - 1, cur + 1):
        if step <= last_step: continue
        if hmac.compare_digest(_totp_at(secret_b32, step), code): return step
    return None

def otpauth_uri(secret_b32: str, email: str, issuer: str = "IbhaX") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret_b32}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")

# ---------------------------------------------------------------- recovery codes
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I

def new_recovery_codes(n: int = 10) -> list[str]:
    return ["".join(secrets.choice(_ALPHABET) for _ in range(4)) + "-" +
            "".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(n)]

def recovery_hash(secret: str, code: str) -> str:
    norm = "".join(ch for ch in code.upper() if ch.isalnum())
    return hmac.new(derive_key(secret, "recovery-codes"), norm.encode(), hashlib.sha256).hexdigest()

def looks_like_recovery(code: str) -> bool:
    norm = "".join(ch for ch in code if ch.isalnum())
    return len(norm) == 8 and not norm.isdigit()

# ---------------------------------------------------------------- adaptive risk
@dataclass
class Risk:
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    def add(self, pts: int, why: str):
        self.score += pts; self.reasons.append(why)
    @property
    def level(self) -> str:
        return "high" if self.score >= 60 else "medium" if self.score >= 30 else "low"

def assess_risk(*, new_device: bool, country: str, known_countries: set[str], last_country: str | None,
                last_login_age_s: float | None, recent_failures: int, method: str,
                first_login: bool, tor: bool) -> Risk:
    r = Risk()
    if first_login: return r
    if new_device: r.add(25, "new device")
    if country and country != "XX" and known_countries and country not in known_countries:
        r.add(30, f"new country ({country})")
    if (country and last_country and country != last_country and last_login_age_s is not None
            and last_login_age_s < 3 * 3600):
        r.add(40, f"rapid location change ({last_country} to {country})")
    if recent_failures >= 3: r.add(15, f"{recent_failures} failed attempts shortly before")
    if recent_failures >= 8: r.add(15, "sustained guessing activity")
    if tor: r.add(35, "anonymising network (Tor)")
    if method == "password": r.add(5, "password-only method")
    return r

def session_ttl_for(risk: Risk, default_ttl: int) -> int:
    if risk.level == "high": return 12 * 3600
    if risk.level == "medium": return min(default_ttl, 3 * 86400)
    return default_ttl

# ---------------------------------------------------------------- headers
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)",
    "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
    "Content-Security-Policy": (
        "default-src 'none'; worker-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://icdn.ibhax.com https://accounts.google.com https://apis.google.com https://www.gstatic.com; "
        "style-src 'self' 'unsafe-inline' https://icdn.ibhax.com https://accounts.google.com https://fonts.googleapis.com; "
        "img-src 'self' data: https://*.googleusercontent.com https://accounts.google.com; "
        "connect-src 'self' https://icdn.ibhax.com https://accounts.google.com https://www.googleapis.com https://oauth2.googleapis.com; "
        "frame-src https://accounts.google.com https://*.ibhax.com; "
        "font-src 'self' data: https://icdn.ibhax.com https://fonts.gstatic.com; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"),
}
