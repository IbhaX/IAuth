"""iAuth account features: editable profile, personal analytics, trusted devices,
connected-apps catalogue, data export and richer admin insights.

Wired in from main.py with register(app, deps); everything here is read-mostly and
never touches authentication or session semantics.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from fastapi import Body, HTTPException, Request
from fastapi.responses import Response

SCHEMA_FEATURES = """
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS bio text NOT NULL DEFAULT '';
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS location text NOT NULL DEFAULT '';
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS website text NOT NULL DEFAULT '';
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS timezone text NOT NULL DEFAULT '';
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS avatar_hue smallint;
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS app text NOT NULL DEFAULT '';
"""

def resolve_app(referer, app_hosts, next_url=""):
    """Which IbhaX app started a sign-in. Pure: referer/next are URLs, app_hosts maps key->host."""
    from urllib.parse import urlparse, parse_qs
    def from_url(u):
        try:
            pu = urlparse(u or "")
        except Exception:
            return ""
        q = parse_qs(pu.query)
        k = (q.get("app") or [""])[0].strip().lower()
        if k in app_hosts:
            return k
        nxt = (q.get("next") or [""])[0]
        for cand in (nxt, ):
            h = (urlparse(cand).hostname or "").lower() if cand else ""
            for key, host in app_hosts.items():
                if h and h == host:
                    return key
        return ""
    if next_url:
        h = (urlparse(next_url).hostname or "").lower()
        for key, host in app_hosts.items():
            if h and h == host:
                return key
    return from_url(referer) or "ibhax"

APP_INFO = {
    "ichat": ("iChat", "Chat"),
    "iread": ("iRead", "Living library with EPUB import"),
    "idrive": ("iDrive", "Driving-theory school"),
    "iblog": ("iBlog", "Blogging"),
    "isurvive": ("iSurvive", "Offline survival and first-aid guide"),
    "ilearn": ("iLearn", "Open-schooling life skills"),
    "imonitor": ("iMonitor", "Infrastructure dashboard"),
    "iflow": ("iFlow", "Workflow automation"),
    "iportfolio": ("iPortfolio", "Portfolio"),
    "idroid": ("iDroid", ""),
    "ikids": ("iKids", ""),
    "istore": ("iStore", ""),
    "iphoto": ("iPhoto", "Photo memories"),
}
ADMIN_ONLY_APPS = {"imonitor"}

# ------------------------------------------------------------------ validation (pure)
LIMITS = {"name": 120, "bio": 280, "location": 80, "website": 200}
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")
_TZ = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")


class ProfileError(ValueError):
    pass


def clean_line(v, limit: int) -> str:
    s = re.sub(r"\s+", " ", _CTRL.sub("", str(v if v is not None else ""))).strip()
    if len(s) > limit:
        raise ProfileError(f"Keep it under {limit} characters.")
    return s


def clean_text(v, limit: int) -> str:
    s = _CTRL.sub("", str(v if v is not None else "")).replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"[ \t]+\n", "\n", s)
    s = re.sub(r"\n{3,}", "\n\n", s).strip()
    if len(s) > limit:
        raise ProfileError(f"Keep your bio under {limit} characters.")
    return s


def clean_website(v) -> str:
    s = str(v or "").strip()
    if not s:
        return ""
    if len(s) > LIMITS["website"] or re.search(r"\s", s):
        raise ProfileError("That website address doesn't look right.")
    if "://" not in s:
        s = "https://" + s
    p = urlparse(s)
    host = (p.hostname or "").lower()
    if p.scheme != "https" or "." not in host or p.username or p.password or host.startswith(".") or host.endswith("."):
        raise ProfileError("Use a full https:// website address.")
    return s


def clean_timezone(v) -> str:
    s = str(v or "").strip()
    if not s:
        return ""
    if not _TZ.fullmatch(s):
        raise ProfileError("Unknown time zone.")
    try:
        ZoneInfo(s)
    except Exception as e:
        raise ProfileError("Unknown time zone.") from e
    return s


def clean_profile(body: dict) -> dict:
    allowed = {"name", "bio", "location", "website", "timezone", "avatar_hue"}
    if not isinstance(body, dict) or not body:
        raise ProfileError("Nothing to update.")
    if set(body) - allowed:
        raise ProfileError("Unsupported fields.")
    out: dict = {}
    if "name" in body:
        n = clean_line(body["name"], LIMITS["name"])
        if not n:
            raise ProfileError("Your name can't be empty.")
        out["name"] = n
    if "bio" in body:
        out["bio"] = clean_text(body["bio"], LIMITS["bio"])
    if "location" in body:
        out["location"] = clean_line(body["location"], LIMITS["location"])
    if "website" in body:
        out["website"] = clean_website(body["website"])
    if "timezone" in body:
        out["timezone"] = clean_timezone(body["timezone"])
    if "avatar_hue" in body:
        h = body["avatar_hue"]
        if h is None:
            out["avatar_hue"] = None
        elif isinstance(h, bool) or not isinstance(h, int) or not 0 <= h <= 359:
            raise ProfileError("Pick a colour from the list.")
        else:
            out["avatar_hue"] = h
    return out


def completeness(row) -> tuple[int, list[str]]:
    checks = [("name", bool(row["name"])), ("bio", bool(row["bio"])), ("location", bool(row["location"])),
              ("website", bool(row["website"])), ("timezone", bool(row["timezone"])), ("avatar", row["avatar_hue"] is not None)]
    missing = [k for k, ok in checks if not ok]
    return round(100 * (len(checks) - len(missing)) / len(checks)), missing


def streaks(days_with_logins: list[bool]) -> tuple[int, int]:
    """(current, longest) run of True; the current run may end today or yesterday."""
    longest = run = 0
    for ok in days_with_logins:
        run = run + 1 if ok else 0
        longest = max(longest, run)
    cur, i = 0, len(days_with_logins) - 1
    if i >= 0 and not days_with_logins[i]:
        i -= 1
    while i >= 0 and days_with_logins[i]:
        cur += 1
        i -= 1
    return cur, longest


def retention_table(cohort: dict[str, list], logins: dict[str, set], today: date, weeks: int = 5) -> list[dict]:
    """cohort: week-start iso -> [user ids]; logins: week-start iso -> {user ids with a login that week}."""
    out = []
    for wk in sorted(cohort):
        ids = set(cohort[wk])
        start = date.fromisoformat(wk)
        cells = []
        for k in range(weeks):
            ws = start + timedelta(days=7 * k)
            if ws > today:
                cells.append(None)
            else:
                cells.append(round(100 * len(ids & logins.get(ws.isoformat(), set())) / len(ids)) if ids else 0)
        out.append({"week": wk, "size": len(ids), "cells": cells})
    return out


def _mask_ip(ip: str) -> str:
    if ":" in (ip or ""):
        return ip.split(":")[0] + ":…"
    p = (ip or "").split(".")
    return ".".join(p[:2] + ["•", "•"]) if len(p) == 4 else ""


def _meta(v):
    return v if isinstance(v, dict) else json.loads(v or "{}")


# ------------------------------------------------------------------ routes
def register(app, d):
    pool = d.pool

    async def profile_payload(c, uid):
        row = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1", uid)
        prov = {r["provider"] for r in await c.fetch("SELECT provider FROM identity.oauth_accounts WHERE user_id=$1", uid)}
        apps = int(await c.fetchval("SELECT count(*) FROM identity.app_accounts WHERE user_id=$1", uid) or 0)
        pct, missing = completeness(row)
        return {"id": str(row["id"]), "email": row["email"], "name": row["name"], "role": row["role"], "status": row["status"],
                "bio": row["bio"], "location": row["location"], "website": row["website"], "timezone": row["timezone"],
                "avatar_hue": row["avatar_hue"], "created_at": row["created_at"], "last_login_at": row["last_login_at"],
                "google_linked": "google" in prov, "github_linked": "github" in prov, "apps": apps,
                "completeness": pct, "missing": missing}

    @app.get("/api/v1/profile")
    async def get_profile(request: Request):
        u = await d.current_identity(request)
        async with pool().acquire() as c:
            return await profile_payload(c, uuid.UUID(u["id"]))

    @app.patch("/api/v1/profile")
    async def update_profile(request: Request, body: dict = Body(...)):
        u = await d.current_identity(request); uid = uuid.UUID(u["id"])
        try:
            clean = clean_profile(body)
        except ProfileError as e:
            raise HTTPException(400, str(e))
        async with pool().acquire() as c:
            async with c.transaction():
                row = await c.fetchrow("SELECT * FROM identity.users WHERE id=$1 FOR UPDATE", uid)
                changed = {k: v for k, v in clean.items() if row[k] != v}
                if changed:
                    cols = list(changed)  # keys are whitelisted by clean_profile
                    sets = ", ".join(f"{k}=${i + 2}" for i, k in enumerate(cols))
                    await c.execute(f"UPDATE identity.users SET {sets}, updated_at=now() WHERE id=$1", uid, *[changed[k] for k in cols])
                    await d.audit(c, uid, "profile_updated", request, fields=cols)
            return await profile_payload(c, uid)

    @app.get("/api/v1/me/apps")
    async def my_app_catalogue(request: Request):
        u = await d.current_identity(request); uid = uuid.UUID(u["id"])
        async with pool().acquire() as c:
            rows = await c.fetch("SELECT app_key,local_role,local_status,central_disabled,linked_at FROM identity.app_accounts WHERE user_id=$1", uid)
        linked = {r["app_key"]: r for r in rows}
        out = []
        for key, host in d.app_hosts.items():
            if key in ADMIN_ONLY_APPS and u["role"] != "admin" and key not in linked:
                continue
            label, blurb = APP_INFO.get(key, (key, ""))
            r = linked.get(key)
            out.append({"key": key, "label": label, "blurb": blurb, "url": f"https://{host}/", "linked": bool(r),
                        "role": r["local_role"] if r else None, "linked_at": r["linked_at"] if r else None,
                        "status": ("disabled" if r["central_disabled"] else r["local_status"]) if r else None})
        out.sort(key=lambda x: (not x["linked"], x["label"].lower()))
        return {"apps": out}

    @app.get("/api/v1/me/analytics")
    async def my_analytics(request: Request, days: int = 30):
        u = await d.current_identity(request); uid = uuid.UUID(u["id"])
        days = days if days in (7, 30, 90) else 30
        async with pool().acquire() as c:
            series = await c.fetch("""
              WITH d AS (SELECT generate_series((now() AT TIME ZONE 'UTC')::date-($2::int-1),(now() AT TIME ZONE 'UTC')::date,'1 day')::date dy)
              SELECT d.dy,
                count(a.id) FILTER (WHERE a.event='login') logins,
                count(a.id) FILTER (WHERE a.event IN ('login_failed','mfa_failed','login_blocked')) failed,
                count(a.id) FILTER (WHERE a.event NOT IN ('login','logout','login_failed','mfa_failed','login_blocked','admin_update')) changes
              FROM d LEFT JOIN identity.audit_events a ON a.user_id=$1 AND a.created_at>now()-make_interval(days=>$2+1)
                AND (a.created_at AT TIME ZONE 'UTC')::date=d.dy
              GROUP BY d.dy ORDER BY d.dy""", uid, days)
            prev = await c.fetchrow("""SELECT count(*) FILTER (WHERE event='login') logins,
                count(*) FILTER (WHERE event IN ('login_failed','mfa_failed','login_blocked')) failed FROM identity.audit_events
                WHERE user_id=$1 AND created_at>now()-make_interval(days=>$2*2) AND created_at<=now()-make_interval(days=>$2)""", uid, days)
            life = await c.fetchrow("SELECT count(*) FILTER (WHERE event='login') n, min(created_at) FILTER (WHERE event='login') first FROM identity.audit_events WHERE user_id=$1", uid)
            logins = await c.fetch("""SELECT created_at,metadata FROM identity.audit_events WHERE user_id=$1 AND event='login'
                AND created_at>now()-make_interval(days=>$2) ORDER BY created_at DESC LIMIT 2000""", uid, days)
            devices = int(await c.fetchval("SELECT count(*) FROM identity.devices WHERE user_id=$1", uid) or 0)
        tallies: dict[str, dict] = {k: {} for k in ("methods", "countries", "browsers", "systems", "levels", "apps")}
        flagged = 0
        for r in logins:
            m = _meta(r["metadata"])
            def bump(k, v):
                tallies[k][v] = tallies[k].get(v, 0) + 1
            bump("methods", m.get("method") or "unknown")
            if m.get("app"):
                bump("apps", m["app"])
            bump("countries", m.get("country") or "Unknown")
            bump("levels", m.get("level") or "low")
            if m.get("level") not in (None, "low"):
                flagged += 1
            if m.get("ua"):
                bump("browsers", d.ua_browser(m["ua"])); bump("systems", d.ua_os(m["ua"]))
        L = lambda k, n=8: [{"k": a, "n": b} for a, b in sorted(tallies[k].items(), key=lambda x: -x[1])[:n]]
        flags = [int(r["logins"]) > 0 for r in series]
        cur, longest = streaks(flags)
        return {"days": days,
                "series": [{"day": r["dy"].isoformat(), "logins": int(r["logins"]), "failed": int(r["failed"]), "changes": int(r["changes"])} for r in series],
                "totals": {"logins": sum(int(r["logins"]) for r in series), "failed": sum(int(r["failed"]) for r in series),
                           "changes": sum(int(r["changes"]) for r in series), "flagged": flagged,
                           "prev_logins": int(prev["logins"]), "prev_failed": int(prev["failed"]),
                           "lifetime_logins": int(life["n"]), "first_login": life["first"], "devices": devices},
                "streak": {"current": cur, "longest": longest, "active_days": sum(flags)},
                "login_times": [r["created_at"].isoformat() for r in logins],
                "methods": L("methods"), "countries": L("countries"), "browsers": L("browsers", 6),
                "systems": L("systems", 6), "levels": L("levels"), "apps": L("apps", 12)}

    @app.get("/api/v1/security/devices")
    async def trusted_devices(request: Request):
        u = await d.current_identity(request); uid = uuid.UUID(u["id"])
        raw = request.cookies.get(d.device_cookie, "")
        cur = hashlib.sha256(raw.encode()).hexdigest() if raw else ""
        async with pool().acquire() as c:
            rows = await c.fetch("""SELECT device_hash,first_seen_at,last_seen_at,user_agent,country,ip,
              (SELECT count(*) FROM identity.sessions s WHERE s.user_id=v.user_id AND s.device_hash=v.device_hash AND s.revoked_at IS NULL AND s.expires_at>now()) active
              FROM identity.devices v WHERE user_id=$1 ORDER BY last_seen_at DESC LIMIT 50""", uid)
        return {"devices": [{"id": r["device_hash"][:24], "device": d.device_label(r["user_agent"]), "country": r["country"],
                             "ip": _mask_ip(r["ip"]), "first_seen_at": r["first_seen_at"], "last_seen_at": r["last_seen_at"],
                             "active_sessions": int(r["active"]), "current": bool(cur) and r["device_hash"] == cur} for r in rows]}

    @app.delete("/api/v1/security/devices/{device_id}")
    async def forget_device(device_id: str, request: Request):
        u = await d.current_identity(request); uid = uuid.UUID(u["id"])
        if not re.fullmatch(r"[0-9a-f]{24}", device_id):
            raise HTTPException(400, "Invalid device id")
        raw = request.cookies.get(d.device_cookie, "")
        cur = hashlib.sha256(raw.encode()).hexdigest() if raw else ""
        async with pool().acquire() as c:
            async with c.transaction():
                rows = await c.fetch("SELECT device_hash FROM identity.devices WHERE user_id=$1 AND device_hash LIKE $2", uid, device_id + "%")
                if len(rows) != 1:
                    raise HTTPException(404, "Device not found")
                h = rows[0]["device_hash"]
                if h == cur:
                    raise HTTPException(400, "This is the device you're using right now.")
                res = await c.execute("UPDATE identity.sessions SET revoked_at=now() WHERE user_id=$1 AND device_hash=$2 AND revoked_at IS NULL", uid, h)
                await c.execute("DELETE FROM identity.devices WHERE user_id=$1 AND device_hash=$2", uid, h)
                await d.audit(c, uid, "device_forgotten", request, signed_out=int(res.split()[-1]))
        return {"ok": True}

    @app.get("/api/v1/me/export")
    async def export_data(request: Request):
        u = await d.current_identity(request); d.require_fresh(u); uid = uuid.UUID(u["id"])
        async with pool().acquire() as c:
            prof = await profile_payload(c, uid)
            oauth = await c.fetch("SELECT provider,email,created_at FROM identity.oauth_accounts WHERE user_id=$1", uid)
            apps = await c.fetch("SELECT app_key,local_role,local_status,linked_at FROM identity.app_accounts WHERE user_id=$1", uid)
            keys = await c.fetch("SELECT label,device_type,backed_up,created_at,last_used_at FROM identity.passkeys WHERE user_id=$1", uid)
            sess = await c.fetch("SELECT created_at,last_seen_at,expires_at,revoked_at,user_agent,ip,country,risk,methods FROM identity.sessions WHERE user_id=$1 ORDER BY created_at DESC LIMIT 200", uid)
            devs = await c.fetch("SELECT first_seen_at,last_seen_at,user_agent,country,ip FROM identity.devices WHERE user_id=$1", uid)
            ev = await c.fetch("SELECT event,metadata,created_at FROM identity.audit_events WHERE user_id=$1 AND event<>'admin_update' ORDER BY created_at DESC LIMIT 1000", uid)
            await d.audit(c, uid, "data_export", request)
        doc = {"exported_at": datetime.now(timezone.utc), "profile": prof,
               "linked_sign_ins": [dict(r) for r in oauth], "app_accounts": [dict(r) for r in apps],
               "passkeys": [dict(r) for r in keys], "sessions": [dict(r) for r in sess], "devices": [dict(r) for r in devs],
               "activity": [{"event": r["event"], "at": r["created_at"], "details": _meta(r["metadata"])} for r in ev]}
        name = "ibhax-account-export-" + datetime.now(timezone.utc).strftime("%Y%m%d") + ".json"
        return Response(json.dumps(doc, default=str, indent=2), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.get("/api/v1/admin/analytics/insights")
    async def admin_insights(request: Request, days: int = 30):
        u = await d.current_identity(request); d.require_admin(u)
        days = days if days in (7, 30, 90) else 30
        today = datetime.now(timezone.utc).date()
        async with pool().acquire() as c:
            heat = await c.fetch("""SELECT extract(isodow FROM created_at AT TIME ZONE 'UTC')::int dow, extract(hour FROM created_at AT TIME ZONE 'UTC')::int h, count(*) n
              FROM identity.audit_events WHERE event='login' AND created_at>now()-make_interval(days=>$1) GROUP BY 1,2""", days)
            cohort_rows = await c.fetch("""SELECT id, date_trunc('week', created_at AT TIME ZONE 'UTC')::date wk FROM identity.users
              WHERE created_at>now()-interval '8 weeks'""")
            ids = [r["id"] for r in cohort_rows]
            login_rows = await c.fetch("""SELECT user_id, date_trunc('week', created_at AT TIME ZONE 'UTC')::date wk FROM identity.audit_events
              WHERE event='login' AND user_id=ANY($1::uuid[]) AND created_at>now()-interval '10 weeks' GROUP BY 1,2""", ids) if ids else []
            fails = await c.fetch("""SELECT COALESCE(NULLIF(metadata->>'country',''),'Unknown') k, count(*) n FROM identity.audit_events
              WHERE event IN ('login_failed','mfa_failed','login_blocked') AND created_at>now()-make_interval(days=>$1) GROUP BY 1 ORDER BY 2 DESC LIMIT 8""", days)
            reasons = await c.fetch("""SELECT r k, count(*) n FROM identity.audit_events a,
              jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.metadata->'reasons')='array' THEN a.metadata->'reasons' ELSE '[]'::jsonb END) r
              WHERE a.event='login' AND a.created_at>now()-make_interval(days=>$1) GROUP BY 1 ORDER BY 2 DESC LIMIT 8""", days)
            adoption = await c.fetch("""
              WITH f AS (SELECT u.created_at, LEAST(CASE WHEN u.totp_enabled THEN COALESCE(u.totp_enabled_at,u.created_at) END,
                           (SELECT min(p.created_at) FROM identity.passkeys p WHERE p.user_id=u.id)) strong_at FROM identity.users u),
              d AS (SELECT generate_series((now() AT TIME ZONE 'UTC')::date-($1::int-1),(now() AT TIME ZONE 'UTC')::date,'1 day')::date dy)
              SELECT d.dy, (SELECT count(*) FROM f WHERE (f.created_at AT TIME ZONE 'UTC')::date<=d.dy) people,
                (SELECT count(*) FROM f WHERE f.strong_at IS NOT NULL AND (f.strong_at AT TIME ZONE 'UTC')::date<=d.dy) strong FROM d ORDER BY d.dy""", days)
            links = await c.fetch("""SELECT app_key k, count(*) total, count(*) FILTER (WHERE linked_at>now()-make_interval(days=>$1)) fresh
              FROM identity.app_accounts GROUP BY 1 ORDER BY 2 DESC""", days)
            sess = await c.fetchrow("""SELECT count(*) FILTER (WHERE revoked_at IS NULL AND expires_at>now()) active_now,
              count(DISTINCT user_id) FILTER (WHERE revoked_at IS NULL AND expires_at>now()) people_online,
              count(*) FILTER (WHERE revoked_at IS NULL AND expires_at>now() AND risk>=60) risky_active,
              count(*) FILTER (WHERE created_at>now()-make_interval(days=>$1)) created,
              count(*) FILTER (WHERE revoked_at>now()-make_interval(days=>$1)) revoked FROM identity.sessions""", days)
            login_apps = await c.fetch("""SELECT metadata->>'app' k, count(*) n FROM identity.audit_events
              WHERE event='login' AND COALESCE(metadata->>'app','')<>'' AND created_at>now()-make_interval(days=>$1) GROUP BY 1 ORDER BY 2 DESC LIMIT 12""", days)
            locked = int(await c.fetchval("SELECT count(*) FROM identity.auth_attempts WHERE locked_until>now()") or 0)
        grid = [[0] * 24 for _ in range(7)]
        for r in heat:
            grid[r["dow"] - 1][r["h"]] = int(r["n"])
        cohort: dict[str, list] = {}
        for r in cohort_rows:
            cohort.setdefault(r["wk"].isoformat(), []).append(r["id"])
        logins: dict[str, set] = {}
        for r in login_rows:
            logins.setdefault(r["wk"].isoformat(), set()).add(r["user_id"])
        L = lambda rows: [{"k": r["k"], "n": int(r["n"])} for r in rows]
        return {"days": days, "heatmap": grid, "retention": retention_table(cohort, logins, today),
                "failures_by_country": L(fails), "risk_reasons": L(reasons),
                "adoption": [{"day": r["dy"].isoformat(), "people": int(r["people"]), "strong": int(r["strong"])} for r in adoption],
                "app_links": [{"k": r["k"], "n": int(r["total"]), "fresh": int(r["fresh"])} for r in links],
                "sessions": {k: int(v or 0) for k, v in dict(sess).items()}, "locked_accounts": locked, "login_apps": L(login_apps)}
