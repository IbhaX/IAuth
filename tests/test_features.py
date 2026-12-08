"""Unit tests for app/features.py pure helpers. Run: python tests/test_features.py"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from datetime import date
from app import features as f

def raises(fn, *a):
    try: fn(*a)
    except f.ProfileError: return True
    return False

assert f.clean_profile({"name": "  Ada   Lovelace \n"}) == {"name": "Ada Lovelace"}
assert raises(f.clean_profile, {"name": "   "})
assert raises(f.clean_profile, {"name": "x" * 121})
assert raises(f.clean_profile, {"role": "admin"})
assert raises(f.clean_profile, {})
assert f.clean_profile({"bio": "a\r\n\r\n\r\n\r\nb"}) == {"bio": "a\n\nb"}
assert raises(f.clean_profile, {"bio": "x" * 281})
assert f.clean_profile({"website": "example.com/me"}) == {"website": "https://example.com/me"}
for bad in ("http://example.com", "javascript:alert(1)", "https://user:pw@example.com", "https://localhost", "ex ample.com"):
    assert raises(f.clean_profile, {"website": bad}), bad
assert f.clean_profile({"website": ""}) == {"website": ""}
assert f.clean_profile({"timezone": "Asia/Kolkata"}) == {"timezone": "Asia/Kolkata"}
for bad in ("Mars/Base", "../etc/passwd", "x" * 70):
    assert raises(f.clean_profile, {"timezone": bad}), bad
assert f.clean_profile({"avatar_hue": None}) == {"avatar_hue": None}
assert f.clean_profile({"avatar_hue": 200}) == {"avatar_hue": 200}
for bad in (360, -1, True, "5", 1.5):
    assert raises(f.clean_profile, {"avatar_hue": bad}), bad
assert f.clean_line("a‮b\x00c", 10) == "abc"
assert f.streaks([True, True, False, True, True, True]) == (3, 3)
assert f.streaks([True, True, True, False]) == (3, 3)   # today empty, yesterday counts
assert f.streaks([False, False]) == (0, 0) and f.streaks([]) == (0, 0)
t = f.retention_table({"2026-11-30": ["a", "b"]}, {"2026-11-30": {"a", "b"}, "2026-12-07": {"a"}}, date(2026, 12, 9), 4)
assert t == [{"week": "2026-11-30", "size": 2, "cells": [100, 50, None, None]}], t
assert f._mask_ip("203.0.113.9") == "203.0.•.•" and f._mask_ip("2001:db8::1") == "2001:…"
print("features tests passed")

def test_resolve_app():
    H = {"ichat": "ichat.ibhax.com", "iread": "iread.ibhax.com"}
    from app.features import resolve_app
    assert resolve_app("https://iauth.ibhax.com/sso/login?app=ichat", H) == "ichat"
    assert resolve_app("https://iauth.ibhax.com/sso/login?next=https%3A%2F%2Firead.ibhax.com%2F", H) == "iread"
    assert resolve_app("https://iauth.ibhax.com/sso/login?app=evil", H) == "ibhax"
    assert resolve_app("", H, "https://ichat.ibhax.com/x") == "ichat"
    assert resolve_app(None, H) == "ibhax"
