"""Roblox lookups and cookie inspection.

Only public endpoints are used for the lookups.  The cookie tools read the
value locally and, for the login check, call the authenticated endpoint once;
nothing is stored and nothing is printed except the account name.
"""

from __future__ import annotations

import json
import urllib.error

from .. import httpclient
from ..colors import BOLD, DIM, G, R, RESET, Y
from ._prompt import ask

USERS = "https://users.roblox.com/v1"
THUMBS = "https://thumbnails.roblox.com/v1"


def _call(url, method="GET", payload=None, headers=None, timeout=12):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    merged = {"User-Agent": httpclient.UA, "Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    try:
        raw, hdrs, code = httpclient.request(url, method, merged, body, timeout)
    except urllib.error.HTTPError as exc:
        raw, hdrs, code = exc.read(), dict(exc.headers), exc.code
    except Exception as exc:
        return None, 0, {}, str(exc)
    text = raw.decode("utf-8", "ignore") if raw else ""
    try:
        data = json.loads(text) if text else None
    except Exception:
        data = text
    return data, code, dict(hdrs), None


def _row(label, value):
    print(f"  {DIM}{label:<16}{RESET}{value}")


def _head(text):
    print(f"{BOLD}{text}{RESET}")


def _bad(text):
    print(f"  {R}{text}{RESET}")


def _ok(text):
    print(f"  {G}{text}{RESET}")


def _user(uid):
    data, code, _, err = _call(f"{USERS}/users/{uid}")
    return data if isinstance(data, dict) else None


def _avatar(uid):
    data, code, _, err = _call(f"{THUMBS}/users/avatar-headshot?userIds={uid}"
                               "&size=420x420&format=Png&isCircular=false")
    try:
        return data["data"][0]["imageUrl"]
    except Exception:
        return ""


def roblox_user_info(c=None):
    name = ask("roblox username")
    if not name:
        return
    data, code, _, err = _call(f"{USERS}/usernames/users", "POST",
                               {"usernames": [name], "excludeBannedUsers": False})
    if not isinstance(data, dict) or not data.get("data"):
        _bad("please enter a valid roblox username")
        return
    found = data["data"][0]
    uid = found.get("id")
    profile = _user(uid) or {}
    _head(profile.get("name") or found.get("name") or name)
    _row("id", uid)
    _row("display name", profile.get("displayName") or found.get("displayName"))
    _row("created", (profile.get("created") or "-")[:10])
    _row("verified", bool(profile.get("hasVerifiedBadge")
                          or found.get("hasVerifiedBadge")))
    _row("banned", bool(profile.get("isBanned")))
    _row("profile", f"https://www.roblox.com/users/{uid}/profile")
    avatar = _avatar(uid)
    if avatar:
        _row("avatar", avatar)
    description = (profile.get("description") or "").replace("\n", " ").strip()
    if description:
        _row("bio", description[:160])
    history, code, _, err = _call(f"{USERS}/users/{uid}/username-history"
                                  "?limit=10&sortOrder=Asc")
    if isinstance(history, dict):
        names = [item.get("name") for item in history.get("data", []) if item.get("name")]
        if names:
            _row("past names", ", ".join(names))


def roblox_id_info(c=None):
    uid = ask("roblox user id")
    if not uid:
        return
    profile = _user(uid)
    if not profile:
        _bad("please enter a valid roblox user id")
        return
    _head(profile.get("name") or uid)
    _row("id", profile.get("id"))
    _row("display name", profile.get("displayName"))
    _row("created", (profile.get("created") or "-")[:10])
    _row("verified", bool(profile.get("hasVerifiedBadge")))
    _row("banned", bool(profile.get("isBanned")))
    _row("description", (profile.get("description") or "-")[:160])
    avatar = _avatar(uid)
    if avatar:
        _row("headshot", avatar)
    _row("profile", f"https://www.roblox.com/users/{uid}/profile")
    _row("inventory", f"https://www.roblox.com/users/{uid}/inventory")


def _clean_cookie(raw):
    raw = (raw or "").strip()
    if raw.lower().startswith("cookie:"):
        raw = raw.split(":", 1)[1].strip()
    if ".ROBLOSECURITY=" in raw:
        raw = raw.split(".ROBLOSECURITY=", 1)[1].split(";", 1)[0].strip()
    return raw.strip('"')


def roblox_cookie_login(c=None):
    print(f"  {Y}only use a cookie from an account you own; sharing it is account theft{RESET}")
    cookie = _clean_cookie(ask("roblox cookie"))
    if not cookie:
        return
    headers = {"Cookie": f".ROBLOSECURITY={cookie}"}
    data, code, hdrs, err = _call(f"{USERS}/users/authenticated", headers=headers)
    if err:
        _bad(f"network error: {err}")
        return
    if code == 200 and isinstance(data, dict):
        _ok("cookie is valid")
        _row("account", data.get("name"))
        _row("display name", data.get("displayName"))
        _row("id", data.get("id"))
    elif code in (401, 403):
        _bad("please enter a valid roblox cookie (rejected)")
        return
    else:
        _bad(f"unexpected response (HTTP {code})")
        return
    _, csrf_code, csrf_headers, err = _call("https://auth.roblox.com/v2/logout",
                                            "POST", {}, headers=headers)
    token = None
    for key, value in (csrf_headers or {}).items():
        if key.lower() == "x-csrf-token":
            token = value
    _row("csrf", "received" if token else "not issued")


def roblox_cookie_info(c=None):
    cookie = _clean_cookie(ask("roblox cookie"))
    if not cookie:
        return
    _head("cookie structure")
    _row("length", len(cookie))
    _row("warning prefix", "yes" if cookie.startswith("_|WARNING") else "no")
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/.")
    weird = sorted({char for char in cookie if char not in allowed})
    _row("unusual chars", "".join(weird) if weird else "none")
    masked = f"{cookie[:6]}...{cookie[-4:]}" if len(cookie) > 12 else "short"
    _row("masked", masked)
    print()
    print(f"  {DIM}local check only - run Roblox Cookie Login to validate{RESET}")
    print(f"  {DIM}never paste a cookie into a site you do not control{RESET}")


TOOLS = [
    ("Roblox User Info", roblox_user_info),
    ("Roblox ID Info", roblox_id_info),
    ("Roblox Cookie Login", roblox_cookie_login),
    ("Roblox Cookie Info", roblox_cookie_info),
]

HELP = {
    "Roblox User Info": "username to id, age, bio and past names",
    "Roblox ID Info": "id to profile, badges and thumbnail",
    "Roblox Cookie Login": "validate a cookie you own",
    "Roblox Cookie Info": "inspect a cookie locally, no network",
}
