"""Shared Discord REST helpers, token parsing and permission maths.

Everything goes through :mod:`blackpanda.httpclient`, so the toolkit keeps
working with nothing but the standard library.  Credentials are read from
``DISCORD_TOKEN``, from the ``discord_token`` config key, from the ``input/``
token pool, or typed in once per process (never echoed, never written to a
log).

The ``input/`` folder is the easiest way to use several accounts: drop one
token per line into ``input/tokens.txt`` (or any other ``.txt`` file in that
folder) and every token-based tool picks one up instead of prompting.
"""

from __future__ import annotations

import base64
import getpass
import json
import os
import random
import re
import string
import sys
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from ... import httpclient
from ...colors import BOLD, DIM, G, R, RESET, Y
from .._prompt import ask, is_token

API = "https://discord.com/api/v10"
EPOCH = 1420070400000
ADMIN = 1 << 3

CHANNEL_TYPES = {
    0: "text", 1: "dm", 2: "voice", 3: "group dm", 4: "category",
    5: "announcement", 10: "announcement thread", 11: "public thread",
    12: "private thread", 13: "stage", 14: "directory", 15: "forum",
    16: "media",
}

VERIFICATION = {0: "none", 1: "low", 2: "medium", 3: "high", 4: "highest"}
CONTENT_FILTER = {0: "disabled", 1: "members without roles", 2: "all members"}
PREMIUM = {0: "none", 1: "nitro classic", 2: "nitro", 3: "nitro basic"}
RELATIONSHIP = {1: "friend", 2: "blocked", 3: "incoming request",
                4: "outgoing request"}

AUDIT_ACTIONS = {
    1: "guild update", 10: "channel create", 11: "channel update",
    12: "channel delete", 13: "overwrite create", 14: "overwrite update",
    15: "overwrite delete", 20: "member kick", 21: "member prune",
    22: "member ban", 23: "member unban", 24: "member update",
    25: "member role update", 26: "member move", 27: "member disconnect",
    28: "bot add", 30: "role create", 31: "role update", 32: "role delete",
    40: "invite create", 41: "invite update", 42: "invite delete",
    50: "webhook create", 51: "webhook update", 52: "webhook delete",
    60: "emoji create", 61: "emoji update", 62: "emoji delete",
    72: "message delete", 73: "message bulk delete", 74: "message pin",
    75: "message unpin", 80: "integration create", 81: "integration update",
    82: "integration delete", 90: "sticker create", 91: "sticker update",
    92: "sticker delete", 110: "thread create", 111: "thread update",
    112: "thread delete",
}

PERMS = [
    ("CREATE_INSTANT_INVITE", 0), ("KICK_MEMBERS", 1), ("BAN_MEMBERS", 2),
    ("ADMINISTRATOR", 3), ("MANAGE_CHANNELS", 4), ("MANAGE_GUILD", 5),
    ("ADD_REACTIONS", 6), ("VIEW_AUDIT_LOG", 7), ("PRIORITY_SPEAKER", 8),
    ("STREAM", 9), ("VIEW_CHANNEL", 10), ("SEND_MESSAGES", 11),
    ("SEND_TTS_MESSAGES", 12), ("MANAGE_MESSAGES", 13), ("EMBED_LINKS", 14),
    ("ATTACH_FILES", 15), ("READ_MESSAGE_HISTORY", 16), ("MENTION_EVERYONE", 17),
    ("USE_EXTERNAL_EMOJIS", 18), ("VIEW_GUILD_INSIGHTS", 19), ("CONNECT", 20),
    ("SPEAK", 21), ("MUTE_MEMBERS", 22), ("DEAFEN_MEMBERS", 23),
    ("MOVE_MEMBERS", 24), ("USE_VAD", 25), ("CHANGE_NICKNAME", 26),
    ("MANAGE_NICKNAMES", 27), ("MANAGE_ROLES", 28), ("MANAGE_WEBHOOKS", 29),
    ("MANAGE_GUILD_EXPRESSIONS", 30), ("USE_APPLICATION_COMMANDS", 31),
    ("REQUEST_TO_SPEAK", 32), ("MANAGE_EVENTS", 33), ("MANAGE_THREADS", 34),
    ("CREATE_PUBLIC_THREADS", 35), ("CREATE_PRIVATE_THREADS", 36),
    ("USE_EXTERNAL_STICKERS", 37), ("SEND_MESSAGES_IN_THREADS", 38),
    ("USE_EMBEDDED_ACTIVITIES", 39), ("MODERATE_MEMBERS", 40),
    ("VIEW_CREATOR_MONETIZATION_ANALYTICS", 41), ("USE_SOUNDBOARD", 42),
    ("CREATE_GUILD_EXPRESSIONS", 43), ("CREATE_EVENTS", 44),
    ("USE_EXTERNAL_SOUNDS", 45), ("SEND_VOICE_MESSAGES", 46),
]

DANGEROUS = frozenset({
    "ADMINISTRATOR", "BAN_MEMBERS", "KICK_MEMBERS", "MANAGE_GUILD",
    "MANAGE_ROLES", "MANAGE_CHANNELS", "MANAGE_WEBHOOKS", "MANAGE_MESSAGES",
    "MENTION_EVERYONE", "MODERATE_MEMBERS", "MANAGE_THREADS",
    "MANAGE_GUILD_EXPRESSIONS",
})

_session = ""
_tos_shown = False


# --------------------------------------------------------------------------- #
# prompts and output
# --------------------------------------------------------------------------- #

def secret(label):
    """Read a token without echoing it, re-asking until it looks valid."""
    if sys.stdin.isatty():
        while True:
            try:
                value = getpass.getpass(f"{label}: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return ""
            except Exception:
                break
            if not value:
                warn("please enter something")
                continue
            if not is_token(value):
                warn("please enter a valid token")
                continue
            return value
    return ask(label)


def confirm(label):
    return ask(f"{label} (yes/no)").lower() in ("y", "yes")


def head(text):
    print(f"{BOLD}{text}{RESET}")


def row(label, value, colour=""):
    shown = f"{colour}{value}{RESET}" if colour else str(value)
    print(f"  {DIM}{label:<16}{RESET}{shown}")


def ok(text):
    print(f"  {G}{text}{RESET}")


def warn(text):
    print(f"  {Y}{text}{RESET}")


def bad(text):
    print(f"  {R}{text}{RESET}")


def note(text):
    print(f"  {DIM}{text}{RESET}")


def tos():
    global _tos_shown
    if _tos_shown:
        return
    _tos_shown = True
    warn("user tokens are self-bots: against Discord ToS, use only on accounts you own")


# --------------------------------------------------------------------------- #
# credentials
# --------------------------------------------------------------------------- #

INPUT_DIR = Path("input")
INPUT_README = """blackpanda token pool
=====================

Put one Discord token per line in this folder, then start blackpanda.
Every .txt file in input/ is read; blank lines and lines starting with #
are ignored.  You can also write "name: token" to keep a label.

    input/tokens.txt
        main: MTA...
        alt: OTM...

The Discord section picks the first token automatically, so you do not have
to paste anything into the menu.  Open "Token Pool" to see what loaded and
to switch the active account, or "Multi Account Overview" to read every
account at once.

Keep this folder private.  User tokens are self-bots and break Discord's
terms of service; only use accounts you own.
"""


def input_dir(create=False):
    """Return the ``input/`` folder, creating it (and its README) on demand."""
    folder = INPUT_DIR
    if create:
        folder.mkdir(parents=True, exist_ok=True)
        readme = folder / "README.txt"
        if not readme.exists():
            try:
                readme.write_text(INPUT_README, encoding="utf-8")
            except Exception:
                pass
    return folder


def pool_files():
    folder = input_dir()
    if not folder.is_dir():
        return []
    return sorted(path for path in folder.glob("*.txt")
                  if path.name.lower() != "readme.txt")


def load_pool():
    """Every distinct token found in ``input/*.txt``, in file order."""
    seen, tokens = set(), []
    for path in pool_files():
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        for line in lines:
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            if ":" in value:
                label, _, tail = value.partition(":")
                tail = tail.strip()
                if is_token(tail):
                    value = tail
                elif is_token(label.strip()):
                    value = label.strip()
                else:
                    continue
            if value.startswith("http") or "/webhooks/" in value:
                continue
            if is_token(value) and value not in seen:
                seen.add(value)
                tokens.append(value)
    return tokens


def mask(token):
    token = (token or "").strip()
    if not token:
        return "not set"
    if len(token) <= 12:
        return "short token"
    return f"{token[:6]}...{token[-4:]}"


def set_session(token):
    """Make ``token`` the active account for the rest of the process."""
    global _session
    _session = (token or "").strip()
    return _session


def saved_token(c):
    return (c or {}).get("discord_token") or os.environ.get("DISCORD_TOKEN", "")


def get_token(c, label="token"):
    global _session
    if _session:
        return _session
    tok = saved_token(c)
    if tok:
        note("using saved token")
        return tok
    pool = load_pool()
    if pool:
        note(f"using token 1/{len(pool)} from input/")
        _session = pool[0]
        return _session
    tos()
    value = secret(label)
    if not value:
        return ""
    _session = value
    return value


# --------------------------------------------------------------------------- #
# REST
# --------------------------------------------------------------------------- #

def error_text(data):
    if isinstance(data, dict):
        message = data.get("message") or "error"
        code = data.get("code")
        return f"{message} ({code})" if code else message
    return str(data)[:140] if data else "no response"


def call(path, token=None, method="GET", payload=None, timeout=15):
    url = path if path.startswith("http") else API + path
    headers = {"Content-Type": "application/json", "User-Agent": httpclient.UA}
    if token:
        headers["Authorization"] = token
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    try:
        raw, hdrs, code = httpclient.request(url, method, headers, body, timeout)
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


def api(c, path, method="GET", payload=None, token=None, quiet=False,
        label="token"):
    tok = token if token is not None else get_token(c, label)
    if not tok:
        return None, 0, {}
    data, code, headers, err = call(path, tok, method, payload)
    if err:
        if not quiet:
            bad(f"network error: {err}")
        return None, 0, headers
    if code >= 400 and not quiet:
        bad(f"HTTP {code}: {error_text(data)}")
    return data, code, headers


def public(path, quiet=False, timeout=15):
    data, code, _headers, err = call(path, None, "GET", None, timeout)
    if err:
        if not quiet:
            bad(f"network error: {err}")
        return None, 0
    if code >= 400 and not quiet:
        bad(f"HTTP {code}: {error_text(data)}")
    return data, code


# --------------------------------------------------------------------------- #
# ids, tokens, time
# --------------------------------------------------------------------------- #

def guild_id(c, prompt="guild id"):
    return ask(prompt, (c or {}).get("discord_guild", ""))


def channel_id(c, prompt="channel id"):
    return ask(prompt, (c or {}).get("discord_channel", ""))


def snowflake_time(value):
    try:
        seconds = ((int(value) >> 22) + EPOCH) / 1000
        return datetime.fromtimestamp(seconds, timezone.utc)
    except Exception:
        return None


def fmt_time(value):
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    if isinstance(value, str) and value:
        return value[:16].replace("T", " ")
    return "-"


def b64_id(part):
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except Exception:
        return None
    text = raw.decode("ascii", "ignore")
    return int(text) if text.isdigit() else None


def parse_token(token):
    token = (token or "").strip()
    info = {"kind": "unknown", "id": None, "created": None, "parts": 0,
            "length": len(token), "webhook": None}
    match = re.search(r"/webhooks/(\d+)/([\w-]+)", token)
    if match:
        info.update(kind="webhook", id=int(match.group(1)),
                    webhook=match.group(2),
                    created=snowflake_time(match.group(1)))
        return info
    body = token
    if token.lower().startswith("bot "):
        info["kind"] = "bot"
        body = token[4:].strip()
    elif token.startswith("mfa."):
        info["kind"] = "user (mfa)"
        body = token[4:]
    parts = body.split(".")
    info["parts"] = len(parts)
    if parts:
        uid = b64_id(parts[0])
        if uid:
            info["id"] = uid
            info["created"] = snowflake_time(uid)
            if info["kind"] == "unknown":
                info["kind"] = "user or bot"
    return info


def fake_token():
    uid = random.randint(10 ** 17, 10 ** 18 - 1)
    first = base64.urlsafe_b64encode(str(uid).encode()).decode().rstrip("=")
    second = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
    third = "".join(random.choice(string.ascii_letters + string.digits + "-_")
                    for _ in range(38))
    return f"{first}.{second}.{third}"


def webhook_parts(raw):
    match = re.search(r"/webhooks/(\d+)/([\w-]+)", raw or "")
    if not match:
        return None, None
    return match.group(1), match.group(2)


# --------------------------------------------------------------------------- #
# permissions
# --------------------------------------------------------------------------- #

def perm_names(bits):
    try:
        value = int(bits)
    except Exception:
        return []
    return [name for name, bit in PERMS if value & (1 << bit)]


def perms_value(text):
    text = (text or "").strip()
    if text.isdigit():
        return int(text)
    lookup = dict(PERMS)
    total = 0
    for part in re.split(r"[,\s]+", text.upper()):
        if part in lookup:
            total |= 1 << lookup[part]
    return total


def base_perms(member, roles, gid):
    perms = 0
    for role in roles:
        if role.get("id") == gid:
            perms |= int(role.get("permissions", 0))
            break
    owned = set(member.get("roles", []))
    for role in roles:
        if role.get("id") in owned:
            perms |= int(role.get("permissions", 0))
    return perms


def channel_perms(member, roles, gid, channel):
    perms = base_perms(member, roles, gid)
    if perms & ADMIN:
        return perms
    uid = (member.get("user") or {}).get("id")
    owned = set(member.get("roles", []))
    overwrites = channel.get("permission_overwrites") or []

    def apply(entry, value):
        return (value & ~int(entry.get("deny", 0))) | int(entry.get("allow", 0))

    for entry in overwrites:
        if entry.get("type") == 0 and entry.get("id") == gid:
            perms = apply(entry, perms)
    for entry in overwrites:
        if entry.get("type") == 0 and entry.get("id") in owned:
            perms = apply(entry, perms)
    for entry in overwrites:
        if entry.get("type") == 1 and entry.get("id") == uid:
            perms = apply(entry, perms)
    return perms


# --------------------------------------------------------------------------- #
# formatting and files
# --------------------------------------------------------------------------- #

def slug(text, limit=48):
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-")
    return (cleaned or "discord")[:limit]


def output_dir(c, sub=""):
    folder = Path((c or {}).get("out") or "./output") / "discord"
    if sub:
        folder = folder / sub
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def save_json(c, name, data, sub="backups"):
    path = output_dir(c, sub) / name
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                    encoding="utf-8")
    ok(f"saved {path}")
    return path


def user_label(user):
    name = user.get("username") or user.get("global_name") or "?"
    disc = user.get("discriminator")
    if disc and disc != "0":
        name = f"{name}#{disc}"
    return name


def show_user(user):
    if not user:
        return
    row("username", user_label(user))
    row("display name", user.get("global_name") or "-")
    row("id", user.get("id", "-"))
    created = snowflake_time(user.get("id"))
    if created:
        row("created", fmt_time(created))
    if user.get("bot"):
        row("bot", "yes")


def avatar_url(user, size=256):
    uid = str(user.get("id", "0"))
    hashed = user.get("avatar")
    if hashed:
        ext = "gif" if hashed.startswith("a_") else "png"
        return f"https://cdn.discordapp.com/avatars/{uid}/{hashed}.{ext}?size={size}"
    index = (int(uid) >> 22) % 6 if uid.isdigit() else 0
    return f"https://cdn.discordapp.com/embed/avatars/{index}.png"


def banner_url(user, size=600):
    uid = str(user.get("id", "0"))
    hashed = user.get("banner")
    if not hashed:
        return ""
    ext = "gif" if hashed.startswith("a_") else "png"
    return f"https://cdn.discordapp.com/banners/{uid}/{hashed}.{ext}?size={size}"


# --------------------------------------------------------------------------- #
# bulk reads
# --------------------------------------------------------------------------- #

def fetch_members(c, gid, limit=1000):
    members, after = [], "0"
    while len(members) < limit:
        batch, code, _ = api(c, f"/guilds/{gid}/members?limit=1000&after={after}")
        if not isinstance(batch, list) or not batch:
            break
        members.extend(batch)
        after = (batch[-1].get("user") or {}).get("id", "0")
        if len(batch) < 1000:
            break
    return members


def fetch_messages(c, cid, limit=100):
    out, before = [], ""
    while len(out) < limit:
        want = min(100, limit - len(out))
        path = f"/channels/{cid}/messages?limit={want}"
        if before:
            path += f"&before={before}"
        batch, code, _ = api(c, path)
        if not isinstance(batch, list) or not batch:
            break
        out.extend(batch)
        before = batch[-1].get("id")
        if len(batch) < want:
            break
    return out


def audit_log(c, gid, limit=50, action=None):
    path = f"/guilds/{gid}/audit-logs?limit={min(max(1, limit), 100)}"
    if action:
        path += f"&action_type={action}"
    data, code, _ = api(c, path)
    if isinstance(data, dict):
        return data.get("audit_log_entries", []), data.get("users", [])
    return [], []


def actor_name(entry, users):
    uid = entry.get("user_id") or "?"
    for user in users:
        if user.get("id") == uid:
            return user_label(user)
    return uid
