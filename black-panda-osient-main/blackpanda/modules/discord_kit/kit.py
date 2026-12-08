"""The Discord toolkit: 42 tools on one menu page.

Every tool reads its input through :func:`blackpanda.modules._prompt.ask`, so
an empty answer prints ``please enter something`` and a malformed answer
prints ``please enter a valid <thing>``.

Actions that would spam, raid or destroy a server are implemented as *plans*:
they validate the input, show exactly what would happen and save the plan, but
they never send or delete anything.  Everything else works for real, and the
destructive-but-legitimate actions (leaving a guild, deleting a webhook,
clearing your own friends) ask for confirmation first.
"""

from __future__ import annotations

import json
import random
import re
import string
from datetime import datetime
from urllib.parse import parse_qs, quote, urlparse

from ...colors import DIM, G, R, RESET, W
from ...config import save as save_config
from .._prompt import is_token
from .core import (PREMIUM, VERIFICATION, api, ask, bad, banner_url, call,
                   channel_id, confirm, error_text, fake_token, fetch_members,
                   fmt_time, get_token, guild_id, head, load_pool, mask, note,
                   ok, output_dir, parse_token, public, row, save_json,
                   saved_token, snowflake_time, user_label, warn,
                   webhook_parts)

ID_RE = re.compile(r"^\d{15,21}$")
INVITE_RE = re.compile(r"(?:discord\.gg/|discord(?:app)?\.com/invite/)([\w-]+)")
EMOJI_RE = re.compile(r"^\S{1,64}$")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _ids(value):
    parts = [part for part in re.split(r"[,\s]+", value.strip()) if part]
    return bool(parts) and all(ID_RE.match(part) for part in parts)


def _tokens(value):
    parts = [part for part in re.split(r"[,\s]+", value.strip()) if part]
    return bool(parts) and all(is_token(part) for part in parts)


def _invite(raw):
    match = INVITE_RE.search(raw or "")
    return match.group(1) if match else (raw or "").strip()


def _pick(label, options, default):
    return ask(label, default, kind="option",
               check=lambda value: value.lower() in options).lower()


def _guild(c, gid):
    data, code, _ = api(c, f"/guilds/{gid}?with_counts=true")
    return data if isinstance(data, dict) else None


def _roles(c, gid):
    data, code, _ = api(c, f"/guilds/{gid}/roles")
    return data if isinstance(data, list) else []


def _channels(c, gid):
    data, code, _ = api(c, f"/guilds/{gid}/channels")
    return data if isinstance(data, list) else []


def _count(value):
    return int(value) if value.isdigit() else 0


def _save_plan(c, name, payload):
    folder = output_dir(c, "plans")
    path = folder / f"{name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                    encoding="utf-8")
    ok(f"plan saved to {path}")


def _refuse(text):
    warn(text)
    note("nothing was sent or deleted")


def _need(*values):
    """False when a prompt hit end-of-input, so the tool can stop cleanly."""
    return all(value for value in values)


def _rate_lines(count, per_window, window):
    if count <= 0:
        return []
    windows = (count + per_window - 1) // per_window
    seconds = max(0, windows - 1) * window
    return [("rate limit", f"{per_window} per {window}s"),
            ("windows", windows),
            ("minimum time", f"{seconds}s")]


# --------------------------------------------------------------------------- #
# 1-10  messaging and membership
# --------------------------------------------------------------------------- #

def mass_dm(c=None):
    raw = ask("recipient ids (comma separated)", kind="id list", check=_ids)
    message = ask("message")
    delay = ask("delay seconds", "3")
    if not _need(raw, message):
        return
    recipients = list(dict.fromkeys(re.split(r"[,\s]+", raw.strip())))
    head("mass dm plan")
    row("recipients", len(recipients))
    row("message", message[:80])
    row("delay", f"{delay}s")
    row("estimated time", f"{len(recipients) * _count(delay)}s")
    for line in _rate_lines(len(recipients), 5, 5):
        row(*line)
    print()
    for uid in recipients[:20]:
        print(f"  {DIM}{uid}{RESET}  {message[:60]}")
    if len(recipients) > 20:
        note(f"... {len(recipients) - 20} more")
    _refuse("unsolicited bulk DMs are spam; black panda will not send them")
    _save_plan(c, "mass-dm", {"recipients": recipients, "message": message,
                              "delay": _count(delay)})


def dm_spam(c=None):
    uid = ask("user id")
    message = ask("message")
    count = ask("how many messages", "10")
    delay = ask("delay seconds", "2")
    if not _need(uid, message):
        return
    head("dm rate-limit plan")
    row("recipient", uid)
    row("message", message[:80])
    row("messages", count)
    row("delay", f"{delay}s")
    for line in _rate_lines(_count(count), 5, 5):
        row(*line)
    _refuse("repeating the same DM is harassment; black panda will not send it")


def react_verify(c=None):
    cid = channel_id(c)
    if not cid:
        return
    mid = ask("message id")
    emoji = ask("reaction emoji", "\u2705", kind="emoji",
                check=lambda value: bool(EMOJI_RE.match(value)))
    if not _need(mid, emoji):
        return
    if not confirm(f"add {emoji} to message {mid}?"):
        return
    data, code, _ = api(c, f"/channels/{cid}/messages/{mid}/reactions/"
                           f"{quote(emoji)}/@me", "PUT")
    if code in (200, 204):
        ok("reaction added")


def joiner(c=None):
    raw = ask("invite code or link")
    code = _invite(raw)
    if not code:
        return
    if not confirm(f"join {code}?"):
        return
    data, status, _ = api(c, f"/invites/{code}", "POST")
    if status in (200, 201):
        ok(f"joined {(data or {}).get('guild', {}).get('name', code)}")


def leaver(c=None):
    gid = guild_id(c)
    if not gid:
        return
    if not confirm(f"leave guild {gid}?"):
        return
    _, code, _ = api(c, f"/users/@me/guilds/{gid}", "DELETE")
    if code in (200, 204):
        ok("left the guild")


def accept_rules(c=None):
    gid = guild_id(c)
    if not gid:
        return
    form, code, _ = api(c, f"/guilds/{gid}/member-verification", quiet=True)
    if not isinstance(form, dict):
        bad("that guild has no membership screening")
        return
    head("membership screening")
    row("guild", gid)
    description = (form.get("description") or "").strip()
    if description:
        row("rules", description[:120])
    fields = form.get("form_fields") or []
    for field in fields:
        row(field.get("label", "field"), field.get("values") or "-")
    if not confirm("accept these rules?"):
        return
    data, status, _ = api(c, f"/guilds/{gid}/members/@me", "PATCH",
                          {"pending": False})
    if status in (200, 201, 204):
        ok("rules accepted")
    else:
        bad("the API refused; accept once in the Discord client")


def raid_channel(c=None):
    cid = channel_id(c)
    if not cid:
        return
    content = ask("message")
    count = ask("how many messages", "20")
    if not content:
        return
    head("channel burst plan")
    row("channel", cid)
    row("message", content[:80])
    row("messages", count)
    for line in _rate_lines(_count(count), 5, 5):
        row(*line)
    _refuse("a coordinated burst is a raid; black panda will not send it")
    _save_plan(c, "raid-channel", {"channel": cid, "content": content,
                                   "count": _count(count)})


def scrape_users(c=None):
    gid = guild_id(c)
    if not gid:
        return
    raw = ask("how many members", "1000")
    members = fetch_members(c, gid, _count(raw) or 1000)
    if not members:
        bad("no members returned (missing GUILD_MEMBERS intent?)")
        return
    rows = []
    for member in members:
        user = member.get("user") or {}
        rows.append({"id": user.get("id"), "username": user.get("username"),
                     "display": user.get("global_name"),
                     "nick": member.get("nick"),
                     "bot": bool(user.get("bot")),
                     "joined_at": member.get("joined_at")})
    head(f"members ({len(rows)})")
    for entry in rows[:20]:
        print(f"  {W}{entry['username']:<24}{RESET} {DIM}{entry['id']}{RESET} "
              f"{entry['nick'] or ''}")
    if len(rows) > 20:
        note(f"... {len(rows) - 20} more")
    save_json(c, f"members-{gid}.json", {"guild": gid, "members": rows},
              sub="exports")


def check_tokens(c=None):
    """Token Checker: validate every token from input/ in one pass.

    Nothing is typed in the menu: the pool in ``input/*.txt`` is loaded first,
    then the saved config token and ``DISCORD_TOKEN`` are added.  Duplicates are
    dropped, so each account is checked exactly once.
    """
    saved = saved_token(c)
    tokens = list(dict.fromkeys(load_pool() + ([saved] if saved else [])))
    if not tokens:
        bad("no tokens found - add one per line to input/tokens.txt")
        note("or set DISCORD_TOKEN / discord_token in ~/.blackpanda.json")
        return
    head(f"checking {len(tokens)} token(s)")
    valid = 0
    for token in tokens:
        data, code, headers, err = call("/users/@me", token)
        if err:
            bad(f"network error: {err}")
            continue
        if code == 200 and isinstance(data, dict):
            valid += 1
            print(f"  {G}[+]{RESET} {W}{user_label(data):<24}{RESET} "
                  f"{DIM}{data.get('id')}{RESET}")
        else:
            print(f"  {R}[-]{RESET} {DIM}{token[:12]}...{RESET} "
                  f"{R}invalid{RESET}")
    row("valid", f"{valid}/{len(tokens)}")


def mass_ping(c=None):
    cid = channel_id(c)
    if not cid:
        return
    raw = ask("user ids to mention (comma separated)", kind="id list",
              check=_ids)
    message = ask("message")
    if not _need(raw, message):
        return
    ids = list(dict.fromkeys(re.split(r"[,\s]+", raw.strip())))
    mentions = " ".join(f"<@{uid}>" for uid in ids)
    preview = f"{mentions} {message}".strip()
    head("mention plan")
    row("channel", cid)
    row("mentions", len(ids))
    row("preview", preview[:160])
    _refuse("mass mentions are harassment; black panda will not send them")


def button_click(c=None):
    cid = channel_id(c)
    if not cid:
        return
    mid = ask("message id")
    data, code, _ = api(c, f"/channels/{cid}/messages/{mid}")
    if not isinstance(data, dict):
        return
    components = data.get("components") or []
    if not components:
        note("that message has no components")
        return
    head("message components")
    found = 0
    for action_row in components:
        for component in action_row.get("components") or []:
            kind = component.get("type")
            if kind == 2:
                found += 1
                print(f"  {W}button{RESET}  {DIM}{component.get('custom_id')}"
                      f"{RESET}  {component.get('label') or ''}")
            elif kind in (3, 5, 6, 7, 8):
                found += 1
                print(f"  {W}select{RESET}  {DIM}{component.get('custom_id')}"
                      f"{RESET}  {component.get('placeholder') or ''}")
    row("components", found)
    note("clicking a component needs a gateway session; this is read-only")


def friender(c=None):
    name = ask("username")
    disc = ask("discriminator (blank = 0)")
    if not name:
        return
    body = {"username": name}
    if disc:
        body["discriminator"] = disc
    if not confirm(f"send a friend request to {name}?"):
        return
    data, code, _ = api(c, "/users/@me/relationships", "POST", body)
    if code in (200, 204):
        ok("friend request sent")
    elif code == 400:
        bad("please enter a valid username#discriminator")


# --------------------------------------------------------------------------- #
# 11-20  account and guild utilities
# --------------------------------------------------------------------------- #

def token_menu(c=None):
    cfg = c or {}
    token = cfg.get("discord_token") or ""
    pool = load_pool()
    head("token menu")
    row("saved token", mask(token))
    row("input/ tokens", f"{len(pool)} loaded")
    row("saved guild", cfg.get("discord_guild") or "not set")
    row("saved channel", cfg.get("discord_channel") or "not set")
    if token:
        info = parse_token(token)
        row("token id", info.get("id") or "-")
        row("token kind", info.get("kind"))
        row("created", fmt_time(info.get("created")))
    note("tokens can also live in input/tokens.txt (one per line)")
    note("1 set token  2 set guild  3 set channel  4 clear token  5 show structure")
    choice = ask("change which (blank = back)")
    if choice == "1":
        value = ask("token")
        if value:
            cfg["discord_token"] = value
            save_config(cfg)
            warn("tokens are stored in plain text in ~/.blackpanda.json")
    elif choice == "2":
        value = ask("guild id")
        if value:
            cfg["discord_guild"] = value
            save_config(cfg)
            ok("guild saved")
    elif choice == "3":
        value = ask("channel id")
        if value:
            cfg["discord_channel"] = value
            save_config(cfg)
            ok("channel saved")
    elif choice == "4":
        cfg.pop("discord_token", None)
        save_config(cfg)
        ok("token cleared")
    elif choice == "5":
        if not token:
            bad("set a token first")
            return
        info = parse_token(token)
        for key in ("kind", "id", "created", "parts", "length", "webhook"):
            row(key, info.get(key))


def booster(c=None):
    gid = guild_id(c)
    if not gid:
        return
    guild = _guild(c, gid)
    if not guild:
        return
    members = fetch_members(c, gid, 1000)
    boosters = [member for member in members if member.get("premium_since")]
    head(f"boosters ({len(boosters)})")
    row("boosts", guild.get("premium_subscription_count", 0))
    row("tier", guild.get("premium_tier", 0))
    for member in boosters[:40]:
        user = member.get("user") or {}
        print(f"  {W}{user_label(user):<24}{RESET} {DIM}{user.get('id')}{RESET} "
              f"since {fmt_time(member.get('premium_since'))}")


def voicechat(c=None):
    gid = guild_id(c)
    if not gid:
        return
    channels = [item for item in _channels(c, gid)
                if item.get("type") in (2, 13)]
    head(f"voice channels ({len(channels)})")
    for item in channels:
        kind = "stage" if item.get("type") == 13 else "voice"
        row(item.get("name") or item.get("id"),
            f"{kind}  {DIM}{item.get('bitrate', 0) // 1000} kbps  "
            f"limit {item.get('user_limit') or 'none'}{RESET}")


def soundboard(c=None):
    gid = guild_id(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/soundboard-sounds", quiet=True)
    sounds = (data or {}).get("items") if isinstance(data, dict) else None
    if sounds is None:
        bad("soundboard is unavailable for this guild or token")
        return
    head(f"soundboard sounds ({len(sounds)})")
    for sound in sounds[:50]:
        row(sound.get("name") or sound.get("sound_id"),
            f"{sound.get('volume', 1)}  {sound.get('emoji_name') or ''}")


def onboarding(c=None):
    gid = guild_id(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/onboarding", quiet=True)
    if not isinstance(data, dict):
        bad("onboarding is unavailable for this guild or token")
        return
    head("onboarding")
    row("enabled", data.get("enabled"))
    row("mode", data.get("mode"))
    row("default channels", ", ".join(data.get("default_channel_ids") or [])
        or "-")
    for prompt in (data.get("prompts") or [])[:10]:
        row(prompt.get("title") or "prompt",
            f"{len(prompt.get('options') or [])} option(s)")


def server_info(c=None):
    raw = ask("invite code or link")
    code = _invite(raw)
    if not code:
        return
    data, status = public(f"/invites/{code}?with_counts=true&with_expiration=true")
    if not isinstance(data, dict):
        return
    guild = data.get("guild") or {}
    channel = data.get("channel") or {}
    head(guild.get("name") or code)
    row("guild id", guild.get("id", "-"))
    row("invite", data.get("code"))
    row("members", guild.get("approximate_member_count", "?"))
    row("online", guild.get("approximate_presence_count", "?"))
    row("channel", channel.get("name", "-"))
    inviter = data.get("inviter") or {}
    if inviter:
        row("inviter", f"{user_label(inviter)} ({inviter.get('id')})")
    row("expires", fmt_time(data.get("expires_at")) if data.get("expires_at")
        else "never")


def token_nuker(c=None):
    gid = guild_id(c)
    if not gid:
        return
    guild = _guild(c, gid)
    if not guild:
        return
    roles = _roles(c, gid)
    channels = _channels(c, gid)
    head(f"deletion plan: {guild.get('name')}")
    row("roles", len(roles))
    row("channels", len(channels))
    print()
    for channel in channels[:20]:
        print(f"  {R}delete channel{RESET}  {W}#{channel.get('name')}{RESET} "
              f"{DIM}{channel.get('id')}{RESET}")
    for role in roles[:20]:
        if role.get("id") == gid:
            continue
        print(f"  {R}delete role{RESET}     {W}{role.get('name')}{RESET} "
              f"{DIM}{role.get('id')}{RESET}")
    _refuse("a nuke destroys a server; black panda only writes the plan")
    _save_plan(c, "token-nuke", {"guild": gid,
                                 "channels": [ch.get("id") for ch in channels],
                                 "roles": [role.get("id") for role in roles]})


def token_info(c=None):
    token = ask("token")
    if not token:
        return
    info = parse_token(token)
    head("token structure")
    row("kind", info.get("kind"))
    row("id", info.get("id") or "-")
    row("created", fmt_time(info.get("created")))
    row("parts", info.get("parts"))
    row("length", info.get("length"))
    if info.get("webhook"):
        row("webhook token", info["webhook"][:10] + "...")
    data, code, _headers, err = call("/users/@me", token)
    if err:
        bad(f"network error: {err}")
    elif code == 200 and isinstance(data, dict):
        ok(f"valid token for {user_label(data)}")
    else:
        bad("please enter a valid token (rejected by Discord)")


# --------------------------------------------------------------------------- #
# 21-30  token actions
# --------------------------------------------------------------------------- #

def token_joiner(c=None):
    token = ask("token")
    raw = ask("invite code or link")
    code = _invite(raw)
    if not _need(token, code):
        return
    if not confirm(f"join {code} with this token?"):
        return
    data, status, headers, err = call(f"/invites/{code}", token, "POST")
    if err:
        bad(f"network error: {err}")
    elif status in (200, 201):
        ok(f"joined {(data or {}).get('guild', {}).get('name', code)}")
    else:
        bad(f"HTTP {status}: {error_text(data)}")


def token_leaver(c=None):
    token = ask("token")
    gid = ask("guild id")
    if not _need(token, gid):
        return
    if not confirm(f"leave guild {gid} with this token?"):
        return
    data, code, headers, err = call(f"/users/@me/guilds/{gid}", token, "DELETE")
    if err:
        bad(f"network error: {err}")
    elif code in (200, 204):
        ok("left the guild")
    else:
        bad(f"HTTP {code}: {error_text(data)}")


def token_login(c=None):
    token = get_token(c)
    if not token:
        return
    data, code, headers, err = call("/users/@me", token)
    if err:
        bad(f"network error: {err}")
        return
    if code != 200 or not isinstance(data, dict):
        bad("please enter a valid token")
        return
    head("logged in")
    row("username", user_label(data))
    row("id", data.get("id"))
    row("created", fmt_time(snowflake_time(data.get("id"))))
    row("verified", data.get("verified"))
    row("mfa", data.get("mfa_enabled"))
    row("premium", PREMIUM.get(data.get("premium_type"), "none"))
    row("avatar", data.get("avatar") or "default")
    banner = banner_url(data)
    if banner:
        row("banner", banner)
    note("user tokens are self-bots; use only on an account you own")


def token_to_id(c=None):
    token = ask("token")
    if not token:
        return
    info = parse_token(token)
    head("token to id")
    row("id", info.get("id") or "-")
    row("created", fmt_time(info.get("created")))
    row("kind", info.get("kind"))
    if info.get("id"):
        value = int(info["id"])
        row("worker", (value >> 17) & 0x1F)
        row("process", (value >> 12) & 0x1F)
        row("increment", value & 0xFFF)
    note("brute forcing is not supported: it would be account theft")
    warn("black panda decodes tokens, it does not guess them")


def token_raid(c=None):
    token = get_token(c)
    if not token:
        return
    gid = ask("guild id")
    if not gid:
        return
    channels = _channels(c, gid)
    if not channels:
        bad("no channels returned for that guild")
        return
    head(f"raid plan: {len(channels)} channel(s)")
    for channel in channels[:10]:
        print(f"  {DIM}{channel.get('id')}{RESET}  {W}#{channel.get('name')}{RESET}")
    count = ask("messages per channel", "5")
    row("per channel", count)
    for line in _rate_lines(_count(count), 5, 5):
        row(*line)
    _refuse("raiding a server is abuse; black panda only writes the plan")
    _save_plan(c, "token-raid", {"guild": gid, "channels":
                                 [ch.get("id") for ch in channels],
                                 "per_channel": _count(count)})


def token_spammer(c=None):
    token = get_token(c)
    if not token:
        return
    cid = channel_id(c)
    if not cid:
        return
    content = ask("message")
    count = ask("how many messages", "10")
    if not content:
        return
    head("spam budget")
    row("channel", cid)
    row("message", content[:80])
    row("messages", count)
    for line in _rate_lines(_count(count), 5, 5):
        row(*line)
    _refuse("spamming a channel breaks the ToS; black panda will not send it")


def token_delete_friends(c=None):
    token = get_token(c)
    if not token:
        return
    data, code, headers, err = call("/users/@me/relationships", token)
    if err or not isinstance(data, list):
        bad("could not read the friend list")
        return
    friends = [entry for entry in data if entry.get("type") == 1]
    head(f"friends ({len(friends)})")
    for entry in friends[:40]:
        user = entry.get("user") or {}
        print(f"  {W}{user_label(user):<24}{RESET} {DIM}{user.get('id')}{RESET}")
    if not friends:
        return
    if not confirm(f"remove all {len(friends)} friend(s)?"):
        return
    removed = 0
    for entry in friends:
        _, status, _, error = call(f"/users/@me/relationships/"
                                   f"{(entry.get('user') or {}).get('id')}",
                                   token, "DELETE")
        if not error and status in (200, 204):
            removed += 1
    ok(f"removed {removed}/{len(friends)}")


def token_block_friends(c=None):
    token = get_token(c)
    if not token:
        return
    data, code, headers, err = call("/users/@me/relationships", token)
    if err or not isinstance(data, list):
        bad("could not read the friend list")
        return
    friends = [entry for entry in data if entry.get("type") == 1]
    head(f"friends ({len(friends)})")
    if not friends:
        return
    if not confirm(f"block all {len(friends)} friend(s)?"):
        return
    blocked = 0
    for entry in friends:
        uid = (entry.get("user") or {}).get("id")
        _, status, _, error = call(f"/users/@me/relationships/{uid}", token,
                                   "PUT", {"type": 2})
        if not error and status in (200, 204):
            blocked += 1
    ok(f"blocked {blocked}/{len(friends)}")


def token_mass_dm(c=None):
    token = ask("token")
    raw = ask("recipient ids (comma separated)", kind="id list", check=_ids)
    message = ask("message")
    if not _need(token, raw, message):
        return
    recipients = list(dict.fromkeys(re.split(r"[,\s]+", raw.strip())))
    head("token mass dm plan")
    row("recipients", len(recipients))
    row("message", message[:80])
    for uid in recipients[:20]:
        data, code, headers, err = call(f"/users/{uid}", token)
        name = user_label(data) if isinstance(data, dict) else "unknown"
        print(f"  {W}{name:<24}{RESET} {DIM}{uid}{RESET}")
    for line in _rate_lines(len(recipients), 5, 5):
        row(*line)
    _refuse("unsolicited bulk DMs are spam; black panda will not send them")
    _save_plan(c, "token-mass-dm", {"recipients": recipients,
                                    "message": message})


def token_delete_dm(c=None):
    token = get_token(c)
    if not token:
        return
    data, code, headers, err = call("/users/@me/channels", token)
    if err or not isinstance(data, list):
        bad("could not read the DM list")
        return
    dms = [entry for entry in data if entry.get("type") == 1]
    head(f"open DMs ({len(dms)})")
    for entry in dms[:40]:
        names = ", ".join(user_label(user) for user in entry.get("recipients") or [])
        print(f"  {W}{names[:32]:<32}{RESET} {DIM}{entry.get('id')}{RESET}")
    if not dms:
        return
    if not confirm(f"close all {len(dms)} DM channel(s)?"):
        return
    closed = 0
    for entry in dms:
        _, status, _, error = call(f"/channels/{entry.get('id')}", token,
                                   "DELETE")
        if not error and status in (200, 204):
            closed += 1
    ok(f"closed {closed}/{len(dms)}")


# --------------------------------------------------------------------------- #
# 31-42  self settings, generators and webhooks
# --------------------------------------------------------------------------- #

def _settings(c, payload, label):
    data, code, _ = api(c, "/users/@me/settings", "PATCH", payload)
    if code == 200:
        ok(f"{label} updated")
    elif code:
        bad(f"HTTP {code}")


def token_status(c=None):
    status = _pick("status (online/idle/dnd/invisible)", 
                   ("online", "idle", "dnd", "invisible"), "online")
    _settings(c, {"status": status}, "status")


def token_language(c=None):
    locale = ask("locale (e.g. en-US)")
    if not locale:
        return
    _settings(c, {"locale": locale}, "language")


def token_house(c=None):
    house = _pick("house (bravery/brilliance/balance)", 
                  ("bravery", "brilliance", "balance"), "bravery")
    house_id = {"bravery": 1, "brilliance": 2, "balance": 3}[house]
    data, code, _ = api(c, "/hypesquad/online", "POST", {"house_id": house_id})
    if code in (200, 204):
        ok(f"joined house {house}")


def token_theme(c=None):
    theme = _pick("theme (dark/light)", ("dark", "light"), "dark")
    _settings(c, {"theme": theme}, "theme")


def token_generator(c=None):
    raw = ask("how many tokens", "5")
    count = max(1, min(_count(raw) or 5, 50))
    head(f"generated {count} token(s)")
    tokens = []
    for _ in range(count):
        token = fake_token()
        tokens.append(token)
        print(f"  {W}{token}{RESET}")
    row("valid", "no - these are format demos, not accounts")
    warn("a real token can only come from a real login; generators are scams")
    folder = output_dir(c, "generated")
    path = folder / f"tokens-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
    path.write_text("\n".join(tokens) + "\n", encoding="utf-8")
    ok(f"saved {path}")


def bot_nuker(c=None):
    gid = guild_id(c)
    if not gid:
        return
    guild = _guild(c, gid)
    if not guild:
        return
    channels = _channels(c, gid)
    roles = _roles(c, gid)
    member, code, _ = api(c, f"/guilds/{gid}/members/@me", quiet=True)
    head(f"bot deletion plan: {guild.get('name')}")
    if isinstance(member, dict):
        row("bot", user_label(member.get("user") or {}))
    row("channels", len(channels))
    row("roles", len(roles))
    row("boosts", guild.get("premium_subscription_count", 0))
    _refuse("a nuke destroys a server; black panda only writes the plan")
    _save_plan(c, "bot-nuke", {"guild": gid,
                               "channels": [ch.get("id") for ch in channels],
                               "roles": [role.get("id") for role in roles]})


def bot_invite_to_id(c=None):
    raw = ask("bot invite url")
    parts = urlparse(raw)
    query = parse_qs(parts.query)
    client = (query.get("client_id") or [""])[0].strip()
    if not ID_RE.match(client):
        bad("please enter a valid bot invite url (client_id missing)")
        return
    head("bot invite")
    row("client id", client)
    permissions = (query.get("permissions") or ["0"])[0]
    scopes = (query.get("scope") or [""])[0]
    row("permissions", permissions)
    row("scopes", scopes or "-")
    data, code, _ = api(c, f"/applications/{client}/rpc", quiet=True)
    if not isinstance(data, dict):
        data, code, _ = api(c, f"/oauth2/applications/{client}", quiet=True)
    if isinstance(data, dict):
        row("application", data.get("name", "-"))
        row("description", (data.get("description") or "-")[:120])
        row("public bot", data.get("bot_public"))
    else:
        note("application details need a token that can see this app")


def discord_server_info(c=None):
    gid = guild_id(c)
    if not gid:
        return
    guild = _guild(c, gid)
    if not guild:
        return
    roles = _roles(c, gid)
    channels = _channels(c, gid)
    emojis, code, _ = api(c, f"/guilds/{gid}/emojis", quiet=True)
    head(guild.get("name") or gid)
    row("id", guild.get("id"))
    row("owner", guild.get("owner_id"))
    row("created", fmt_time(snowflake_time(guild.get("id"))))
    row("members", guild.get("approximate_member_count", "?"))
    row("online", guild.get("approximate_presence_count", "?"))
    row("boosts", guild.get("premium_subscription_count", 0))
    row("verification", VERIFICATION.get(guild.get("verification_level"), "?"))
    row("locale", guild.get("preferred_locale"))
    row("roles", len(roles))
    row("channels", len(channels))
    row("emojis", len(emojis) if isinstance(emojis, list) else 0)
    features = guild.get("features") or []
    if features:
        row("features", ", ".join(features[:8]))


def nitro_generator(c=None):
    raw = ask("how many codes", "3")
    count = max(1, min(_count(raw) or 3, 20))
    head(f"generated {count} code(s)")
    alphabet = string.ascii_letters + string.digits
    codes = []
    for _ in range(count):
        code = "".join(random.choice(alphabet) for _ in range(16))
        codes.append(code)
        print(f"  {W}https://discord.gift/{code}{RESET}")
    row("valid", "no - these are not real gifts")
    warn("working nitro generators do not exist; every one is a scam")
    note("never run a generator you did not write yourself")
    folder = output_dir(c, "generated")
    path = folder / f"nitro-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
    path.write_text("\n".join(codes) + "\n", encoding="utf-8")
    ok(f"saved {path}")


def webhook_info(c=None):
    raw = ask("webhook url")
    wid, token = webhook_parts(raw)
    if not wid:
        bad("please enter a valid webhook url")
        return
    data, code, headers, err = call(f"/webhooks/{wid}/{token}")
    if err:
        bad(f"network error: {err}")
        return
    if not isinstance(data, dict):
        bad("please enter a valid webhook url (not found)")
        return
    head(data.get("name") or wid)
    row("id", data.get("id"))
    row("type", data.get("type"))
    row("channel", data.get("channel_id"))
    row("guild", data.get("guild_id") or "-")
    row("token", f"{token[:8]}...")
    user = data.get("user") or {}
    if user:
        row("owner", f"{user_label(user)} ({user.get('id')})")


def webhook_delete(c=None):
    raw = ask("webhook url")
    wid, token = webhook_parts(raw)
    if not wid:
        bad("please enter a valid webhook url")
        return
    if not confirm(f"delete webhook {wid}?"):
        return
    data, code, headers, err = call(f"/webhooks/{wid}/{token}", None, "DELETE")
    if err:
        bad(f"network error: {err}")
    elif code in (200, 204):
        ok("webhook deleted")
    else:
        bad(f"HTTP {code}: {error_text(data)}")


def webhook_spammer(c=None):
    raw = ask("webhook url")
    wid, token = webhook_parts(raw)
    if not wid:
        bad("please enter a valid webhook url")
        return
    content = ask("message")
    count = ask("how many messages", "10")
    if not content:
        return
    head("webhook spam budget")
    row("webhook", wid)
    row("message", content[:80])
    row("messages", count)
    for line in _rate_lines(_count(count), 5, 2):
        row(*line)
    _refuse("webhook spam is abuse; black panda will not send it")


TOOLS = [
    ("Token Checker", check_tokens),
    ("Mass DM", mass_dm),
    ("DM Spam", dm_spam),
    ("React Verify", react_verify),
    ("Joiner", joiner),
    ("Leaver", leaver),
    ("Accept Rules", accept_rules),
    ("Raid Channel", raid_channel),
    ("Scrape Users", scrape_users),
    ("Mass Ping", mass_ping),
    ("Button Click", button_click),
    ("Friender", friender),
    ("Token Menu", token_menu),
    ("Booster", booster),
    ("VoiceChat", voicechat),
    ("SoundBoard", soundboard),
    ("OnBoarding", onboarding),
    ("Server Info", server_info),
    ("Discord Token Nuker", token_nuker),
    ("Discord Token Info", token_info),
    ("Discord Token Joiner", token_joiner),
    ("Discord Token Leaver", token_leaver),
    ("Discord Token Login", token_login),
    ("Discord Token To ID And Brute", token_to_id),
    ("Discord Token Server Raid", token_raid),
    ("Discord Token Spammer", token_spammer),
    ("Discord Token Delete Friends", token_delete_friends),
    ("Discord Token Block Friends", token_block_friends),
    ("Discord Token Mass DM", token_mass_dm),
    ("Discord Token Delete DM", token_delete_dm),
    ("Discord Token Status Changer", token_status),
    ("Discord Token Language Changer", token_language),
    ("Discord Token House Changer", token_house),
    ("Discord Token Theme Changer", token_theme),
    ("Discord Token Generator", token_generator),
    ("Discord Bot Server Nuker", bot_nuker),
    ("Discord Bot Invite To ID", bot_invite_to_id),
    ("Discord Server Info", discord_server_info),
    ("Discord Nitro Generator", nitro_generator),
    ("Discord Webhook Info", webhook_info),
    ("Discord Webhook Delete", webhook_delete),
    ("Discord Webhook Spammer", webhook_spammer),
]

HELP = {
    "Mass DM": "build a recipient list and see the DM rate-limit plan",
    "DM Spam": "rate-limit budget for one recipient (nothing is sent)",
    "React Verify": "add one reaction to a message",
    "Joiner": "join a single invite",
    "Leaver": "leave one guild",
    "Accept Rules": "show membership screening and accept it",
    "Raid Channel": "burst plan for one channel (nothing is sent)",
    "Scrape Users": "export guild members to json",
    "Token Checker": "check every input/ token at once (no prompt)",
    "Mass Ping": "preview a mention message (nothing is sent)",
    "Button Click": "list the buttons and selects on a message",
    "Friender": "send one friend request",
    "Token Menu": "saved token, guild and channel defaults",
    "Booster": "who boosts the guild and the tier",
    "VoiceChat": "voice and stage channels with bitrate",
    "SoundBoard": "guild soundboard sounds",
    "OnBoarding": "onboarding prompts and default channels",
    "Server Info": "resolve an invite to its guild",
    "Discord Token Nuker": "deletion plan only, never deletes",
    "Discord Token Info": "decode a token and check it",
    "Discord Token Joiner": "join an invite with a pasted token",
    "Discord Token Leaver": "leave a guild with a pasted token",
    "Discord Token Login": "log in and show the account",
    "Discord Token To ID And Brute": "token to user id and snowflake parts",
    "Discord Token Server Raid": "multi-channel raid plan (nothing is sent)",
    "Discord Token Spammer": "spam budget for a channel (nothing is sent)",
    "Discord Token Delete Friends": "remove every friend after confirmation",
    "Discord Token Block Friends": "block every friend after confirmation",
    "Discord Token Mass DM": "resolve recipients and plan DMs (nothing is sent)",
    "Discord Token Delete DM": "close every open DM channel",
    "Discord Token Status Changer": "set online, idle, dnd or invisible",
    "Discord Token Language Changer": "set the account locale",
    "Discord Token House Changer": "join a HypeSquad house",
    "Discord Token Theme Changer": "set the client theme",
    "Discord Token Generator": "format demos only - never valid",
    "Discord Bot Server Nuker": "bot deletion plan only, never deletes",
    "Discord Bot Invite To ID": "read client_id from an oauth2 invite url",
    "Discord Server Info": "full guild details with roles and channels",
    "Discord Nitro Generator": "explains the scam, codes are never valid",
    "Discord Webhook Info": "name, channel, guild and owner",
    "Discord Webhook Delete": "delete a webhook you control",
    "Discord Webhook Spammer": "webhook rate-limit plan (nothing is sent)",
}
