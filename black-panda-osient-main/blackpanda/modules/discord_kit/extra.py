"""Fifty extra Discord tools: read-only inspection and lookups.

Nothing in this module sends messages, changes settings or deletes anything.
Every tool only reads data the supplied token can already see, builds a CDN
link, or parses an id you paste in.  Input goes through the shared validated
prompt layer, so empty answers are refused and malformed values are re-asked.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import quote

from ...colors import DIM, RESET
from .core import (actor_name, api, ask, audit_log, avatar_url, bad,
                   banner_url, base_perms, channel_id, fetch_messages,
                   fmt_time, guild_id, head, perm_names, public, row,
                   show_user, snowflake_time, user_label)

MESSAGE_LINK = re.compile(
    r"(?:discord(?:app)?\.com/channels|discord\.com/channels)/"
    r"(\d+)/(\d+)/(\d+)")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _gid(c):
    return guild_id(c) or ""


def _cid(c):
    return channel_id(c) or ""


def _list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("items") or data.get("threads") or []
    return []


def _fields(data, keys):
    if not isinstance(data, dict):
        return
    for key in keys:
        value = data.get(key)
        if isinstance(value, (list, dict)):
            value = f"{len(value)} item(s)"
        row(key.replace("_", " "), "-" if value is None else value)


# --------------------------------------------------------------------------- #
# 1-20  guild inspection
# --------------------------------------------------------------------------- #

def guild_emojis(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/emojis")
    items = _list(data)
    head(f"custom emojis ({len(items)})")
    for item in items[:80]:
        animated = "a" if item.get("animated") else " "
        print(f"  {animated} :{item.get('name', '?')}:  {DIM}{item.get('id')}{RESET}")


def guild_stickers(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/stickers")
    items = _list(data)
    head(f"stickers ({len(items)})")
    for item in items[:60]:
        print(f"  {item.get('name', '?'):<24} {item.get('format_type', '?')}  "
              f"{DIM}{item.get('id')}{RESET}")


def guild_role_sorter(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/roles")
    roles = sorted(_list(data), key=lambda role: role.get("position", 0),
                   reverse=True)
    head(f"roles by position ({len(roles)})")
    for role in roles:
        colour = role.get("color") or 0
        print(f"  {role.get('position', 0):>3}  {role.get('name', '?'):<28} "
              f"#{colour:06x}  {len(perm_names(role.get('permissions', 0)))} perms")


def guild_member_count(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}?with_counts=true")
    head("member count")
    _fields(data, ("name", "approximate_member_count",
                   "approximate_presence_count", "premium_subscription_count"))


def guild_vanity(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/vanity-url")
    head("vanity url")
    if not isinstance(data, dict):
        bad("this guild has no vanity url")
        return
    row("code", data.get("code") or "-")
    row("uses", data.get("uses", 0))


def guild_widget(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code = public(f"/guilds/{gid}/widget.json")
    head("public widget")
    if not isinstance(data, dict):
        bad("the widget is disabled")
        return
    row("name", data.get("name", "-"))
    row("instant invite", data.get("instant_invite") or "-")
    row("online", len(data.get("members") or []))
    row("channels", len(data.get("channels") or []))


def guild_prune_count(c=None):
    gid = _gid(c)
    if not gid:
        return
    days = ask("inactive days", "7", kind="number",
               check=lambda value: value.isdigit())
    if not days:
        return
    data, code, _ = api(c, f"/guilds/{gid}/prune?days={days}")
    head(f"prune estimate ({days} days)")
    if isinstance(data, dict):
        row("members", data.get("pruned", 0))
    else:
        bad("no estimate (needs MANAGE_GUILD)")


def guild_invites(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/invites")
    items = _list(data)
    head(f"active invites ({len(items)})")
    for invite in items[:60]:
        row(invite.get("code", "?"), f"{invite.get('uses', 0)} uses  "
            f"by {invite.get('inviter', {}).get('username', '?')}")


def guild_bans(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/bans")
    items = _list(data)
    head(f"bans ({len(items)})")
    for entry in items[:60]:
        user = entry.get("user") or {}
        print(f"  {user_label(user):<28} {DIM}{entry.get('reason') or '-'}{RESET}")


def guild_webhooks(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/webhooks")
    items = _list(data)
    head(f"guild webhooks ({len(items)})")
    for hook in items[:60]:
        print(f"  {hook.get('name', '?'):<24} {hook.get('type', '?')}  "
              f"channel={hook.get('channel_id', '-')}")


def guild_audit(c=None):
    gid = _gid(c)
    if not gid:
        return
    limit = ask("how many entries", "20")
    if not limit:
        return
    entries, users = audit_log(c, gid, int(limit) if limit.isdigit() else 20)
    head(f"audit log ({len(entries)})")
    for entry in entries:
        row(entry.get("action_type", "?"),
            f"{actor_name(entry, users)}  {fmt_time(entry.get('id'))}")


def guild_integrations(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/integrations")
    items = _list(data)
    head(f"integrations ({len(items)})")
    for item in items:
        print(f"  {item.get('name', '?'):<24} {item.get('type', '?')}  "
              f"enabled={item.get('enabled')}")


def guild_templates(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/templates")
    items = _list(data)
    head(f"templates ({len(items)})")
    for item in items:
        print(f"  {item.get('code', '?')}  {item.get('name', '?')}  "
              f"{item.get('usage_count', 0)} use(s)")


def guild_events(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/scheduled-events?with_user_count=true")
    items = _list(data)
    head(f"scheduled events ({len(items)})")
    for item in items:
        print(f"  {item.get('name', '?'):<30} {item.get('status', '?')}  "
              f"{item.get('scheduled_start_time', '-')[:16]}")


def guild_welcome(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/welcome-screen")
    head("welcome screen")
    if not isinstance(data, dict):
        bad("no welcome screen")
        return
    row("enabled", data.get("enabled"))
    row("description", (data.get("description") or "-")[:100])
    for channel in data.get("welcome_channels") or []:
        row(channel.get("channel_id", "?"), channel.get("description", "-"))


def guild_regions(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/regions")
    items = _list(data)
    head(f"voice regions ({len(items)})")
    for item in items:
        print(f"  {item.get('id', '?'):<24} {item.get('name', '?')}  "
              f"optimal={item.get('optimal')}")


def guild_channel_tree(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/channels")
    channels = _list(data)
    head(f"channel tree ({len(channels)})")
    for parent in [item for item in channels if item.get("type") == 4]:
        print(f"  {parent.get('name', '?')}")
        for child in channels:
            if child.get("parent_id") == parent.get("id"):
                print(f"    {child.get('type', '?'):>2}  {child.get('name', '?')}")
    loose = [item for item in channels if not item.get("parent_id")
             and item.get("type") != 4]
    for item in loose:
        print(f"  {item.get('type', '?'):>2}  {item.get('name', '?')}")


def guild_permission_calc(c=None):
    gid = _gid(c)
    if not gid:
        return
    uid = ask("user id")
    if not uid:
        return
    member, code, _ = api(c, f"/guilds/{gid}/members/{uid}")
    roles, code, _ = api(c, f"/guilds/{gid}/roles")
    if not isinstance(member, dict) or not isinstance(roles, list):
        return
    head("permission calculator")
    row("user", user_label(member.get("user") or {}))
    names = perm_names(base_perms(member, roles, gid))
    row("guild permissions", len(names))
    for name in names:
        print(f"  {name}")


def guild_owner(c=None):
    gid = _gid(c)
    if not gid:
        return
    guild, code, _ = api(c, f"/guilds/{gid}")
    owner = (guild or {}).get("owner_id") if isinstance(guild, dict) else None
    if not owner:
        bad("no owner id in the guild object")
        return
    user, code, _ = api(c, f"/users/{owner}")
    head("guild owner")
    row("owner id", owner)
    show_user(user)


def guild_created(c=None):
    gid = _gid(c)
    if not gid:
        return
    head("guild creation date")
    created = snowflake_time(gid)
    if created is None:
        bad("please enter a valid guild id")
        return
    row("id", gid)
    row("created", fmt_time(created))
    row("age (days)", max(0, (datetime.now(timezone.utc) - created).days))


# --------------------------------------------------------------------------- #
# 21-30  channels and messages
# --------------------------------------------------------------------------- #

def channel_info(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}")
    head("channel info")
    _fields(data, ("name", "type", "guild_id", "parent_id", "topic",
                   "nsfw", "position", "rate_limit_per_user"))


def channel_pins(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}/pins")
    items = _list(data)
    head(f"pinned messages ({len(items)})")
    for message in items[:40]:
        print(f"  {message.get('id')}  "
              f"{(message.get('content') or '-')[:80]}")


def channel_counter(c=None):
    cid = _cid(c)
    if not cid:
        return
    limit = ask("how many messages", "100")
    if not limit:
        return
    messages = fetch_messages(c, cid, int(limit) if limit.isdigit() else 100)
    head(f"message counter ({len(messages)})")
    authors = {}
    for message in messages:
        name = user_label(message.get("author") or {})
        authors[name] = authors.get(name, 0) + 1
    for name, count in sorted(authors.items(), key=lambda item: -item[1])[:20]:
        row(name, count)


def channel_slowmode(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}")
    head("slowmode")
    if not isinstance(data, dict):
        return
    row("channel", data.get("name", "-"))
    row("slowmode seconds", data.get("rate_limit_per_user", 0))
    row("default auto archive", data.get("default_auto_archive_duration", "-"))


def channel_webhooks(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}/webhooks")
    items = _list(data)
    head(f"channel webhooks ({len(items)})")
    for hook in items[:40]:
        print(f"  {hook.get('name', '?'):<24} {hook.get('id')}")


def channel_invites(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}/invites")
    items = _list(data)
    head(f"channel invites ({len(items)})")
    for invite in items[:40]:
        print(f"  {invite.get('code', '?'):<20} {invite.get('uses', 0)} use(s)")


def guild_search(c=None):
    gid = _gid(c)
    if not gid:
        return
    term = ask("search text")
    if not term:
        return
    data, code, _ = api(c, f"/guilds/{gid}/messages/search?content="
                           + quote(term))
    messages = []
    if isinstance(data, dict):
        for group in data.get("messages") or []:
            messages.extend(group)
    head(f"search results ({len(messages)})")
    for message in messages[:25]:
        row(message.get("id"), (message.get("content") or "-")[:80])


def message_detail(c=None):
    cid = _cid(c)
    if not cid:
        return
    mid = ask("message id")
    if not mid:
        return
    data, code, _ = api(c, f"/channels/{cid}/messages/{mid}")
    head("message detail")
    if not isinstance(data, dict):
        return
    row("author", user_label(data.get("author") or {}))
    row("created", fmt_time(data.get("timestamp")))
    row("edited", fmt_time(data.get("edited_timestamp")))
    row("content", (data.get("content") or "-")[:160])
    row("attachments", len(data.get("attachments") or []))
    row("embeds", len(data.get("embeds") or []))


def message_reactions(c=None):
    cid = _cid(c)
    if not cid:
        return
    mid = ask("message id")
    emoji = ask("emoji")
    if not mid or not emoji:
        return
    data, code, _ = api(c, f"/channels/{cid}/messages/{mid}/reactions/"
                           f"{quote(emoji)}?limit=100")
    items = _list(data)
    head(f"reactions {emoji} ({len(items)})")
    for user in items[:60]:
        row(user_label(user), user.get("id"))


def message_embeds(c=None):
    cid = _cid(c)
    if not cid:
        return
    mid = ask("message id")
    if not mid:
        return
    data, code, _ = api(c, f"/channels/{cid}/messages/{mid}")
    embeds = (data or {}).get("embeds") if isinstance(data, dict) else []
    head(f"embeds ({len(embeds or [])})")
    for index, embed in enumerate(embeds or [], 1):
        row(f"embed {index}", embed.get("title") or embed.get("type", "-"))
        if embed.get("url"):
            row("  url", embed.get("url"))
        for field in embed.get("fields") or []:
            row("  " + str(field.get("name")), str(field.get("value"))[:80])


def thread_active(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}/threads/active")
    items = _list(data)
    head(f"active threads ({len(items)})")
    for item in items[:60]:
        row(item.get("name", "?"), f"{item.get('message_count', 0)} messages")


def thread_archived(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}/threads/archived/public")
    items = _list(data)
    head(f"archived threads ({len(items)})")
    for item in items[:60]:
        row(item.get("name", "?"), fmt_time(item.get("archive_timestamp")))


def forum_tags(c=None):
    cid = _cid(c)
    if not cid:
        return
    data, code, _ = api(c, f"/channels/{cid}")
    tags = (data or {}).get("available_tags") if isinstance(data, dict) else []
    head(f"forum tags ({len(tags or [])})")
    for tag in tags or []:
        print(f"  {tag.get('name', '?'):<24} {tag.get('id', '?')}")


# --------------------------------------------------------------------------- #
# 31-50  users, applications and utilities
# --------------------------------------------------------------------------- #

def user_profile(c=None):
    uid = ask("user id")
    if not uid:
        return
    data, code, _ = api(c, f"/users/{uid}")
    head("user profile")
    show_user(data)


def user_guilds(c=None):
    data, code, _ = api(c, "/users/@me/guilds")
    items = _list(data)
    head(f"your guilds ({len(items)})")
    for item in items[:60]:
        row(item.get("name", "?"), item.get("id"))


def user_connections(c=None):
    data, code, _ = api(c, "/users/@me/connections")
    items = _list(data)
    head(f"connections ({len(items)})")
    for item in items:
        print(f"  {item.get('type', '?'):<12} {item.get('name', '?')}  "
              f"verified={item.get('verified')}")


def user_relationships(c=None):
    data, code, _ = api(c, "/users/@me/relationships")
    items = _list(data)
    head(f"relationships ({len(items)})")
    for item in items:
        print(f"  {item.get('type', '?')}  "
              f"{user_label(item.get('user') or {})}  {item.get('id')}")


def member_search(c=None):
    gid = _gid(c)
    if not gid:
        return
    term = ask("username search")
    if not term:
        return
    data, code, _ = api(c, f"/guilds/{gid}/members/search?query=" + quote(term))
    items = _list(data)
    head(f"member matches ({len(items)})")
    for member in items[:40]:
        show_user(member.get("user") or {})


def dm_channels(c=None):
    data, code, _ = api(c, "/users/@me/channels")
    items = _list(data)
    head(f"open dm channels ({len(items)})")
    for item in items[:60]:
        names = ", ".join(user_label(user) for user in item.get("recipients") or [])
        row(item.get("id", "?"), names or "-")


def application_info(c=None):
    data, code, _ = api(c, "/oauth2/applications/@me")
    head("application info")
    _fields(data, ("name", "id", "description", "bot_public",
                   "bot_require_code_grant", "owner"))


def bot_info(c=None):
    data, code, _ = api(c, "/users/@me")
    head("bot account")
    show_user(data)


def invite_detail(c=None):
    raw = ask("invite code or link")
    if not raw:
        return
    match = re.search(r"(?:discord\.gg/|discord(?:app)?\.com/invite/)([\w-]+)",
                      raw)
    code = match.group(1) if match else raw.strip()
    data, status = public(f"/invites/{code}?with_counts=true"
                          "&with_expiration=true")
    head("invite detail")
    if not isinstance(data, dict):
        return
    row("code", data.get("code", code))
    row("guild", (data.get("guild") or {}).get("name", "-"))
    row("channel", (data.get("channel") or {}).get("name", "-"))
    row("members", data.get("approximate_member_count", "-"))
    row("online", data.get("approximate_presence_count", "-"))
    row("expires", fmt_time(data.get("expires_at")))


def sticker_packs(c=None):
    data, code, _ = api(c, "/sticker-packs")
    items = _list(data)
    head(f"sticker packs ({len(items)})")
    for item in items[:40]:
        row(item.get("name", "?"), len(item.get("stickers") or []))


def gateway_info(c=None):
    data, code, _ = api(c, "/gateway")
    head("gateway")
    if isinstance(data, dict):
        row("url", data.get("url", "-"))
    else:
        bad("no gateway url")


def voice_regions(c=None):
    data, code, _ = api(c, "/voice/regions")
    items = _list(data)
    head(f"voice regions ({len(items)})")
    for item in items[:60]:
        print(f"  {item.get('id', '?'):<24} {item.get('name', '?')}")


def message_link_parser(c=None):
    raw = ask("message link or url")
    if not raw:
        return
    match = MESSAGE_LINK.search(raw)
    if not match:
        bad("please enter a valid message link")
        return
    gid, cid, mid = match.groups()
    head("parsed message link")
    row("guild id", gid)
    row("channel id", cid)
    row("message id", mid)
    created = snowflake_time(mid)
    if created:
        row("message sent", fmt_time(created))


def avatar_downloader(c=None):
    uid = ask("user id")
    if not uid:
        return
    data, code, _ = api(c, f"/users/{uid}")
    if not isinstance(data, dict):
        return
    head("avatar url")
    row("user", user_label(data))
    row("avatar", avatar_url(data, 512))
    row("banner", banner_url(data, 600) or "-")


def guild_icon(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}")
    head("guild icon")
    if not isinstance(data, dict):
        return
    row("guild", data.get("name", "-"))
    icon = data.get("icon")
    if icon:
        ext = "gif" if icon.startswith("a_") else "png"
        row("icon", f"https://cdn.discordapp.com/icons/{gid}/{icon}.{ext}?size=512")
    else:
        row("icon", "-")


def guild_features(c=None):
    gid = _gid(c)
    if not gid:
        return
    data, code, _ = api(c, f"/guilds/{gid}")
    features = (data or {}).get("features") if isinstance(data, dict) else []
    head(f"guild features ({len(features or [])})")
    for feature in features or []:
        print(f"  {feature}")


def message_attachments(c=None):
    cid = _cid(c)
    if not cid:
        return
    limit = ask("how many messages", "50")
    if not limit:
        return
    messages = fetch_messages(c, cid, int(limit) if limit.isdigit() else 50)
    head("attachments")
    total = 0
    for message in messages:
        for item in message.get("attachments") or []:
            total += 1
            row(item.get("filename", "?"), f"{item.get('size', 0)} bytes")
    print(f"  {total} attachment(s) in {len(messages)} message(s)")


TOOLS = [
    ("Guild Emoji List", guild_emojis),
    ("Guild Sticker List", guild_stickers),
    ("Guild Role Sorter", guild_role_sorter),
    ("Guild Member Count", guild_member_count),
    ("Guild Vanity URL", guild_vanity),
    ("Guild Widget Info", guild_widget),
    ("Guild Prune Count", guild_prune_count),
    ("Guild Invite List", guild_invites),
    ("Guild Ban List", guild_bans),
    ("Guild Webhook List", guild_webhooks),
    ("Guild Audit Log", guild_audit),
    ("Guild Integration List", guild_integrations),
    ("Guild Template List", guild_templates),
    ("Guild Scheduled Events", guild_events),
    ("Guild Welcome Screen", guild_welcome),
    ("Guild Voice Regions", guild_regions),
    ("Guild Channel Tree", guild_channel_tree),
    ("Guild Permission Calculator", guild_permission_calc),
    ("Guild Owner Lookup", guild_owner),
    ("Guild Creation Date", guild_created),
    ("Channel Info", channel_info),
    ("Channel Pin List", channel_pins),
    ("Channel Message Counter", channel_counter),
    ("Channel Slowmode Reader", channel_slowmode),
    ("Channel Webhook List", channel_webhooks),
    ("Channel Invite List", channel_invites),
    ("Guild Message Search", guild_search),
    ("Message Detail", message_detail),
    ("Message Reaction List", message_reactions),
    ("Message Embed Reader", message_embeds),
    ("Active Thread List", thread_active),
    ("Archived Thread List", thread_archived),
    ("Forum Tag Reader", forum_tags),
    ("User Profile Lookup", user_profile),
    ("User Guild List", user_guilds),
    ("User Connection List", user_connections),
    ("User Relationship List", user_relationships),
    ("Guild Member Search", member_search),
    ("DM Channel List", dm_channels),
    ("Application Info", application_info),
    ("Bot Account Info", bot_info),
    ("Invite Detail", invite_detail),
    ("Sticker Pack List", sticker_packs),
    ("Gateway Info", gateway_info),
    ("Voice Region List", voice_regions),
    ("Message Link Parser", message_link_parser),
    ("Avatar Downloader", avatar_downloader),
    ("Guild Icon Downloader", guild_icon),
    ("Guild Feature Flags", guild_features),
    ("Message Attachment List", message_attachments),
]

HELP = {
    "Guild Emoji List": "custom emojis with ids",
    "Guild Sticker List": "custom stickers and formats",
    "Guild Role Sorter": "roles by position, colour and permission count",
    "Guild Member Count": "approximate members and online count",
    "Guild Vanity URL": "vanity code and number of uses",
    "Guild Widget Info": "public widget members and channels",
    "Guild Prune Count": "estimated prune count for inactive days",
    "Guild Invite List": "active invites with uses and inviter",
    "Guild Ban List": "banned users and reasons",
    "Guild Webhook List": "every webhook in the guild",
    "Guild Audit Log": "recent audit entries and actors",
    "Guild Integration List": "integrations and enabled state",
    "Guild Template List": "templates and usage counts",
    "Guild Scheduled Events": "events, status and start time",
    "Guild Welcome Screen": "welcome channels and description",
    "Guild Voice Regions": "voice regions and the optimal one",
    "Guild Channel Tree": "categories with their children",
    "Guild Permission Calculator": "computed guild permissions for a member",
    "Guild Owner Lookup": "owner id and profile",
    "Guild Creation Date": "snowflake date and guild age",
    "Channel Info": "channel settings and topic",
    "Channel Pin List": "pinned messages",
    "Channel Message Counter": "messages per author in recent history",
    "Channel Slowmode Reader": "slowmode and archive defaults",
    "Channel Webhook List": "webhooks attached to a channel",
    "Channel Invite List": "invites for one channel",
    "Guild Message Search": "search messages by text",
    "Message Detail": "author, timestamps, attachments and embeds",
    "Message Reaction List": "users who reacted with one emoji",
    "Message Embed Reader": "embed titles, urls and fields",
    "Active Thread List": "active threads and message counts",
    "Archived Thread List": "archived public threads",
    "Forum Tag Reader": "tags available on a forum channel",
    "User Profile Lookup": "user object for an id",
    "User Guild List": "guilds the token account is in",
    "User Connection List": "linked accounts",
    "User Relationship List": "friends, blocked users and requests",
    "Guild Member Search": "search guild members by name",
    "DM Channel List": "open DM channels and recipients",
    "Application Info": "the application behind the token",
    "Bot Account Info": "the bot account behind the token",
    "Invite Detail": "guild, channel, counts and expiry",
    "Sticker Pack List": "official sticker packs",
    "Gateway Info": "gateway websocket url",
    "Voice Region List": "every voice region",
    "Message Link Parser": "guild, channel and message ids from a link",
    "Avatar Downloader": "avatar and banner cdn urls",
    "Guild Icon Downloader": "guild icon cdn url",
    "Guild Feature Flags": "features enabled on the guild",
    "Message Attachment List": "attachments in recent messages",
}
