"""Discord account pool, multi-account overview and a read-only bot audit.

The ``input/`` folder is the easiest way to keep credentials out of the menu:
drop one token per line into ``input/tokens.txt`` (or any other ``.txt`` file
in that folder) and every token-based tool uses the first one automatically.
These three tools make that pool visible and useful:

* **Token Pool** - list what loaded, show the folder and switch the active
  account for the rest of the session.
* **Multi Account Overview** - call ``/users/@me`` once per token and print a
  table, optionally with each account's guild count.  Read-only.
* **Bot Access Audit** - give a guild id and a bot token and see the bot's
  identity, whether it is in the guild, and the permissions it holds.  It is
  an audit: nothing is created, changed or deleted.
"""

from __future__ import annotations

from ..colors import DIM, G, R, RESET, W
from .discord_kit.core import (DANGEROUS, ask, bad, base_perms, call, confirm,
                               error_text, get_token, head, input_dir, load_pool,
                               mask, note, parse_token, perm_names, row,
                               set_session, user_label)


# --------------------------------------------------------------------------- #
# 1. token pool
# --------------------------------------------------------------------------- #

def token_pool(c=None):
    folder = input_dir(create=True)
    tokens = load_pool()
    head("token pool")
    row("folder", folder.resolve())
    row("tokens", len(tokens))
    if not tokens:
        note("add one token per line to input/tokens.txt")
        note("format: token   or   name: token")
        note("blank lines and # comments are ignored")
        return
    for number, token in enumerate(tokens, 1):
        info = parse_token(token)
        print(f"  {number:>2}  {W}{mask(token):<18}{RESET} "
              f"{DIM}{info.get('kind')}  {info.get('id') or '-'}{RESET}")
    note("every tool uses token 1 until you switch the active account")
    choice = ask("use which token (blank = keep, 0 = clear)", kind="number",
                 check=lambda value: value.isdigit())
    if not choice.isdigit():
        return
    number = int(choice)
    if number == 0:
        set_session("")
        note("active token cleared")
        return
    if 1 <= number <= len(tokens):
        set_session(tokens[number - 1])
        note(f"active token is now {number}")
        return
    bad(f"please enter a valid token number (0-{len(tokens)})")


# --------------------------------------------------------------------------- #
# 2. every account at once
# --------------------------------------------------------------------------- #

def multi_account(c=None):
    folder = input_dir(create=True)
    tokens = load_pool()
    head("multi account overview")
    if not tokens:
        bad("no tokens in input/")
        note(f"add one per line to {folder / 'tokens.txt'}")
        return
    guilds_too = confirm("include guild counts?")
    valid = 0
    for number, token in enumerate(tokens, 1):
        data, code, _headers, err = call("/users/@me", token)
        if err:
            bad(f"{number}: network error: {err}")
            continue
        if code != 200 or not isinstance(data, dict):
            print(f"  {R}[-]{RESET} {number:>2}  {DIM}{mask(token):<18}{RESET} "
                  f"{R}{error_text(data)}{RESET}")
            continue
        valid += 1
        line = (f"  {G}[+]{RESET} {number:>2}  {W}{user_label(data):<24}"
                f"{RESET} {DIM}{data.get('id')}{RESET}")
        if guilds_too:
            guilds, gcode, _h, gerr = call("/users/@me/guilds?limit=200", token)
            count = len(guilds) if isinstance(guilds, list) else 0
            if gerr or gcode != 200:
                line += f"  {DIM}guilds: ?{RESET}"
            else:
                line += f"  {DIM}{count} guild(s){RESET}"
        print(line)
    row("valid", f"{valid}/{len(tokens)}")
    note("read-only: no message, setting or membership was touched")


# --------------------------------------------------------------------------- #
# 3. what can this bot do?
# --------------------------------------------------------------------------- #

def bot_access(c=None):
    gid = ask("guild id")
    token = get_token(c, "bot token")
    if not gid or not token:
        return
    head("bot access audit")
    me, code, _headers, err = call("/users/@me", token)
    if err:
        bad(f"network error: {err}")
        return
    if code != 200 or not isinstance(me, dict):
        bad(f"token rejected: {error_text(me)}")
        return
    row("bot", user_label(me))
    row("bot id", me.get("id") or "-")

    guild, gcode, _headers, gerr = call(f"/guilds/{gid}", token)
    if gerr:
        bad(f"network error: {gerr}")
        return
    if gcode != 200 or not isinstance(guild, dict):
        bad(f"guild not visible: {error_text(guild)}")
        note("invite the bot to that guild before auditing it")
        return
    row("guild", guild.get("name") or "-")
    row("owner", guild.get("owner_id") or "-")

    roles, rcode, _headers, _err = call(f"/guilds/{gid}/roles", token)
    member, mcode, _headers, _err = call(
        f"/guilds/{gid}/members/{me.get('id')}", token)
    perms = 0
    if (rcode == 200 and mcode == 200 and isinstance(roles, list)
            and isinstance(member, dict)):
        perms = base_perms(member, roles, gid)
    names = perm_names(perms)
    row("permissions", len(names))
    for name in names:
        print(f"    {DIM}{name}{RESET}")
    dangerous = [name for name in names if name in DANGEROUS]
    row("dangerous", len(dangerous))
    for name in dangerous:
        print(f"    {R}{name}{RESET}")
    note("read-only audit: nothing was created, changed or deleted")


TOOLS = [
    ("Token Pool", token_pool),
    ("Multi Account Overview", multi_account),
    ("Bot Access Audit", bot_access),
]

HELP = {
    "Token Pool": "list input/ tokens and switch the active account",
    "Multi Account Overview": "check every input/ token in one pass",
    "Bot Access Audit": "guild id + bot token: identity, membership, permissions",
}
