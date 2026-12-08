"""Validated input prompts shared by every module.

Every prompt refuses to move on with nothing:

* empty input  -> ``please enter something``
* failed check -> ``please enter a valid <kind>``

A required prompt re-asks on a bad answer, but one empty answer cancels the
prompt (``please enter something`` then ``cancelled: no input``) so a held
Enter key cannot loop forever.  The failed prompt and warning are erased before
the next attempt when the terminal supports it, so retries never stack down
the screen.

The check is inferred from the prompt text, so callers only pass a label.
Labels that mention a documented default, a blank answer or an optional value
are allowed to stay empty, and callers can override the check when the label
does not describe the value (a menu choice, an output path, ...).
"""

from __future__ import annotations

import base64
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .. import colors
from ..colors import BOLD, DIM, RESET, Y

EMPTY_LIMIT = 1

ID_RE = re.compile(r"^\d{15,21}$")
HEX_RE = re.compile(r"^#?[0-9a-fA-F]{6}$")
LOCALE_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z]{2,4})?$")
WEBHOOK_RE = re.compile(r"/webhooks/\d+/[\w-]+")
PORT_RE = re.compile(r"^(\d{1,5})-(\d{1,5})$")
YES = ("y", "yes", "true", "1", "on")
NO = ("n", "no", "false", "0", "off")
PORT_WORDS = ("common", "any", "all", "top", "full", "default", "quick")
OPTIONAL_WORDS = ("blank", "optional", "default", "built-in")


def _warn(text):
    print(f"  {Y}{text}{RESET}")


def _erase(lines=1):
    """Erase the last ``lines`` prompt/error lines when ANSI is available.

    This keeps a held Enter key from stacking ``prompt / please enter
    something`` pairs down the screen.
    """
    if not colors.ENABLED or not sys.stdout.isatty():
        return
    try:
        sys.stdout.write("\033[1A\r\033[2K" * max(1, lines))
        sys.stdout.flush()
    except Exception:
        pass


def _clean_path(value):
    return value.strip().strip('"').strip("'").strip()


def is_id(value):
    return bool(ID_RE.match(value.strip()))


def is_int(value):
    return value.strip().isdigit()


def is_yes_no(value):
    return value.strip().lower() in YES + NO


def is_url(value):
    value = value.strip().strip('"').strip("'")
    if not value or " " in value:
        return False
    candidate = value if "://" in value else "http://" + value
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    host = parts.hostname or ""
    return bool(host) and ("." in host or host == "localhost")


def is_port(value):
    value = value.strip().lower()
    if value in PORT_WORDS:
        return True
    return value.isdigit() and 1 <= int(value) <= 65535


def is_ports(value):
    parts = [part for part in re.split(r"[,\s]+", value.strip()) if part]
    if not parts:
        return False
    for part in parts:
        if part.lower() in PORT_WORDS:
            continue
        if part.isdigit():
            if not 1 <= int(part) <= 65535:
                return False
            continue
        match = PORT_RE.match(part)
        if not match:
            return False
        low, high = int(match.group(1)), int(match.group(2))
        if not 1 <= low <= high <= 65535:
            return False
    return True


def is_webhook(value):
    return bool(WEBHOOK_RE.search(value))


def is_token(value):
    value = value.strip()
    if value.lower().startswith("bot "):
        value = value[4:].strip()
    if value.startswith("mfa."):
        value = value[4:]
    if is_webhook(value):
        return True
    parts = value.split(".")
    if len(parts) != 3:
        return False
    head = parts[0]
    try:
        raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
    except Exception:
        return False
    return raw.decode("ascii", "ignore").isdigit()


def is_hex(value):
    return bool(HEX_RE.match(value.strip()))


def is_locale(value):
    return bool(LOCALE_RE.match(value.strip()))


def is_perms(value):
    from .discord_kit.core import PERMS

    lookup = dict(PERMS)
    parts = [part for part in re.split(r"[,\s]+", value.upper()) if part]
    return bool(parts) and all(part in lookup or part.isdigit() for part in parts)


def is_file(value):
    return Path(_clean_path(value)).expanduser().is_file()


def _kind(label):
    """Guess the validator from the prompt text."""
    text = label.lower()
    if "(y/n)" in text or "(yes/no)" in text:
        return "yes/no answer", is_yes_no
    if "file" in text or "path" in text:
        return "file path", is_file
    if "cookie" in text:
        return "cookie", lambda value: len(value.strip()) > 40
    if "roblox" in text and re.search(r"\bid\b", text):
        return "roblox id", is_int
    if "webhook url" in text:
        return "webhook url", is_webhook
    if "token" in text:
        return "token", is_token
    if " url" in text or text.endswith("url") or " uri" in text:
        return "url", is_url
    if "ports" in text or "port list" in text:
        return "port list", is_ports
    if re.search(r"\bport\b", text):
        return "port", is_port
    if re.search(r"\bid\b", text) and "username" not in text:
        return "id", is_id
    if "colour" in text or "color" in text:
        return "hex colour", is_hex
    if "permission" in text:
        return "permission list", is_perms
    if "locale" in text:
        return "locale", is_locale
    if any(word in text for word in ("how many", "seconds", "hours", "max ",
                                     "limit", "count", "duration", "number",
                                     "length", "depth", "samples")):
        return "number", is_int
    return "value", None


def _prompt(label, default, kind, check, strip):
    optional = any(word in label.lower() for word in OPTIONAL_WORDS)
    suffix = f" {DIM}[{default}]{RESET}" if default else ""
    empties = 0
    retry = 0
    while True:
        if retry:
            _erase(retry)
            retry = 0
        try:
            raw = input(f"{BOLD}{label}{RESET}{suffix}: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return ""
        raw = raw.strip() if strip else raw.rstrip("\r\n")
        if not raw.strip():
            if optional:
                return ""
            raw = default
            if not raw:
                empties += 1
                if empties >= EMPTY_LIMIT:
                    _warn("please enter something")
                    _warn("cancelled: no input")
                    return ""
                _warn("please enter something")
                retry = 2
                continue
        empties = 0
        if check is None or check(raw):
            return raw
        _warn(f"please enter a valid {kind}")
        retry = 2


def ask(label, default="", kind=None, check=None):
    """Prompt until the answer is present and passes the label's check.

    ``kind`` and ``check`` override the inference for prompts whose label does
    not describe the value (a menu choice, an output path, ...).
    """
    guessed_kind, guessed_check = _kind(label)
    return _prompt(label, default, kind or guessed_kind,
                   check if check is not None else guessed_check, True)


def ask_raw(label, default="", kind=None, check=None):
    """Like :func:`ask` but keeps leading/trailing whitespace in the answer."""
    guessed_kind, guessed_check = _kind(label)
    return _prompt(label, default, kind or guessed_kind,
                   check if check is not None else guessed_check, False)
