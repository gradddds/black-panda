"""ANSI colour helpers with themes and a no-colour mode.

Every other module imports the constants (``W``, ``DIM``, ...) at import time,
so ``apply_theme`` must run *before* the rest of the package is imported.
``cli.main`` does exactly that; ``set_enabled(False)`` wraps stdout/stderr and
strips escapes at the stream level, which works no matter who imported what.
"""

import os
import platform
import re
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
OSC_RE = re.compile(r"\x1b\]8;;.*?\x1b\\")

ENABLED = True

PALETTES = {
    "default": {
        "W": "\033[97m", "DIM": "\033[2m", "BOLD": "\033[1m",
        "R": "\033[91m", "G": "\033[92m", "Y": "\033[93m",
        "C": "\033[96m", "M": "\033[95m", "B": "\033[94m",
        "RESET": "\033[0m",
    },
    "amber": {
        "W": "\033[93m", "DIM": "\033[2m", "BOLD": "\033[1m",
        "R": "\033[91m", "G": "\033[92m", "Y": "\033[33m",
        "C": "\033[33m", "M": "\033[95m", "B": "\033[94m",
        "RESET": "\033[0m",
    },
    "ocean": {
        "W": "\033[96m", "DIM": "\033[2m", "BOLD": "\033[1m",
        "R": "\033[91m", "G": "\033[92m", "Y": "\033[93m",
        "C": "\033[94m", "M": "\033[95m", "B": "\033[36m",
        "RESET": "\033[0m",
    },
    "mono": {
        "W": "\033[97m", "DIM": "\033[2m", "BOLD": "\033[1m",
        "R": "\033[97m", "G": "\033[97m", "Y": "\033[97m",
        "C": "\033[97m", "M": "\033[97m", "B": "\033[97m",
        "RESET": "\033[0m",
    },
}


def strip_ansi(text):
    return OSC_RE.sub("", ANSI_RE.sub("", text))


def link(text, url):
    """OSC 8 hyperlink when colour is on, plain text otherwise."""
    if not ENABLED:
        return text
    return f"\033]8;;{url}\033\\{text}\033]8;;\033\\"


def apply_theme(name):
    """Rebind the colour constants. Returns the name actually used."""
    palette = PALETTES.get(name)
    if palette is None:
        name, palette = "default", PALETTES["default"]
    globals().update(palette)
    return name


def _configured_theme():
    try:
        from .config import load
        return load().get("theme", "default")
    except Exception:
        return "default"


class _NoColour:
    """Transparent stdout/stderr proxy that drops ANSI escapes."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text):
        return self._stream.write(strip_ansi(text))

    def __getattr__(self, attr):
        return getattr(self._stream, attr)


def set_enabled(enabled):
    global ENABLED
    ENABLED = bool(enabled)
    if enabled:
        return
    if not isinstance(sys.stdout, _NoColour):
        sys.stdout = _NoColour(sys.stdout)
    if not isinstance(sys.stderr, _NoColour):
        sys.stderr = _NoColour(sys.stderr)


def clear():
    if ENABLED and sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
        return
    os.system("cls" if platform.system() == "Windows" else "clear")


if sys.platform == "win32":
    os.system("chcp 65001 >nul")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

THEME = apply_theme(_configured_theme())

W = PALETTES[THEME]["W"]
DIM = PALETTES[THEME]["DIM"]
BOLD = PALETTES[THEME]["BOLD"]
R = PALETTES[THEME]["R"]
G = PALETTES[THEME]["G"]
Y = PALETTES[THEME]["Y"]
C = PALETTES[THEME]["C"]
M = PALETTES[THEME]["M"]
B = PALETTES[THEME]["B"]
RESET = PALETTES[THEME]["RESET"]
