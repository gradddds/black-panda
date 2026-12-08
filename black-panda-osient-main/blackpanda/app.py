"""Menu: stacked sections, then a 30-tool grid per page.

The first screen lists OSINT, Discord and Credits from top to bottom.  A tool
section opens a **3 x 10 grid** on wide terminals (two columns of fifteen or one
column of thirty when the window is narrower), numbered left to right and top to
bottom, so the numbers always read ``1 2 3 4 5 ...``.  Thirty tools fit on a
page; ``b`` goes back a page and ``n`` goes to the next page.

The banner is drawn once at launch.  After that every screen replaces the last
one: entering a section, paging, opening settings, running a tool and coming
back all wipe the screen first, so nothing stacks up in the terminal.  ``m``
returns to the menu, ``s`` opens settings and ``q`` quits.  The ``b`` / ``n``
hints only appear once you are inside a paged section, and paging past the
first or last page prints ``first page`` / ``last page`` instead of redrawing
the same page.
"""

import os
import shutil
import sys

from . import REPO_LABEL, REPO_URL, colors, registry
from .banner import show
from .colors import BOLD, DIM, RESET, W, Y, link, strip_ansi
from .config import PATH, load, remember, save
from .output import capture

SECTION_NAMES = ("OSINT", "Discord", "Credits")
PREFIX = 5          # "NNN  " in front of every tool name
GAP = 3             # spaces between grid columns
PAGE_SIZE = 30      # 3 columns x 10 rows

SECTION_BLURB = {
    "OSINT": "public data, DNS, domains, email, web",
    "Discord": "tokens, guilds, channels, messages",
    "Credits": "author and links",
}

CREDITS = [
    "this was made by slittroat",
    "https://noiz.bio/swatter",
    "https://guns.lol/1e4",
    "https://puh.gg/swatter",
]


class Section:
    __slots__ = ("name", "tools")

    def __init__(self, name, tools=()):
        self.name = name
        self.tools = list(tools)

    def __len__(self):
        return len(self.tools)


def _sections():
    by_group = {}
    for tool in registry.TOOLS:
        by_group.setdefault(tool.group, []).append(tool)
    return [
        Section("OSINT", by_group.get("OSINT", [])),
        Section("Discord", by_group.get("Discord", [])),
        Section("Credits"),
    ]


SECTIONS = _sections()


class State:
    def __init__(self, cfg):
        self.cfg = cfg
        self.section = None
        self.items = list(registry.TOOLS)
        self.page = 0

    @property
    def credits(self):
        return self.section is not None and self.section.name == "Credits"


def _fit(text, limit):
    if limit < 4 or len(text) <= limit:
        return text
    return text[:limit - 3].rstrip() + "..."


def _ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _pause():
    if _ask(f"\n{DIM}enter{RESET}") is None:
        return False
    print()
    return True


def _ansi():
    return colors.ENABLED and sys.stdout.isatty()


def _erase_line():
    """Remove the prompt line that just failed, when ANSI is available."""
    if not _ansi():
        return
    try:
        sys.stdout.write("\033[1A\r\033[2K")
        sys.stdout.flush()
    except Exception:
        pass


def _console_mode():
    """Windows console mode, or None when stdout is not a console handle."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if not kernel32.GetConsoleMode(ctypes.c_void_p(handle),
                                       ctypes.byref(mode)):
            return None
        return mode.value
    except Exception:
        return None


def _raw_stdout():
    """The stream behind the no-colour wrapper, so clears are never stripped."""
    stream = sys.stdout
    inner = getattr(stream, "_stream", None)
    return inner if inner is not None else stream


def _ansi_clear():
    try:
        stream = _raw_stdout()
        stream.write("\033[2J\033[3J\033[H")
        stream.flush()
        return True
    except Exception:
        return False


def _clear():
    """Wipe the screen so each menu screen replaces the previous one.

    The banner is drawn once at launch and stays until the first keypress;
    after that every redraw (navigation, paging, coming back from a tool) gets
    a clean screen instead of stacking copies in the scrollback.

    A real Windows console is cleared with ``cls`` because it works in cmd.exe,
    conhost and Windows Terminal whether or not ANSI is enabled.  Other
    terminals get the ANSI clear.  Redirected output is never touched.
    """
    try:
        sys.stdout.flush()
    except Exception:
        pass

    if _console_mode() is not None:
        try:
            os.system("cls")
            return
        except Exception:
            pass

    if not sys.stdout.isatty():
        return
    _ansi_clear()


def _oops(text):
    """Clear the failed input and explain what was expected."""
    _erase_line()
    print(f"  {Y}{text}{RESET}")


def _number(prompt, minimum=1):
    """Ask for a whole number, re-asking until it is valid or blank."""
    while True:
        value = _ask(prompt)
        if not value:
            return None
        if value.isdigit() and int(value) >= minimum:
            return int(value)
        _oops("please enter a valid number")


def _width():
    return max(20, shutil.get_terminal_size((100, 24)).columns)


def _name_width():
    widest = max((len(tool.name) for tool in registry.TOOLS), default=20)
    return max(10, min(widest, _width() - PREFIX - 1))


def _columns():
    """Return (columns, name width) for the current terminal."""
    width = _width()
    name_w = _name_width()
    cell = PREFIX + name_w
    for columns in (3, 2):
        if columns * cell + (columns - 1) * GAP <= width:
            return columns, name_w
    return 1, name_w


def _pages(state):
    return max(1, (len(state.items) + PAGE_SIZE - 1) // PAGE_SIZE)


def _rule(label=""):
    width = _width()
    if not label:
        print(f"{DIM}{'-' * width}{RESET}")
        return
    text = f" {label} "
    room = max(0, width - len(text))
    left = room // 2
    right = room - left
    print(f"{DIM}{'-' * left}{RESET}{BOLD}{text}{RESET}"
          f"{DIM}{'-' * right}{RESET}")


def _header(state):
    left = f"{len(registry.TOOLS)} tools"
    if state.section is None:
        left = f"{left}  {len(SECTIONS)} sections"
        right = "main menu"
    elif state.credits:
        left = "Credits"
        right = "read only"
    else:
        left = f"{state.section.name}  {len(state.items)} tools"
        pages = _pages(state)
        right = f"page {state.page + 1}/{pages}" if pages > 1 else ""
    repo = link(REPO_LABEL, REPO_URL)
    width = _width()
    if width - 5 - len(left) - len(right) >= len(REPO_LABEL):
        shown = len(left) + len(strip_ansi(repo))
        pad = max(2, width - 3 - shown - len(right))
        print(f"{W}{left}{RESET}  {DIM}{repo}{RESET}{' ' * pad}"
              f"{DIM}{right}{RESET}")
        return
    pad = max(1, width - 1 - len(left) - len(right))
    print(f"{W}{left}{RESET}{' ' * pad}{DIM}{right}{RESET}")


def _draw_sections():
    print()
    print(f"{DIM}pick a section{RESET}\n")
    show_blurb = _width() >= 72
    for number, section in enumerate(SECTIONS, 1):
        count = "" if section.name == "Credits" else f"{len(section)} tools"
        blurb = SECTION_BLURB[section.name] if show_blurb else ""
        print(f"  {DIM}{number}{RESET}  {W}{section.name:<9}{RESET}  "
              f"{DIM}{count:<9}{RESET}  {DIM}{blurb}{RESET}".rstrip())


def _draw_tools(state):
    print()
    if not state.items:
        print(f"{DIM}no tools{RESET}")
        return
    columns, name_w = _columns()
    rows = PAGE_SIZE // columns
    start = state.page * PAGE_SIZE
    for row in range(rows):
        cells = []
        for column in range(columns):
            index = start + row * columns + column
            if index >= len(state.items):
                break
            tool = state.items[index]
            name = _fit(tool.name, name_w)
            pad = " " * (name_w - len(name))
            cells.append(f"{DIM}{index + 1:>3}{RESET}  {W}{name}{RESET}{pad}")
        if not cells:
            break
        print((" " * GAP).join(cells).rstrip())


def _draw_credits():
    print()
    print(f"{DIM}credits{RESET}")
    for line in CREDITS:
        print(f"  {W}{line}{RESET}")


def _footer(state):
    width = _width()
    if state.section is None:
        parts = [
            (f"{DIM}1-{len(SECTIONS)}{RESET} section", 0),
            (f"{DIM}s{RESET} settings", 3),
            (f"{DIM}q{RESET} quit", 0),
        ]
    elif state.credits:
        parts = [
            (f"{DIM}m{RESET} menu", 0),
            (f"{DIM}s{RESET} settings", 3),
            (f"{DIM}q{RESET} quit", 0),
        ]
    else:
        parts = [(f"{DIM}number{RESET} run", 0)]
        if _pages(state) > 1:
            parts += [
                (f"{DIM}b{RESET} back", 2),
                (f"{DIM}n{RESET} next", 2),
            ]
        parts += [
            (f"{DIM}m{RESET} menu", 0),
            (f"{DIM}s{RESET} settings", 3),
            (f"{DIM}q{RESET} quit", 0),
        ]
    print("\n" + _fit_parts(parts, width))


def _fit_parts(parts, width):
    """Join footer hints, dropping optional ones until the line fits."""
    while parts:
        joined = "  ".join(text for text, _drop in parts)
        if len(strip_ansi(joined)) <= width:
            return joined
        optional = [(index, drop) for index, (_text, drop) in
                    enumerate(parts) if drop > 0]
        if not optional:
            return joined
        index = max(optional, key=lambda item: item[1])[0]
        parts.pop(index)
    return ""


def _settings(state):
    cfg = state.cfg
    _clear()
    _rule("settings")
    print(f"{BOLD}Settings{RESET}   {DIM}{PATH}{RESET}\n")
    rows = [
        ("1", "threads", cfg.get("threads")),
        ("2", "timeout", cfg.get("timeout")),
        ("3", "logging", cfg.get("logging")),
        ("4", "color", cfg.get("color")),
        ("5", "theme", cfg.get("theme")),
        ("6", "output dir", cfg.get("out")),
        ("7", "intro", cfg.get("intro", True)),
    ]
    for number, label, value in rows:
        print(f"  {number}  {label:<12} {W}{value}{RESET}")
    print(f"\n{DIM}color, theme and intro changes apply on the next launch{RESET}")

    while True:
        raw = _ask(f"\n{BOLD}change which (blank = back): {RESET}")
        if not raw:
            return
        if raw == "1":
            value = _number("  threads: ")
            if value is not None:
                cfg["threads"] = value
        elif raw == "2":
            value = _number("  timeout seconds: ")
            if value is not None:
                cfg["timeout"] = value
        elif raw == "3":
            cfg["logging"] = not cfg.get("logging", True)
        elif raw == "4":
            cfg["color"] = not cfg.get("color", True)
        elif raw == "5":
            while True:
                value = _ask("  theme: ")
                if not value:
                    return
                if value.lower() in ("default", "amber", "ocean", "mono"):
                    cfg["theme"] = value.lower()
                    break
                _oops("please enter a valid theme (default, amber, ocean, mono)")
        elif raw == "6":
            value = _ask("  output dir: ")
            if value:
                cfg["out"] = value
        elif raw == "7":
            cfg["intro"] = not cfg.get("intro", True)
        else:
            _oops("pick a valid option (1-7, blank = back)")
            continue
        save(cfg)
        return


def _open(state, section):
    state.section = section
    state.items = list(section.tools)
    state.page = 0


def _home(state):
    state.section = None
    state.items = list(registry.TOOLS)
    state.page = 0


def _run(state, tool):
    _clear()
    _rule(tool.name)
    print(f"{BOLD}{tool.name}{RESET}   {DIM}{tool.group}{RESET}")
    print(f"{DIM}{tool.help}{RESET}\n")
    remember(state.cfg, tool.name)
    run_log = None
    try:
        with capture(state.cfg, tool.name) as run_log:
            tool.func(state.cfg)
    except KeyboardInterrupt:
        print("\ninterrupted")
    except Exception as exc:
        print(f"error: {exc}")
    if run_log is not None and run_log.path:
        print(f"\n{DIM}log: {run_log.path}{RESET}")
    return _pause()


def main(cfg=None, intro_done=False):
    cfg = cfg or load()
    state = State(cfg)

    if not intro_done:
        show()
    first = True
    redraw = True
    notice = ""

    while True:
        if redraw:
            if first:
                first = False
            else:
                _clear()
            _header(state)
            if state.section is None:
                _draw_sections()
            elif state.credits:
                _draw_credits()
            else:
                _draw_tools(state)
            _footer(state)
            if notice:
                print(f"  {Y}{notice}{RESET}")
                notice = ""
        redraw = True

        raw = _ask(f"\n{BOLD}> {RESET}")
        if raw is None:
            print()
            return
        key = raw.lower()

        if key in ("q", "quit", "exit"):
            print()
            return

        if key in ("s", "settings"):
            _settings(state)
            continue

        if key in ("m", "menu", "main", "home", ".."):
            _home(state)
            continue

        if state.credits:
            notice = "pick a valid option (m, s, q)"
            continue

        if state.section is None:
            if raw.isdigit() and 1 <= int(raw) <= len(SECTIONS):
                _open(state, SECTIONS[int(raw) - 1])
                continue
            notice = f"pick a valid option (1-{len(SECTIONS)}, s, q)"
            continue

        if key == "b":
            if state.page == 0:
                notice = "first page"
                continue
            state.page -= 1
            continue

        if key == "n":
            if state.page >= _pages(state) - 1:
                notice = "last page"
                continue
            state.page += 1
            continue

        if raw.isdigit():
            number = int(raw)
            if 1 <= number <= len(state.items):
                if not _run(state, state.items[number - 1]):
                    print()
                    return
                continue
            notice = f"please enter a valid tool (1-{len(state.items)})"
        else:
            notice = (f"please enter a valid tool (1-{len(state.items)}, "
                      "b, n, m, s, q)")
        continue
