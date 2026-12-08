"""Startup splash: a cinematic cold open, then a boot sequence.

The animation is built from layers that share one character canvas, so every
phase can reuse the same cells:

   0. **cold open** - about half a second of pure atmosphere: a starfield wakes
      up, a red point ignites behind a cross flare, two eyes open in the dark
      and blink, a spiral of glyphs winds out of them, a white blade tears the
      storm in half, the field implodes and a shockwave bursts out before the
      screen cuts to black
   1. **signal** - sparse glyph noise flickers across a black field while a
      thin scan bar hunts for a lock
   2. **rain** - parallax columns of code pour down, density ramping up, each
      column with its own speed, trail length and brightness
   3. **decrypt** - the wordmark locks in cell by cell behind a hot red edge;
      unlocked cells cycle through glyphs and flash white as they settle
   4. **glitch** - the settled art tears: rows shift, blocks corrupt, red and
      cyan fringes bleed off the edges
   5. **sweep** - a bloomed highlight runs down the art while dust drifts
      behind it
   6. **boot** - a bordered panel types itself in (version, python, modules,
      tools, theme, repo) and a gradient progress bar fills with live status
      words and a spinner
   7. **collapse** - the panel retracts line by line and the banner pulses once,
      leaving only the art for the menu to draw under

It stays out of the way:

* any keypress jumps straight to the settled banner (the key is swallowed)
* skipped when stdout is not a terminal, with ``--no-intro``,
  ``BLACKPANDA_NO_INTRO=1`` or ``"intro": false`` in the config
* falls back to a static banner without ANSI, truecolor or enough room
* the cursor is always restored, even on Ctrl-C
"""

import atexit
import math
import os
import platform
import random
import shutil
import sys
import time

from . import REPO_LABEL, REPO_URL, __version__, colors
from .banner import ART

ART_LINES = ART.strip("\n").splitlines()
ART_W = max(len(line) for line in ART_LINES)
ART_H = len(ART_LINES)

GLYPHS = "01<>[]{}/\\|=+*#%&@$~^?!abcdef0123456789"
SPARKS = ".-=+*"
BLANK = (" ", "")

HIDE = "\033[?25l"
SHOW = "\033[?25h"
HOME = "\033[H"
EOS = "\033[J"

# frame counts and per-frame delays (seconds)
PRELUDE_STEPS = (
    ("void", 4, 0.010),
    ("ignite", 5, 0.010),
    ("eyes", 6, 0.012),
    ("vortex", 8, 0.012),
    ("blade", 5, 0.010),
    ("collapse", 4, 0.010),
    ("burst", 4, 0.010),
    ("black", 2, 0.012),
)
SIGNAL_FRAMES, SIGNAL_STEP = 6, 0.008
RAIN_FRAMES, RAIN_STEP = 8, 0.008
DECRYPT_FRAMES, DECRYPT_STEP = 12, 0.008
GLITCH_FRAMES, GLITCH_STEP = 4, 0.012
SWEEP_FRAMES, SWEEP_STEP = 6, 0.008
PANEL_STEP = 0.004
PROGRESS_FRAMES, PROGRESS_STEP = 16, 0.004
COLLAPSE_STEP = 0.004


# --------------------------------------------------------------------------- #
# terminal plumbing
# --------------------------------------------------------------------------- #

_hidden = False


def _hide_cursor():
    global _hidden
    if not _hidden:
        sys.stdout.write(HIDE)
        sys.stdout.flush()
        _hidden = True


def _show_cursor():
    global _hidden
    if _hidden:
        sys.stdout.write(SHOW)
        sys.stdout.flush()
        _hidden = False


atexit.register(_show_cursor)


def _enable_vt():
    """Turn on ANSI processing for legacy Windows consoles."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _truecolor():
    if colors.THEME == "mono":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return True
    if os.name == "nt":
        return True
    if os.environ.get("TERM_PROGRAM") in ("iTerm.app", "WezTerm",
                                          "vscode", "Apple_Terminal"):
        return True
    return os.environ.get("TERM", "").endswith("256color")


def _size():
    columns, lines = shutil.get_terminal_size((100, 30))
    return columns, lines


def _canvas_width():
    """Full-width canvas for the main sequence, never narrower than the art."""
    columns, _ = _size()
    return max(ART_W, min(100, columns - 1))


def _skip_requested():
    """True if a key is waiting on stdin; drains the buffer when it is."""
    try:
        if os.name == "nt":
            import msvcrt

            if not msvcrt.kbhit():
                return False
            while msvcrt.kbhit():
                msvcrt.getwch()
            return True

        import select

        if not select.select([sys.stdin], [], [], 0)[0]:
            return False
        sys.stdin.readline()
        return True
    except Exception:
        return False


def _wait(seconds):
    """Sleep in small slices so a keypress can interrupt the animation."""
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        if _skip_requested():
            return True
        time.sleep(0.004)
    return False


def _frame(lines):
    sys.stdout.write(HOME + "\n".join(lines) + EOS)
    sys.stdout.flush()


def _ease(t):
    """Smoothstep: slow in, fast middle, slow out."""
    t = max(0.0, min(1.0, t))
    return t * t * (3.0 - 2.0 * t)


def _clamp(value, low, high):
    return max(low, min(high, value))


# --------------------------------------------------------------------------- #
# palette
# --------------------------------------------------------------------------- #

class Palette:
    """ANSI codes for the splash, with a theme-colour fallback."""

    def __init__(self, truecolor):
        self.tc = truecolor
        self.reset = colors.RESET
        self.dim = colors.DIM
        self.white = colors.W
        self.bold = colors.BOLD
        self._rain_cache = {}

    def rgb(self, red, green, blue):
        if not self.tc:
            return self.dim
        return f"\033[38;2;{red};{green};{blue}m"

    def rain(self, level):
        key = _clamp(int(level * 16), 0, 15)
        code = self._rain_cache.get(key)
        if code is None:
            step = key / 15.0
            code = self.rgb(int(34 + 176 * step),
                            int(6 + 48 * step),
                            int(10 + 38 * step))
            self._rain_cache[key] = code
        return code

    def head(self):
        return self.rgb(255, 238, 242) if self.tc else self.white

    def banner(self, glow=0.0):
        value = int(204 + 51 * _clamp(glow, 0.0, 1.0))
        blue = min(255, value + int(16 * glow))
        return self.rgb(value, value, blue) if self.tc else self.white

    def edge(self):
        return self.rgb(255, 46, 86) if self.tc else colors.R

    def cyan(self):
        return self.rgb(90, 225, 255) if self.tc else colors.C

    def gold(self):
        return self.rgb(255, 196, 92) if self.tc else colors.Y

    def ok(self):
        return colors.G

    def dust(self, level):
        return self.rgb(int(70 + 80 * level), int(24 + 20 * level),
                        int(30 + 24 * level))


# --------------------------------------------------------------------------- #
# layers
# --------------------------------------------------------------------------- #

class Dust:
    """Slow motes that drift upward behind the art."""

    def __init__(self, width, height, count=56):
        self.w = width
        self.h = height
        self.motes = [[random.uniform(0, width), random.uniform(0, height),
                       random.uniform(0.25, 1.1), random.choice(".'`*+ ")]
                      for _ in range(count)]

    def step(self):
        for mote in self.motes:
            mote[1] -= mote[2]
            if mote[1] < -1:
                mote[0] = random.uniform(0, self.w)
                mote[1] = self.h + random.uniform(0, 2)

    def cell(self, x, y):
        for mx, my, _speed, char in self.motes:
            if int(mx) == x and int(my) == y:
                return char, 0.35
        return None


class Rain:
    """Sparse vertical streams, one per column, with parallax depth."""

    def __init__(self, width, height):
        self.w = width
        self.h = height
        self.head = [random.randint(-height, height // 2) for _ in range(width)]
        self.speed = [random.choice((1, 1, 2, 2, 3)) for _ in range(width)]
        self.trail = [random.randint(4, 10) for _ in range(width)]
        self.bright = [random.choice((0.45, 0.65, 0.85, 1.0))
                       for _ in range(width)]
        self.chars = [[random.choice(GLYPHS) for _ in range(height)]
                      for _ in range(width)]

    def _respawn(self, x):
        self.head[x] = random.randint(-self.h, 0)
        self.speed[x] = random.choice((1, 1, 2, 2, 3))
        self.trail[x] = random.randint(4, 10)
        self.bright[x] = random.choice((0.45, 0.65, 0.85, 1.0))

    def step(self):
        for x in range(self.w):
            self.head[x] += self.speed[x]
            for y in range(self.h):
                if random.random() < 0.10:
                    self.chars[x][y] = random.choice(GLYPHS)
            if self.head[x] - self.trail[x] > self.h:
                self._respawn(x)

    def cell(self, x, y):
        distance = self.head[x] - y
        trail = self.trail[x]
        if 0 <= distance < trail:
            if distance == 0:
                return random.choice(GLYPHS), "head"
            return self.chars[x][y], (1.0 - distance / trail) * self.bright[x]
        return None


class Decrypt:
    """Per-cell lock schedule for the wordmark."""

    def __init__(self):
        self.threshold = [[1.0] * ART_W for _ in range(ART_H)]
        for y, line in enumerate(ART_LINES):
            for x, char in enumerate(line):
                if char != " ":
                    sweep = 0.58 * (x / max(1, ART_W - 1))
                    self.threshold[y][x] = min(
                        0.995, sweep + random.uniform(0.0, 0.42))

    def locked(self, x, y, progress):
        return progress >= self.threshold[y][x]

    def fresh(self, x, y, progress):
        return progress - self.threshold[y][x] < 0.045


# --------------------------------------------------------------------------- #
# cell helpers
# --------------------------------------------------------------------------- #

def _serialize(rows):
    lines = []
    for row in rows:
        cells = []
        for char, code in row:
            if char == " ":
                cells.append(" ")
            elif code == "head":
                cells.append(char)
            else:
                cells.append(code + char)
        lines.append("".join(cells) + colors.RESET)
    return lines


def _blank_row(width=ART_W):
    return [BLANK] * width


def _put(row, x, char, code):
    if 0 <= x < len(row):
        row[x] = (char, code)


def _text_cells(text, code):
    return [(char, code) for char in text]


# --------------------------------------------------------------------------- #
# main-sequence frame builders
# --------------------------------------------------------------------------- #

def _signal_cells(rain, dust, palette, frame, total, width=ART_W):
    """Sparse noise with a hunting scan bar."""
    rows = []
    density = 0.02 + 0.10 * (frame / max(1, total - 1))
    band = int((ART_H + 2) * (frame / max(1, total - 1))) - 1
    for y in range(ART_H):
        row = []
        for x in range(width):
            if y == band:
                row.append(("=", palette.edge()))
                continue
            if random.random() < density:
                row.append((random.choice(GLYPHS),
                            palette.rain(random.uniform(0.2, 0.8))))
                continue
            mote = dust.cell(x, y)
            if mote and random.random() < 0.7:
                row.append((mote[0], palette.dust(mote[1])))
                continue
            row.append(BLANK)
        rows.append(row)
    return rows


def _rain_cells(rain, dust, palette, mix=1.0, width=ART_W):
    rows = []
    for y in range(ART_H):
        row = []
        for x in range(width):
            if random.random() > mix:
                row.append(BLANK)
                continue
            stream = rain.cell(x, y)
            if stream is not None:
                char, level = stream
                if level == "head":
                    row.append((char, palette.head()))
                else:
                    row.append((char, palette.rain(level)))
                continue
            mote = dust.cell(x, y)
            if mote is not None:
                row.append((mote[0], palette.dust(mote[1])))
            else:
                row.append(BLANK)
        rows.append(row)
    return rows


def _decrypt_cells(decrypt, rain, dust, palette, progress, width=ART_W):
    edge = palette.edge()
    rows = []
    for y in range(ART_H):
        row = []
        line = ART_LINES[y]
        for x in range(width):
            real = line[x] if x < len(line) else " "
            if real != " " and decrypt.locked(x, y, progress):
                if decrypt.fresh(x, y, progress):
                    row.append((real, palette.white))
                else:
                    glow = 0.55 + 0.45 * min(1.0, progress)
                    row.append((real, palette.banner(glow)))
                continue
            if real != " ":
                near = decrypt.threshold[y][x] - progress < 0.10
                if near:
                    row.append((random.choice(GLYPHS), edge))
                else:
                    stream = rain.cell(x, y)
                    if stream is not None:
                        char, level = stream
                        row.append((char, palette.head() if level == "head"
                                    else palette.rain(level)))
                    else:
                        row.append(BLANK)
                continue
            stream = rain.cell(x, y)
            if stream is not None:
                char, level = stream
                row.append((char, palette.head() if level == "head"
                            else palette.rain(level)))
                continue
            mote = dust.cell(x, y)
            row.append((mote[0], palette.dust(mote[1])) if mote else BLANK)
        rows.append(row)
    return rows


def _settled_cells(palette, width=ART_W, glow=None, flash=0.0):
    rows = []
    for y, line in enumerate(ART_LINES):
        row = [BLANK] * width
        for x, char in enumerate(line):
            if char == " " or x >= width:
                continue
            level = 0.30 if glow is None else glow(x, y)
            if flash > 0 and random.random() < flash:
                row[x] = (char, palette.white)
            else:
                row[x] = (char, palette.banner(level))
        rows.append(row)
    return rows


def _glitch_cells(palette, frame, width=ART_W):
    edge = palette.edge()
    cyan = palette.cyan()
    body = palette.banner(0.55)
    base = _settled_cells(palette, width, lambda x, y: 0.55)
    rows = []
    for row in base:
        roll = random.random()
        if roll < 0.14:
            rows.append([(random.choice(GLYPHS),
                          random.choice((edge, cyan, body)))
                         for _ in range(width)])
            continue
        shift = random.randint(-8, 8) if roll < 0.55 else 0
        if shift > 0:
            row = [BLANK] * shift + row
        elif shift < 0:
            row = row[-shift:] + [BLANK] * (-shift)
        row = row[:width]
        if frame % 2 == 0:
            row = [(char, cyan) if char != " " else BLANK
                   for char, _code in row]
        rows.append([(char, random.choice((edge, cyan, body))
                      if random.random() < 0.14 else code)
                     for char, code in row])
    if random.random() < 0.40:
        rows = rows[1:] + [_blank_row(width)]
    return rows


def _sweep_glow(offset):
    def glow(x, y):
        distance = (x - offset) * 0.85 + (y - ART_H / 2.0) * 0.9
        return 0.30 + 0.70 * math.exp(-((distance / 7.0) ** 2))
    return glow


def _with_scanline(rows, palette, band, alpha=0.75, width=ART_W):
    """Paint a bright scan row and a fading halo over the art."""
    for y in range(ART_H):
        distance = abs(y - band)
        if distance > 2:
            continue
        strength = alpha * math.exp(-((distance / 1.2) ** 2))
        for x in range(width):
            char, code = rows[y][x]
            if char == " ":
                if distance == 0 and random.random() < 0.35:
                    rows[y][x] = (random.choice("=-~"), palette.edge())
                continue
            if distance == 0:
                rows[y][x] = (char, palette.white)
            elif strength > 0.35 and random.random() < strength:
                rows[y][x] = (char, palette.edge())
    return rows


# --------------------------------------------------------------------------- #
# cold open
# --------------------------------------------------------------------------- #

def _prelude_size():
    """Full-screen canvas for the cold open, capped so it stays cheap."""
    columns, lines = _size()
    return max(24, min(100, columns - 1)), max(10, min(30, lines - 3))


def _void_frame(palette, t, width, height):
    """A quiet starfield with a single point waiting at the centre."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            r = math.hypot(x - cx, (y - cy) * 2.05)
            if r < 1.0:
                row.append(("+", palette.rain(0.18 + 0.35 * t)))
            elif abs(y - cy) < 0.55 and random.random() < 0.10:
                row.append(("-", palette.dim))
            elif random.random() < 0.012:
                row.append((random.choice(".'`*+"),
                            palette.dust(random.random() * 0.6)))
            else:
                row.append(BLANK)
        rows.append(row)
    return rows


def _ignite_frame(palette, t, width, height):
    """The point catches: cross flare, expanding ring, embers."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    maxr = math.hypot(cx, cy * 2.05)
    grow = _ease(t)
    ring = maxr * 0.55 * grow
    arm = maxr * 0.45 * grow
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            dx = x - cx
            dy = (y - cy) * 2.05
            r = math.hypot(dx, dy)
            if r < 1.0:
                row.append(("+", palette.head()))
            elif abs(r - ring) < 0.9:
                row.append((random.choice(SPARKS),
                            palette.rain(0.6 + 0.4 * random.random())))
            elif abs(dx) < 0.7 and abs(dy) < arm:
                row.append(("|", palette.edge()))
            elif abs(dy) < 0.7 and abs(dx) < arm:
                row.append(("-", palette.edge()))
            elif random.random() < 0.018 * grow:
                row.append((random.choice(GLYPHS), palette.dust(0.5)))
            else:
                row.append(BLANK)
        rows.append(row)
    return rows


def _eye_cell(x, y, ex, ey, rx, ry):
    """Return (char, kind) for one almond eye, or None."""
    dx = (x - ex) / rx
    dy = (y - ey) / ry
    d = dx * dx + dy * dy
    if d > 1.0:
        return None
    if d > 0.72:
        return "#", "rim"
    if abs(dx) < 0.18 and abs(dy) < 0.62:
        return "@", "pupil"
    return ".", "iris"


def _eyes_frame(palette, t, width, height):
    """Two red eyes open in the dark, hold, blink, then reopen."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0 - 0.5
    gap = max(5.0, width * 0.105)
    rx = max(3.5, width * 0.078)
    base_ry = max(1.8, height * 0.085)
    if t < 0.52:
        blink = 1.0
    elif t < 0.64:
        blink = 1.0 - _ease((t - 0.52) / 0.12)
    elif t < 0.78:
        blink = _ease((t - 0.64) / 0.14)
    else:
        blink = 1.0
    ry = max(0.05, base_ry * blink)
    fade = min(1.0, t * 6.0)
    centres = (cx - gap, cx + gap)
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            if random.random() > fade:
                row.append(BLANK)
                continue
            hit = None
            for ex in centres:
                hit = _eye_cell(x, y, ex, cy, rx, ry)
                if hit is not None:
                    break
            if hit is None:
                glow = any(abs(x - ex) < rx + 2 and abs(y - cy) < ry + 1.5
                           for ex in centres)
                if glow and random.random() < 0.05:
                    row.append((random.choice(".'`"), palette.dust(0.35)))
                else:
                    row.append(BLANK)
                continue
            char, kind = hit
            if kind == "rim":
                code = palette.edge()
            elif kind == "pupil":
                code = palette.head()
            else:
                code = palette.rain(0.45)
            row.append((char, code))
        rows.append(row)
    return rows


def _vortex_cell(x, y, cx, cy, reach, spin):
    """Return (char, level) for the spiral, or None."""
    dx = x - cx
    dy = (y - cy) * 2.05
    radius = math.hypot(dx, dy)
    if radius > reach or radius < 0.6:
        return None
    angle = math.atan2(dy, dx)
    arm = (angle + radius * 0.42 - spin) % (math.pi * 0.5)
    if arm < 0.32:
        return random.choice(GLYPHS), max(0.06, 1.0 - radius / reach)
    if arm > math.pi * 0.5 - 0.10 and radius > reach * 0.35:
        return random.choice(GLYPHS), max(0.05, 0.55 - radius / reach * 0.4)
    if random.random() < 0.010:
        return random.choice(GLYPHS), max(0.04, 0.35 - radius / reach * 0.25)
    return None


def _vortex_frame(palette, t, width, height):
    """A four-armed glyph storm winds out of the core."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    maxr = math.hypot(cx, cy * 2.05)
    reach = maxr * (0.22 + 0.78 * _ease(t))
    spin = t * 10.0
    core = 1.1 + 0.9 * math.sin(t * math.pi * 5.0)
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            dx = x - cx
            dy = (y - cy) * 2.05
            r = math.hypot(dx, dy)
            cell = _vortex_cell(x, y, cx, cy, reach, spin)
            if r < max(0.9, core):
                row.append(("+", palette.head()))
            elif cell is None:
                if random.random() < 0.012:
                    row.append((random.choice(GLYPHS), palette.dust(0.4)))
                else:
                    row.append(BLANK)
            else:
                char, level = cell
                if r < 3.0:
                    row.append((char, palette.head()))
                elif r > reach * 0.86 and random.random() < 0.10:
                    row.append((random.choice(SPARKS), palette.head()))
                else:
                    row.append((char, palette.rain(level)))
        rows.append(row)
    return rows


def _blade_frame(palette, t, width, height):
    """A slanted white blade erases the storm as it crosses the screen."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    maxr = math.hypot(cx, cy * 2.05)
    edge = -10.0 + (width + 20.0) * _ease(t)
    spin = 10.0 + t * 6.0
    rows = []
    for y in range(height):
        row = []
        bx = edge + (y - cy) * 0.42
        for x in range(width):
            if x < bx - 1.6:
                if random.random() < 0.012:
                    row.append((random.choice(".+*"), palette.dust(0.4)))
                else:
                    row.append(BLANK)
            elif abs(x - bx) < 1.0:
                row.append(("|", palette.white))
            elif x < bx + 3.2:
                row.append((random.choice("|/\\*"),
                            palette.cyan() if random.random() < 0.7
                            else palette.head()))
            else:
                cell = _vortex_cell(x, y, cx, cy, maxr, spin)
                if cell is None:
                    row.append(BLANK)
                else:
                    char, level = cell
                    row.append((char, palette.rain(level * 0.5)))
        rows.append(row)
    return rows


def _collapse_frame(palette, t, width, height):
    """The ring implodes into a bright core."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    maxr = math.hypot(cx, cy * 2.05)
    radius = maxr * 0.6 * (1.0 - _ease(t))
    core = 0.9 + 2.2 * (1.0 - t)
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            r = math.hypot(x - cx, (y - cy) * 2.05)
            if r < core:
                row.append(("+", palette.head()))
            elif abs(r - radius) < 0.9:
                row.append((random.choice(GLYPHS),
                            palette.rain(0.8 + 0.2 * random.random())))
            elif random.random() < 0.03 * (1.0 - t):
                row.append((random.choice(GLYPHS), palette.dust(0.45)))
            else:
                row.append(BLANK)
        rows.append(row)
    return rows


def _burst_frame(palette, t, width, height):
    """A shockwave ring races to the edges and fades out."""
    cx = (width - 1) / 2.0
    cy = (height - 1) / 2.0
    maxr = math.hypot(cx, cy * 2.05)
    radius = maxr * 1.15 * _ease(t)
    fade = 1.0 - t
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            r = math.hypot(x - cx, (y - cy) * 2.05)
            if r < 1.0:
                row.append(("+", palette.head()))
            elif abs(r - radius) < 1.4 and random.random() < fade:
                code = palette.head() if random.random() < 0.4 \
                    else palette.rain(fade)
                row.append((random.choice("+-=*"), code))
            elif random.random() < 0.02 * fade:
                row.append((random.choice(GLYPHS), palette.dust(fade * 0.7)))
            else:
                row.append(BLANK)
        rows.append(row)
    return rows


def _black_frame(palette, t, width, height):
    return [[BLANK] * width for _ in range(height)]


def _prelude_frame(palette, phase, t, width, height):
    """One cold-open frame: void, ignite, eyes, vortex, blade, collapse, burst."""
    if phase == "void":
        return _void_frame(palette, t, width, height)
    if phase == "ignite":
        return _ignite_frame(palette, t, width, height)
    if phase == "eyes":
        return _eyes_frame(palette, t, width, height)
    if phase == "vortex":
        return _vortex_frame(palette, t, width, height)
    if phase == "blade":
        return _blade_frame(palette, t, width, height)
    if phase == "burst":
        return _burst_frame(palette, t, width, height)
    if phase == "black":
        return _black_frame(palette, t, width, height)
    return _collapse_frame(palette, t, width, height)


# --------------------------------------------------------------------------- #
# boot panel
# --------------------------------------------------------------------------- #

STATUS = ("linking modules", "arming tools", "loading config",
          "checking theme", "ready")


def _inventory():
    try:
        from . import registry

        return len(registry.GROUPS), len(registry.TOOLS)
    except Exception:
        return 0, 0


def _inner_width(width):
    return max(10, width - 2)


def _panel_row(label, value, palette, width):
    """One bordered info row."""
    inner = _inner_width(width)
    right = "ok"
    room = max(1, inner - len(right) - 2)
    body = f" {label:<9}{value}"[:room].ljust(room)
    cells = [("|", palette.edge())]
    cells += _text_cells(body, palette.dim)
    cells += [(" ", "")] + _text_cells(right, palette.ok())
    cells += [(" ", ""), ("|", palette.edge())]
    return cells


def _panel_title(palette, width):
    inner = _inner_width(width)
    name = f" blackpanda {__version__} "
    fill = "-" * max(0, inner - len(name) - 1)
    cells = [("+", palette.edge()), ("-", palette.edge())]
    cells += _text_cells(name, palette.white)
    cells += _text_cells(fill, palette.edge())
    cells += [("+", palette.edge())]
    return cells


def _panel_rule(palette, width):
    inner = _inner_width(width)
    cells = [("+", palette.edge())] + _text_cells("-" * inner, palette.edge())
    cells += [("+", palette.edge())]
    return cells


def _bar_cells(step, palette, status, width, spinner="|"):
    inner = _inner_width(width)
    field = 20
    bar_w = max(8, inner - field - 9)
    filled = int(bar_w * step / 100)
    pct = f"{step:3d}%"
    cells = [("|", palette.edge()), (" ", "")]
    label = f"{spinner} {status}"
    cells += _text_cells(f"{label[:field]:<{field}}", palette.dim)
    cells += [("[", palette.dim)]
    for index in range(bar_w):
        if index < filled:
            level = 0.55 + 0.45 * (index / max(1, bar_w - 1))
            cells.append(("#", palette.rain(level)))
        elif index == filled:
            cells.append((">", palette.banner(0.9)))
        else:
            cells.append(("-", palette.dim))
    cells += [("]", palette.dim), (" ", "")]
    cells += _text_cells(pct, palette.banner(0.8))
    cells += [(" ", ""), ("|", palette.edge())]
    return cells


def _panel_rows(palette, width, bar=None, status="", spinner="|"):
    """Build every panel row as a list of cells."""
    groups, tools = _inventory()
    rows = [
        _panel_title(palette, width),
        _panel_row("python", platform.python_version(), palette, width),
        _panel_row("modules", f"{groups} loaded" if groups else "loaded",
                   palette, width),
        _panel_row("tools", f"{tools} registered" if tools else "ready",
                   palette, width),
        _panel_row("theme", colors.THEME, palette, width),
        _panel_row("repo", REPO_LABEL, palette, width),
        _panel_rule(palette, width),
    ]
    if bar is not None:
        rows.append(_bar_cells(bar, palette, status, width, spinner))
    return [[BLANK] * width] + rows


def _pad_row(cells, width):
    """Pad (or trim) a row to the canvas width."""
    row = list(cells)
    if len(row) > width:
        return row[:width]
    return row + [(" ", "")] * (width - len(row))


def _panel_frame(rows, width, typed=None):
    """Render the panel, revealing ``typed`` characters left to right."""
    if typed is None:
        return [_pad_row(row, width) for row in rows]
    out = []
    left = typed
    for row in rows:
        if left >= len(row):
            out.append(_pad_row(row, width))
            left -= len(row)
        elif left > 0:
            out.append(_pad_row(row[:left] + [("_", colors.W)], width))
            left = 0
        else:
            out.append([BLANK] * width)
    return out


def _compose(art_rows, palette, panel=None):
    lines = _serialize(art_rows)
    if panel:
        lines += _serialize(panel)
    return lines


# --------------------------------------------------------------------------- #
# static fallback
# --------------------------------------------------------------------------- #

def _static(palette):
    sys.stdout.write(f"{palette.white}{ART}{palette.reset}")
    sys.stdout.flush()
    sys.stdout.write(f"{palette.dim}{colors.link(REPO_LABEL, REPO_URL)}"
                     f"{palette.reset}\n\n")
    sys.stdout.flush()


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #

def _enabled(cfg, skip):
    if skip or os.environ.get("BLACKPANDA_NO_INTRO"):
        return False
    return sys.stdout.isatty() and bool((cfg or {}).get("intro", True))


def play(cfg=None, skip=False):
    """Run the intro. Returns True if it drew the banner for the menu."""
    if not _enabled(cfg, skip):
        return False

    palette = Palette(_truecolor())

    columns, lines = _size()
    if (not colors.ENABLED or not _enable_vt() or not sys.stdout.isatty()
            or columns < ART_W + 2 or lines < ART_H + 14):
        colors.clear()
        _static(palette)
        return True

    width = _canvas_width()
    colors.clear()
    _hide_cursor()
    try:
        rain = Rain(width, ART_H)
        dust = Dust(width, ART_H)
        decrypt = Decrypt()

        # 0. cold open: void, ignite, eyes, vortex, blade, collapse, burst
        prelude_w, prelude_h = _prelude_size()
        for phase, frames, step in PRELUDE_STEPS:
            for frame in range(frames):
                progress = frame / max(1, frames - 1)
                _frame(_serialize(_prelude_frame(palette, phase, progress,
                                                 prelude_w, prelude_h)))
                if _wait(step):
                    return _finish(palette, width)

        # 1. signal acquisition
        for frame in range(SIGNAL_FRAMES):
            dust.step()
            _frame(_serialize(_signal_cells(rain, dust, palette, frame,
                                            SIGNAL_FRAMES, width)))
            if _wait(SIGNAL_STEP):
                return _finish(palette, width)

        # 2. rain builds from a trickle to a downpour
        for frame in range(RAIN_FRAMES):
            rain.step()
            dust.step()
            mix = 0.25 + 0.75 * _ease(frame / max(1, RAIN_FRAMES - 1))
            _frame(_serialize(_rain_cells(rain, dust, palette, mix, width)))
            if _wait(RAIN_STEP):
                return _finish(palette, width)

        # 3. decrypt behind a hot edge
        for frame in range(DECRYPT_FRAMES):
            rain.step()
            dust.step()
            progress = _ease(frame / max(1, DECRYPT_FRAMES - 1))
            _frame(_serialize(_decrypt_cells(decrypt, rain, dust, palette,
                                             progress, width)))
            if _wait(DECRYPT_STEP):
                return _finish(palette, width)

        # 4. tear and split
        for frame in range(GLITCH_FRAMES):
            _frame(_serialize(_glitch_cells(palette, frame, width)))
            if _wait(GLITCH_STEP):
                return _finish(palette, width)

        # 5. sweep down the art, then flash to a clean banner
        for frame in range(SWEEP_FRAMES):
            offset = -12 + (width + 24) * _ease(frame / (SWEEP_FRAMES - 1))
            rows = _settled_cells(palette, width, _sweep_glow(offset))
            _frame(_serialize(_with_scanline(rows, palette, frame - 2,
                                             0.5, width)))
            if _wait(SWEEP_STEP):
                return _finish(palette, width)
        _frame(_serialize(_settled_cells(palette, width, flash=0.55)))
        if _wait(0.02):
            return _finish(palette, width)

        # 6. the panel types itself in, line by line
        settled = _settled_cells(palette, width)
        rows = _panel_rows(palette, width)
        total = sum(len(row) for row in rows)
        typed = 0
        while typed < total:
            typed = min(total, typed + 200)
            _frame(_compose(settled, palette,
                            _panel_frame(rows, width, typed)))
            if _wait(PANEL_STEP):
                return _finish(palette, width)

        # 7. progress bar with a smooth eased fill, live status words and a
        #    cycling spinner so the loading feels continuous, not stepped
        for frame in range(PROGRESS_FRAMES):
            progress = _ease(frame / max(1, PROGRESS_FRAMES - 1))
            step = int(round(progress * 100))
            status = STATUS[min(len(STATUS) - 1, int(progress * (len(STATUS) - 1)))]
            spinner = "|/-\\"[frame % 4]
            panel = _panel_frame(_panel_rows(palette, width, bar=step,
                                             status=status, spinner=spinner),
                                 width)
            _frame(_compose(settled, palette, panel))
            if _wait(PROGRESS_STEP):
                return _finish(palette, width)
        panel = _panel_frame(_panel_rows(palette, width, bar=100,
                                         status="ready", spinner="+"), width)
        _frame(_compose(settled, palette, panel))
        if _wait(0.03):
            return _finish(palette, width)

        # 8. collapse the panel, then one last pulse of the art
        full = panel
        for keep in range(len(full) - 1, -1, -1):
            _frame(_compose(settled, palette, full[:keep]))
            if _wait(COLLAPSE_STEP):
                return _finish(palette, width)
        _frame(_serialize(_settled_cells(palette, width, flash=0.35)))
        if _wait(0.02):
            return _finish(palette, width)

        # 9. leave the banner for the menu
        _frame(_serialize(_settled_cells(palette, width)))
        sys.stdout.write("\n\n")
        sys.stdout.flush()
        return True
    except KeyboardInterrupt:
        return _finish(palette, width)
    finally:
        _show_cursor()


def _finish(palette, width=ART_W):
    """Draw the settled banner, whatever state we were in."""
    try:
        _frame(_serialize(_settled_cells(palette, width)))
        sys.stdout.write("\n\n")
        sys.stdout.flush()
    finally:
        _show_cursor()
    return True
