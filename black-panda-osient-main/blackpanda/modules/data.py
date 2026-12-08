"""Data helpers: CIDR math, diffs, timestamps and regex testing."""
from __future__ import annotations

import difflib
import ipaddress
import re
import time

from ..colors import G, RESET, Y
from ._prompt import ask as _prompt_ask


def _ask(label):
    return _prompt_ask(label)


def cidr_summarize(c=None):
    raw = _ask("CIDRs (comma or space separated)")
    if not raw:
        return
    try:
        nets = [ipaddress.ip_network(x.strip(), strict=False)
                for x in raw.replace(",", " ").split() if x.strip()]
        versions = {net.version for net in nets}
        if len(versions) > 1:
            print("  Mix IPv4 and IPv6 in separate runs.")
            return
        collapsed = list(ipaddress.collapse_addresses(nets))
    except (ValueError, TypeError) as e:
        print(f"  Invalid: {e}")
        return
    print(f"  {len(nets)} -> {len(collapsed)} network(s)")
    for net in collapsed:
        print(f"  {net}")


def text_diff(c=None):
    a = _ask("First text")
    b = _ask("Second text")
    if not a or not b:
        return
    for line in difflib.unified_diff(a.splitlines(), b.splitlines(),
                                     fromfile="a", tofile="b", lineterm=""):
        print(f"  {line}")


def timestamp_converter(c=None):
    from datetime import datetime, timedelta, timezone
    raw = _ask("Timestamp, date, or 'now'")
    if not raw:
        return
    low = raw.strip().lower()
    stamp = None
    if low in ("now", "today"):
        stamp = time.time()
    elif re.fullmatch(r"-?\d+(\.\d+)?", low):
        stamp = float(low)
    else:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M",
                    "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"):
            try:
                stamp = datetime.strptime(raw, fmt).replace(
                    tzinfo=timezone.utc).timestamp()
                break
            except ValueError:
                continue
    if stamp is None:
        print("  Unrecognised format.")
        return
    if abs(stamp) > 1e11:
        stamp /= 1000.0
    utc = datetime.fromtimestamp(stamp, tz=timezone.utc)
    local = datetime.fromtimestamp(stamp)
    print(f"  Unix:  {int(stamp)}")
    print(f"  UTC:   {utc.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Local: {local.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  ISO:   {utc.isoformat()}")
    days = int((utc - datetime.now(timezone.utc)) / timedelta(days=1))
    if days == 0:
        print("  Relative: today")
    elif days > 0:
        print(f"  Relative: in {days} day(s)")
    else:
        print(f"  Relative: {abs(days)} day(s) ago")


def regex_tester(c=None):
    pattern = _ask("Pattern")
    if not pattern:
        return
    flag_raw = _ask("Flags (i, m, s, x - optional)").lower()
    flags = 0
    for ch, flag in (("i", re.I), ("m", re.M), ("s", re.S), ("x", re.X)):
        if ch in flag_raw:
            flags |= flag
    text = _ask("Test string")
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        print(f"  Bad pattern: {e}")
        return
    matches = list(rx.finditer(text))
    if not matches:
        print("  No matches.")
        return
    for i, match in enumerate(matches[:50], 1):
        print(f"  {i}: [{match.start()}-{match.end()}] {match.group(0)!r}")
        for gi, group in enumerate(match.groups(), 1):
            print(f"      group {gi}: {group!r}")
    if len(matches) > 50:
        print(f"  ... +{len(matches) - 50} more")
    print(f"  {len(matches)} match(es).")


def cidr_overlap(c=None):
    raw = _ask("CIDRs (comma or space separated)")
    if not raw:
        return
    try:
        nets = [ipaddress.ip_network(x.strip(), strict=False)
                for x in raw.replace(",", " ").split() if x.strip()]
    except ValueError as e:
        print(f"  Invalid: {e}")
        return
    if len(nets) < 2:
        print("  Need at least two networks.")
        return
    overlaps = 0
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            a, b = nets[i], nets[j]
            if a.version != b.version or not a.overlaps(b):
                continue
            overlaps += 1
            print(f"  {Y}OVERLAP{RESET} {a} <-> {b}")
            if a.subnet_of(b):
                print(f"          {a} is inside {b}")
            elif b.subnet_of(a):
                print(f"          {b} is inside {a}")
    if overlaps:
        print(f"  {overlaps} overlapping pair(s).")
    else:
        print(f"  {G}No overlaps among {len(nets)} network(s).{RESET}")


TOOLS = [
    ("CIDR Summarizer", cidr_summarize),
    ("Text Diff", text_diff),
    ("Timestamp Converter", timestamp_converter),
    ("Regex Tester", regex_tester),
    ("CIDR Overlap Checker", cidr_overlap),
]

HELP = {
    'CIDR Summarizer': 'collapse networks',
    'Text Diff': 'unified diff',
    'Timestamp Converter': 'unix, UTC, local, ISO',
    'Regex Tester': 'matches and groups',
    'CIDR Overlap Checker': 'pairwise overlap',
}
