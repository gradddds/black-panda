"""Tool registry: one flat, numbered list built from every module's TOOLS."""

from .modules import (
    cloud,
    crypto,
    ctf,
    data,
    discord_kit,
    discord_pool,
    forensics,
    net,
    osint,
    osint_extra,
    pentest,
    recon,
    roblox,
    tooling,
    web,
)
from .modules.discord_kit import extra as discord_extra

GROUP_ORDER = [
    ("Discord", discord_kit),
    ("Discord", discord_extra),
    ("Discord", discord_pool),
    ("Pentesting", pentest),
    ("OSINT", osint),
    ("OSINT", osint_extra),
    ("Web", web),
    ("Crypto & Encoding", crypto),
    ("Network", net),
    ("Recon & DNS", recon),
    ("Cloud", cloud),
    ("Forensics", forensics),
    ("Data", data),
    ("CTF", ctf),
    ("Roblox", roblox),
    ("Tooling", tooling),
]

FALLBACK_HELP = "no description yet"


class Tool:
    __slots__ = ("index", "group", "name", "func", "help")

    def __init__(self, index, group, name, func, help_text):
        self.index = index
        self.group = group
        self.name = name
        self.func = func
        self.help = help_text

    def __repr__(self):
        return f"<Tool {self.index} {self.name}>"


def _build():
    tools = []
    for group, module in GROUP_ORDER:
        help_map = getattr(module, "HELP", {})
        for name, func in module.TOOLS:
            tools.append(Tool(len(tools) + 1, group, name, func,
                              help_map.get(name, FALLBACK_HELP)))
    return tools


TOOLS = _build()
BY_NAME = {tool.name.lower(): tool for tool in TOOLS}
GROUPS = [group for group, _module in GROUP_ORDER]


def get(index):
    if 1 <= index <= len(TOOLS):
        return TOOLS[index - 1]
    return None


def find(term):
    term = term.strip().lower()
    if not term:
        return list(TOOLS)
    return [tool for tool in TOOLS
            if term in tool.name.lower()
            or term in tool.group.lower()
            or term in tool.help.lower()]


def resolve(text):
    """Resolve a number or a (possibly partial, case-insensitive) name."""
    text = text.strip()
    if text.isdigit():
        return get(int(text))
    key = text.lower()
    exact = [tool for tool in TOOLS if tool.name.lower() == key]
    if exact:
        return exact[0]
    partial = [tool for tool in TOOLS if key in tool.name.lower()]
    if len(partial) == 1:
        return partial[0]
    return None


def ambiguous(text):
    key = text.strip().lower()
    return [tool for tool in TOOLS if key in tool.name.lower()]


def stats():
    counts = {}
    for tool in TOOLS:
        counts[tool.group] = counts.get(tool.group, 0) + 1
    return counts
