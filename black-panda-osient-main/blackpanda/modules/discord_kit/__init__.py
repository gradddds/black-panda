"""Discord toolkit: 42 tools on a single menu page.

Everything lives in :mod:`kit`; :mod:`core` holds the REST helpers, token
parsing and permission maths that the tools share.
"""

from __future__ import annotations

from . import kit

TOOLS = list(kit.TOOLS)
HELP = dict(kit.HELP)

__all__ = ["TOOLS", "HELP"]
