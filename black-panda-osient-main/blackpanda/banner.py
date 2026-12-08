"""ASCII banner. No version, no subtitle - just the art."""

from .colors import RESET, W

ART = r"""
 ____  _            _      ____                  _
| __ )| | __ _  ___| | __ |  _ \ __ _ _ __   __| | __ _
|  _ \| |/ _` |/ __| |/ / | |_) / _` | '_ \ / _` |/ _` |
| |_) | | (_| | (__|   <  |  __/ (_| | | | | (_| | (_| |
|____/|_|\__,_|\___|_|\_\ |_|   \__,_|_| |_|\__,_|\__,_|
"""


def show():
    print(f"{W}{ART}{RESET}")
