"""Command line entry point: menu, list, search, run, doctor."""

import argparse
import sys

from . import __version__, colors
from .config import load, remember, save


def _parser():
    parser = argparse.ArgumentParser(
        prog="blackpanda",
        description="Black Panda - OSINT & pentest terminal suite",
    )
    parser.add_argument("--list", action="store_true", help="list every tool and exit")
    parser.add_argument("--search", metavar="TERM",
                        help="search names, groups and descriptions")
    parser.add_argument("--run", metavar="NAME", help="run one tool by name or number")
    parser.add_argument("--doctor", action="store_true", help="check environment and deps")
    parser.add_argument("--theme", choices=sorted(colors.PALETTES),
                        help="set and save a colour theme")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--no-log", action="store_true", help="do not write output logs")
    parser.add_argument("--no-intro", action="store_true", help="skip the startup animation")
    parser.add_argument("--version", action="store_true", help="print version and exit")
    return parser


def _list(tools):
    if not tools:
        print("No matching tools.")
        return
    last = None
    for tool in tools:
        if tool.group != last:
            print(f"\n{colors.BOLD}{tool.group}{colors.RESET}")
            last = tool.group
        print(f"  {colors.DIM}[{tool.index:>3}]{colors.RESET} "
              f"{colors.W}{tool.name}{colors.RESET}  "
              f"{colors.DIM}{tool.help}{colors.RESET}")
    print(f"\n{colors.DIM}{len(tools)} tool(s){colors.RESET}")


def _run_one(cfg, needle, no_log=False):
    from . import output, registry

    tool = registry.resolve(needle)
    if tool is None:
        matches = registry.ambiguous(needle)
        if matches:
            print(f"Ambiguous {needle!r}, matches:")
            for item in matches:
                print(f"  [{item.index}] {item.name}")
        else:
            print(f"No tool matches {needle!r}. Try --search {needle!r}.")
        return 1

    print(f"{colors.BOLD}== {tool.name} =={colors.RESET}   "
          f"{colors.DIM}{tool.group}{colors.RESET}\n")
    remember(cfg, tool.name)
    try:
        if no_log:
            tool.func(cfg)
        else:
            with output.capture(cfg, tool.name) as run_log:
                tool.func(cfg)
            if run_log.path:
                print(f"\n{colors.DIM}log: {run_log.path}{colors.RESET}")
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except Exception as exc:
        print(f"Error: {exc}")
        return 1
    return 0


def main(argv=None):
    args = _parser().parse_args(argv)

    if not sys.stdin.isatty():
        # Pipes on Windows often arrive as UTF-8 with a BOM.
        try:
            sys.stdin.reconfigure(encoding="utf-8-sig")
        except Exception:
            pass

    cfg = load()

    if args.theme:
        cfg["theme"] = args.theme
        save(cfg)
    colors.apply_theme(cfg.get("theme", "default"))

    if args.no_color or not cfg.get("color", True) or not sys.stdout.isatty():
        colors.set_enabled(False)

    from . import registry
    from .modules.discord_kit import core as discord_core

    discord_core.input_dir(create=True)

    if args.version:
        print(f"blackpanda {__version__}")
        return 0

    if args.doctor:
        from .doctor import run
        return run(cfg)

    if args.list:
        _list(registry.TOOLS)
        return 0

    if args.search is not None:
        matches = registry.find(args.search)
        _list(matches)
        return 0 if matches else 1

    if args.run:
        return _run_one(cfg, args.run, no_log=args.no_log)

    from . import intro
    intro_done = intro.play(cfg, skip=args.no_intro)

    from .app import main as menu
    menu(cfg, intro_done=intro_done)
    return 0
