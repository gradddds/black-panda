"""Environment self-test: python, deps, config, output dir, network."""

import importlib
import socket
import sys

from . import __version__
from .colors import BOLD, DIM, G, R, RESET, Y
from .config import PATH, load, save


def _report(ok, label, detail=""):
    tag = f"{G}pass{RESET}" if ok else f"{R}fail{RESET}"
    suffix = f"  {DIM}{detail}{RESET}" if detail else ""
    print(f"  [{tag}] {label}{suffix}")
    return ok


def run(cfg=None, quiet=False):
    cfg = cfg or load()
    results = []

    if not quiet:
        print(f"{BOLD}Black Panda doctor{RESET}  {DIM}v{__version__}{RESET}\n")

    major, minor = sys.version_info[:2]
    results.append(_report((major, minor) >= (3, 9), "Python >= 3.9",
                           f"{sys.version.split()[0]}"))

    for module, label in (("dns", "dnspython (DNS records, AXFR)"),
                          ("PIL", "pillow (EXIF, image hash)")):
        try:
            importlib.import_module(module)
            results.append(_report(True, label, "installed"))
        except Exception:
            results.append(_report(False, label, "optional - pip install -r requirements.txt"))

    exists = PATH.exists()
    results.append(_report(True, "config", str(PATH)))
    if not exists:
        results[-1] = _report(bool(save(cfg)), "config", f"{PATH} (created)")

    try:
        folder = cfg.get("out") or "./output"
        from pathlib import Path
        target = Path(folder)
        target.mkdir(parents=True, exist_ok=True)
        probe = target / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        results.append(_report(True, "output folder writable", str(target)))
    except Exception as exc:
        results.append(_report(False, "output folder writable", str(exc)))

    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=3):
            pass
        results.append(_report(True, "network reachable", "1.1.1.1:53"))
    except Exception:
        results.append(_report(False, "network reachable", "offline or blocked"))

    ok = sum(1 for item in results if item)
    total = len(results)
    colour = G if ok == total else Y
    print(f"\n  {colour}{ok}/{total} checks passed{RESET}")
    return 0 if ok == total else 1
