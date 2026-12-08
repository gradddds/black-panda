"""Settings and recent runs, stored in ~/.blackpanda.json."""

import json
from pathlib import Path

PATH = Path.home() / ".blackpanda.json"

DEFAULTS = {
    "threads": 64,
    "timeout": 8,
    "ua": "BlackPanda/1.2",
    "out": "./output",
    "theme": "default",
    "color": True,
    "intro": True,
    "logging": True,
    "history": [],
}


def load():
    data = {}
    try:
        if PATH.exists():
            loaded = json.loads(PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
    except Exception:
        data = {}
    cfg = {**DEFAULTS, **data}
    if not isinstance(cfg.get("history"), list):
        cfg["history"] = []
    return cfg


def save(cfg):
    try:
        PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        return True
    except Exception:
        return False


def remember(cfg, name, limit=20):
    history = [item for item in cfg.get("history", []) if item != name]
    history.insert(0, name)
    cfg["history"] = history[:limit]
    save(cfg)
