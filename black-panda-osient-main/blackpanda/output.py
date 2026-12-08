"""Tee every tool run into ./output/<timestamp>-<tool>.txt."""

import sys
from datetime import datetime
from pathlib import Path

from .colors import strip_ansi


def slug(name):
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in name.lower())
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-") or "tool"


class Tee:
    """Writes ANSI-free text to the log and the original console output."""

    def __init__(self, stream, handle):
        self._stream = stream
        self._handle = handle

    def write(self, text):
        try:
            self._handle.write(strip_ansi(text))
        except Exception:
            pass
        return self._stream.write(text)

    def flush(self):
        try:
            self._stream.flush()
        except Exception:
            pass
        try:
            self._handle.flush()
        except Exception:
            pass

    def __getattr__(self, attr):
        return getattr(self._stream, attr)


class capture:
    """Context manager: sys.stdout -> tee(cfg['out']/file)."""

    def __init__(self, cfg, name):
        self.cfg = cfg or {}
        self.name = name
        self.path = None
        self._handle = None
        self._stream = None

    def __enter__(self):
        if not self.cfg.get("logging", True):
            return self
        try:
            folder = Path(self.cfg.get("out") or "./output")
            folder.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.path = folder / f"{stamp}-{slug(self.name)}.txt"
            self._handle = open(self.path, "w", encoding="utf-8")
            self._handle.write(f"# {self.name}\n")
            self._handle.write(f"# {datetime.now().isoformat(timespec='seconds')}\n\n")
            self._stream = sys.stdout
            sys.stdout = Tee(self._stream, self._handle)
        except Exception:
            self._handle = None
            self.path = None
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._handle is not None:
            sys.stdout = self._stream
            try:
                if exc is not None:
                    self._handle.write(f"\n[error] {type(exc).__name__}: {exc}\n")
                self._handle.close()
            except Exception:
                pass
        return False
