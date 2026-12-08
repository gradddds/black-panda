"""Shared file and hash helpers."""
import hashlib
from pathlib import Path


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def write_text(path, text):
    ensure_dir(str(Path(path).parent))
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def ensure_dir(path):
    Path(path).mkdir(parents=True, exist_ok=True)


def _digest_file(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_file(path):
    return _digest_file(path, "md5")


def sha1_file(path):
    return _digest_file(path, "sha1")


def sha256_file(path):
    return _digest_file(path, "sha256")


def md5_str(text):
    return hashlib.md5(text.encode()).hexdigest()


def sha256_str(text):
    return hashlib.sha256(text.encode()).hexdigest()


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} PB"
