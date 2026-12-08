"""Forensics: file identification, EXIF, hashing and archive inspection."""
from __future__ import annotations

import os
import re
import zipfile
from datetime import datetime

from ..colors import BOLD, DIM, G, RESET, Y
from ._prompt import ask as _prompt_ask
from ..utils import human_size, md5_file, sha1_file, sha256_file

MAGIC = {
    b"\x7fELF": "ELF executable",
    b"MZ": "PE / DOS executable",
    b"\x89PNG": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"GIF8": "GIF image",
    b"PK\x03\x04": "ZIP / Office archive",
    b"%PDF": "PDF document",
    b"\x1f\x8b": "gzip archive",
    b"BZh": "bzip2 archive",
    b"\xfd7zXZ": "xz archive",
    b"Rar!": "RAR archive",
    b"7z\xbc\xaf": "7z archive",
    b"SQLite format 3": "SQLite database",
    b"OggS": "Ogg media",
    b"ID3": "MP3 (ID3)",
    b"\x00\x00\x00\x18ftyp": "MP4 container",
    b"RIFF": "RIFF (WAV/AVI/WebP)",
    b"\xca\xfe\xba\xbe": "Mach-O / Java class",
}


def _ask(label):
    return _prompt_ask(label)


def _path(label="File path"):
    return _ask(label).strip('"')


def file_inspector(c=None):
    path = _path()
    if not os.path.isfile(path):
        print("  File not found.")
        return
    with open(path, "rb") as f:
        head = f.read(32)
    kind = "unknown"
    for signature, label in MAGIC.items():
        if head.startswith(signature):
            kind = label
            break
    print(f"  Size:     {human_size(os.path.getsize(path))}")
    print(f"  Modified: {datetime.fromtimestamp(os.path.getmtime(path))}")
    print(f"  Type:     {G}{kind}{RESET}")
    print(f"  Header:   {head[:16].hex(' ')}")
    print(f"  MD5:      {md5_file(path)}")
    print(f"  SHA1:     {sha1_file(path)}")
    print(f"  SHA256:   {sha256_file(path)}")
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS
        image = Image.open(path)
        exif = image.getexif()
        if exif:
            print(f"  EXIF:     {len(exif)} tag(s)")
            for tag_id, value in list(exif.items())[:8]:
                print(f"    {TAGS.get(tag_id, tag_id)}: {value}")
        else:
            print("  EXIF:     none")
    except Exception:
        pass


def exif_gps(c=None):
    path = _path()
    if not os.path.isfile(path):
        print("  File not found.")
        return
    try:
        from PIL import Image
        from PIL.ExifTags import GPSTAGS
    except Exception:
        print("  Pillow required.")
        return
    try:
        image = Image.open(path)
        exif = image.getexif()
        gps = exif.get_ifd(0x8825)
        if not gps:
            print("  No GPS block.")
            return
        named = {GPSTAGS.get(key, key): value for key, value in gps.items()}
        for key, value in named.items():
            print(f"  {key}: {value}")

        def to_deg(values, ref):
            degrees, minutes, seconds = [float(x) for x in values]
            result = degrees + minutes / 60 + seconds / 3600
            return -result if ref in ("S", "W") else result

        if "GPSLatitude" in named and "GPSLongitude" in named:
            lat = to_deg(named["GPSLatitude"], named.get("GPSLatitudeRef", "N"))
            lon = to_deg(named["GPSLongitude"], named.get("GPSLongitudeRef", "E"))
            print(f"  {G}https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}{RESET}")
    except Exception as e:
        print(f"  Error: {e}")


def image_ahash(c=None):
    path = _path()
    if not os.path.isfile(path):
        print("  File not found.")
        return
    try:
        from PIL import Image
        image = Image.open(path).convert("L").resize((8, 8))
    except Exception as e:
        print(f"  Error: {e}")
        return
    pixels = list(image.getdata())
    average = sum(pixels) / len(pixels)
    bits = "".join("1" if px > average else "0" for px in pixels)
    print(f"  Bits: {bits}")
    print(f"  aHash: {int(bits, 2):016x}")


def zip_list(c=None):
    path = _path()
    if not os.path.isfile(path):
        print("  File not found.")
        return
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                print(f"  {info.file_size:>10}  {info.filename}")
            print(f"  {len(archive.infolist())} entries")
    except Exception as e:
        print(f"  Error: {e}")


def strings_extract(c=None):
    path = _path()
    raw = _ask("Minimum length (default 4)")
    minlen = int(raw) if raw.isdigit() else 4
    if not os.path.isfile(path):
        print("  File not found.")
        return
    with open(path, "rb") as f:
        data = f.read()
    found = re.findall(rb"[\x20-\x7e]{%d,}" % minlen, data)
    for text in found[:200]:
        print(f"  {text.decode('ascii', 'ignore')}")
    if len(found) > 200:
        print(f"  ... +{len(found) - 200} more")


def email_header_analyzer(c=None):
    path = _path("Header file path (blank = paste)")
    if path:
        if not os.path.isfile(path):
            print("  File not found.")
            return
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    else:
        print(f"  {DIM}Paste headers, then a blank line:{RESET}")
        lines = []
        while True:
            try:
                line = input()
            except EOFError:
                break
            if not line.strip():
                break
            lines.append(line)
        text = "\n".join(lines)
    if not text.strip():
        print("  Nothing to parse.")
        return
    text = re.sub(r"\n[ \t]+", " ", text)
    headers = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            headers.setdefault(key.strip().lower(), value.strip())
    print(f"{BOLD}Email header summary{RESET}")
    for key in ("from", "to", "subject", "date", "message-id", "return-path",
                "reply-to", "received-spf", "authentication-results",
                "dkim-signature", "x-mailer", "x-originating-ip"):
        if key in headers:
            print(f"  {key.title()}: {headers[key][:160]}")
    received = re.findall(r"^Received:.*$", text, re.I | re.M)
    print(f"  Hops: {len(received)}")
    for hop in received:
        ip = re.search(r"\[([0-9a-fA-F:.]+)\]", hop)
        by = re.search(r"\bby\s+([\w.-]+)", hop, re.I)
        print(f"    {ip.group(1) if ip else '(no ip)':<16} "
              f"via {by.group(1) if by else '-'}")
    auth = headers.get("authentication-results", "").lower()
    if auth:
        for mech in ("spf", "dkim", "dmarc"):
            if f"{mech}=" in auth:
                verdict = "pass" if f"{mech}=pass" in auth else "fail/review"
                tag = G if verdict == "pass" else Y
                print(f"  {mech.upper()}: {tag}{verdict}{RESET}")


def metadata_stripper(c=None):
    path = _path()
    if not os.path.isfile(path):
        print("  File not found.")
        return
    if _ask("Strip metadata into a new file? (y/n)").lower() != "y":
        return
    try:
        from PIL import Image
        image = Image.open(path)
        clean = Image.new(image.mode, image.size)
        clean.putdata(list(image.getdata()))
        stem, ext = path.rsplit(".", 1)
        out = f"{stem}_clean.{ext}"
        clean.save(out)
        print(f"  Saved: {out}")
    except Exception as e:
        print(f"  Failed: {e}")


TOOLS = [
    ("File Inspector", file_inspector),
    ("EXIF GPS Extractor", exif_gps),
    ("Image Average Hash", image_ahash),
    ("ZIP Listing", zip_list),
    ("Strings Extractor", strings_extract),
    ("Email Header Analyzer", email_header_analyzer),
    ("Metadata Stripper", metadata_stripper),
]

HELP = {
    'File Inspector': 'type, size, hashes and EXIF summary',
    'EXIF GPS Extractor': 'GPS plus map link',
    'Image Average Hash': '64-bit aHash',
    'ZIP Listing': 'entries and sizes',
    'Strings Extractor': 'printable runs',
    'Email Header Analyzer': 'hops, SPF/DKIM/DMARC',
    'Metadata Stripper': 'rewrite an image without EXIF',
}
