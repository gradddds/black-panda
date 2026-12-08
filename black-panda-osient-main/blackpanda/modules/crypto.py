"""Crypto, encoding and password tooling."""
from __future__ import annotations

import base64
import hashlib
import hmac as hmac_mod
import json
import os
import re
import secrets
import string
import time
import uuid

from ..colors import BOLD, DIM, G, RESET
from ._prompt import ask as _prompt_ask, ask_raw as _prompt_raw
from ..utils import read_text

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
LEET = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7", "l": "1"}


def _ask(label):
    return _prompt_ask(label)


def _get(label):
    return _prompt_raw(label)


def hash_crack(c=None):
    target = _ask("Hash to crack")
    wordlist = _ask("Wordlist file")
    if not target or not wordlist:
        return
    try:
        words = read_text(wordlist).splitlines()
    except Exception as e:
        print(f"  Cannot read wordlist: {e}")
        return
    algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(target), "md5")
    print(f"{BOLD}Cracking {algo} with {len(words)} words{RESET}")
    for word in words:
        if hashlib.new(algo, word.encode()).hexdigest() == target.lower():
            print(f"  {G}Cracked: {word}{RESET}")
            return
    print("  Not found in wordlist.")


def pwgen(c=None):
    raw = _ask("Length (default 16)")
    length = int(raw) if raw.isdigit() else 16
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    print(f"  {G}{''.join(secrets.choice(alphabet) for _ in range(length))}{RESET}")


def pw_strength(c=None):
    pwd = _get("Password")
    if not pwd:
        return
    score = sum([
        len(pwd) >= 8,
        len(pwd) >= 14,
        bool(re.search(r"[a-z]", pwd)),
        bool(re.search(r"[A-Z]", pwd)),
        bool(re.search(r"[0-9]", pwd)),
        bool(re.search(r"[^a-zA-Z0-9]", pwd)),
    ])
    label = "Weak" if score <= 2 else "Moderate" if score <= 4 else "Strong"
    print(f"  Score: {score}/6 - {label}")


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def _b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def _codec_encode(scheme, text):
    raw = text.encode()
    if scheme == "base32":
        return base64.b32encode(raw).decode()
    if scheme == "base58":
        return _b58encode(raw)
    if scheme == "hex":
        return raw.hex()
    if scheme == "binary":
        return " ".join(f"{byte:08b}" for byte in raw)
    return base64.b64encode(raw).decode()


def _codec_decode(scheme, text):
    if scheme == "base32":
        text = text.upper().replace(" ", "")
        return base64.b32decode(text + "=" * (-len(text) % 8)).decode("utf-8", "ignore")
    if scheme == "base58":
        return _b58decode(text).decode("utf-8", "ignore")
    if scheme == "hex":
        return bytes.fromhex(text.replace(" ", "")).decode("utf-8", "ignore")
    if scheme == "binary":
        bits = text.replace(" ", "")
        raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))
        return raw.decode("utf-8", "ignore")
    return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")


def text_codec(c=None):
    scheme = _ask("Scheme (base64/base32/base58/hex/binary/auto)").lower() or "base64"
    mode = _ask("Mode (encode/decode)").lower() or "decode"
    data = _ask("Data")
    if not data:
        return
    schemes = ["base64", "base32", "base58", "hex", "binary"] if scheme == "auto" else [scheme]
    for name in schemes:
        try:
            if mode == "encode":
                print(f"  {name}: {_codec_encode(name, data)}")
            else:
                print(f"  {name}: {_codec_decode(name, data)}")
        except Exception as e:
            if scheme != "auto":
                print(f"  Error: {e}")


def url_tool(c=None):
    import urllib.parse
    mode = _ask("Mode (encode/decode)").lower()
    data = _ask("Data")
    if not data:
        return
    out = urllib.parse.quote(data) if mode == "encode" else urllib.parse.unquote(data)
    print(f"  {out}")


def json_format(c=None):
    data = _ask("JSON")
    if not data:
        return
    try:
        print(json.dumps(json.loads(data), indent=2))
    except Exception as e:
        print(f"  Invalid JSON: {e}")


def _ulid():
    ms = int(time.time() * 1000)
    ts = ""
    for _ in range(10):
        ts = CROCKFORD[ms % 32] + ts
        ms //= 32
    rand = "".join(CROCKFORD[b % 32] for b in os.urandom(16))
    return ts + rand


def id_gen(c=None):
    kind = _ask("Type (uuid/ulid/both, default both)").lower() or "both"
    raw = _ask("Count (default 5)")
    count = int(raw) if raw.isdigit() else 5
    for _ in range(max(1, min(count, 100))):
        if kind == "uuid":
            print(f"  {uuid.uuid4()}")
        elif kind == "ulid":
            print(f"  {_ulid()}")
        else:
            print(f"  {uuid.uuid4()}   {_ulid()}")


def string_analyzer(c=None):
    import math
    from collections import Counter
    data = _ask("String")
    if not data:
        return
    counts = Counter(data)
    entropy = -sum((n / len(data)) * math.log2(n / len(data)) for n in counts.values())
    print(f"  Length: {len(data)}")
    print(f"  Unique chars: {len(counts)}")
    print(f"  Entropy: {max(0.0, entropy):.2f} bits/char")


def mac_lookup(c=None):
    mac = _ask("MAC address")
    if not mac:
        return
    prefix = re.sub(r"[:.-]", "", mac).upper()[:6]
    print(f"  OUI: {prefix}")
    print(f"  {DIM}https://macvendors.com/{mac}{RESET}")


def hash_identifier(c=None):
    h = _ask("Hash")
    if not h:
        return
    h = h.strip()
    if h.startswith("$2"):
        guesses = ["bcrypt"]
    elif h.startswith("$argon2"):
        guesses = ["Argon2"]
    elif h.startswith("$pbkdf2"):
        guesses = ["PBKDF2"]
    elif re.fullmatch(r"[a-fA-F0-9]+", h):
        guesses = {
            32: ["MD5", "NTLM", "MD4"],
            40: ["SHA-1", "MySQL5 (without prefix)"],
            56: ["SHA-224"],
            64: ["SHA-256", "SHA3-256", "BLAKE2s"],
            96: ["SHA-384"],
            128: ["SHA-512", "SHA3-512", "Whirlpool"],
        }.get(len(h), [])
    else:
        guesses = []
    print(f"  Length: {len(h)}")
    print(f"  Candidates: {', '.join(guesses) if guesses else 'unknown'}")


def xor_brute(c=None):
    raw_hex = _ask("Hex ciphertext")
    if not raw_hex:
        return
    try:
        raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", raw_hex))
    except ValueError:
        print("  Bad hex.")
        return
    common = " etaoinshrdlu"
    scored = []
    for key in range(256):
        plain = bytes(byte ^ key for byte in raw)
        if any(not (32 <= byte < 127 or byte in (9, 10, 13)) for byte in plain):
            continue
        text = plain.decode("ascii", "ignore")
        score = sum(3 if ch in common else 2 if ch.isalpha()
                    else 1 if ch.isalnum() or ch in " .,!?'\"-_"
                    else 0 for ch in text.lower())
        scored.append((score, key, text))
    scored.sort(reverse=True)
    for score, key, text in scored[:10]:
        print(f"  key=0x{key:02x}: {text}")
    if not scored:
        print("  No fully printable single-byte key.")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt_tool(c=None):
    mode = _ask("Mode (decode/sign)").lower() or "decode"
    if mode == "sign":
        secret = _ask("HS256 secret")
        payload_raw = _ask('Payload JSON (e.g. {"sub":"admin"})')
        try:
            payload = json.loads(payload_raw)
        except Exception as e:
            print(f"  Bad JSON: {e}")
            return
        header = {"alg": "HS256", "typ": "JWT"}
        signing_input = (_b64u(json.dumps(header, separators=(",", ":")).encode())
                         + "." + _b64u(json.dumps(payload, separators=(",", ":")).encode()))
        sig = hmac_mod.new(secret.encode(), signing_input.encode(),
                           hashlib.sha256).digest()
        print(f"  {signing_input}.{_b64u(sig)}")
        return
    token = _ask("JWT")
    if not token:
        return
    try:
        parts = token.split(".")
        for label, chunk in (("Header", parts[0]), ("Payload", parts[1])):
            raw = chunk + "=" * (-len(chunk) % 4)
            data = json.loads(base64.urlsafe_b64decode(raw))
            print(f"  {label}: {json.dumps(data, indent=2)}")
        if len(parts) > 2:
            print(f"  Signature: {parts[2]}")
    except Exception as e:
        print(f"  Error: {e}")


def hmac_tool(c=None):
    algo = _ask("Algorithm (md5/sha1/sha256/sha512)").lower() or "sha256"
    key = _ask("Key")
    message = _ask("Message")
    try:
        print(f"  {hmac_mod.new(key.encode(), message.encode(), algo).hexdigest()}")
    except Exception as e:
        print(f"  Error: {e}")


def password_mutator(c=None):
    base = _ask("Base word")
    if not base:
        return
    variants = {base, base.lower(), base.upper(), base.capitalize(), base[::-1]}
    leet = "".join(LEET.get(ch.lower(), ch) for ch in base)
    variants.update({leet, leet.capitalize()})
    for suffix in ("1", "123", "!", "2024", "2025", "2026", "@123", "#1"):
        variants.add(base + suffix)
        variants.add(base.capitalize() + suffix)
    for variant in sorted(variants):
        print(f"  {variant}")


TOOLS = [
    ("Hash Cracker (wordlist)", hash_crack),
    ("Password Generator", pwgen),
    ("Password Strength Checker", pw_strength),
    ("Text Codec", text_codec),
    ("URL Encoder/Decoder", url_tool),
    ("JSON Formatter", json_format),
    ("ID Generator", id_gen),
    ("String Analyzer", string_analyzer),
    ("MAC Address Lookup", mac_lookup),
    ("Hash Identifier", hash_identifier),
    ("XOR Single-Byte Brute", xor_brute),
    ("JWT Toolkit", jwt_tool),
    ("HMAC Tool", hmac_tool),
    ("Password Mutator", password_mutator),
]

HELP = {
    'Hash Cracker (wordlist)': 'dictionary attack on a hash',
    'Password Generator': 'crypto-random password',
    'Password Strength Checker': 'score 0-6',
    'Text Codec': 'base64/base32/base58/hex/binary both ways',
    'URL Encoder/Decoder': 'percent-encoding both ways',
    'JSON Formatter': 'pretty-print JSON',
    'ID Generator': 'UUID v4 and/or ULID',
    'String Analyzer': 'length and entropy',
    'MAC Address Lookup': 'OUI prefix',
    'Hash Identifier': 'guess algo from length',
    'XOR Single-Byte Brute': 'printable single-byte keys',
    'JWT Toolkit': 'decode or HS256-sign a token',
    'HMAC Tool': 'md5/sha1/sha256/sha512',
    'Password Mutator': 'leet + suffix variants',
}
