"""CTF: classic encodings and quick transforms."""
from __future__ import annotations

from ._prompt import ask as _prompt_ask, ask_raw as _prompt_raw

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "!": "-.-.--", "/": "-..-.", "-": "-....-", "(": "-.--.", ")": "-.--.-",
    "@": ".--.-.", ":": "---...", "'": ".----.", '"': ".-..-.",
}
MORSE_REV = {value: key for key, value in MORSE.items()}


def _ask(label):
    return _prompt_ask(label)


def _get(label):
    return _prompt_raw(label)


def caesar_brute(c=None):
    text = _get("Ciphertext")
    if not text:
        return
    for shift in range(1, 26):
        out = ""
        for ch in text:
            if ch.isalpha():
                base = ord("A") if ch.isupper() else ord("a")
                out += chr((ord(ch) - base - shift) % 26 + base)
            else:
                out += ch
        print(f"  [{shift:>2}] {out}")


def morse_codec(c=None):
    mode = _ask("Mode (encode/decode)").lower()
    data = _get("Data")
    if not data:
        return
    if mode == "encode":
        tokens = []
        for ch in data.upper():
            tokens.append("/" if ch == " " else MORSE.get(ch, "?"))
        print("  " + " ".join(tokens))
    else:
        out = ""
        for token in data.split():
            if token == "/":
                out += " "
            else:
                out += MORSE_REV.get(token, "?")
        print("  " + out)


def zero_width_stego(c=None):
    mode = _ask("Mode (encode/decode)").lower()
    if mode == "encode":
        carrier = _ask("Carrier text (or blank)")
        secret = _get("Secret")
        bits = "".join(f"{byte:08b}" for byte in secret.encode())
        payload = "".join("\u200b" if bit == "0" else "\u200c" for bit in bits)
        print(f"  {carrier}{payload}")
    else:
        data = _get("Text containing zero-width payload")
        bits = "".join("0" if ch == "\u200b" else "1"
                       for ch in data if ch in ("\u200b", "\u200c"))
        chars = [int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)]
        print(f"  {bytes(chars).decode('utf-8', 'ignore')}")


def html_entity_codec(c=None):
    import html
    mode = _ask("Mode (encode/decode)").lower()
    data = _get("Data")
    if not data:
        return
    if mode == "encode":
        print(f"  Named:   {html.escape(data)}")
        print(f"  Numeric: {''.join(f'&#{ord(ch)};' for ch in data)}")
    else:
        print(f"  {html.unescape(data)}")


def punycode_converter(c=None):
    mode = _ask("Mode (encode/decode)").lower()
    data = _ask("Domain or label")
    if not data:
        return
    try:
        out = []
        for label in data.split("."):
            if mode == "encode":
                if any(ord(ch) > 127 for ch in label):
                    out.append("xn--" + label.encode("punycode").decode())
                else:
                    out.append(label)
            else:
                if label.lower().startswith("xn--"):
                    out.append(label[4:].encode().decode("punycode"))
                else:
                    out.append(label)
        print(f"  {'.'.join(out)}")
    except Exception as e:
        print(f"  Error: {e}")


TOOLS = [
    ("Caesar Brute Force", caesar_brute),
    ("Morse Codec", morse_codec),
    ("Zero-Width Stego", zero_width_stego),
    ("HTML Entity Codec", html_entity_codec),
    ("Punycode Converter", punycode_converter),
]

HELP = {
    'Caesar Brute Force': 'all 25 shifts',
    'Morse Codec': 'encode or decode',
    'Zero-Width Stego': 'hide text in ZW chars',
    'HTML Entity Codec': 'named and numeric',
    'Punycode Converter': 'unicode <-> xn--',
}
