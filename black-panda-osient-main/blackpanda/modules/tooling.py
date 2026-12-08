"""Proxy scraping and Python source obfuscation.

Both tools are offline-friendly: the scraper only reads public plain-text
lists, and the obfuscator never executes the file it rewrites.
"""

from __future__ import annotations

import ast
import base64
import builtins
import hashlib
import io
import re
import socket
import tokenize
import urllib.error
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .. import httpclient
from ..colors import BOLD, DIM, G, R, RESET, W
from ._prompt import ask

# --------------------------------------------------------------------------- #
# shared output
# --------------------------------------------------------------------------- #

PROXY_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?![\d.])")

SOURCES = {
    "http": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
        "https://www.proxy-list.download/api/v1/get?type=http",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http"
        "&timeout=10000&country=all&ssl=all&anonymity=all",
    ],
    "socks4": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
        "https://www.proxy-list.download/api/v1/get?type=socks4",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4"
        "&timeout=10000&country=all",
    ],
    "socks5": [
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://www.proxy-list.download/api/v1/get?type=socks5",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5"
        "&timeout=10000&country=all",
    ],
}

TYPES = ("http", "socks4", "socks5", "all")
YES = ("y", "yes", "true", "1")
NO = ("n", "no", "false", "0")


def _head(text):
    print(f"\n{BOLD}{text}{RESET}")


def _row(label, value):
    print(f"  {DIM}{label:<20}{RESET}{value}")


def _ok(text):
    print(f"  {G}{text}{RESET}")


def _bad(text):
    print(f"  {R}{text}{RESET}")


def _note(text):
    print(f"  {DIM}{text}{RESET}")


def _yes(value):
    return (value or "").strip().lower() in YES


def _no(value):
    return (value or "").strip().lower() in NO


def _choice(label, options, default):
    return ask(label, default, kind="option",
               check=lambda value: value.lower() in options)


def _out_dir(cfg, sub):
    root = Path((cfg or {}).get("out", "./output")).expanduser()
    path = root / sub
    path.mkdir(parents=True, exist_ok=True)
    return path


def _valid_proxy(host, port):
    if not 1 <= int(port) <= 65535:
        return False
    return all(0 <= int(part) <= 255 for part in host.split("."))


def _extract(text, seen):
    found = []
    for host, port in PROXY_RE.findall(text or ""):
        if not _valid_proxy(host, port):
            continue
        entry = f"{host}:{int(port)}"
        if entry in seen:
            continue
        seen.add(entry)
        found.append(entry)
    return found


def _fetch(url, timeout):
    try:
        body, _headers, status = httpclient.get(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        return "", exc.code
    except Exception as exc:
        return "", str(exc)
    if status != 200:
        return "", status
    return body.decode("utf-8", "ignore"), status


def _probe(entry, timeout):
    host, port = entry.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return entry
    except Exception:
        return None


def proxy_scraper(c=None):
    cfg = c or {}
    kind = _choice("proxy type (http/socks4/socks5/all)", TYPES, "all")
    limit = ask("how many proxies to keep", "200")
    validate = _choice("check them with a tcp connect? (yes/no)", YES + NO, "no")
    timeout = ask("timeout seconds", str(cfg.get("timeout", 8)))
    extra = ask("extra source url (blank = built-in lists)")

    wanted = list(TYPES[:-1]) if kind == "all" else [kind]
    urls = []
    for name in wanted:
        urls.extend((name, url) for url in SOURCES[name])
    if extra:
        urls.append((kind if kind != "all" else "http", extra))

    _head(f"scraping {len(urls)} source(s)")
    seen = set()
    collected = {}
    for name, url in urls:
        text, status = _fetch(url, int(timeout))
        found = _extract(text, seen)
        collected.setdefault(name, []).extend(found)
        host = url.split("/")[2] if "//" in url else url
        if status == 200:
            _row(host, f"+{len(found)}")
        else:
            _row(host, f"{R}failed ({status}){RESET}")

    entries = []
    for name in wanted:
        entries.extend((name, item) for item in collected.get(name, []))
    if not entries:
        _bad("no proxies found - every source failed or returned nothing")
        return
    _row("scraped", len(entries))

    cap = int(limit)
    if len(entries) > cap:
        entries = entries[:cap]

    if _yes(validate):
        _head(f"checking {len(entries)} proxy/proxies")
        workers = max(1, int(cfg.get("threads", 64)))
        alive = []
        done = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_probe, entry, int(timeout)): (name, entry)
                       for name, entry in entries}
            for future in as_completed(futures):
                name, entry = futures[future]
                done += 1
                if done % 25 == 0 or done == len(entries):
                    print(f"\r  {DIM}checked {done}/{len(entries)}{RESET}",
                          end="", flush=True)
                result = future.result()
                if result:
                    alive.append((name, result))
        print()
        _row("alive", len(alive))
        entries = alive
        if not entries:
            _bad("none of the proxies accepted a tcp connection")
            return

    lines = [f"{name}://{entry}" if kind == "all" else entry
             for name, entry in entries]
    path = _out_dir(cfg, "proxies") / f"{kind}-{len(lines)}.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _ok(f"saved {len(lines)} proxy/proxies to {path}")
    for line in lines[:10]:
        print(f"  {W}{line}{RESET}")
    if len(lines) > 10:
        _note(f"... {len(lines) - 10} more in the file")


# --------------------------------------------------------------------------- #
# python obfuscator
# --------------------------------------------------------------------------- #

KEEP = {"main", "setup", "run", "self", "cls", "args", "kwargs", "init"}
YES_NO = YES + NO


def _imported_names(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
    return names


def _module_names(tree):
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                for item in ast.walk(target):
                    if isinstance(item, ast.Name):
                        names.add(item.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _string_blob(source):
    """Every string literal and comment, used to avoid dynamic lookups."""
    pieces = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type in (tokenize.STRING, tokenize.COMMENT):
                pieces.append(token.string)
    except (tokenize.TokenError, IndentationError):
        return source
    return "\n".join(pieces)


def _new_name(index, taken):
    while True:
        digest = hashlib.sha1(f"blackpanda-{index}".encode()).hexdigest()[:8]
        candidate = f"_0x{digest}"
        if candidate not in taken:
            taken.add(candidate)
            return candidate
        index += 1


def _candidates(tree, source):
    imported = _imported_names(tree)
    names = _module_names(tree)
    strings = _string_blob(source)
    protected = set(dir(builtins)) | KEEP | {"__name__", "__file__", "__doc__"}
    chosen = []
    for name in sorted(names):
        if name.startswith("__") or name.endswith("__"):
            continue
        if name in imported or name in protected:
            continue
        if not name.isidentifier() or name.startswith("_"):
            continue
        if re.search(rf"\b{re.escape(name)}\b", strings):
            continue
        chosen.append(name)
    return chosen


def _rename(source, mapping):
    """Rewrite NAME tokens in place, leaving attributes/imports/kwargs alone.

    Positions are spliced into the original text instead of being re-rendered,
    so comments, blank lines and line endings survive untouched.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError) as exc:
        raise ValueError(f"cannot tokenise: {exc}") from exc

    lines = source.splitlines(keepends=True)
    edits = {}
    previous = ""
    for index, token in enumerate(tokens):
        if token.type != tokenize.NAME:
            if token.string.strip():
                previous = token.string
            continue
        if token.string not in mapping:
            previous = token.string
            continue
        following = ""
        for later in tokens[index + 1:]:
            if later.type in (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                              tokenize.DEDENT, tokenize.COMMENT):
                continue
            following = later.string
            break
        skip = (previous == "." or previous in ("import", "as", "from")
                or (following == "=" and previous in ("(", ",", "**")))
        if not skip:
            row, start = token.start
            end_row, end = token.end
            if row == end_row:
                edits.setdefault(row - 1, []).append(
                    (start, end, mapping[token.string]))
        previous = token.string

    for row, items in edits.items():
        line = lines[row]
        for start, end, replacement in sorted(items, reverse=True):
            line = line[:start] + replacement + line[end:]
        lines[row] = line
    return "".join(lines)


def _verify(original, rewritten):
    try:
        compile(rewritten, "<obfuscated>", "exec")
    except SyntaxError as exc:
        raise ValueError(f"rewritten source does not compile: {exc}") from exc
    before = ast.parse(original)
    after = ast.parse(rewritten)
    if len(list(ast.walk(before))) != len(list(ast.walk(after))):
        raise ValueError("rewritten source changed shape")
    old = sorted(n.value for n in ast.walk(before)
                 if isinstance(n, ast.Constant) and isinstance(n.value, str))
    new = sorted(n.value for n in ast.walk(after)
                 if isinstance(n, ast.Constant) and isinstance(n.value, str))
    if old != new:
        raise ValueError("rewritten source changed a string literal")


def _wrap(source):
    blob = base64.b64encode(zlib.compress(source.encode("utf-8"), 9)).decode()
    chunks = [blob[index:index + 76] for index in range(0, len(blob), 76)]
    body = "\n".join(f'    "{chunk}"' for chunk in chunks)
    return ("import base64 as _b64, zlib as _zlib\n"
            "_src = _zlib.decompress(_b64.b64decode(\n"
            f"{body}\n)).decode(\"utf-8\")\n"
            "exec(compile(_src, \"<obfuscated>\", \"exec\"),\n"
            "     {\"__name__\": \"__main__\"})\n")


def python_obfuscator(c=None):
    cfg = c or {}
    raw = ask("python file path")
    path = Path(raw).expanduser()
    try:
        source = path.read_text(encoding="utf-8")
    except Exception as exc:
        _bad(f"cannot read {path}: {exc}")
        return
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        _bad(f"please enter a valid python file ({exc.msg}, line {exc.lineno})")
        return

    rename = _choice("rename identifiers? (yes/no)", YES_NO, "yes")
    wrap = _choice("base64 + zlib wrapper? (yes/no)", YES_NO, "no")
    out_raw = ask("output file path (blank = auto)", kind="output path",
                  check=lambda value: not Path(value).expanduser().is_dir())

    _head(f"obfuscating {path.name}")
    _row("size", f"{len(source):,} bytes")
    _row("lines", len(source.splitlines()))

    result = source
    mapping = {}
    if _yes(rename):
        names = _candidates(tree, source)
        taken = set(names)
        mapping = {name: _new_name(index, taken)
                   for index, name in enumerate(names)}
        try:
            result = _rename(source, mapping)
            _verify(source, result)
        except ValueError as exc:
            _bad(str(exc))
            return
        _row("renamed", len(mapping))
        for name, alias in list(mapping.items())[:6]:
            print(f"    {DIM}{name:<22}{RESET}-> {W}{alias}{RESET}")
        if len(mapping) > 6:
            _note(f"... {len(mapping) - 6} more")
    else:
        _note("identifier renaming skipped")

    if _yes(wrap):
        result = _wrap(result)
        _row("wrapper", "base64 + zlib")

    if out_raw:
        target = Path(out_raw).expanduser()
    else:
        target = _out_dir(cfg, "obfuscated") / f"{path.stem}.obf.py"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(result, encoding="utf-8")
    except Exception as exc:
        _bad(f"cannot write {target}: {exc}")
        return
    _row("output", str(target))
    _row("new size", f"{len(result):,} bytes")
    _ok("done - the original file was not modified")
    _note("keep a copy of the source; renaming is one-way without it")


TOOLS = [
    ("Proxy Scraper", proxy_scraper),
    ("Python Obfuscator", python_obfuscator),
]

HELP = {
    "Proxy Scraper": "collect http/socks proxies, optional tcp check",
    "Python Obfuscator": "rename identifiers and optionally wrap the file",
}
