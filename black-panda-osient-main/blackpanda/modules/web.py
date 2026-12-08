"""Web utilities: cloning, endpoint discovery, fingerprinting and timing."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qsl, urljoin, urlparse

from ..colors import BOLD, G, R, RESET, Y
from ._prompt import ask as _prompt_ask
from ..httpclient import UA, get, head, request
from ..netutil import resolve
from ..utils import human_size, read_text

SUB_WORDS = ["www", "mail", "ftp", "dev", "test", "staging", "api", "blog",
             "shop", "admin", "vpn", "remote", "git", "cpanel", "webmail",
             "ns1", "ns2", "mx", "autodiscover"]

SWAGGER_PATHS = ["/swagger.json", "/swagger/v1/swagger.json", "/openapi.json",
                 "/api-docs", "/v2/api-docs", "/docs", "/openapi.yaml"]

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/gql", "/v1/graphql", "/query"]


def _ask(label):
    return _prompt_ask(label)


def _norm(u):
    return u if u.startswith(("http://", "https://")) else "http://" + u


def _probe(urls, workers=16):
    def chk(u):
        try:
            _, _, code = get(u, timeout=4)
            return (u, code) if code in (200, 204, 301, 302, 401, 403) else None
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return [r for r in ex.map(chk, urls) if r]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_once(url):
    """GET without following redirects; returns (code, headers)."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.getcode(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


def cloner(c=None):
    url = _norm(_ask("URL to clone"))
    if not url:
        return
    out = _ask("Output dir (default ./clone)") or "./clone"
    try:
        os.makedirs(out, exist_ok=True)
        body, _, _ = get(url, timeout=15)
        path = os.path.join(out, "index.html")
        with open(path, "wb") as f:
            f.write(body)
        print(f"  Saved {path} ({human_size(len(body))})")
    except Exception as e:
        print(f"  Failed: {e}")


def subdomain(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    wordlist = _ask("Wordlist file (enter for built-in)")
    words = SUB_WORDS
    if wordlist:
        try:
            words = [x.strip() for x in read_text(wordlist).splitlines() if x.strip()]
        except Exception:
            print("  Using built-in list.")

    def check(word):
        ip = resolve(f"{word}.{domain}")
        return (f"{word}.{domain}", ip) if ip else None

    with ThreadPoolExecutor(max_workers=32) as ex:
        hits = [r for r in ex.map(check, words) if r]
    for sub, ip in hits:
        print(f"  {G}{sub}{RESET}: {ip}")
    print(f"  Found {len(hits)}.")


def cors_scan(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        _, headers, _ = request(url, method="OPTIONS",
                                headers={"Origin": "https://evil.example"},
                                timeout=8)
        acao = headers.get("Access-Control-Allow-Origin", "none")
        acac = headers.get("Access-Control-Allow-Credentials", "false")
        print(f"  Allow-Origin: {acao}")
        print(f"  Allow-Credentials: {acac}")
        if acao in ("*", "https://evil.example"):
            print(f"  {R}CORS misconfiguration detected.{RESET}")
        else:
            print("  Origin not reflected.")
    except Exception as e:
        print(f"  Error: {e}")


def redirect_chain(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    print(f"{BOLD}Redirect chain{RESET}")
    seen = set()
    for _ in range(10):
        if url in seen:
            print("  loop detected")
            break
        seen.add(url)
        try:
            code, headers = _fetch_once(url)
        except Exception as e:
            print(f"  Error: {e}")
            return
        print(f"  [{code}] {url}")
        location = headers.get("Location")
        if not location or code < 300 or code >= 400:
            break
        url = urljoin(url, location)


def form_extractor(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        body, _, _ = get(url, timeout=10)
        text = body.decode("utf-8", "ignore")
        forms = re.findall(r"<form[\s\S]*?</form>", text, re.I)
        if not forms:
            print("  No forms found.")
            return
        for i, form in enumerate(forms, 1):
            action = re.search(r'action=["\']([^"\']*)["\']', form, re.I)
            method = re.search(r'method=["\']([^"\']*)["\']', form, re.I)
            names = re.findall(r'name=["\']([^"\']+)["\']', form, re.I)
            print(f"  Form {i}: {method.group(1).upper() if method else 'GET'} "
                  f"{action.group(1) if action else '(self)'}")
            print(f"    fields: {', '.join(names) if names else 'none'}")
    except Exception as e:
        print(f"  Error: {e}")


def favicon_hash(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    parts = urlparse(url)
    base = f"{parts.scheme}://{parts.netloc}"
    for path in ("/favicon.ico", "/favicon.png"):
        try:
            body, _, code = get(base + path, timeout=8)
            if code == 200 and body:
                print(f"  {path}  {human_size(len(body))}")
                print(f"  MD5:    {hashlib.md5(body).hexdigest()}")
                print(f"  SHA256: {hashlib.sha256(body).hexdigest()}")
                return
        except Exception:
            pass
    print("  No favicon found.")


def sourcemap_detector(c=None):
    url = _norm(_ask("URL (page or JS file)"))
    if not url:
        return
    test = [url if url.endswith(".map") else url + ".map"]
    try:
        body, _, _ = get(url, timeout=8)
        text = body.decode("utf-8", "ignore")
        for match in re.findall(r"sourceMappingURL=([^\s*]+)", text):
            test.append(urljoin(url, match))
    except Exception:
        pass
    found = 0
    for candidate in dict.fromkeys(test):
        try:
            body, _, code = get(candidate, timeout=8)
            if code == 200 and body.strip().startswith(b"{"):
                print(f"  {R}[source map]{RESET} {candidate} ({human_size(len(body))})")
                found += 1
        except Exception:
            pass
    if not found:
        print("  No source map exposed.")


def swagger_finder(c=None):
    url = _norm(_ask("Base URL"))
    if not url:
        return
    base = url.rstrip("/")
    hits = _probe([base + path for path in SWAGGER_PATHS])
    for path, code in hits:
        print(f"  {G}[{code}]{RESET} {path}")
    if not hits:
        print("  No spec found.")


def graphql_detector(c=None):
    url = _norm(_ask("Base URL"))
    if not url:
        return
    base = url.rstrip("/")
    query = json.dumps({"query": "{__typename}"}).encode()
    found = 0
    for path in GRAPHQL_PATHS:
        target = base + path
        try:
            body, _, code = request(target, method="POST",
                                    headers={"Content-Type": "application/json"},
                                    body=query, timeout=6)
            text = body.decode("utf-8", "ignore")
            if code in (200, 400) and ("data" in text or "errors" in text):
                print(f"  {G}[graphql]{RESET} {target} -> {code}")
                found += 1
        except Exception:
            pass
    if not found:
        print("  No GraphQL endpoint responded.")


def header_diff(c=None):
    a = _norm(_ask("URL A"))
    b = _norm(_ask("URL B"))
    if not a or not b:
        return
    try:
        _, ha, _ = head(a, timeout=8)
        _, hb, _ = head(b, timeout=8)
    except Exception as e:
        print(f"  Error: {e}")
        return
    for key in sorted(set(ha) | set(hb)):
        va, vb = ha.get(key, "-"), hb.get(key, "-")
        if va != vb:
            print(f"  {Y}{key}{RESET}")
            print(f"    A: {va}")
            print(f"    B: {vb}")


def http2_check(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    parts = urlparse(url)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not host:
        print("  Bad URL.")
        return
    print(f"{BOLD}HTTP/2 negotiation for {host}:{port}{RESET}")
    if parts.scheme != "https":
        print(f"  {Y}Not HTTPS{RESET} - ALPN needs TLS. Try the https:// URL.")
        return
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                proto = ss.selected_alpn_protocol()
        if proto == "h2":
            print(f"  {G}HTTP/2 supported{RESET}  (ALPN: h2)")
        else:
            print(f"  HTTP/2 not offered  (ALPN: {proto or 'none'})")
    except Exception as e:
        print(f"  Error: {e}")


def url_analyzer(c=None):
    raw = _ask("URL")
    if not raw:
        return
    parts = urlparse(raw if "://" in raw else "http://" + raw)
    try:
        port = parts.port
    except ValueError:
        port = "invalid"
    print(f"{BOLD}URL breakdown{RESET}")
    print(f"  Scheme:   {parts.scheme or '-'}")
    print(f"  Userinfo: {parts.username or '-'}"
          f"{(':' + '*' * len(parts.password)) if parts.password else ''}")
    print(f"  Host:     {parts.hostname or '-'}")
    print(f"  Port:     {port or ('443' if parts.scheme == 'https' else '80')}")
    print(f"  Path:     {parts.path or '/'}")
    print(f"  Fragment: {parts.fragment or '-'}")
    query = parse_qsl(parts.query, keep_blank_values=True)
    if query:
        print(f"  Query ({len(query)}):")
        for key, value in query:
            print(f"    {key} = {value}")
    else:
        print("  Query:    -")
    print(f"  Segments: {len([p for p in parts.path.split('/') if p])}")
    print(f"  Length:   {len(raw)} chars")


def response_timer(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    raw = _ask("Samples (default 5)")
    count = int(raw) if raw.isdigit() else 5
    count = max(1, min(count, 50))
    print(f"{BOLD}Timing {url} x{count}{RESET}")
    times = []
    for i in range(count):
        start = time.perf_counter()
        try:
            _, _, code = get(url, timeout=15)
            ms = (time.perf_counter() - start) * 1000
            times.append(ms)
            print(f"  {i + 1:>2}. [{code}] {ms:8.1f} ms")
        except Exception as e:
            print(f"  {i + 1:>2}. error: {e}")
    if times:
        avg = sum(times) / len(times)
        print(f"  min {min(times):.1f}  avg {avg:.1f}  max {max(times):.1f} ms")


TOOLS = [
    ("Website Cloner", cloner),
    ("Subdomain Finder", subdomain),
    ("CORS Misconfiguration Scanner", cors_scan),
    ("Redirect Chain Tracer", redirect_chain),
    ("Form Extractor", form_extractor),
    ("Favicon Fingerprint", favicon_hash),
    ("Source Map Detector", sourcemap_detector),
    ("Swagger / OpenAPI Finder", swagger_finder),
    ("GraphQL Endpoint Detector", graphql_detector),
    ("HTTP Header Diff", header_diff),
    ("HTTP/2 Checker", http2_check),
    ("URL Analyzer", url_analyzer),
    ("Response Timer", response_timer),
]

HELP = {
    'Website Cloner': 'save page HTML',
    'Subdomain Finder': 'wordlist subdomain resolve',
    'CORS Misconfiguration Scanner': 'evil-origin OPTIONS check',
    'Redirect Chain Tracer': 'follow up to 10 hops',
    'Form Extractor': 'forms, methods, fields',
    'Favicon Fingerprint': 'MD5/SHA256 of favicon',
    'Source Map Detector': '.map and sourceMappingURL',
    'Swagger / OpenAPI Finder': 'common spec paths',
    'GraphQL Endpoint Detector': '__typename probe',
    'HTTP Header Diff': "diff two URLs' headers",
    'HTTP/2 Checker': 'ALPN h2 negotiation',
    'URL Analyzer': 'parse URL components',
    'Response Timer': 'latency min/avg/max',
}
