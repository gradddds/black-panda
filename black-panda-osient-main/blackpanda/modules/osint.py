"""OSINT: public-data lookups, DNS/WHOIS, certificates and web footprinting."""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time
import webbrowser
from urllib.parse import quote, urlparse

from ..colors import BOLD, DIM, G, R, RESET, Y
from ._prompt import ask as _prompt_ask
from ..httpclient import get, get_json
from ..netutil import resolve, reverse_dns
from ..utils import md5_str

DORKS = {
    "1": ("Admin panels", 'inurl:admin OR inurl:login OR inurl:dashboard'),
    "2": ("Exposed documents", "filetype:pdf OR filetype:xls OR filetype:sql"),
    "3": ("Directory listing", 'intitle:"index of"'),
    "4": ("Config leaks", 'inurl:config OR inurl:.env OR inurl:setup'),
    "5": ("Cameras", "inurl:view/index.shtml OR inurl:ViewerFrame"),
    "6": ("SQL errors", 'intext:"sql syntax" OR intext:"mysql_fetch"'),
    "7": ("Login portals", "inurl:signin OR inurl:auth OR inurl:portal"),
    "8": ("Paste leaks", "site:pastebin.com"),
}

DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com",
              "tempmail.com", "throwaway.email", "yopmail.com",
              "sharklasers.com", "trashmail.com"}

SITES = [
    ("GitHub", "https://github.com/{}"),
    ("Twitter/X", "https://x.com/{}"),
    ("Instagram", "https://www.instagram.com/{}/"),
    ("Reddit", "https://www.reddit.com/user/{}/"),
    ("TikTok", "https://www.tiktok.com/@{}"),
    ("YouTube", "https://www.youtube.com/@{}"),
    ("Twitch", "https://www.twitch.tv/{}"),
    ("Pinterest", "https://www.pinterest.com/{}/"),
    ("Medium", "https://medium.com/@{}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("Steam", "https://steamcommunity.com/id/{}"),
    ("Keybase", "https://keybase.io/{}"),
]

PROVIDER_CIDRS = {
    "AWS": ["3.0.0.0/9", "13.32.0.0/15", "18.0.0.0/8", "34.192.0.0/10",
            "52.0.0.0/8", "54.0.0.0/8", "99.77.0.0/16"],
    "GCP": ["34.64.0.0/10", "35.184.0.0/13", "104.154.0.0/15", "142.250.0.0/15"],
    "Azure": ["13.64.0.0/11", "20.0.0.0/8", "40.64.0.0/10", "52.96.0.0/12"],
    "Cloudflare": ["104.16.0.0/13", "172.64.0.0/13", "188.114.96.0/20"],
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Frame-Options": "XFO",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "Referrer",
    "Permissions-Policy": "Permissions",
    "Cross-Origin-Opener-Policy": "COOP",
}

WELL_KNOWN = [
    ("/robots.txt", "robots.txt"),
    ("/sitemap.xml", "sitemap.xml"),
    ("/.well-known/security.txt", "security.txt"),
]


def _ask(label):
    return _prompt_ask(label)


def _norm(u):
    return u if u.startswith(("http://", "https://")) else "http://" + u


def _name(seq):
    if not seq:
        return "-"
    return ", ".join(f"{key}={value}" for item in seq for key, value in item)


def dork(c=None):
    print(f"{BOLD}Dork templates:{RESET}")
    for key, (name, query) in DORKS.items():
        print(f"  [{key}] {name}: {DIM}{query}{RESET}")
    choice = _ask("Choose or type a custom query")
    query = DORKS.get(choice, (None, choice))[1]
    if not query:
        print("No query.")
        return
    site = _ask("Restrict to site (optional)")
    if site:
        query = f"site:{site} {query}"
    url = "https://www.google.com/search?q=" + quote(query)
    print(f"  Query: {query}")
    print(f"  {DIM}{url}{RESET}")
    try:
        webbrowser.open(url)
    except Exception:
        pass


def wallet(c=None):
    address = _ask("Wallet address")
    if not address:
        return
    if address.startswith("0x") and len(address) == 42:
        chain = "Ethereum/BSC/Polygon"
        url = f"https://etherscan.io/address/{address}"
    elif address.startswith(("1", "3", "bc1")):
        chain = "Bitcoin"
        url = f"https://blockchain.com/btc/address/{address}"
    elif address.startswith("T") and len(address) == 34:
        chain = "Tron"
        url = f"https://tronscan.org/#/address/{address}"
    else:
        chain, url = "Unknown", ""
    print(f"  Chain: {chain}")
    if url:
        print(f"  {DIM}{url}{RESET}")
        try:
            webbrowser.open(url)
        except Exception:
            pass


def username(c=None):
    handle = _ask("Username").lstrip("@")
    if not handle:
        return
    print(f"{BOLD}Checking {len(SITES)} platforms for '{handle}'{RESET}")
    shown = 0
    for name, template in SITES:
        url = template.format(handle)
        try:
            _, _, code = get(url, timeout=5)
            if code == 200:
                print(f"  {G}[+]{RESET} {name}: {DIM}{url}{RESET}")
                shown += 1
        except Exception:
            pass
    print(f"  Found on {shown} platform(s).")


def email_intel(c=None):
    email = _ask("Email address")
    if "@" not in email:
        print("Invalid email.")
        return
    local, domain = email.split("@", 1)
    syntax = bool(re.fullmatch(
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", email))
    print(f"{BOLD}{email}{RESET}")
    print(f"  Syntax:      {'valid' if syntax else 'invalid'}")
    print(f"  Local part:  {local}")
    print(f"  Domain:      {domain}")
    print(f"  Disposable:  {'yes' if domain.lower() in DISPOSABLE else 'no'}")
    try:
        import dns.resolver
        mxs = sorted(str(r.exchange).rstrip(".")
                     for r in dns.resolver.resolve(domain, "MX", lifetime=6))
        print(f"  MX:          {', '.join(mxs) if mxs else 'none'}")
    except Exception:
        print("  MX:          unavailable (dnspython not installed?)")
    print(f"  Gravatar:    {DIM}https://www.gravatar.com/{md5_str(email.strip().lower())}{RESET}")
    print(f"  Breach check:{DIM} https://haveibeenpwned.com/account/{quote(email)}{RESET}")
    print(f"  Domain WHOIS:{DIM} https://who.is/whois/{domain}{RESET}")


def ip_intel(c=None):
    raw = _ask("IP address or host")
    if not raw:
        return
    ip = resolve(raw) or raw
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        print("  Not an IP address.")
        return
    fields = ("status,message,country,regionName,city,zip,lat,lon,timezone,"
              "isp,org,as,reverse,mobile,proxy,hosting")
    print(f"{BOLD}{ip}{RESET}")
    try:
        data, _ = get_json(f"http://ip-api.com/json/{ip}?fields={fields}")
        if data.get("status") == "success":
            for key in fields.split(",")[2:]:
                print(f"  {key:<10} {data.get(key)}")
        else:
            print(f"  Lookup failed: {data.get('message', 'unknown')}")
    except Exception as e:
        print(f"  Lookup error: {e}")
    hits = []
    for provider, cidrs in PROVIDER_CIDRS.items():
        for cidr in cidrs:
            if addr in ipaddress.ip_network(cidr):
                hits.append(provider)
                break
    print(f"  {'provider':<10} {', '.join(hits) if hits else 'unknown'}")
    print(f"  {'private':<10} {addr.is_private}   {'global':<10} {addr.is_global}")
    ptr = reverse_dns(ip)
    if ptr:
        print(f"  {'ptr':<10} {ptr}")


def phone(c=None):
    raw = _ask("Phone (with country code)")
    if not raw:
        return
    digits = re.sub(r"\D", "", raw)
    print(f"  Digits: {digits} ({len(digits)})")
    if not 7 <= len(digits) <= 15:
        print("  Unusual length.")
    print(f"  {DIM}NumLookup: https://www.numlookup.com/{quote(raw)}{RESET}")


def reverse_ip(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    url = "https://www.google.com/search?q=ip:" + quote(ip)
    print(f"  {DIM}{url}{RESET}")
    try:
        webbrowser.open(url)
    except Exception:
        pass


def tls_audit(c=None):
    host = _ask("Host (e.g. example.com)")
    if not host:
        return
    raw = _ask("Port (default 443)")
    port = int(raw) if raw.isdigit() else 443
    print(f"{BOLD}TLS audit {host}:{port}{RESET}")
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                print(f"  Subject:   {_name(cert.get('subject'))}")
                print(f"  Issuer:    {_name(cert.get('issuer'))}")
                print(f"  Valid:     {cert.get('notBefore')} -> {cert.get('notAfter')}")
                print(f"  Protocol:  {ss.version()}  {ss.cipher()[0]}")
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        days = int((expires - time.time()) / 86400)
        tag = G if days > 30 else Y if days > 7 else R
        print(f"  Expires:   {tag}{days} day(s){RESET}")
    except Exception as e:
        print(f"  Certificate error: {e}")
        return
    versions = [
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
        ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
    ]
    for label, version in versions:
        if version is None:
            continue
        try:
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            probe.check_hostname = False
            probe.verify_mode = ssl.CERT_NONE
            probe.minimum_version = version
            probe.maximum_version = version
            with socket.create_connection((host, port), timeout=5) as sock:
                with probe.wrap_socket(sock, server_hostname=host) as ss:
                    print(f"  {G}{label}: accepted{RESET}  {ss.cipher()[0]}")
        except Exception:
            print(f"  {DIM}{label}: refused{RESET}")


def domain_registration(c=None):
    target = _ask("Domain or IP")
    if not target:
        return
    data = None
    for path in (f"https://rdap.org/domain/{quote(target)}",
                 f"https://rdap.org/ip/{quote(target)}"):
        try:
            data, _ = get_json(path, timeout=12)
            break
        except Exception:
            continue
    if data:
        print(f"  Handle: {data.get('handle')}")
        print(f"  Name:   {data.get('name') or data.get('ldhName')}")
        for status in data.get("status", []):
            print(f"  Status: {status}")
        for event in data.get("events", []):
            print(f"  {event.get('eventAction')}: {event.get('eventDate')}")
        for entity in data.get("entities", []):
            roles = ",".join(entity.get("roles", []))
            vcard = entity.get("vcardArray")
            name = ""
            if vcard and len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        name = item[3]
            print(f"  Entity [{roles}]: {name}")
        return
    print("  RDAP unavailable; trying WHOIS.")
    try:
        with socket.create_connection(("whois.iana.org", 43), timeout=6) as sock:
            sock.sendall(f"{target}\r\n".encode())
            response = b""
            while len(response) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
        for line in response.decode("utf-8", "ignore").splitlines():
            if re.match(r"^(refer|whois|domain|organisation|status):", line.lower()):
                print(f"  {line.strip()}")
    except Exception as e:
        print(f"  Error: {e}")


def header_inspector(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        _, headers, code = get(url, timeout=8)
    except Exception as e:
        print(f"  Error: {e}")
        return
    print(f"  Status:       {code}")
    print(f"  Server:       {headers.get('Server', 'missing')}")
    print(f"  X-Powered-By: {headers.get('X-Powered-By', 'missing')}")
    score = 0
    print(f"{BOLD}Security headers{RESET}")
    for header, label in SECURITY_HEADERS.items():
        if header in headers:
            print(f"  {G}[+]{RESET} {label}")
            score += 1
        else:
            print(f"  {R}[-]{RESET} {label}")
    print(f"  Score: {score}/{len(SECURITY_HEADERS)}")
    cookie = headers.get("Set-Cookie", "")
    if cookie:
        missing = [f for f in ("HttpOnly", "Secure", "SameSite") if f not in cookie]
        print(f"  Cookie flags missing: {', '.join(missing) if missing else 'none'}")
    else:
        print("  Cookie: none set.")
    xfo = headers.get("X-Frame-Options", "")
    csp = headers.get("Content-Security-Policy", "")
    if not xfo and "frame-ancestors" not in csp.lower():
        print(f"  {Y}Framing: no XFO and no frame-ancestors{RESET}")
    else:
        print("  Framing: protected")
    print(f"{BOLD}All headers{RESET}")
    for key, value in headers.items():
        print(f"  {key}: {value}")


def well_known(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    parts = urlparse(url)
    base = f"{parts.scheme}://{parts.netloc}"
    for path, label in WELL_KNOWN:
        target = base + path
        try:
            body, _, code = get(target, timeout=8)
        except Exception as e:
            print(f"  {label}: error {e}")
            continue
        if code != 200:
            print(f"  {DIM}{label}: HTTP {code}{RESET}")
            continue
        text = body.decode("utf-8", "ignore").strip()
        print(f"  {G}{label}{RESET}  {DIM}{len(text)} B{RESET}")
        for line in text.splitlines()[:40]:
            print(f"    {line}")


def wayback(c=None):
    target = _ask("URL")
    if not target:
        return
    url = ("http://web.archive.org/cdx/search/cdx?url="
           + quote(target, safe="") + "&output=text&limit=25")
    try:
        body, _, code = get(url, timeout=12)
        print(body.decode("utf-8", "ignore") if code == 200 else f"  HTTP {code}")
    except Exception as e:
        print(f"  Error: {e}")


def _recv_until(sock, limit=4096, timeout=3):
    sock.settimeout(timeout)
    data = b""
    try:
        while len(data) < limit:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
            if len(data) > 32 and (data.endswith(b"\n") or data.endswith(b"\r\n")):
                break
    except socket.timeout:
        pass
    return data.decode("utf-8", "ignore").strip()


def banner_grab(c=None):
    host = _ask("Host")
    if not host:
        return
    raw = _ask("Port (22 ssh, 21 ftp, 25 smtp, 80 http, or any)")
    port = int(raw) if raw.isdigit() else 22
    if port == 25:
        payload = b"EHLO blackpanda.local\r\n"
    elif port in (80, 443, 8080, 8443):
        payload = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
    else:
        payload = b"\r\n"
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            if payload:
                try:
                    sock.sendall(payload)
                except Exception:
                    pass
            text = _recv_until(sock)
        print(f"  {text or '(no banner)'}")
    except Exception as e:
        print(f"  Error: {e}")


def traceroute(c=None):
    target = _ask("Target")
    if not target:
        return
    cmd = ["tracert", target] if platform.system() == "Windows" else ["traceroute", target]
    try:
        subprocess.run(cmd, check=False)
    except Exception as e:
        print(f"  Error: {e}")


def crtsh_subdomains(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    print(f"{BOLD}Certificate Transparency feed for {domain}{RESET}")
    try:
        data, _ = get_json(url, timeout=20)
        names = set()
        for row in data if isinstance(data, list) else []:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lstrip("*.")
                if name:
                    names.add(name)
        for name in sorted(names):
            print(f"  {name}")
        print(f"  Total: {len(names)} name(s)")
    except Exception as e:
        print(f"  Error: {e}")


def meta_extract(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        body, _, _ = get(url, timeout=10)
        text = body.decode("utf-8", "ignore")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        if title:
            print(f"  Title: {title.group(1).strip()[:160]}")
        for tag in re.findall(r"<meta[^>]+>", text, re.I):
            if re.search(r'(property|name)="(og:|twitter:|description|keywords|author|generator)',
                         tag, re.I):
                print(f"  {tag.strip()}")
    except Exception as e:
        print(f"  Error: {e}")


def email_harvest(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        body, _, _ = get(url, timeout=10)
        text = body.decode("utf-8", "ignore")
        found = set(re.findall(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))
        for email in sorted(found):
            print(f"  {email}")
        print(f"  Total: {len(found)}")
    except Exception as e:
        print(f"  Error: {e}")


TOOLS = [
    ("Dorking Query Engine", dork),
    ("Wallet Tracker", wallet),
    ("Username Tracker", username),
    ("Email Intelligence", email_intel),
    ("IP Intelligence", ip_intel),
    ("Phone Number Lookup", phone),
    ("Reverse IP Lookup", reverse_ip),
    ("TLS Audit", tls_audit),
    ("Domain Registration Lookup", domain_registration),
    ("HTTP Header Inspector", header_inspector),
    ("Well-Known Files", well_known),
    ("Wayback Machine CDX", wayback),
    ("Service Banner Grab", banner_grab),
    ("Traceroute", traceroute),
    ("CRT.sh Subdomain Feed", crtsh_subdomains),
    ("OG / Meta Extractor", meta_extract),
    ("Email Harvester", email_harvest),
]

HELP = {
    'Dorking Query Engine': 'Google dork templates',
    'Wallet Tracker': 'detect chain + explorer link',
    'Username Tracker': 'check 12 sites for a handle',
    'Email Intelligence': 'syntax, MX, disposable, gravatar, breaches',
    'IP Intelligence': 'geo, ISP, ASN, cloud provider and PTR',
    'Phone Number Lookup': 'digit count + lookup link',
    'Reverse IP Lookup': 'Google ip: search',
    'TLS Audit': 'certificate, protocols, ciphers, expiry',
    'Domain Registration Lookup': 'RDAP with WHOIS fallback',
    'HTTP Header Inspector': 'headers, security score, cookies, framing',
    'Well-Known Files': 'robots.txt, sitemap.xml, security.txt',
    'Wayback Machine CDX': 'archived URL list',
    'Service Banner Grab': 'banner from SSH, FTP, SMTP or HTTP',
    'Traceroute': 'OS traceroute',
    'CRT.sh Subdomain Feed': 'certificate transparency names',
    'OG / Meta Extractor': 'title + og/twitter tags',
    'Email Harvester': 'scrape emails from a page',
}
