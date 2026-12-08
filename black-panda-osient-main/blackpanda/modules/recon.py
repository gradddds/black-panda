"""Recon: DNS records, zone transfers, email auth and DNS security."""
from __future__ import annotations

from urllib.parse import quote

from ..colors import DIM, G, R, RESET, Y
from ._prompt import ask as _prompt_ask
from ..httpclient import get, get_json
from ..netutil import resolve, resolve_all

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV"]

TAKEOVER_FINGERPRINTS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "azurewebsites.net": "404 Web Site not found",
    "cloudfront.net": "Bad request",
    "netlify.app": "Not found",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
}


def _ask(label):
    return _prompt_ask(label)


def _norm(u):
    return u if u.startswith(("http://", "https://")) else "http://" + u


def _resolver():
    try:
        import dns.resolver
        return dns.resolver
    except Exception:
        return None


def dns_sweep(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    resolver = _resolver()
    if not resolver:
        print("  dnspython not installed; showing A/AAAA only.")
        ips = resolve_all(domain)
        print(f"  A/AAAA: {', '.join(ips) if ips else 'none'}")
        return
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype, lifetime=6)
            for record in answers:
                print(f"  {rtype:<5} {record}")
        except Exception:
            pass


def zone_transfer(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    try:
        import dns.query
        import dns.resolver
        import dns.zone
    except Exception:
        print("  dnspython required.")
        return
    try:
        nameservers = [str(r.target).rstrip(".")
                       for r in dns.resolver.resolve(domain, "NS", lifetime=6)]
    except Exception as e:
        print(f"  NS lookup failed: {e}")
        return
    for ns in nameservers:
        try:
            ip = resolve(ns)
            if not ip:
                continue
            zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=8))
            print(f"  {R}[AXFR OPEN]{RESET} {ns} ({ip})")
            for name in zone.nodes.keys():
                print(f"    {name}.{domain}")
            return
        except Exception:
            print(f"  {DIM}{ns}: transfer refused{RESET}")
    print("  No zone transfer allowed.")


def spf_dmarc(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    resolver = _resolver()
    if not resolver:
        print("  dnspython required.")
        return
    targets = ((domain, "SPF"), (f"_dmarc.{domain}", "DMARC"),
               (f"default._domainkey.{domain}", "DKIM (default)"))
    for name, label in targets:
        try:
            records = resolver.resolve(name, "TXT", lifetime=6)
            for record in records:
                text = (b"".join(record.strings).decode("utf-8", "ignore")
                        if hasattr(record, "strings") else str(record))
                print(f"  {label}: {text}")
        except Exception:
            print(f"  {label}: missing")


def takeover_check(c=None):
    host = _ask("Subdomain or domain")
    if not host:
        return
    resolver = _resolver()
    cname = None
    if resolver:
        try:
            cname = str(resolver.resolve(host, "CNAME", lifetime=6)[0]).rstrip(".")
        except Exception:
            pass
    if not cname:
        print("  No CNAME record.")
        return
    print(f"  CNAME: {cname}")
    for suffix, marker in TAKEOVER_FINGERPRINTS.items():
        if not cname.endswith(suffix):
            continue
        print(f"  {Y}Points at {suffix}{RESET}")
        for scheme in ("https://", "http://"):
            try:
                body, _, _ = get(scheme + cname, timeout=8)
                text = body.decode("utf-8", "ignore")
                if marker.lower() in text.lower():
                    print(f"  {R}[takeover candidate]{RESET} marker: {marker}")
                break
            except Exception:
                continue
        return
    print("  No known takeover fingerprint matched.")


def doh_propagation(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    rtype = _ask("Record type (default A)") or "A"
    resolvers = [
        ("Google", f"https://dns.google/resolve?name={quote(domain)}&type={rtype}"),
        ("Cloudflare", f"https://cloudflare-dns.com/dns-query?name={quote(domain)}&type={rtype}"),
    ]
    for name, url in resolvers:
        try:
            data, _ = get_json(url, timeout=10)
            answers = [a.get("data") for a in data.get("Answer", [])]
            print(f"  {name}: {', '.join(answers) if answers else 'no answer'}")
        except Exception as e:
            print(f"  {name}: error {e}")


def dnssec_check(c=None):
    domain = _ask("Domain")
    if not domain:
        return
    resolver = _resolver()
    if resolver:
        for rtype in ("DS", "DNSKEY", "RRSIG"):
            try:
                answers = resolver.resolve(domain, rtype, lifetime=6)
                count = len(list(answers))
                print(f"  {G}{rtype}: present{RESET}  ({count} record(s))")
            except Exception:
                print(f"  {R}{rtype}: missing{RESET}")
    else:
        print("  dnspython not installed; checking the AD flag over DoH.")
    try:
        data, _ = get_json(
            f"https://dns.google/resolve?name={quote(domain)}&type=DS", timeout=10)
        print(f"  AD flag: {bool(data.get('AD'))}")
        for answer in data.get("Answer", []):
            print(f"  DS: {answer.get('data')}")
    except Exception as e:
        print(f"  DoH check failed: {e}")


TOOLS = [
    ("DNS Record Sweep", dns_sweep),
    ("Zone Transfer Check (AXFR)", zone_transfer),
    ("SPF / DMARC / DKIM Check", spf_dmarc),
    ("Subdomain Takeover Check", takeover_check),
    ("DNS-over-HTTPS Propagation", doh_propagation),
    ("DNSSEC Check", dnssec_check),
]

HELP = {
    'DNS Record Sweep': 'A/AAAA/MX/NS/TXT/... for a domain',
    'Zone Transfer Check (AXFR)': 'try NS zone transfer',
    'SPF / DMARC / DKIM Check': 'email auth TXT records',
    'Subdomain Takeover Check': 'CNAME fingerprint match',
    'DNS-over-HTTPS Propagation': 'Google vs Cloudflare',
    'DNSSEC Check': 'DS/DNSKEY/RRSIG and AD flag',
}
