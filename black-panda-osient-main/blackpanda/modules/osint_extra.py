"""OSINT expansion pack: 150 public-data tools.

Every function reads through :func:`blackpanda.modules._prompt.ask`, so empty
answers are refused and malformed values are re-asked.  Nothing here touches a
target you do not own; the tools only read public data, build search links or
parse text you paste in.
"""

from __future__ import annotations

import base64
import hashlib
import http
import ipaddress
import json
import mimetypes
import random
import re
import socket
import ssl
import time
import zoneinfo
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, urljoin, urlparse

from ..colors import BOLD, DIM, G, R, RESET, Y
from ..httpclient import UA, get, get_json, request
from ._prompt import ask as _prompt_ask

UA_HEADERS = {"User-Agent": UA}


# --------------------------------------------------------------------------- #
# shared helpers
# --------------------------------------------------------------------------- #

def _ask(label, default=""):
    return _prompt_ask(label, default)


def _head(text):
    print(f"{BOLD}{text}{RESET}")


def _row(label, value):
    print(f"  {DIM}{label:<18}{RESET}{value}")


def _ok(text):
    print(f"  {G}{text}{RESET}")


def _bad(text):
    print(f"  {R}{text}{RESET}")


def _note(text):
    print(f"  {DIM}{text}{RESET}")


def _norm(url):
    url = (url or "").strip()
    if not url:
        return ""
    return url if url.startswith(("http://", "https://")) else "http://" + url


def _page(url, timeout=12, headers=None):
    body, hdrs, code = get(url, timeout=timeout, headers=headers or UA_HEADERS)
    return body.decode("utf-8", "ignore"), hdrs, code


def _json(url, timeout=12):
    data, _code = get_json(url, timeout=timeout)
    return data


def _records(name, rtype):
    try:
        import dns.resolver
        return list(dns.resolver.resolve(name, rtype, lifetime=6)), None
    except Exception as exc:
        return [], str(exc)


def _show_records(name, rtype):
    records, err = _records(name, rtype)
    _head(f"{rtype} {name}")
    if err:
        _bad(err)
        return
    for record in records:
        print(f"  {record}")


def _rdap(path):
    try:
        body, _, code = get("https://rdap.org/" + path, timeout=12)
        if code == 200:
            return json.loads(body.decode("utf-8", "ignore"))
    except Exception:
        pass
    return None


def _event(data, action):
    for event in (data or {}).get("events", []):
        if event.get("eventAction") == action:
            return event.get("eventDate", "")
    return ""


def _vcard_name(entity):
    vcard = entity.get("vcardArray")
    if vcard and len(vcard) > 1:
        for item in vcard[1]:
            if item and item[0] == "fn":
                return item[3]
    return ""


def _dnsbl(target, zones):
    for zone in zones:
        try:
            import dns.resolver
            answer = dns.resolver.resolve(f"{target}.{zone}", "A", lifetime=5)
            print(f"  {zone:<24} {R}listed{RESET} "
                  f"{', '.join(str(item) for item in answer)}")
        except Exception:
            print(f"  {zone:<24} {G}clean{RESET}")


# --------------------------------------------------------------------------- #
# 1-18  DNS records and analysis
# --------------------------------------------------------------------------- #

def dns_caa(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "CAA")
    _head(f"CAA {name}")
    if err:
        _bad(err)
        return
    for record in records:
        print(f"  {record.tag:<8} {record.value}  flags={record.flags}")


def dns_srv(c=None):
    service = _ask("service (e.g. _sip._tcp)")
    if not service:
        return
    name = _ask("domain")
    if not name:
        return
    records, err = _records(f"{service}.{name}", "SRV")
    _head(f"SRV {service}.{name}")
    if err:
        _bad(err)
        return
    for record in records:
        print(f"  {record.priority} {record.weight} {record.port} "
              f"{str(record.target).rstrip('.')}")


def dns_cname(c=None):
    name = _ask("domain")
    if not name:
        return
    _show_records(name, "CNAME")


def dns_naptr(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "NAPTR")
    _head(f"NAPTR {name}")
    if err:
        _bad(err)
        return
    for record in records:
        print(f"  {record.order} {record.preference} {record.flags} "
              f"{record.service} {record.regexp} {record.replacement}")


def dns_ptr(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    try:
        rev = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        _bad("please enter a valid IP address")
        return
    _show_records(rev, "PTR")


def dns_soa(c=None):
    name = _ask("domain")
    if not name:
        return
    _show_records(name, "SOA")


def dns_any(c=None):
    name = _ask("domain")
    if not name:
        return
    try:
        import dns.resolver
        answer = dns.resolver.resolve(name, "ANY", lifetime=8)
        for rrset in answer:
            for record in rrset:
                print(f"  {rrset.rdtype.name:<6} {record}")
    except Exception as exc:
        _bad(str(exc))


def dns_ttl(c=None):
    name = _ask("domain")
    if not name:
        return
    _head(f"TTL report {name}")
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA"):
        try:
            import dns.resolver
            answer = dns.resolver.resolve(name, rtype, lifetime=6)
            print(f"  {rtype:<5} ttl={answer.rrset.ttl}")
        except Exception:
            print(f"  {rtype:<5} {DIM}no answer{RESET}")


DOH = (
    ("Google", "https://dns.google/resolve?name={}&type=A"),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query?name={}&type=A"),
    ("Quad9", "https://dns.quad9.net/dns-query?name={}&type=A"),
    ("AdGuard", "https://dns.adguard-dns.com/resolve?name={}&type=A"),
)


def dns_bench(c=None):
    name = _ask("domain")
    if not name:
        return
    _head(f"resolver benchmark {name}")
    for label, template in DOH:
        start = time.perf_counter()
        try:
            body, _, code = get(template.format(quote(name)), timeout=8,
                                headers={"Accept": "application/dns-json"})
            elapsed = (time.perf_counter() - start) * 1000
            data = json.loads(body.decode("utf-8", "ignore"))
            answers = len(data.get("Answer", []))
            print(f"  {label:<11} {elapsed:7.1f} ms  HTTP {code}  "
                  f"{answers} answer(s)")
        except Exception as exc:
            print(f"  {label:<11} {DIM}{exc}{RESET}")


def dns_wildcard(c=None):
    name = _ask("domain")
    if not name:
        return
    probe = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                    for _ in range(14))
    records, _err = _records(f"{probe}.{name}", "A")
    if records:
        _bad(f"wildcard DNS: {probe}.{name} resolved to "
             f"{', '.join(str(item) for item in records)}")
    else:
        _ok("no wildcard DNS answer")


def dns_cname_chain(c=None):
    name = _ask("domain")
    if not name:
        return
    seen = []
    for _ in range(10):
        records, _err = _records(name, "CNAME")
        if not records:
            break
        target = str(records[0].target).rstrip(".")
        print(f"  {name} -> {target}")
        if target in seen:
            _bad("CNAME loop")
            return
        seen.append(target)
        name = target
    else:
        _bad("chain longer than 10 hops")
        return
    records, _err = _records(name, "A")
    for record in records:
        print(f"  {name} A {record}")


def dns_reverse_cidr(c=None):
    cidr = _ask("CIDR (e.g. 192.0.2.0/24)")
    if not cidr:
        return
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        _bad("please enter a valid CIDR")
        return
    if network.num_addresses > 256:
        _bad("too large; use /24 or smaller")
        return
    hits = 0
    for ip in network.hosts():
        try:
            host = socket.gethostbyaddr(str(ip))[0]
        except Exception:
            continue
        print(f"  {ip:<16} {host}")
        hits += 1
    print(f"  {hits} PTR record(s)")


def dns_ns_audit(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "NS")
    _head(f"nameserver audit {name}")
    if err:
        _bad(err)
        return
    for record in records:
        host = str(record.target).rstrip(".")
        ips = [str(item) for item in _records(host, "A")[0]]
        _row(host, ", ".join(ips) or "no A record")


def dns_glue(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "NS")
    _head(f"glue check {name}")
    if err:
        _bad(err)
        return
    for record in records:
        host = str(record.target).rstrip(".")
        v4 = _records(host, "A")[0]
        v6 = _records(host, "AAAA")[0]
        state = "ok" if v4 or v6 else "missing"
        print(f"  {host:<36} {state}  "
              f"{len(v4)} A / {len(v6)} AAAA")


def dns_delegation(c=None):
    name = _ask("domain")
    if not name:
        return
    labels = name.split(".")
    _head(f"delegation trace {name}")
    for index in range(len(labels)):
        zone = ".".join(labels[index:])
        records, _err = _records(zone, "NS")
        print(f"  {zone:<40} {'NS present' if records else 'no NS'}")


def dns_negative_ttl(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "SOA")
    _head(f"negative TTL {name}")
    if err:
        _bad(err)
        return
    soa = records[0]
    _row("serial", soa.serial)
    _row("refresh", soa.refresh)
    _row("retry", soa.retry)
    _row("expire", soa.expire)
    _row("minimum", soa.minimum)


def dns_ds(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "DS")
    _head(f"DS {name}")
    if err:
        _bad(err)
        return
    for record in records:
        print(f"  key_tag={record.key_tag} algorithm={record.algorithm} "
              f"digest_type={record.digest_type} {record.digest}")


def dns_edns(c=None):
    name = _ask("domain")
    if not name:
        return
    try:
        import dns.message
        import dns.query
        records, _err = _records(name, "NS")
        target = str(records[0].target).rstrip(".") if records else "8.8.8.8"
        query = dns.message.make_query(name, "SOA", use_edns=0, payload=1232)
        response = dns.query.udp(query, target, timeout=6)
        _row("server", target)
        _row("edns version", response.edns)
        _row("payload", response.payload)
    except Exception as exc:
        _bad(str(exc))


def dns_serial_compare(c=None):
    name = _ask("domain")
    if not name:
        return
    try:
        import dns.message
        import dns.query
        records, err = _records(name, "NS")
        if err:
            _bad(err)
            return
        _head(f"SOA serial compare {name}")
        for record in records:
            host = str(record.target).rstrip(".")
            try:
                ips = _records(host, "A")[0]
                ip = str(ips[0]) if ips else host
                response = dns.query.udp(
                    dns.message.make_query(name, "SOA"), ip, timeout=6)
                soa = response.answer[0][0]
                print(f"  {host:<32} serial={soa.serial}")
            except Exception as exc:
                print(f"  {host:<32} {DIM}{exc}{RESET}")
    except Exception as exc:
        _bad(str(exc))


# --------------------------------------------------------------------------- #
# 19-30  domains and registration
# --------------------------------------------------------------------------- #

def domain_age(c=None):
    name = _ask("domain")
    if not name:
        return
    data = _rdap("domain/" + quote(name))
    if not data:
        _bad("RDAP unavailable")
        return
    stamp = _event(data, "registration")
    _row("registered", stamp or "-")
    if stamp:
        try:
            when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            days = (datetime.now(timezone.utc) - when).days
            _row("age", f"{days} day(s) ({days / 365.25:.1f} years)")
        except Exception:
            pass


def domain_expiry(c=None):
    name = _ask("domain")
    if not name:
        return
    data = _rdap("domain/" + quote(name))
    if not data:
        _bad("RDAP unavailable")
        return
    stamp = _event(data, "expiration")
    _row("expires", stamp or "-")
    if stamp:
        try:
            when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            days = (when - datetime.now(timezone.utc)).days
            tag = G if days > 30 else Y if days > 7 else R
            _row("days left", f"{tag}{days}{RESET}")
        except Exception:
            pass


def registrar(c=None):
    name = _ask("domain")
    if not name:
        return
    data = _rdap("domain/" + quote(name))
    if not data:
        _bad("RDAP unavailable")
        return
    found = False
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            _row("registrar", _vcard_name(entity) or entity.get("handle", "-"))
            found = True
    if not found:
        _note("no registrar entity in the RDAP answer")


EPP_STATUS = {
    "active": "registered and active",
    "client transfer prohibited": "registrar lock",
    "client delete prohibited": "deletion blocked",
    "client update prohibited": "updates blocked",
    "client renew prohibited": "renewal blocked",
    "server transfer prohibited": "registry lock",
    "server delete prohibited": "registry deletion block",
    "server update prohibited": "registry update block",
    "server renew prohibited": "registry renewal block",
    "pending delete": "scheduled for deletion",
    "pending transfer": "transfer in progress",
    "redemption period": "grace period after deletion",
}


def domain_status(c=None):
    name = _ask("domain")
    if not name:
        return
    data = _rdap("domain/" + quote(name))
    if not data:
        _bad("RDAP unavailable")
        return
    for status in data.get("status", []):
        meaning = EPP_STATUS.get(status.lower(), "other")
        print(f"  {status:<32} {DIM}{meaning}{RESET}")


def idn_check(c=None):
    name = _ask("domain")
    if not name:
        return
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except Exception as exc:
        _bad(f"invalid IDN: {exc}")
        return
    _row("unicode", name)
    _row("punycode", ascii_name)
    _row("labels", len(ascii_name.split(".")))


def domain_typos(c=None):
    name = _ask("domain")
    if not name:
        return
    base, _, tld = name.partition(".")
    if not tld:
        base, tld = name, "com"
    variants = set()
    for index in range(len(base)):
        variants.add(base[:index] + base[index + 1:] + "." + tld)
        variants.add(base[:index] + base[index] + base[index:] + "." + tld)
        if index + 1 < len(base):
            variants.add(base[:index] + base[index + 1] + base[index]
                         + base[index + 2:] + "." + tld)
    for char in "abcdefghijklmnopqrstuvwxyz0123456789":
        variants.add(base + char + "." + tld)
        variants.add(char + base + "." + tld)
    for line in sorted(variants)[:40]:
        print(f"  {line}")
    print(f"  {len(variants)} variant(s)")


def domain_available(c=None):
    name = _ask("domain")
    if not name:
        return
    _body, _headers, code = get("https://rdap.org/domain/" + quote(name),
                                timeout=12)
    if code == 404:
        _ok("likely available (RDAP 404)")
    elif code == 200:
        _bad("registered")
    else:
        print(f"  RDAP HTTP {code}")


DNSBL = ("dbl.spamhaus.org", "multi.surbl.org", "dnsbl.sorbs.net",
         "spam.dnsbl.sorbs.net")


def domain_dnsbl(c=None):
    name = _ask("domain")
    if not name:
        return
    _head(f"DNSBL {name}")
    _dnsbl(name, DNSBL)


MX_PROVIDERS = {
    "google": "Google Workspace", "outlook": "Microsoft 365",
    "protection.outlook": "Microsoft 365", "yahoodns": "Yahoo",
    "protonmail": "Proton Mail", "zoho": "Zoho", "mailgun": "Mailgun",
    "sendgrid": "SendGrid", "amazonaws": "Amazon SES", "mimecast": "Mimecast",
    "barracuda": "Barracuda", "pphosted": "Proofpoint", "icloud": "iCloud",
}


def mx_provider(c=None):
    name = _ask("domain")
    if not name:
        return
    records, err = _records(name, "MX")
    _head(f"MX provider {name}")
    if err:
        _bad(err)
        return
    for record in sorted(records, key=lambda item: item.preference):
        host = str(record.exchange).rstrip(".")
        label = next((value for key, value in MX_PROVIDERS.items()
                      if key in host.lower()), "other")
        print(f"  {record.preference:>3}  {host:<42} {label}")


TLDS = ("com", "net", "org", "io", "dev", "app", "co", "me")


def tld_variants(c=None):
    name = _ask("domain")
    if not name:
        return
    base = name.split(".")[0]
    for tld in TLDS:
        candidate = f"{base}.{tld}"
        _body, _headers, code = get("https://rdap.org/domain/"
                                    + quote(candidate), timeout=8)
        state = "registered" if code == 200 else "available" if code == 404 \
            else f"HTTP {code}"
        print(f"  {candidate:<24} {state}")


def apex_vs_www(c=None):
    name = _ask("domain")
    if not name:
        return
    _head(f"apex vs www {name}")
    for host in (name, "www." + name):
        records, err = _records(host, "A")
        shown = ", ".join(str(item) for item in records) or (err or "no A")
        print(f"  {host:<34} {shown}")


# --------------------------------------------------------------------------- #
# 31-43  IP, ASN and reputation
# --------------------------------------------------------------------------- #

def asn_lookup(c=None):
    asn = _ask("ASN (e.g. AS15169)")
    if not asn:
        return
    number = re.sub(r"\D", "", asn)
    if not number:
        _bad("please enter a valid ASN")
        return
    data = _rdap(f"autnum/{number}")
    if not data:
        _bad("RDAP unavailable")
        return
    _row("name", data.get("name", "-"))
    _row("handle", data.get("handle", "-"))
    for entity in data.get("entities", []):
        _row("entity", _vcard_name(entity) or entity.get("handle", "-"))


def asn_prefixes(c=None):
    asn = _ask("ASN (e.g. AS15169)")
    if not asn:
        return
    number = re.sub(r"\D", "", asn)
    try:
        data = _json(f"https://api.bgpview.io/asn/{number}/prefixes")
        prefixes = data.get("data", {}).get("ipv4_prefixes", [])
        for item in prefixes[:25]:
            print(f"  {item.get('prefix')}  {item.get('name', '')}")
        print(f"  {len(prefixes)} IPv4 prefix(es)")
    except Exception as exc:
        _bad(str(exc))


def ip_reverse_batch(c=None):
    raw = _ask("IP addresses (comma separated)")
    if not raw:
        return
    for part in [item for item in re.split(r"[,\s]+", raw) if item]:
        try:
            ipaddress.ip_address(part)
        except ValueError:
            print(f"  {part:<16} {R}invalid{RESET}")
            continue
        try:
            host = socket.gethostbyaddr(part)[0]
            print(f"  {part:<16} {host}")
        except Exception:
            print(f"  {part:<16} {DIM}no PTR{RESET}")


def ip_blacklist(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    try:
        reversed_ip = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        _bad("please enter a valid IP address")
        return
    _head(f"DNSBL {ip}")
    _dnsbl(reversed_ip, DNSBL)


def ip_abuse(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    data = _rdap("ip/" + quote(ip))
    if not data:
        _bad("RDAP unavailable")
        return
    found = False
    for entity in data.get("entities", []):
        if "abuse" in entity.get("roles", []):
            _row("abuse", _vcard_name(entity) or entity.get("handle", "-"))
            found = True
    if not found:
        _note("no abuse entity listed")


def ip_asn_reputation(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        _bad("please enter a valid IP address")
        return
    if address.version != 4:
        _bad("this lookup needs an IPv4 address")
        return
    reversed_ip = ".".join(reversed(ip.split(".")))
    try:
        import dns.resolver
        answer = dns.resolver.resolve(f"{reversed_ip}.origin.asn.cymru.com",
                                      "TXT", lifetime=6)
        for record in answer:
            print(f"  {record.to_text().strip(chr(34))}")
    except Exception as exc:
        _bad(str(exc))


def ipv4_mapped(c=None):
    ip = _ask("IPv4 address")
    if not ip:
        return
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        _bad("please enter a valid IPv4 address")
        return
    if address.version != 4:
        _bad("please enter an IPv4 address")
        return
    mapped = ipaddress.IPv6Address("::ffff:" + str(address))
    _row("mapped", mapped)
    _row("compressed", mapped.compressed)


def ip_decimal(c=None):
    value = _ask("IPv4 address or decimal")
    if not value:
        return
    if value.isdigit():
        number = int(value)
        if 0 <= number <= 2 ** 32 - 1:
            _row("address", ipaddress.IPv4Address(number))
        else:
            _bad("decimal out of range")
        return
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        _bad("please enter a valid IPv4 address")
        return
    if address.version != 4:
        _bad("please enter an IPv4 address")
        return
    _row("decimal", int(address))
    _row("hex", hex(int(address)))


def ip_sorter(c=None):
    raw = _ask("IP addresses (comma separated)")
    if not raw:
        return
    values = []
    for part in [item for item in re.split(r"[,\s]+", raw) if item]:
        try:
            values.append(ipaddress.ip_address(part))
        except ValueError:
            _bad(f"skipped {part}")
    for address in sorted(set(values), key=int):
        print(f"  {address}")


def ip_multicast(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        _bad("please enter a valid IP address")
        return
    _row("multicast", address.is_multicast)
    _row("version", address.version)
    if address.is_multicast:
        _row("scope", "link-local" if address.is_link_local else "global")


RESERVED = (
    ("0.0.0.0/8", "this network"), ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "carrier-grade NAT"), ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link local"), ("172.16.0.0/12", "private"),
    ("192.0.2.0/24", "documentation"), ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmark"), ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"), ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"), ("255.255.255.255/32", "broadcast"),
)


def ip_reserved(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        _bad("please enter a valid IP address")
        return
    hits = []
    if address.version == 4:
        for cidr, label in RESERVED:
            if address in ipaddress.ip_network(cidr):
                hits.append(label)
    _row("reserved", ", ".join(hits) if hits else "no")
    _row("private", address.is_private)
    _row("global", address.is_global)


def ip_binary(c=None):
    ip = _ask("IPv4 address")
    if not ip:
        return
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        _bad("please enter a valid IPv4 address")
        return
    if address.version != 4:
        _bad("please enter an IPv4 address")
        return
    bits = f"{int(address):032b}"
    _row("binary", " ".join(bits[index:index + 8]
                            for index in range(0, 32, 8)))
    _row("hex", hex(int(address)))


def ip_whois(c=None):
    ip = _ask("IP address")
    if not ip:
        return
    data = _rdap("ip/" + quote(ip))
    if not data:
        _bad("RDAP unavailable")
        return
    _row("handle", data.get("handle", "-"))
    _row("name", data.get("name", "-"))
    _row("country", data.get("country", "-"))
    for event in data.get("events", []):
        _row(event.get("eventAction", "-"), event.get("eventDate", "-"))


# --------------------------------------------------------------------------- #
# 44-55  email
# --------------------------------------------------------------------------- #

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def email_extract(c=None):
    text = _ask("text")
    if not text:
        return
    found = sorted(set(EMAIL_RE.findall(text)))
    for address in found:
        print(f"  {address}")
    print(f"  {len(found)} address(es)")


def email_alias(c=None):
    email = _ask("email address")
    if not email:
        return
    if "@" not in email:
        _bad("please enter a valid email")
        return
    local, domain = email.split("@", 1)
    tags = ("news", "shop", "spam", "test", "signup", "work")
    for tag in tags:
        print(f"  {local}+{tag}@{domain}")
    if domain.lower() in ("gmail.com", "googlemail.com"):
        dotted = ".".join(local)
        print(f"  {dotted}@{domain}")


def email_permutator(c=None):
    first = _ask("first name")
    if not first:
        return
    last = _ask("last name")
    if not last:
        return
    domain = _ask("domain")
    if not domain:
        return
    first, last = first.lower(), last.lower()
    patterns = (f"{first}@{domain}", f"{last}@{domain}",
                f"{first}.{last}@{domain}", f"{first}{last}@{domain}",
                f"{first[0]}{last}@{domain}", f"{first}.{last[0]}@{domain}",
                f"{last}.{first}@{domain}", f"{first}_{last}@{domain}",
                f"{first[0]}.{last}@{domain}")
    for address in dict.fromkeys(patterns):
        print(f"  {address}")


def email_domain_reputation(c=None):
    email = _ask("email address")
    if not email:
        return
    domain = email.split("@")[-1]
    _head(f"domain reputation {domain}")
    _dnsbl(domain, DNSBL)


def email_normalize(c=None):
    email = _ask("email address")
    if not email:
        return
    if "@" not in email:
        _bad("please enter a valid email")
        return
    local, domain = email.strip().split("@", 1)
    domain = domain.lower()
    local = local.lower()
    _row("trimmed", f"{local}@{domain}")
    if "+" in local:
        _row("without tag", f"{local.split('+')[0]}@{domain}")
    if domain in ("gmail.com", "googlemail.com"):
        _row("gmail dots removed", f"{local.replace('.', '')}@{domain}")


PROVIDER_DOMAINS = {
    "gmail.com": "Google", "googlemail.com": "Google",
    "outlook.com": "Microsoft", "hotmail.com": "Microsoft",
    "live.com": "Microsoft", "yahoo.com": "Yahoo",
    "proton.me": "Proton", "protonmail.com": "Proton",
    "icloud.com": "Apple", "me.com": "Apple", "zoho.com": "Zoho",
    "yandex.com": "Yandex", "gmx.com": "GMX",
}


def email_provider(c=None):
    email = _ask("email address")
    if not email:
        return
    domain = email.split("@")[-1].lower()
    _row("provider", PROVIDER_DOMAINS.get(domain, "unknown"))
    _row("domain", domain)


def email_domain_age(c=None):
    email = _ask("email address")
    if not email:
        return
    domain = email.split("@")[-1]
    data = _rdap("domain/" + quote(domain))
    if not data:
        _bad("RDAP unavailable")
        return
    stamp = _event(data, "registration")
    _row("registered", stamp or "-")
    if stamp:
        try:
            when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            _row("age (days)", (datetime.now(timezone.utc) - when).days)
        except Exception:
            pass


def email_mx_ranking(c=None):
    email = _ask("email address")
    if not email:
        return
    domain = email.split("@")[-1]
    records, err = _records(domain, "MX")
    _head(f"MX ranking {domain}")
    if err:
        _bad(err)
        return
    for record in sorted(records, key=lambda item: item.preference):
        print(f"  {record.preference:>3}  {str(record.exchange).rstrip('.')}")


def email_local_analyzer(c=None):
    email = _ask("email address")
    if not email:
        return
    local = email.split("@")[0]
    classes = {
        "lower": any(ch.islower() for ch in local),
        "upper": any(ch.isupper() for ch in local),
        "digits": any(ch.isdigit() for ch in local),
        "dots": "." in local,
        "plus": "+" in local,
    }
    _row("length", len(local))
    for key, value in classes.items():
        _row(key, "yes" if value else "no")


POPULAR_DOMAINS = ("gmail.com", "googlemail.com", "outlook.com",
                   "hotmail.com", "yahoo.com", "icloud.com", "proton.me")


def _edit_distance(left, right):
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, 1):
        current = [i]
        for j, char_right in enumerate(right, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (char_left != char_right)))
        previous = current
    return previous[-1]


def email_domain_typo(c=None):
    email = _ask("email address")
    if not email:
        return
    domain = email.split("@")[-1].lower()
    for popular in POPULAR_DOMAINS:
        distance = _edit_distance(domain, popular)
        if 0 < distance <= 2:
            print(f"  {domain} -> {popular}  distance={distance}")


def email_link(c=None):
    email = _ask("email address")
    if not email:
        return
    subject = _ask("subject (optional)")
    body = _ask("body (optional)")
    url = f"mailto:{quote(email)}"
    params = []
    if subject:
        params.append("subject=" + quote(subject))
    if body:
        params.append("body=" + quote(body))
    if params:
        url += "?" + "&".join(params)
    print(f"  {url}")


OBFUSCATION = (
    (r"\[at\]|\(at\)|\s@\s", "[at] / (at)"),
    (r"&#64;|&#x40;", "HTML entity @"),
    (r"\[dot\]|\(dot\)", "[dot] / (dot)"),
    (r"\s+at\s+.*\s+dot\s+", "at/dot words"),
)


def email_obfuscation(c=None):
    text = _ask("text")
    if not text:
        return
    hits = 0
    for pattern, label in OBFUSCATION:
        if re.search(pattern, text, re.I):
            print(f"  {label}")
            hits += 1
    print(f"  {hits} obfuscation pattern(s)")


# --------------------------------------------------------------------------- #
# 56-66  usernames and social profiles
# --------------------------------------------------------------------------- #

def username_permutator(c=None):
    handle = _ask("username").lstrip("@")
    if not handle:
        return
    variants = set()
    for separator in ("", ".", "_", "-"):
        variants.add(handle + separator + "dev")
        variants.add(handle + separator + "official")
        variants.add(handle + separator + "hq")
    for suffix in ("1", "01", "x", "real", "backup"):
        variants.add(handle + suffix)
    for line in sorted(variants):
        print(f"  {line}")
    print(f"  {len(variants)} variant(s)")


def github_user(c=None):
    handle = _ask("GitHub username").lstrip("@")
    if not handle:
        return
    try:
        data = _json(f"https://api.github.com/users/{quote(handle)}")
        _row("login", data.get("login", "-"))
        _row("name", data.get("name", "-"))
        _row("bio", data.get("bio", "-"))
        _row("company", data.get("company", "-"))
        _row("location", data.get("location", "-"))
        _row("blog", data.get("blog", "-"))
        _row("repos", data.get("public_repos", "-"))
        _row("followers", data.get("followers", "-"))
        _row("created", data.get("created_at", "-"))
    except Exception as exc:
        _bad(str(exc))


def github_repos(c=None):
    query = _ask("repository search")
    if not query:
        return
    try:
        data = _json("https://api.github.com/search/repositories?q="
                     + quote(query) + "&per_page=10")
        for item in data.get("items", []):
            print(f"  {item.get('full_name')}  stars={item.get('stargazers_count')}"
                  f"  {item.get('language') or ''}")
        print(f"  {data.get('total_count', 0)} result(s)")
    except Exception as exc:
        _bad(str(exc))


def reddit_user(c=None):
    handle = _ask("Reddit username").lstrip("@")
    if not handle:
        return
    try:
        data = _json(f"https://www.reddit.com/user/{quote(handle)}/about.json")
        user = data.get("data", {})
        _row("name", user.get("name", "-"))
        _row("link karma", user.get("link_karma", "-"))
        _row("comment karma", user.get("comment_karma", "-"))
        _row("created", user.get("created_utc", "-"))
        _row("verified", user.get("verified", "-"))
    except Exception as exc:
        _bad(str(exc))


def hackernews_user(c=None):
    handle = _ask("Hacker News username")
    if not handle:
        return
    try:
        data = _json("https://hacker-news.firebaseio.com/v0/user/"
                     + quote(handle) + ".json")
        if not data:
            _bad("no such user")
            return
        _row("id", data.get("id", "-"))
        _row("karma", data.get("karma", "-"))
        _row("created", data.get("created", "-"))
        _row("about", re.sub(r"<[^>]+>", "", data.get("about", ""))[:160])
    except Exception as exc:
        _bad(str(exc))


def keybase_user(c=None):
    handle = _ask("Keybase username")
    if not handle:
        return
    try:
        data = _json("https://keybase.io/_/api/1.0/user/lookup.json?username="
                     + quote(handle))
        them = data.get("them") or []
        if not them:
            _bad("no such user")
            return
        profile = them[0].get("profile", {})
        _row("full name", profile.get("full_name", "-"))
        _row("location", profile.get("location", "-"))
        _row("bio", profile.get("bio", "-"))
        _row("proofs", len(them[0].get("proofs_summary", {}).get("all", [])))
    except Exception as exc:
        _bad(str(exc))


def steam_profile(c=None):
    handle = _ask("Steam vanity name")
    if not handle:
        return
    try:
        text, _headers, code = _page(f"https://steamcommunity.com/id/{quote(handle)}/?xml=1")
        if code != 200:
            _bad(f"HTTP {code}")
            return
        for tag in ("steamID64", "steamID", "onlineState", "location"):
            match = re.search(rf"<{tag}><!\[CDATA\[(.*?)\]\]></{tag}>", text)
            if match:
                _row(tag, match.group(1))
    except Exception as exc:
        _bad(str(exc))


def twitch_channel(c=None):
    handle = _ask("Twitch username")
    if not handle:
        return
    try:
        text, _headers, code = _page(f"https://www.twitch.tv/{quote(handle)}")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S)
        _row("HTTP", code)
        _row("title", title.group(1).strip()[:120] if title else "-")
    except Exception as exc:
        _bad(str(exc))


def tiktok_profile(c=None):
    handle = _ask("TikTok username").lstrip("@")
    if not handle:
        return
    url = f"https://www.tiktok.com/@{quote(handle)}"
    try:
        data = _json("https://www.tiktok.com/oembed?url=" + quote(url, safe=""))
        _row("author", data.get("author_name", "-"))
        _row("title", data.get("title", "-")[:120])
    except Exception as exc:
        _bad(str(exc))
    _note(url)


def instagram_profile(c=None):
    handle = _ask("Instagram username").lstrip("@")
    if not handle:
        return
    url = f"https://www.instagram.com/{quote(handle)}/"
    try:
        _body, _headers, code = get(url, timeout=10)
        _row("HTTP", code)
    except Exception as exc:
        _bad(str(exc))
    _note(url)


def mastodon_lookup(c=None):
    handle = _ask("handle (user@instance)")
    if not handle or "@" not in handle:
        _bad("please enter a valid handle")
        return
    user, instance = handle.split("@", 1)
    try:
        data = _json(f"https://{instance}/.well-known/webfinger?resource="
                     + quote(f"acct:{user}@{instance}"))
        _row("subject", data.get("subject", "-"))
        for link in data.get("links", [])[:6]:
            print(f"  {link.get('rel')}: {link.get('href')}")
    except Exception as exc:
        _bad(str(exc))


# --------------------------------------------------------------------------- #
# 67-100  web pages, metadata and links
# --------------------------------------------------------------------------- #

def sitemap_urls(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, code = _page(urljoin(url, "/sitemap.xml"))
    if code != 200:
        _bad(f"HTTP {code}")
        return
    locs = re.findall(r"<loc>\s*(.*?)\s*</loc>", text, re.I | re.S)
    for loc in locs[:50]:
        print(f"  {loc}")
    print(f"  {len(locs)} URL(s)")


def canonical_check(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tag = re.search(r"<link[^>]+rel=[\"']canonical[\"'][^>]*>", text, re.I)
    if not tag:
        _bad("no canonical link")
        return
    href = re.search(r"href=[\"']([^\"']+)", tag.group(0), re.I)
    _row("canonical", href.group(1) if href else "-")


def hreflang_audit(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tags = re.findall(r"<link[^>]+hreflang=[^>]+>", text, re.I)
    for tag in tags:
        lang = re.search(r"hreflang=[\"']([^\"']+)", tag, re.I)
        href = re.search(r"href=[\"']([^\"']+)", tag, re.I)
        print(f"  {lang.group(1) if lang else '-':<10} "
              f"{href.group(1) if href else '-'}")
    print(f"  {len(tags)} hreflang tag(s)")


def schema_extract(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    blocks = re.findall(
        r"<script[^>]+application/ld\+json[^>]*>(.*?)</script>",
        text, re.I | re.S)
    for block in blocks:
        try:
            data = json.loads(block)
        except Exception:
            continue
        for item in data if isinstance(data, list) else [data]:
            if not isinstance(item, dict):
                continue
            _row("@type", item.get("@type", "-"))
            _row("name", item.get("name", "-"))
    print(f"  {len(blocks)} JSON-LD block(s)")


def og_image_check(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tag = re.search(r"<meta[^>]+property=[\"']og:image[\"'][^>]*>", text, re.I)
    if not tag:
        _bad("no og:image")
        return
    content = re.search(r"content=[\"']([^\"']+)", tag.group(0), re.I)
    if not content:
        _bad("og:image has no content")
        return
    image = urljoin(url, content.group(1))
    _row("image", image)
    try:
        _body, _headers, code = get(image, timeout=10)
        _row("HTTP", code)
    except Exception as exc:
        _bad(str(exc))


def twitter_card(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    for tag in re.findall(r"<meta[^>]+(?:name|property)=[\"']twitter:[^\"']+[\"'][^>]*>",
                          text, re.I):
        print(f"  {tag.strip()}")


def rss_finder(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tags = re.findall(
        r"<link[^>]+type=[\"']application/(?:rss|atom)\+xml[\"'][^>]*>",
        text, re.I)
    for tag in tags:
        href = re.search(r"href=[\"']([^\"']+)", tag, re.I)
        print(f"  {urljoin(url, href.group(1)) if href else '-'}")
    for path in ("/feed", "/rss", "/atom.xml"):
        _body, _headers, code = get(urljoin(url, path), timeout=8)
        if code == 200:
            print(f"  {urljoin(url, path)}  HTTP 200")


def _simple_file(path, label, limit=20):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, code = _page(urljoin(url, path))
    _head(f"{label} HTTP {code}")
    if code != 200:
        return
    for line in text.splitlines()[:limit]:
        print(f"  {line}")


def ads_txt(c=None):
    _simple_file("/ads.txt", "ads.txt")


def humans_txt(c=None):
    _simple_file("/humans.txt", "humans.txt")


def manifest_finder(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(urljoin(url, "/manifest.json"))
    try:
        data = json.loads(text)
    except Exception:
        _bad("manifest.json is not JSON")
        return
    _row("name", data.get("name", "-"))
    _row("short name", data.get("short_name", "-"))
    _row("start url", data.get("start_url", "-"))
    _row("display", data.get("display", "-"))
    for icon in data.get("icons", [])[:6]:
        print(f"  icon {icon.get('sizes', '?')} {icon.get('src', '')}")


def cookie_inspector(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _text, headers, code = _page(url)
    raw = headers.get("Set-Cookie", "")
    if not raw:
        _bad("no Set-Cookie header")
        return
    for part in re.split(r",(?=[^;]+?=)", raw):
        flags = [flag for flag in ("HttpOnly", "Secure", "SameSite")
                 if flag.lower() in part.lower()]
        name = part.split("=", 1)[0].strip()
        _row(name or "cookie", ", ".join(flags) or "no flags")


def csp_parser(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _text, headers, _code = _page(url)
    policy = headers.get("Content-Security-Policy", "")
    if not policy:
        _bad("no CSP header")
        return
    for directive in policy.split(";"):
        directive = directive.strip()
        if directive:
            print(f"  {directive}")


def hsts_preload(c=None):
    domain = _ask("domain")
    if not domain:
        return
    try:
        data = _json("https://hstspreload.org/api/v2/status?domain="
                     + quote(domain))
        _row("status", data.get("status", "-"))
        for message in data.get("messages", [])[:6]:
            print(f"  {message}")
    except Exception as exc:
        _bad(str(exc))


def dns_prefetch(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tags = re.findall(r"<link[^>]+rel=[\"'](?:dns-prefetch|preconnect)[\"'][^>]*>",
                      text, re.I)
    for tag in tags:
        href = re.search(r"href=[\"']([^\"']+)", tag, re.I)
        print(f"  {href.group(1) if href else '-'}")


def _links(url, text):
    base = urlparse(url).netloc
    for href in re.findall(r"href=[\"']([^\"'#]+)", text, re.I):
        target = urljoin(url, href)
        host = urlparse(target).netloc
        yield target, host == base


def external_links(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    seen = set()
    for target, internal in _links(url, text):
        if not internal and target not in seen:
            seen.add(target)
            print(f"  {target}")
    print(f"  {len(seen)} external link(s)")


def internal_links(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    seen = set()
    for target, internal in _links(url, text):
        if internal and target not in seen:
            seen.add(target)
            print(f"  {target}")
    print(f"  {len(seen)} internal link(s)")


def image_urls(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    found = set()
    for src in re.findall(r"<img[^>]+src=[\"']([^\"']+)", text, re.I):
        found.add(urljoin(url, src))
    for item in sorted(found)[:60]:
        print(f"  {item}")
    print(f"  {len(found)} image(s)")


def script_urls(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    found = set()
    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)", text, re.I):
        found.add(urljoin(url, src))
    for item in sorted(found):
        print(f"  {item}")
    print(f"  {len(found)} script(s)")


def phone_links(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    found = set(re.findall(r"href=[\"']tel:([^\"']+)", text, re.I))
    for item in sorted(found):
        print(f"  {item}")
    print(f"  {len(found)} phone link(s)")


SOCIAL_HOSTS = ("twitter.com", "x.com", "facebook.com", "instagram.com",
                "linkedin.com", "tiktok.com", "youtube.com", "github.com",
                "reddit.com", "discord.gg", "t.me")


def social_links(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    seen = set()
    for href in re.findall(r"href=[\"']([^\"']+)", text, re.I):
        target = urljoin(url, href)
        if any(host in urlparse(target).netloc for host in SOCIAL_HOSTS):
            seen.add(target)
    for item in sorted(seen):
        print(f"  {item}")
    print(f"  {len(seen)} social link(s)")


def meta_refresh(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tags = re.findall(r"<meta[^>]+http-equiv=[\"']refresh[\"'][^>]*>", text, re.I)
    for tag in tags:
        print(f"  {tag.strip()}")
    print(f"  {len(tags)} refresh tag(s)")


def iframe_inspector(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tags = re.findall(r"<iframe[^>]*>", text, re.I)
    for tag in tags:
        src = re.search(r"src=[\"']([^\"']+)", tag, re.I)
        sandbox = "sandbox" in tag.lower()
        print(f"  {urljoin(url, src.group(1)) if src else '-'}  "
              f"sandbox={'yes' if sandbox else 'no'}")
    print(f"  {len(tags)} iframe(s)")


def html_comments(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    comments = re.findall(r"<!--(.*?)-->", text, re.S)
    for comment in comments[:30]:
        cleaned = " ".join(comment.split())
        if cleaned:
            print(f"  {cleaned[:140]}")
    print(f"  {len(comments)} comment(s)")


def inline_scripts(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    blocks = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>",
                        text, re.I | re.S)
    print(f"  {len(blocks)} inline script(s)")
    for block in blocks[:8]:
        cleaned = " ".join(block.split())
        if cleaned:
            print(f"    {cleaned[:120]}")


def base_url(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    tag = re.search(r"<base[^>]+href=[\"']([^\"']+)", text, re.I)
    _row("base", tag.group(1) if tag else "none")


def http_status(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        _body, _headers, code = get(url, timeout=10)
        try:
            phrase = http.HTTPStatus(code).phrase
        except ValueError:
            phrase = "-"
        _row("status", f"{code} {phrase}")
    except Exception as exc:
        _bad(str(exc))


def http_compression(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        _body, headers, code = get(
            url, timeout=10, headers={"Accept-Encoding": "gzip, deflate, br"})
        _row("HTTP", code)
        _row("content-encoding", headers.get("Content-Encoding", "none"))
        _row("vary", headers.get("Vary", "none"))
    except Exception as exc:
        _bad(str(exc))


def http_keepalive(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _body, headers, code = get(url, timeout=10)
    _row("HTTP", code)
    _row("connection", headers.get("Connection", "none"))
    _row("keep-alive", headers.get("Keep-Alive", "none"))


def server_timing(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _body, headers, code = get(url, timeout=10)
    _row("HTTP", code)
    _row("server-timing", headers.get("Server-Timing", "none"))


def http_cache(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _body, headers, code = get(url, timeout=10)
    _row("HTTP", code)
    for header in ("Cache-Control", "Expires", "Age", "ETag", "Last-Modified"):
        _row(header.lower(), headers.get(header, "none"))


def http_etag(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    _body, headers, code = get(url, timeout=10)
    etag = headers.get("ETag", "")
    _row("first status", code)
    _row("etag", etag or "none")
    if not etag:
        return
    try:
        _body, _headers, second = request(url, headers={"If-None-Match": etag})
        _row("conditional status", second)
    except Exception as exc:
        _bad(str(exc))


def http_range(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    try:
        body, headers, code = request(url, headers={"Range": "bytes=0-0"})
        _row("status", code)
        _row("content-range", headers.get("Content-Range", "none"))
        _row("bytes", len(body))
    except Exception as exc:
        _bad(str(exc))


def mixed_content(c=None):
    url = _norm(_ask("URL"))
    if not url or not url.startswith("https://"):
        _bad("please enter an https URL")
        return
    text, _headers, _code = _page(url)
    found = set(re.findall(
        r"(?:src|href)=[\"'](http://[^\"']+)", text, re.I))
    for item in sorted(found)[:40]:
        print(f"  {item}")
    print(f"  {len(found)} insecure resource(s)")


OUTDATED = ("jquery", "bootstrap", "angular", "react", "vue", "lodash",
            "moment", "axios")


def outdated_js(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    text, _headers, _code = _page(url)
    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)", text, re.I):
        lowered = src.lower()
        if any(name in lowered for name in OUTDATED):
            version = re.search(r"(\d+\.\d+(?:\.\d+)?)", src)
            print(f"  {src}  version={version.group(1) if version else '?'}")


# --------------------------------------------------------------------------- #
# 101-108  certificates
# --------------------------------------------------------------------------- #

def _cert(host, port=443):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=host) as secure:
            return secure.getpeercert()


def _cert_target():
    host = _ask("host")
    if not host:
        return "", 443
    raw = _ask("port", "443")
    return host, int(raw) if raw.isdigit() else 443


def cert_san(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        cert = _cert(host, port)
    except Exception as exc:
        _bad(str(exc))
        return
    for kind, value in cert.get("subjectAltName", []):
        print(f"  {kind:<5} {value}")


def cert_issuer(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        cert = _cert(host, port)
    except Exception as exc:
        _bad(str(exc))
        return
    for group in cert.get("issuer", []):
        for key, value in group:
            _row(key, value)


def cert_serial(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        cert = _cert(host, port)
    except Exception as exc:
        _bad(str(exc))
        return
    _row("serial", cert.get("serialNumber", "-"))
    _row("version", cert.get("version", "-"))


def ct_org_search(c=None):
    org = _ask("organization")
    if not org:
        return
    try:
        data = _json("https://crt.sh/?q=" + quote("O=" + org)
                     + "&output=json", timeout=20)
        names = {row.get("name_value", "") for row in data
                 if isinstance(row, dict)}
        for name in sorted(names)[:40]:
            print(f"  {name}")
        print(f"  {len(names)} entry(ies)")
    except Exception as exc:
        _bad(str(exc))


def ct_wildcard_count(c=None):
    domain = _ask("domain")
    if not domain:
        return
    try:
        data = _json("https://crt.sh/?q=" + quote("%." + domain)
                     + "&output=json", timeout=20)
        names = set()
        wildcard = set()
        for row in data if isinstance(data, list) else []:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip()
                if name:
                    names.add(name)
                    if name.startswith("*."):
                        wildcard.add(name)
        _row("names", len(names))
        _row("wildcards", len(wildcard))
        for name in sorted(wildcard)[:20]:
            print(f"  {name}")
    except Exception as exc:
        _bad(str(exc))


def tls_san_match(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        cert = _cert(host, port)
    except Exception as exc:
        _bad(str(exc))
        return
    names = [value for kind, value in cert.get("subjectAltName", [])
             if kind == "DNS"]
    matched = any(_match_name(host, name) for name in names)
    _row("host", host)
    _row("matched", "yes" if matched else "no")
    for name in names:
        print(f"  {name}")


def _match_name(host, pattern):
    host, pattern = host.lower(), pattern.lower()
    if pattern == host:
        return True
    if pattern.startswith("*.") and host.count(".") >= pattern.count("."):
        return host.split(".", 1)[1] == pattern.split(".", 1)[1]
    return False


def cert_validity(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        cert = _cert(host, port)
    except Exception as exc:
        _bad(str(exc))
        return
    _row("not before", cert.get("notBefore", "-"))
    _row("not after", cert.get("notAfter", "-"))
    try:
        start = ssl.cert_time_to_seconds(cert["notBefore"])
        end = ssl.cert_time_to_seconds(cert["notAfter"])
        _row("window (days)", int((end - start) / 86400))
    except Exception:
        pass


def cert_fingerprint(c=None):
    host, port = _cert_target()
    if not host:
        return
    try:
        pem = ssl.get_server_certificate((host, port))
        der = ssl.PEM_cert_to_DER_cert(pem)
        _row("sha256", hashlib.sha256(der).hexdigest())
        _row("sha1", hashlib.sha1(der).hexdigest())
        _row("md5", hashlib.md5(der).hexdigest())
    except Exception as exc:
        _bad(str(exc))


# --------------------------------------------------------------------------- #
# 109-114  archives
# --------------------------------------------------------------------------- #

def wayback_available(c=None):
    url = _ask("URL")
    if not url:
        return
    try:
        data = _json("https://archive.org/wayback/available?url="
                     + quote(url, safe=""))
        snap = data.get("archived_snapshots", {}).get("closest", {})
        if not snap:
            _bad("no snapshot")
            return
        _row("available", snap.get("available"))
        _row("status", snap.get("status"))
        _row("timestamp", snap.get("timestamp"))
        _row("url", snap.get("url"))
    except Exception as exc:
        _bad(str(exc))


def wayback_link(c=None):
    url = _ask("URL")
    if not url:
        return
    stamp = _ask("timestamp (YYYYMMDD or blank)")
    if stamp:
        print(f"  https://web.archive.org/web/{stamp}/{url}")
    else:
        print(f"  https://web.archive.org/web/*/{url}")


def archive_today(c=None):
    url = _ask("URL")
    if not url:
        return
    target = "https://archive.ph/newest/" + url
    try:
        _body, _headers, code = get(target, timeout=12)
        _row("HTTP", code)
        _row("snapshot", target)
    except Exception as exc:
        _bad(str(exc))


def pastebin_search(c=None):
    term = _ask("search term")
    if not term:
        return
    _note("https://www.google.com/search?q="
          + quote(f"site:pastebin.com {term}"))


def google_cache(c=None):
    url = _ask("URL")
    if not url:
        return
    _note("https://webcache.googleusercontent.com/search?q=cache:"
          + quote(url, safe=""))


def common_crawl(c=None):
    url = _ask("URL")
    if not url:
        return
    try:
        body, _headers, code = get(
            "https://index.commoncrawl.org/CC-MAIN-2024-10-index?url="
            + quote(url, safe="") + "&output=json&limit=10", timeout=20)
        text = body.decode("utf-8", "ignore")
        if code != 200:
            _bad(f"HTTP {code}")
            return
        for line in text.splitlines()[:10]:
            try:
                row = json.loads(line)
                print(f"  {row.get('timestamp')}  {row.get('url')}")
            except Exception:
                print(f"  {line[:120]}")
    except Exception as exc:
        _bad(str(exc))


# --------------------------------------------------------------------------- #
# 115-122  blockchain
# --------------------------------------------------------------------------- #

def btc_balance(c=None):
    address = _ask("Bitcoin address")
    if not address:
        return
    try:
        data = _json(f"https://blockchain.info/rawaddr/{quote(address)}")
        _row("address", data.get("address", "-"))
        _row("balance", f"{data.get('final_balance', 0) / 1e8:.8f} BTC")
        _row("received", f"{data.get('total_received', 0) / 1e8:.8f} BTC")
        _row("transactions", data.get("n_tx", 0))
    except Exception as exc:
        _bad(str(exc))


def eth_balance(c=None):
    address = _ask("Ethereum address")
    if not address:
        return
    try:
        data = _json("https://api.blockcypher.com/v1/eth/main/addrs/"
                     + quote(address) + "/balance")
        wei = int(data.get("balance", 0))
        _row("balance", f"{wei / 1e18:.18f} ETH")
        _row("unconfirmed", f"{int(data.get('unconfirmed_balance', 0)) / 1e18:.18f} ETH")
        _row("transactions", data.get("n_tx", 0))
    except Exception as exc:
        _bad(str(exc))


def blockchain_tx(c=None):
    txid = _ask("transaction hash")
    if not txid:
        return
    if len(txid) == 64 and txid.startswith("0x"):
        _note("https://etherscan.io/tx/" + txid)
    elif len(txid) == 64:
        _note("https://blockchain.com/btc/tx/" + txid)
    else:
        _bad("please enter a 64-character transaction hash")


def crypto_validator(c=None):
    address = _ask("crypto address")
    if not address:
        return
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        _ok("Ethereum-style address")
    elif re.fullmatch(r"bc1[0-9a-z]{25,60}", address, re.I):
        _ok("Bitcoin bech32 address")
    elif re.fullmatch(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}", address):
        _ok("Bitcoin base58 address")
    else:
        _bad("not a recognised BTC or ETH address")


def monero_validator(c=None):
    address = _ask("Monero address")
    if not address:
        return
    if len(address) == 95 and address[0] in "48" and \
            re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", address):
        _ok("Monero address shape looks right")
    else:
        _bad("not a 95-character Monero address")


def solana_validator(c=None):
    address = _ask("Solana address")
    if not address:
        return
    if 32 <= len(address) <= 44 and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+",
                                                 address):
        _ok("Solana address shape looks right")
    else:
        _bad("not a base58 Solana address")


def tron_validator(c=None):
    address = _ask("Tron address")
    if not address:
        return
    if len(address) == 34 and address.startswith("T") and \
            re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", address):
        _ok("Tron address shape looks right")
    else:
        _bad("not a Tron address")


def crypto_address_type(c=None):
    address = _ask("crypto address")
    if not address:
        return
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        kind = "Ethereum / EVM"
    elif address.lower().startswith("bc1"):
        kind = "Bitcoin bech32"
    elif re.fullmatch(r"[13][1-9A-HJ-NP-Za-km-z]{25,34}", address):
        kind = "Bitcoin base58"
    elif len(address) == 95 and address[0] in "48":
        kind = "Monero"
    elif len(address) == 34 and address.startswith("T"):
        kind = "Tron"
    elif 32 <= len(address) <= 44:
        kind = "Solana or other base58"
    else:
        kind = "unknown"
    _row("type", kind)


# --------------------------------------------------------------------------- #
# 123-132  intelligence search links
# --------------------------------------------------------------------------- #

def _intel(label, template):
    term = _ask(label)
    if not term:
        return
    _note(template.format(quote(term, safe="")))


def dehashed_link(c=None):
    _intel("email, username or domain", "https://dehashed.com/search?query={}")


def intelx_link(c=None):
    _intel("search term", "https://intelx.io/?s={}")


def urlscan_link(c=None):
    _intel("domain or URL", "https://urlscan.io/search/#{}")


def shodan_link(c=None):
    _intel("IP or search", "https://www.shodan.io/search?query={}")


def censys_link(c=None):
    _intel("IP or domain", "https://search.censys.io/search?resource=hosts&q={}")


def virustotal_link(c=None):
    _intel("domain, IP or hash", "https://www.virustotal.com/gui/search/{}")


def greynoise_link(c=None):
    _intel("IP address", "https://viz.greynoise.io/ip/{}")


def abuseipdb_link(c=None):
    _intel("IP address", "https://www.abuseipdb.com/check/{}")


def otx_link(c=None):
    _intel("domain, IP or hash", "https://otx.alienvault.com/indicator/domain/{}")


def pulsedive_link(c=None):
    _intel("domain or IP", "https://pulsedive.com/indicator/?ioc={}")


# --------------------------------------------------------------------------- #
# 133-150  parsers and converters
# --------------------------------------------------------------------------- #

def ua_parser(c=None):
    ua = _ask("user agent")
    if not ua:
        return
    browsers = (("Edg/", "Edge"), ("Chrome/", "Chrome"), ("Firefox/", "Firefox"),
                ("Safari/", "Safari"), ("Opera", "Opera"), ("curl/", "curl"),
                ("python", "Python"))
    systems = (("Windows NT", "Windows"), ("Mac OS X", "macOS"),
               ("Android", "Android"), ("iPhone", "iOS"), ("Linux", "Linux"))
    browser = next((name for token, name in browsers if token.lower()
                    in ua.lower()), "unknown")
    system = next((name for token, name in systems if token in ua), "unknown")
    _row("browser", browser)
    _row("system", system)
    _row("length", len(ua))


def url_query(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    params = parse_qs(urlparse(url).query)
    for key, values in params.items():
        print(f"  {key} = {', '.join(values)}")
    print(f"  {len(params)} parameter(s)")


def utm_extract(c=None):
    url = _norm(_ask("URL"))
    if not url:
        return
    params = parse_qs(urlparse(url).query)
    found = {key: value for key, value in params.items()
             if key.lower().startswith("utm_")}
    for key, values in found.items():
        print(f"  {key} = {', '.join(values)}")
    print(f"  {len(found)} UTM parameter(s)")


def base64_finder(c=None):
    text = _ask("text")
    if not text:
        return
    for candidate in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        padded = candidate.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False)
            printable = decoded.decode("utf-8", "ignore")
            if printable.isprintable() and printable:
                print(f"  {candidate[:40]} -> {printable[:80]}")
        except Exception:
            continue


def phone_format(c=None):
    raw = _ask("phone number")
    if not raw:
        return
    digits = re.sub(r"\D", "", raw)
    _row("digits", digits)
    if len(digits) >= 10:
        _row("grouped", " ".join(digits[index:index + 3]
                                 for index in range(0, len(digits), 3)))
    _row("e.164", "+" + digits if digits else "-")


def country_code(c=None):
    code = _ask("ISO country code")
    if not code:
        return
    try:
        data = _json("https://restcountries.com/v3.1/alpha/" + quote(code))
        item = data[0] if isinstance(data, list) and data else data
        _row("name", item.get("name", {}).get("common", "-"))
        _row("capital", ", ".join(item.get("capital", []) or []))
        _row("region", item.get("region", "-"))
        _row("population", item.get("population", "-"))
    except Exception as exc:
        _bad(str(exc))


def timezone_offset(c=None):
    name = _ask("timezone (e.g. Europe/London)")
    if not name:
        return
    try:
        zone = zoneinfo.ZoneInfo(name)
        now = datetime.now(zone)
        _row("local time", now.strftime("%Y-%m-%d %H:%M:%S"))
        _row("utc offset", now.utcoffset())
    except Exception as exc:
        _bad(str(exc))


DMS_RE = re.compile(
    r"(?P<deg>-?\d+(?:\.\d+)?)\s*[°d]\s*"
    r"(?:(?P<min>\d+(?:\.\d+)?)\s*['m]\s*)?"
    r"(?:(?P<sec>\d+(?:\.\d+)?)\s*[\"s]\s*)?"
    r"(?P<dir>[NSEW])?", re.I)


def coordinate_parser(c=None):
    raw = _ask("coordinate (decimal or DMS)")
    if not raw:
        return
    if "," in raw and not re.search(r"[NSEW°]", raw, re.I):
        parts = [part.strip() for part in raw.split(",", 1)]
        _row("latitude", parts[0])
        _row("longitude", parts[1])
        return
    match = DMS_RE.search(raw)
    if not match:
        _bad("please enter a valid coordinate")
        return
    value = float(match.group("deg"))
    value += float(match.group("min") or 0) / 60
    value += float(match.group("sec") or 0) / 3600
    if (match.group("dir") or "").upper() in ("S", "W"):
        value = -value
    _row("decimal", value)


def geo_uri(c=None):
    raw = _ask("latitude,longitude")
    if not raw or "," not in raw:
        _bad("please enter latitude,longitude")
        return
    lat, lon = [part.strip() for part in raw.split(",", 1)]
    print(f"  geo:{lat},{lon}")


def map_links(c=None):
    raw = _ask("latitude,longitude")
    if not raw or "," not in raw:
        _bad("please enter latitude,longitude")
        return
    lat, lon = [part.strip() for part in raw.split(",", 1)]
    _note(f"https://www.google.com/maps?q={lat},{lon}")
    _note(f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}")


def file_extension(c=None):
    name = _ask("file name")
    if not name:
        return
    mime, encoding = mimetypes.guess_type(name)
    _row("mime", mime or "unknown")
    _row("encoding", encoding or "-")
    _row("extension", "." + name.rsplit(".", 1)[-1] if "." in name else "-")


def mime_lookup(c=None):
    mime = _ask("MIME type")
    if not mime:
        return
    extension = mimetypes.guess_extension(mime)
    _row("extension", extension or "unknown")


def port_service(c=None):
    raw = _ask("port")
    if not raw:
        return
    if not raw.isdigit():
        _bad("please enter a valid port")
        return
    try:
        _row("service", socket.getservbyport(int(raw)))
    except Exception:
        _bad("no service name for that port")


def http_status_lookup(c=None):
    raw = _ask("status code")
    if not raw:
        return
    try:
        status = http.HTTPStatus(int(raw))
        _row("code", status.value)
        _row("phrase", status.phrase)
        _row("category", status.description)
    except Exception:
        _bad("please enter a valid status code")


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
             16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS",
             46: "RRSIG", 48: "DNSKEY", 257: "CAA"}


def dns_type_lookup(c=None):
    raw = _ask("record type number or name")
    if not raw:
        return
    if raw.isdigit():
        _row("type", DNS_TYPES.get(int(raw), "unknown"))
        return
    for number, name in DNS_TYPES.items():
        if name.lower() == raw.lower():
            _row("number", number)
            return
    _bad("unknown record type")


LANGUAGES = {"en": "English", "es": "Spanish", "fr": "French",
             "de": "German", "it": "Italian", "pt": "Portuguese",
             "nl": "Dutch", "pl": "Polish", "ru": "Russian",
             "uk": "Ukrainian", "tr": "Turkish", "ar": "Arabic",
             "he": "Hebrew", "hi": "Hindi", "ja": "Japanese",
             "ko": "Korean", "zh": "Chinese", "sv": "Swedish",
             "no": "Norwegian", "da": "Danish", "fi": "Finnish"}


def language_lookup(c=None):
    code = _ask("language code")
    if not code:
        return
    _row("language", LANGUAGES.get(code.lower(), "unknown"))


CURRENCIES = {"USD": "US dollar", "EUR": "Euro", "GBP": "Pound sterling",
              "JPY": "Japanese yen", "CHF": "Swiss franc",
              "CAD": "Canadian dollar", "AUD": "Australian dollar",
              "CNY": "Chinese yuan", "INR": "Indian rupee",
              "BRL": "Brazilian real", "RUB": "Russian ruble",
              "KRW": "South Korean won", "SEK": "Swedish krona",
              "NOK": "Norwegian krone", "PLN": "Polish zloty"}


def currency_lookup(c=None):
    code = _ask("currency code")
    if not code:
        return
    _row("currency", CURRENCIES.get(code.upper(), "unknown"))


def encoding_detector(c=None):
    text = _ask("text")
    if not text:
        return
    for codec in ("ascii", "utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            text.encode(codec)
            print(f"  {codec:<8} compatible")
        except Exception:
            print(f"  {codec:<8} not compatible")


TOOLS = [
    ("DNS CAA Lookup", dns_caa),
    ("DNS SRV Lookup", dns_srv),
    ("DNS CNAME Lookup", dns_cname),
    ("DNS NAPTR Lookup", dns_naptr),
    ("DNS PTR Lookup", dns_ptr),
    ("DNS SOA Lookup", dns_soa),
    ("DNS ANY Lookup", dns_any),
    ("DNS TTL Report", dns_ttl),
    ("DNS Resolver Benchmark", dns_bench),
    ("DNS Wildcard Probe", dns_wildcard),
    ("DNS CNAME Chain", dns_cname_chain),
    ("DNS Reverse CIDR Sweep", dns_reverse_cidr),
    ("DNS Nameserver Audit", dns_ns_audit),
    ("DNS Glue Record Check", dns_glue),
    ("DNS Delegation Trace", dns_delegation),
    ("DNS Negative TTL", dns_negative_ttl),
    ("DNS EDNS Check", dns_edns),
    ("DNS DS Record Lookup", dns_ds),
    ("DNS Zone Serial Compare", dns_serial_compare),
    ("Domain Age Calculator", domain_age),
    ("Domain Expiry Monitor", domain_expiry),
    ("Registrar Lookup", registrar),
    ("Domain Status Codes", domain_status),
    ("IDN Domain Checker", idn_check),
    ("Domain Typo Generator", domain_typos),
    ("Domain Availability Check", domain_available),
    ("Domain DNSBL Check", domain_dnsbl),
    ("Domain MX Provider", mx_provider),
    ("TLD Variant Finder", tld_variants),
    ("Apex vs WWW Compare", apex_vs_www),
    ("ASN Lookup", asn_lookup),
    ("ASN Prefix List", asn_prefixes),
    ("IP Reverse DNS Batch", ip_reverse_batch),
    ("IP Blacklist Check", ip_blacklist),
    ("IP Abuse Contact", ip_abuse),
    ("IP ASN Reputation", ip_asn_reputation),
    ("IPv4 Mapped IPv6", ipv4_mapped),
    ("IP Decimal Converter", ip_decimal),
    ("IP Address Sorter", ip_sorter),
    ("IP Multicast Check", ip_multicast),
    ("IP Reserved Range Check", ip_reserved),
    ("IP To Binary", ip_binary),
    ("IP WHOIS Lookup", ip_whois),
    ("Email Domain Extractor", email_extract),
    ("Email Alias Generator", email_alias),
    ("Email Permutator", email_permutator),
    ("Email Domain Reputation", email_domain_reputation),
    ("Email Address Normalizer", email_normalize),
    ("Email Provider Detector", email_provider),
    ("Email Domain Age", email_domain_age),
    ("Email MX Ranking", email_mx_ranking),
    ("Email Local Part Analyzer", email_local_analyzer),
    ("Email Domain Typo Check", email_domain_typo),
    ("Email Link Builder", email_link),
    ("Email Obfuscation Detector", email_obfuscation),
    ("Username Permutator", username_permutator),
    ("GitHub User Lookup", github_user),
    ("GitHub Repo Search", github_repos),
    ("Reddit User Lookup", reddit_user),
    ("Hacker News User Lookup", hackernews_user),
    ("Keybase Lookup", keybase_user),
    ("Steam Profile Lookup", steam_profile),
    ("Twitch Channel Lookup", twitch_channel),
    ("TikTok Profile Lookup", tiktok_profile),
    ("Instagram Profile Lookup", instagram_profile),
    ("Mastodon Handle Resolver", mastodon_lookup),
    ("Sitemap URL Extractor", sitemap_urls),
    ("Canonical URL Checker", canonical_check),
    ("Hreflang Inspector", hreflang_audit),
    ("Schema.org Extractor", schema_extract),
    ("Open Graph Image Checker", og_image_check),
    ("Twitter Card Checker", twitter_card),
    ("RSS Feed Finder", rss_finder),
    ("Ads.txt Finder", ads_txt),
    ("Humans.txt Finder", humans_txt),
    ("Web Manifest Finder", manifest_finder),
    ("Cookie Inspector", cookie_inspector),
    ("CSP Parser", csp_parser),
    ("HSTS Preload Check", hsts_preload),
    ("DNS Prefetch Finder", dns_prefetch),
    ("External Link Extractor", external_links),
    ("Internal Link Extractor", internal_links),
    ("Image URL Extractor", image_urls),
    ("JavaScript URL Extractor", script_urls),
    ("Phone Link Extractor", phone_links),
    ("Social Link Extractor", social_links),
    ("Meta Refresh Detector", meta_refresh),
    ("Iframe Inspector", iframe_inspector),
    ("HTML Comment Extractor", html_comments),
    ("Inline Script Extractor", inline_scripts),
    ("Base URL Detector", base_url),
    ("HTTP Status Checker", http_status),
    ("HTTP Compression Checker", http_compression),
    ("HTTP Keep-Alive Checker", http_keepalive),
    ("Server Timing Header", server_timing),
    ("HTTP Cache Analyzer", http_cache),
    ("HTTP ETag Checker", http_etag),
    ("HTTP Range Support", http_range),
    ("Mixed Content Detector", mixed_content),
    ("Outdated JS Library Detector", outdated_js),
    ("Certificate SAN Extractor", cert_san),
    ("Certificate Issuer Lookup", cert_issuer),
    ("Certificate Serial Lookup", cert_serial),
    ("CT Log Organization Search", ct_org_search),
    ("CT Wildcard Counter", ct_wildcard_count),
    ("TLS SAN Mismatch Check", tls_san_match),
    ("Certificate Validity Window", cert_validity),
    ("Certificate Fingerprint", cert_fingerprint),
    ("Wayback Availability", wayback_available),
    ("Wayback Snapshot Link", wayback_link),
    ("Archive.today Lookup", archive_today),
    ("Pastebin Search Link", pastebin_search),
    ("Google Cache Link", google_cache),
    ("Common Crawl Index", common_crawl),
    ("Bitcoin Balance Check", btc_balance),
    ("Ethereum Balance Check", eth_balance),
    ("Blockchain Transaction Lookup", blockchain_tx),
    ("Crypto Address Validator", crypto_validator),
    ("Monero Address Validator", monero_validator),
    ("Solana Address Validator", solana_validator),
    ("Tron Address Validator", tron_validator),
    ("Crypto Address Type", crypto_address_type),
    ("DeHashed Search Link", dehashed_link),
    ("Intelligence X Search Link", intelx_link),
    ("URLScan Search", urlscan_link),
    ("Shodan Search Link", shodan_link),
    ("Censys Search Link", censys_link),
    ("VirusTotal Link", virustotal_link),
    ("GreyNoise Link", greynoise_link),
    ("AbuseIPDB Link", abuseipdb_link),
    ("AlienVault OTX Link", otx_link),
    ("Pulsedive Link", pulsedive_link),
    ("User Agent Parser", ua_parser),
    ("URL Query Parser", url_query),
    ("UTM Parameter Extractor", utm_extract),
    ("Base64 URL Detector", base64_finder),
    ("Phone Number Formatter", phone_format),
    ("Country Code Lookup", country_code),
    ("Timezone Offset Calculator", timezone_offset),
    ("Coordinate Parser", coordinate_parser),
    ("Geo URI Builder", geo_uri),
    ("Map Link Builder", map_links),
    ("File Extension Lookup", file_extension),
    ("MIME Type Lookup", mime_lookup),
    ("Port Service Name Lookup", port_service),
    ("HTTP Status Lookup", http_status_lookup),
    ("DNS Record Type Lookup", dns_type_lookup),
    ("Language Code Lookup", language_lookup),
    ("Currency Code Lookup", currency_lookup),
    ("Character Encoding Detector", encoding_detector),
]

HELP = {
    "DNS CAA Lookup": "certificate authority authorisation records",
    "DNS SRV Lookup": "service location records for a service and domain",
    "DNS CNAME Lookup": "canonical name records",
    "DNS NAPTR Lookup": "naming authority pointer records",
    "DNS PTR Lookup": "reverse pointer for an IP",
    "DNS SOA Lookup": "start of authority record",
    "DNS ANY Lookup": "ask for every record type at once",
    "DNS TTL Report": "time to live for the common record types",
    "DNS Resolver Benchmark": "latency of four public DoH resolvers",
    "DNS Wildcard Probe": "detect a wildcard answer for a random label",
    "DNS CNAME Chain": "follow a CNAME chain to its final A records",
    "DNS Reverse CIDR Sweep": "PTR records across a small CIDR",
    "DNS Nameserver Audit": "resolve each nameserver to an address",
    "DNS Glue Record Check": "A and AAAA glue for every nameserver",
    "DNS Delegation Trace": "zone cuts from the TLD down",
    "DNS Negative TTL": "SOA refresh, retry, expire and minimum",
    "DNS EDNS Check": "EDNS version and payload of an authoritative server",
    "DNS DS Record Lookup": "delegation signer digest for DNSSEC",
    "DNS Zone Serial Compare": "SOA serial on every nameserver",
    "Domain Age Calculator": "registration date and age from RDAP",
    "Domain Expiry Monitor": "expiry date and days remaining",
    "Registrar Lookup": "registrar entity from RDAP",
    "Domain Status Codes": "EPP statuses with plain meanings",
    "IDN Domain Checker": "unicode to punycode conversion",
    "Domain Typo Generator": "omission, repetition and transposition variants",
    "Domain Availability Check": "RDAP 404 means likely available",
    "Domain DNSBL Check": "domain against four DNS blocklists",
    "Domain MX Provider": "mail provider behind each MX host",
    "TLD Variant Finder": "same name across eight popular TLDs",
    "Apex vs WWW Compare": "A records for the apex and www host",
    "ASN Lookup": "autonomous system name and holder",
    "ASN Prefix List": "IPv4 prefixes announced by an ASN",
    "IP Reverse DNS Batch": "PTR for a list of IPs",
    "IP Blacklist Check": "IP against four DNS blocklists",
    "IP Abuse Contact": "abuse entity from RDAP",
    "IP ASN Reputation": "origin ASN from Team Cymru DNS",
    "IPv4 Mapped IPv6": "convert an IPv4 address to ::ffff: form",
    "IP Decimal Converter": "dotted quad to integer and back",
    "IP Address Sorter": "sort and deduplicate a list of IPs",
    "IP Multicast Check": "multicast flag and scope",
    "IP Reserved Range Check": "special-purpose IPv4 ranges",
    "IP To Binary": "32-bit binary and hex form",
    "IP WHOIS Lookup": "RDAP network details",
    "Email Domain Extractor": "pull addresses out of pasted text",
    "Email Alias Generator": "plus tags and Gmail dot variants",
    "Email Permutator": "first and last name address patterns",
    "Email Domain Reputation": "email domain against DNS blocklists",
    "Email Address Normalizer": "lowercase, plus tag and Gmail dots",
    "Email Provider Detector": "map the domain to its mail provider",
    "Email Domain Age": "registration age of the email domain",
    "Email MX Ranking": "MX hosts sorted by preference",
    "Email Local Part Analyzer": "length and character classes",
    "Email Domain Typo Check": "near-miss lookalike domains",
    "Email Link Builder": "mailto link with subject and body",
    "Email Obfuscation Detector": "find [at], (dot) and entity tricks",
    "Username Permutator": "separator, suffix and number variants",
    "GitHub User Lookup": "profile, repos and follower count",
    "GitHub Repo Search": "top repositories for a query",
    "Reddit User Lookup": "karma and account age",
    "Hacker News User Lookup": "karma, creation date and about",
    "Keybase Lookup": "profile and proof count",
    "Steam Profile Lookup": "SteamID64 and online state from XML",
    "Twitch Channel Lookup": "page title and HTTP status",
    "TikTok Profile Lookup": "oembed author and title",
    "Instagram Profile Lookup": "profile URL and HTTP status",
    "Mastodon Handle Resolver": "WebFinger lookup for user@instance",
    "Sitemap URL Extractor": "URLs listed in /sitemap.xml",
    "Canonical URL Checker": "rel=canonical target",
    "Hreflang Inspector": "language alternates",
    "Schema.org Extractor": "JSON-LD types and names",
    "Open Graph Image Checker": "og:image URL and its HTTP status",
    "Twitter Card Checker": "twitter:* meta tags",
    "RSS Feed Finder": "advertised and common feed paths",
    "Ads.txt Finder": "fetch and show /ads.txt",
    "Humans.txt Finder": "fetch and show /humans.txt",
    "Web Manifest Finder": "web app manifest fields and icons",
    "Cookie Inspector": "cookie names and security flags",
    "CSP Parser": "split the policy into directives",
    "HSTS Preload Check": "hstspreload.org status",
    "DNS Prefetch Finder": "dns-prefetch and preconnect hints",
    "External Link Extractor": "off-site links",
    "Internal Link Extractor": "same-site links",
    "Image URL Extractor": "every img src",
    "JavaScript URL Extractor": "every script src",
    "Phone Link Extractor": "tel: links",
    "Social Link Extractor": "known social profile links",
    "Meta Refresh Detector": "meta http-equiv refresh tags",
    "Iframe Inspector": "iframe sources and sandbox flag",
    "HTML Comment Extractor": "comments left in the markup",
    "Inline Script Extractor": "inline script blocks",
    "Base URL Detector": "base href override",
    "HTTP Status Checker": "status code and reason",
    "HTTP Compression Checker": "content encoding and Vary",
    "HTTP Keep-Alive Checker": "Connection and Keep-Alive headers",
    "Server Timing Header": "Server-Timing metrics",
    "HTTP Cache Analyzer": "cache, age, ETag and last-modified",
    "HTTP ETag Checker": "conditional request with If-None-Match",
    "HTTP Range Support": "byte range request and content-range",
    "Mixed Content Detector": "http resources on an https page",
    "Outdated JS Library Detector": "known libraries and versions",
    "Certificate SAN Extractor": "subject alternative names",
    "Certificate Issuer Lookup": "issuer fields",
    "Certificate Serial Lookup": "serial number and version",
    "CT Log Organization Search": "certificate transparency by organisation",
    "CT Wildcard Counter": "count wildcard names in CT",
    "TLS SAN Mismatch Check": "does the certificate cover the host",
    "Certificate Validity Window": "not-before to not-after length",
    "Certificate Fingerprint": "SHA-256, SHA-1 and MD5 of the DER cert",
    "Wayback Availability": "closest snapshot from the availability API",
    "Wayback Snapshot Link": "build a timestamped archive link",
    "Archive.today Lookup": "newest archive.today snapshot",
    "Pastebin Search Link": "Google search restricted to Pastebin",
    "Google Cache Link": "cached copy link",
    "Common Crawl Index": "Common Crawl captures for a URL",
    "Bitcoin Balance Check": "balance and transaction count",
    "Ethereum Balance Check": "balance in ETH and transaction count",
    "Blockchain Transaction Lookup": "explorer link for a transaction hash",
    "Crypto Address Validator": "shape check for BTC and ETH",
    "Monero Address Validator": "length, prefix and alphabet check",
    "Solana Address Validator": "base58 length check",
    "Tron Address Validator": "T prefix and base58 length check",
    "Crypto Address Type": "guess the chain from the address",
    "DeHashed Search Link": "breach search link",
    "Intelligence X Search Link": "archive search link",
    "URLScan Search": "urlscan.io search link",
    "Shodan Search Link": "Shodan search link",
    "Censys Search Link": "Censys host search link",
    "VirusTotal Link": "VirusTotal search link",
    "GreyNoise Link": "GreyNoise IP link",
    "AbuseIPDB Link": "AbuseIPDB check link",
    "AlienVault OTX Link": "OTX indicator link",
    "Pulsedive Link": "Pulsedive indicator link",
    "User Agent Parser": "browser, system and length",
    "URL Query Parser": "every query parameter",
    "UTM Parameter Extractor": "utm_* campaign parameters",
    "Base64 URL Detector": "find and decode base64-looking strings",
    "Phone Number Formatter": "digits, grouping and E.164",
    "Country Code Lookup": "country details from an ISO code",
    "Timezone Offset Calculator": "local time and UTC offset",
    "Coordinate Parser": "decimal or DMS to decimal",
    "Geo URI Builder": "geo: link",
    "Map Link Builder": "Google Maps and OpenStreetMap links",
    "File Extension Lookup": "MIME type for a file name",
    "MIME Type Lookup": "extension for a MIME type",
    "Port Service Name Lookup": "service name for a port",
    "HTTP Status Lookup": "code, phrase and category",
    "DNS Record Type Lookup": "number to record type and back",
    "Language Code Lookup": "ISO 639-1 code to language",
    "Currency Code Lookup": "ISO 4217 code to currency",
    "Character Encoding Detector": "which encodings accept the text",
}
