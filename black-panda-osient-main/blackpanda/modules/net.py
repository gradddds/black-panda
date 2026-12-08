"""Network utilities: sockets, validation, subnet math and service checks."""
from __future__ import annotations

import ipaddress
import socket

from ..colors import DIM, G, R, RESET
from ._prompt import ask as _prompt_ask

UDP_PORTS = [53, 67, 68, 69, 123, 135, 137, 138, 161, 162, 445, 500,
             514, 520, 631, 1434, 1900, 5353]


def _ask(label):
    return _prompt_ask(label)


def udp_scan(c=None):
    target = _ask("Target")
    if not target:
        return
    for port in UDP_PORTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.8)
                sock.sendto(b"\x00", (target, port))
                try:
                    sock.recvfrom(1024)
                    print(f"  {G}{port}: response{RESET}")
                except socket.timeout:
                    print(f"  {DIM}{port}: no response{RESET}")
        except Exception:
            pass


def ip_validator(c=None):
    raw = _ask("IP")
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        print("  Valid: no")
        return
    print(f"  Valid: yes (v{addr.version})")
    print(f"  Private: {addr.is_private}")
    print(f"  Loopback: {addr.is_loopback}")
    print(f"  Global: {addr.is_global}")
    print(f"  Multicast: {addr.is_multicast}")
    print(f"  Reserved: {addr.is_reserved}")


def subnet_calc(c=None):
    cidr = _ask("CIDR (e.g. 192.168.1.0/24 or 2001:db8::/32)")
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        print(f"  Invalid: {e}")
        return
    print(f"  Network: {net.network_address}")
    print(f"  Prefix: /{net.prefixlen}")
    print(f"  Mask: {net.netmask}")
    print(f"  Addresses: {net.num_addresses:,}")
    if net.version == 4:
        print(f"  Broadcast: {net.broadcast_address}")
        hosts = list(net.hosts())
        print(f"  Usable hosts: {len(hosts):,}")
        if hosts:
            print(f"  Range: {hosts[0]} - {hosts[-1]}")
    else:
        print(f"  Compressed: {net.compressed}")
        print(f"  Exploded: {net.exploded}")


def port_knocker(c=None):
    host = _ask("Host")
    raw = _ask("Ports (comma list)")
    if not host:
        return
    try:
        ports = [int(x) for x in raw.replace(" ", "").split(",") if x]
    except ValueError:
        print("  Bad port list.")
        return
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                sock.connect_ex((host, port))
            print(f"  {DIM}knock {port}{RESET}")
        except Exception:
            pass
    print(f"  Knocked {len(ports)} port(s).")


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


def ftp_anon(c=None):
    host = _ask("Host")
    if not host:
        return
    try:
        with socket.create_connection((host, 21), timeout=5) as sock:
            print(f"  Banner: {_recv_until(sock)}")
            sock.sendall(b"USER anonymous\r\n")
            print(f"  USER: {_recv_until(sock)}")
            sock.sendall(b"PASS anonymous@\r\n")
            reply = _recv_until(sock)
            print(f"  PASS: {reply}")
            if reply.startswith("230"):
                print(f"  {R}Anonymous login allowed.{RESET}")
    except Exception as e:
        print(f"  Error: {e}")


def redis_check(c=None):
    host = _ask("Host")
    raw = _ask("Port (default 6379)")
    port = int(raw) if raw.isdigit() else 6379
    if not host:
        return
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.sendall(b"PING\r\n")
            reply = _recv_until(sock)
        print(f"  PING -> {reply or '(no reply)'}")
        if "PONG" in reply:
            print(f"  {R}Redis answered without auth.{RESET}")
    except Exception as e:
        print(f"  Error: {e}")


def wake_on_lan(c=None):
    mac = _ask("MAC address")
    broadcast = _ask("Broadcast (default 255.255.255.255)") or "255.255.255.255"
    if not mac:
        return
    try:
        cleaned = mac.replace(":", "").replace("-", "").replace(".", "")
        if len(cleaned) != 12:
            raise ValueError("MAC must have 12 hex digits")
        raw = bytes.fromhex(cleaned)
    except ValueError as e:
        print(f"  Bad MAC: {e}")
        return
    packet = b"\xff" * 6 + raw * 16
    sent = 0
    for port in (9, 7):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.sendto(packet, (broadcast, port))
            sent += 1
        except Exception as e:
            print(f"  Port {port}: {e}")
    print(f"  {G}Magic packet sent to {mac}{RESET} via {sent} port(s)")


TOOLS = [
    ("UDP Scanner", udp_scan),
    ("IP Validator", ip_validator),
    ("Subnet Calculator", subnet_calc),
    ("Port Knocker", port_knocker),
    ("FTP Anonymous Check", ftp_anon),
    ("Redis Unauthenticated Check", redis_check),
    ("Wake-on-LAN", wake_on_lan),
]

HELP = {
    'UDP Scanner': 'probe common UDP ports',
    'IP Validator': 'v4/v6 class flags',
    'Subnet Calculator': 'IPv4/IPv6 network, mask, hosts',
    'Port Knocker': 'connect a port sequence',
    'FTP Anonymous Check': 'anonymous login test',
    'Redis Unauthenticated Check': 'PING without auth',
    'Wake-on-LAN': 'send a magic packet',
}
