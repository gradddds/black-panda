"""Socket helpers: resolution, port checks, banners."""
import socket
import ssl


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def resolve_all(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def is_open(host, port, timeout=1.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, int(port))) == 0
    except Exception:
        return False


def grab_banner(host, port, payload=b"\r\n", timeout=3, size=2048):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            if payload:
                try:
                    s.sendall(payload)
                except Exception:
                    pass
            return s.recv(size).decode("utf-8", "ignore").strip()
    except Exception as e:
        return f"error: {e}"


def service_name(port):
    try:
        return socket.getservbyport(int(port))
    except Exception:
        return "-"


def tls_cert(host, port=443, timeout=5):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            return ss.getpeercert(), ss.version(), ss.cipher()


def local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
