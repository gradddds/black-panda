"""Tiny HTTP client shared by every module."""
import json
import ssl
import urllib.error
import urllib.request

from . import __version__

UA = f"BlackPanda/{__version__}"


def request(url, method="GET", headers=None, body=None, timeout=8, verify=True):
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, data=body, method=method)
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read(), dict(resp.headers), resp.getcode()


def get(url, timeout=8, headers=None, verify=True):
    try:
        return request(url, "GET", headers, None, timeout, verify)
    except urllib.error.HTTPError as e:
        return (e.read() or b""), dict(e.headers), e.code


def head(url, timeout=8, headers=None, verify=True):
    try:
        return request(url, "HEAD", headers, None, timeout, verify)
    except urllib.error.HTTPError as e:
        return b"", dict(e.headers), e.code


def get_json(url, timeout=8):
    body, _, code = get(url, timeout=timeout)
    return json.loads(body.decode("utf-8", "ignore")), code
