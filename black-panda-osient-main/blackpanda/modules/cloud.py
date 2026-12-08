"""Cloud: bucket exposure, control-plane APIs and metadata services."""
from __future__ import annotations

import json

from ..colors import BOLD, DIM, R, RESET, Y
from ._prompt import ask as _prompt_ask
from ..httpclient import get


def _ask(label):
    return _prompt_ask(label)


def s3_bucket_finder(c=None):
    base = _ask("Bucket base name").lower()
    if not base:
        return
    suffixes = ["", "-dev", "-prod", "-staging", "-backup", "-data",
                "-assets", "-media", "-static", "-test"]
    print(f"{BOLD}Probing {len(suffixes)} bucket names{RESET}")
    for suffix in suffixes:
        name = f"{base}{suffix}"
        url = f"https://{name}.s3.amazonaws.com/"
        try:
            body, _, code = get(url, timeout=5)
            if code == 200:
                print(f"  {R}[public]{RESET} {name}")
            elif code == 403:
                print(f"  {Y}[exists, private]{RESET} {name}")
            elif b"NoSuchBucket" in body:
                print(f"  {DIM}[none]{RESET} {name}")
        except Exception:
            pass
    print("  Done.")


def docker_api(c=None):
    host = _ask("Host or IP")
    port = _ask("Port (default 2375)") or "2375"
    if not host:
        return
    for path in ("/version", "/containers/json", "/images/json"):
        url = f"http://{host}:{port}{path}"
        try:
            body, _, code = get(url, timeout=6)
            if code == 200:
                print(f"  {R}[open]{RESET} {url}")
                try:
                    data = json.loads(body)
                    print(f"    {str(data)[:200]}")
                except Exception:
                    pass
        except Exception as e:
            print(f"  {DIM}{url}: {e}{RESET}")


def k8s_api(c=None):
    host = _ask("Host or IP")
    port = _ask("Port (default 6443)") or "6443"
    if not host:
        return
    for path in ("/version", "/api", "/api/v1/namespaces", "/healthz"):
        url = f"https://{host}:{port}{path}"
        try:
            body, _, code = get(url, timeout=6)
            print(f"  [{code}] {url}")
            if code == 200:
                print(f"    {body.decode('utf-8', 'ignore')[:200]}")
        except Exception as e:
            print(f"  {DIM}{url}: {e}{RESET}")


def metadata_check(c=None):
    print(f"{BOLD}Probing link-local metadata services{RESET}")
    endpoints = [
        ("AWS/GCP IMDS", "http://169.254.169.254/latest/meta-data/"),
        ("AWS IMDSv2 token", "http://169.254.169.254/latest/api/token"),
        ("Azure IMDS", "http://169.254.169.254/metadata/instance?api-version=2021-02-01"),
        ("GCP", "http://metadata.google.internal/computeMetadata/v1/"),
    ]
    for label, url in endpoints:
        try:
            body, _, code = get(url, timeout=3,
                                headers={"Metadata-Flavor": "Google"}
                                if "google" in url else None)
            print(f"  [{code}] {label}: {body.decode('utf-8', 'ignore')[:120]}")
        except Exception:
            print(f"  {DIM}{label}: unreachable{RESET}")


TOOLS = [
    ("S3 Bucket Finder", s3_bucket_finder),
    ("Docker API Check", docker_api),
    ("Kubernetes API Check", k8s_api),
    ("Cloud Metadata Check", metadata_check),
]

HELP = {
    'S3 Bucket Finder': '10 name suffix probes',
    'Docker API Check': 'version, containers, images',
    'Kubernetes API Check': 'version, api, namespaces',
    'Cloud Metadata Check': '169.254.169.254 endpoints',
}
