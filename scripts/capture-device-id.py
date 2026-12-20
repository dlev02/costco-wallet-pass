"""
mitmproxy addon: collect device_id candidates from the Costco iOS app.

Usage (on a Mac/PC on the same Wi-Fi as the iPhone):
    mitmdump --listen-port 8888 -q -s scripts/capture-device-id.py

Then, on the iPhone, set the Wi-Fi proxy to <host-LAN-IP>:8888, install and
fully trust the mitmproxy profile (http://mitm.it), reopen the Costco app,
open the Digital Membership card, tap through a few tabs and wait about a
minute.

Output (current directory, override with COSTCO_CAPTURE_DIR):
    device-id-candidates.txt  one UUID-shaped value per line (deduplicated)
    capture-hosts.txt         every host seen plus TLS failures, to diagnose

Feed the candidates to the verifier together with a live QR:
    npm run verify-qr -- <LIVE_30_DIGIT_QR> --candidates device-id-candidates.txt --time <photo-ISO-time>

Notes:
- As of December 2026 the device ID was not in any costco.com API header. It
  appeared as `device.id` in the JSON response from the sign-in provider
  (`cloud.noknok.com/.../nnl/auth`), so this addon scans every non-Apple host.
- Authorization and Cookie headers are never read or written. Delete both
  output files once the device ID is verified.
"""

import os
import re

from mitmproxy import http, tls

UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
OUT_DIR = os.environ.get("COSTCO_CAPTURE_DIR", os.getcwd())
CANDIDATES = os.path.join(OUT_DIR, "device-id-candidates.txt")
HOSTS = os.path.join(OUT_DIR, "capture-hosts.txt")
SKIP_HOST_PARTS = ("apple.com", "icloud.com", "itunes.com", "mzstatic.com")
SKIP_HEADERS = {"authorization", "cookie", "set-cookie"}

_seen = set()


def _skip(host: str) -> bool:
    host = (host or "").lower()
    return any(part in host for part in SKIP_HOST_PARTS)


def _record(text: str) -> None:
    for match in UUID.finditer(text or ""):
        value = match.group(0)
        if value in _seen:
            continue
        _seen.add(value)
        with open(CANDIDATES, "a") as f:
            f.write(value + "\n")


def _log_host(line: str) -> None:
    with open(HOSTS, "a") as f:
        f.write(line + "\n")


def tls_failed_client(data: tls.TlsData) -> None:
    _log_host(f"TLSFAIL {data.context.client.sni}")


def request(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host
    _log_host(f"REQ {host}{flow.request.path.split('?')[0][:100]}")
    if _skip(host):
        return
    _record(flow.request.url)
    for key, value in flow.request.headers.items():
        if key.lower() not in SKIP_HEADERS:
            _record(value)
    _record(flow.request.get_text(strict=False))


def response(flow: http.HTTPFlow) -> None:
    if _skip(flow.request.pretty_host) or not flow.response:
        return
    for key, value in flow.response.headers.items():
        if key.lower() not in SKIP_HEADERS:
            _record(value)
    _record(flow.response.get_text(strict=False))
