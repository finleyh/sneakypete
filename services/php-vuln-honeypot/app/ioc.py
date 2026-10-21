from __future__ import annotations

import base64
import re

# Extraction only -- nothing here ever opens a socket or resolves a name.
_URL_RE = re.compile(rb"https?://[^\s'\"<>]+")
_DOMAIN_RE = re.compile(rb"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
_IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IP_PORT_RE = re.compile(rb"\b((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b")
_BASE64_RE = re.compile(rb"(?:[A-Za-z0-9+/]{24,}={0,2})")


def _try_b64decode(blob: bytes) -> bytes | None:
    try:
        padded = blob + b"=" * (-len(blob) % 4)
        decoded = base64.b64decode(padded, validate=True)
        if decoded and sum(32 <= b < 127 or b in (9, 10, 13) for b in decoded) / len(decoded) > 0.85:
            return decoded
    except Exception:
        pass
    return None


def extract(data: bytes, _depth: int = 0) -> dict:
    urls = {m.decode("latin-1", errors="replace") for m in _URL_RE.findall(data)}
    domains = {m.decode("latin-1", errors="replace") for m in _DOMAIN_RE.findall(data)}
    ips = {m.decode("latin-1", errors="replace") for m in _IPV4_RE.findall(data)}
    ports = {int(p) for _ip, p in _IP_PORT_RE.findall(data) if 0 < int(p) <= 65535}
    b64_blobs = {m.decode("latin-1", errors="replace") for m in _BASE64_RE.findall(data) if len(m) >= 24}

    if _depth == 0:
        for blob in list(_BASE64_RE.findall(data))[:20]:  # bounded: don't rescan unbounded blob counts
            decoded = _try_b64decode(blob)
            if decoded:
                nested = extract(decoded, _depth=1)
                urls |= set(nested["urls"])
                domains |= set(nested["domains"])
                ips |= set(nested["ips"])
                ports |= set(nested["ports"])

    return {
        "urls": sorted(urls),
        "domains": sorted(domains - ips),  # an IPv4 literal also matches the domain pattern
        "ips": sorted(ips),
        "ports": sorted(ports),
        "base64_blobs": sorted(b64_blobs)[:50],
    }
