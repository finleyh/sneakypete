import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "common"))

import httpparse  # noqa: E402
import multipart  # noqa: E402
import tagging  # noqa: E402


async def _parse_request_async(raw_head_and_body: bytes) -> tuple[httpparse.Request, bytes]:
    reader = asyncio.StreamReader()
    reader.feed_data(raw_head_and_body)
    reader.feed_eof()
    req = await httpparse.read_request_head(reader)
    remaining = raw_head_and_body[len(req.raw_head):]
    framing, declared = httpparse.body_framing(req)
    if framing == "length":
        body = remaining[:declared]
    else:
        body = remaining
    return req, body


def parse_request(raw_head_and_body: bytes) -> tuple[httpparse.Request, bytes]:
    """Parses a full raw request (as stored by CaptureStore / produced by
    build_request below) back into (Request, body) using the real async
    parser, fed from an in-memory StreamReader -- same code path production
    uses, no duplicated parsing logic."""
    return asyncio.run(_parse_request_async(raw_head_and_body))


def build_request(method: str, path: str, headers: list[tuple[str, str]], body: bytes = b"") -> bytes:
    lines = [f"{method} {path} HTTP/1.1".encode()]
    has_cl = any(h[0].lower() == "content-length" for h in headers)
    has_te = any(h[0].lower() == "transfer-encoding" for h in headers)
    if body and not has_cl and not has_te:
        headers = headers + [("Content-Length", str(len(body)))]
    for k, v in headers:
        lines.append(f"{k}: {v}".encode())
    lines.append(b"")
    return b"\r\n".join(lines) + b"\r\n" + body


def classify_raw(raw: bytes) -> set[str]:
    req, body = parse_request(raw)
    content_type = req.header("content-type") or ""
    parts = None
    limit_tripped = False
    if content_type.lower().startswith("multipart/form-data"):
        boundary = multipart.extract_boundary(content_type)
        if boundary:
            parts, limit_tripped = multipart.parse_multipart(body, boundary)
    framing, _ = httpparse.body_framing(req)
    return tagging.classify(req, body, req.header("content-length"), framing, parts, limit_tripped)
