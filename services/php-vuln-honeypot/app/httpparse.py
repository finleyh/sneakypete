from __future__ import annotations

import asyncio

import config


class ParseError(Exception):
    pass


class LimitExceeded(ParseError):
    """A self-protection limit tripped -- distinct from a malformed request
    because section 7 wants these logged as their own signal."""


class ConnectionGone(Exception):
    pass


async def _read_line(reader: asyncio.StreamReader, max_bytes: int) -> bytes:
    try:
        line = await asyncio.wait_for(reader.readuntil(b"\r\n"), config.READ_TIMEOUT_SECONDS)
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            raise ConnectionGone from e
        raise ParseError("connection closed mid-line") from e
    except asyncio.LimitOverrunError as e:
        raise LimitExceeded("header line too long") from e
    if len(line) > max_bytes:
        raise LimitExceeded("header line too long")
    return line[:-2]


class Request:
    def __init__(self, method: str, path: str, query: str, version: str, headers: list[tuple[str, str]], raw_head: bytes):
        self.method = method
        self.path = path
        self.query = query
        self.version = version
        self.headers = headers  # original order and casing, as sent
        self.raw_head = raw_head

    def header(self, name: str) -> str | None:
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]


async def read_request_head(reader: asyncio.StreamReader) -> Request:
    """Reads one HTTP/1.1 request line + headers. Raises ConnectionGone if
    the peer closed before sending anything (the normal keep-alive-timeout
    case), ParseError for garbage, LimitExceeded if a self-protection cap
    tripped."""
    request_line = await _read_line(reader, 8192)
    if not request_line:
        # RFC 7230 allows a leading CRLF before the request line on a
        # persistent connection; skip at most one.
        request_line = await _read_line(reader, 8192)
    raw = bytearray(request_line + b"\r\n")

    try:
        line = request_line.decode("latin-1")
        method, rest = line.split(" ", 1)
        target, version = rest.rsplit(" ", 1)
    except ValueError as e:
        raise ParseError(f"malformed request line: {request_line[:100]!r}") from e
    path, _, query = target.partition("?")

    headers: list[tuple[str, str]] = []
    total = len(raw)
    while True:
        line = await _read_line(reader, 8192)
        raw += line + b"\r\n"
        total += len(line) + 2
        if total > config.MAX_HEADER_BLOCK_BYTES:
            raise LimitExceeded("header block too large")
        if not line:
            break
        if len(headers) >= config.MAX_HEADER_COUNT:
            raise LimitExceeded("too many headers")
        try:
            name, value = line.decode("latin-1").split(":", 1)
        except ValueError as e:
            raise ParseError(f"malformed header line: {line[:100]!r}") from e
        headers.append((name.strip(), value.strip()))

    return Request(method, path, query, version, headers, bytes(raw))


def body_framing(req: Request) -> tuple[str, int | None]:
    """Returns ('none'|'length'|'chunked'|'unframed', declared_length).
    'unframed' = a method that can carry a body (POST/PUT/PATCH) with
    neither a valid Content-Length nor chunked encoding -- itself one of
    the php.oom.chunked_multipart trigger shapes."""
    te = (req.header("transfer-encoding") or "").lower()
    if "chunked" in te:
        return "chunked", None
    cl = req.header("content-length")
    if cl is not None:
        try:
            n = int(cl.strip())
            if n >= 0:
                return "length", n
        except ValueError:
            pass
    if req.method in ("POST", "PUT", "PATCH"):
        return "unframed", None
    return "none", 0


async def read_body_chunk_sizes(reader: asyncio.StreamReader) -> tuple[bytes, int]:
    """Reads one chunked-encoding chunk (size line + data + trailing CRLF).
    Returns (data, chunk_size); chunk_size == 0 signals the terminator,
    after which trailer headers (if any) have already been consumed."""
    size_line = await _read_line(reader, 128)
    try:
        size = int(size_line.split(b";")[0].strip() or b"0", 16)
    except ValueError as e:
        raise ParseError(f"malformed chunk size: {size_line[:50]!r}") from e
    if size == 0:
        while True:
            trailer = await _read_line(reader, 8192)
            if not trailer:
                break
        return b"", 0
    if size > config.MAX_BODY_BYTES:
        raise LimitExceeded("chunk size exceeds max body")
    try:
        data = await asyncio.wait_for(reader.readexactly(size), config.READ_TIMEOUT_SECONDS)
        crlf = await asyncio.wait_for(reader.readexactly(2), config.READ_TIMEOUT_SECONDS)
    except asyncio.IncompleteReadError as e:
        raise ParseError("connection closed mid-chunk") from e
    if crlf != b"\r\n":
        raise ParseError("malformed chunk terminator")
    return data, size


async def drain_unframed_body(reader: asyncio.StreamReader) -> bytes:
    """Best-effort read for a body with no declared length: take whatever
    arrives within a short quiet window, bounded by MAX_BODY_BYTES. This is
    itself the php.oom.chunked_multipart shape when paired with multipart
    content-type, so we don't need to parse it as multipart -- just capture
    and size it."""
    data = bytearray()
    try:
        while len(data) < config.MAX_BODY_BYTES:
            chunk = await asyncio.wait_for(reader.read(65536), 0.5)
            if not chunk:
                break
            data += chunk
    except asyncio.TimeoutError:
        pass
    return bytes(data)
