from __future__ import annotations

import re

import config

_CONTENT_DISPOSITION_NAME = re.compile(rb'name="([^"]*)"', re.IGNORECASE)
_CONTENT_DISPOSITION_FILENAME = re.compile(rb'filename="([^"]*)"', re.IGNORECASE)
_BRACKET_LEVEL = re.compile(rb"\[[^\]]*\]")
_WEBSHELL_EXT = re.compile(rb"\.(php\d?|phtml|phar)$", re.IGNORECASE)
_WEBSHELL_MARKERS = (b"<?php", b"eval(", b"system(", b"passthru(", b"shell_exec(", b"assert(")


class Part:
    __slots__ = ("headers", "name", "filename", "content")

    def __init__(self, headers: list[tuple[bytes, bytes]], content: bytes):
        self.headers = headers
        self.content = content
        self.name = b""
        self.filename: bytes | None = None
        for hname, hvalue in headers:
            if hname.lower() == b"content-disposition":
                m = _CONTENT_DISPOSITION_NAME.search(hvalue)
                if m:
                    self.name = m.group(1)
                m = _CONTENT_DISPOSITION_FILENAME.search(hvalue)
                if m:
                    self.filename = m.group(1)


def extract_boundary(content_type: str) -> bytes | None:
    for piece in content_type.split(";"):
        piece = piece.strip()
        if piece.lower().startswith("boundary="):
            b = piece[len("boundary="):].strip()
            if b.startswith('"') and b.endswith('"'):
                b = b[1:-1]
            return b.encode("latin-1")
    return None


def parse_multipart(body: bytes, boundary: bytes) -> tuple[list[Part], bool]:
    """Bounded in-memory multipart parse. `body` is already capped to
    config.MAX_BODY_BYTES by the caller before this runs, so this doesn't
    re-read the socket -- the self-protection limits enforced here are on
    part/header *count* (an attacker can otherwise fit thousands of tiny
    parts well under the byte cap). Returns (parts, limit_tripped)."""
    delim = b"--" + boundary
    sections = body.split(delim)
    parts: list[Part] = []
    limit_tripped = False
    for section in sections[1:-1] if len(sections) >= 2 else []:
        if len(parts) >= config.MAX_MULTIPART_PARTS:
            limit_tripped = True
            break
        chunk = section[2:] if section[:2] == b"\r\n" else section
        head, sep, content = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        headers: list[tuple[bytes, bytes]] = []
        for line in head.split(b"\r\n"):
            if not line or b":" not in line:
                continue
            if len(headers) >= config.MAX_HEADERS_PER_MULTIPART_PART:
                limit_tripped = True
                break
            hname, _, hvalue = line.partition(b":")
            headers.append((hname.strip(), hvalue.strip()))
        parts.append(Part(headers, content))
    return parts, limit_tripped


def has_upload_progress_field(parts: list[Part]) -> bool:
    return any(p.name.upper() == b"PHP_SESSION_UPLOAD_PROGRESS" for p in parts)


def max_part_header_count(parts: list[Part]) -> int:
    return max((len(p.headers) for p in parts), default=0)


def empty_filename_part_count(parts: list[Part]) -> int:
    return sum(1 for p in parts if p.filename == b"")


def max_field_name_nesting(parts: list[Part]) -> int:
    return max((len(_BRACKET_LEVEL.findall(p.name)) for p in parts), default=0)


def webshell_upload_parts(parts: list[Part]) -> list[Part]:
    hits = []
    for p in parts:
        if p.filename is None:
            continue
        if p.filename.lower() == b".htaccess" or _WEBSHELL_EXT.search(p.filename):
            hits.append(p)
            continue
        if any(marker in p.content for marker in _WEBSHELL_MARKERS):
            hits.append(p)
    return hits
