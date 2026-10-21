from __future__ import annotations

import re
import urllib.parse

import config
import multipart
from httpparse import Request

_PHPINFO_PATHS = {"/phpinfo.php", "/info.php"}
_INI_HEADER_RE = re.compile(r"^PHP_(VALUE|ADMIN_VALUE)$", re.IGNORECASE)
_INI_KV_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.]*\s*=\s*\S")
_SHELL_MARKERS = (
    b"/dev/tcp/", b"bash -i", b"nc -e", b"mkfifo", b"base64 -d|sh", b"base64 -d |sh", b"base64 -d | sh",
)
_WGET_SH_RE = re.compile(rb"wget\s+[^\n;|]+;\s*sh\b")
_CURL_PIPE_SH_RE = re.compile(rb"curl\s+[^\n;|]+\|\s*sh\b")
_PHP_WEBSHELL_MARKERS = (b"<?php", b"eval(", b"system(", b"passthru(", b"shell_exec(", b"assert(")


def _repeated_byte_run(data: bytes, min_run: int) -> bool:
    if len(data) < min_run:
        return False
    run_byte, run_len = None, 0
    for b in data:
        if b == run_byte:
            run_len += 1
            if run_len >= min_run:
                return True
        else:
            run_byte, run_len = b, 1
    return False


def _repeated_blob_run(data: bytes, min_total: int) -> bool:
    # Large bodies built from one repeated fixed-size blob (grooming filler
    # that isn't literally a single repeated byte) -- check a handful of
    # common chunk sizes rather than every divisor, which would be O(n^2).
    if len(data) < min_total:
        return False
    for size in (4, 8, 16, 32, 64, 128, 256, 1024):
        if size * 3 > len(data):
            continue
        blob = data[:size]
        if blob * (len(data) // size) == data[: size * (len(data) // size)] and len(data) // size >= min_total // size:
            return True
    return False


def classify(
    req: Request,
    body: bytes,
    content_length_header: str | None,
    framing: str,
    multipart_parts: "list[multipart.Part] | None",
    multipart_limit_tripped: bool,
) -> set[str]:
    tags: set[str] = set()
    content_type = (req.header("content-type") or "").lower()
    is_multipart = content_type.startswith("multipart/form-data")

    if req.path in _PHPINFO_PATHS:
        tags.add("recon.phpinfo")
    if req.method in ("HEAD", "OPTIONS"):
        tags.add("recon.version_probe")

    if is_multipart:
        if framing == "chunked" or framing == "unframed":
            tags.add("php.oom.chunked_multipart")
        if multipart_parts is not None:
            if multipart.has_upload_progress_field(multipart_parts):
                tags.add("php.upload_progress")
            if multipart.max_part_header_count(multipart_parts) >= config.PART_HEADER_FLOOD_COUNT:
                tags.add("php.oom.part_header_flood")
            if multipart.empty_filename_part_count(multipart_parts) >= config.EMPTY_FILE_PARTS_COUNT:
                tags.add("php.oom.empty_file_parts")
            if multipart.max_field_name_nesting(multipart_parts) >= config.DEEP_NESTING_LEVELS:
                tags.add("php.oom.deep_nesting")
            if multipart.webshell_upload_parts(multipart_parts):
                tags.add("payload.webshell_upload")

    if len(body) > config.POST_MAX_SIZE_BYTES:
        tags.add("php.oom.large_body")

    cookie = req.header("cookie")
    if cookie and len(cookie.encode("latin-1", errors="replace")) >= config.OVERSIZED_COOKIE_BYTES:
        tags.add("php.groom.oversized_cookie")

    param_count = len(urllib.parse.parse_qsl(req.query, keep_blank_values=True))
    if not is_multipart and content_type.startswith("application/x-www-form-urlencoded"):
        param_count += len(urllib.parse.parse_qsl(body.decode("latin-1", errors="replace"), keep_blank_values=True))
    elif multipart_parts is not None:
        param_count += len(multipart_parts)
    if param_count >= config.PARAM_FLOOD_COUNT:
        tags.add("php.groom.param_flood")

    if _repeated_byte_run(body, config.FILLER_RUN_BYTES) or _repeated_blob_run(body, config.FILLER_RUN_BYTES):
        tags.add("php.groom.filler")

    for name, _value in req.headers:
        if _INI_HEADER_RE.match(name):
            tags.add("php.ini.php_value_header")
            break
    for name, value in req.headers:
        if _INI_KV_RE.match(value) and name.lower() not in ("cookie", "user-agent", "referer"):
            tags.add("php.ini.php_value_header")
            break

    haystack = body + b"\n" + req.query.encode("latin-1", errors="replace")
    if any(m in haystack for m in _SHELL_MARKERS) or _WGET_SH_RE.search(haystack) or _CURL_PIPE_SH_RE.search(haystack):
        tags.add("payload.shell")
    if "payload.webshell_upload" not in tags and any(m in haystack for m in _PHP_WEBSHELL_MARKERS):
        tags.add("payload.shell")

    return tags


CVE_HINTS = {
    "php.oom.chunked_multipart": "CVE-2026-109618",
    "php.oom.part_header_flood": "CVE-2026-109618",
    "php.oom.empty_file_parts": "CVE-2026-109618",
    "php.oom.deep_nesting": "CVE-2026-109618",
    "php.oom.large_body": "CVE-2026-109618",
    "php.upload_progress": "CVE-2026-109619",
    "php.ini.php_value_header": "CVE-2026-109619",
}


def cve_hints(tags: set[str]) -> list[str]:
    hints = {CVE_HINTS[t] for t in tags if t in CVE_HINTS}
    return sorted(hints)


_RECON_ONLY_PREFIXES = ("recon.",)


def is_plain_recon(tags: set[str]) -> bool:
    return bool(tags) and all(t.startswith(_RECON_ONLY_PREFIXES) for t in tags)
