"""Synthetic exploit-SHAPE tests (section 8): structural patterns only, no
working exploit payloads. Run with: python3 tests/test_tagging.py
"""
import sys

from helpers import build_request, classify_raw

FAILURES = []


def check(name: str, got: set, expect_present: set = frozenset(), expect_absent: set = frozenset()):
    missing = expect_present - got
    unwanted = expect_absent & got
    if missing or unwanted:
        FAILURES.append(f"{name}: tags={sorted(got)} missing={sorted(missing)} unwanted={sorted(unwanted)}")
    else:
        print(f"ok  {name}: {sorted(got)}")


def multipart_body(boundary: str, parts: list[tuple[str, str | None, str, bytes]]) -> bytes:
    """parts: (name, filename_or_None, extra_headers_str, content)."""
    out = bytearray()
    for name, filename, extra_headers, content in parts:
        disp = f'form-data; name="{name}"'
        if filename is not None:
            disp += f'; filename="{filename}"'
        out += f"--{boundary}\r\nContent-Disposition: {disp}\r\n{extra_headers}\r\n".encode()
        out += content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out)


# 1. php.upload_progress
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X")],
                     multipart_body("X", [("PHP_SESSION_UPLOAD_PROGRESS", None, "", b"1"), ("userfile", "a.txt", "", b"hi")]))
check("upload_progress field", classify_raw(raw), {"php.upload_progress"})

# 2. php.oom.chunked_multipart (chunked transfer-encoding + multipart)
body = multipart_body("X", [("userfile", "a.txt", "", b"hi")])
chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
raw = build_request(
    "POST", "/upload.php",
    [("Content-Type", "multipart/form-data; boundary=X"), ("Transfer-Encoding", "chunked")],
    chunked,
)
check("chunked multipart", classify_raw(raw), {"php.oom.chunked_multipart"})

# 2b. no usable Content-Length (declared non-numeric) -> also unframed/chunked-shape
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X"), ("Content-Length", "bogus")], body)
check("bogus content-length multipart", classify_raw(raw), {"php.oom.chunked_multipart"})

# 3. php.oom.part_header_flood (>=100 headers on one part)
flood_headers = "".join(f"X-Flood-{i}: v\r\n" for i in range(150))
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X")],
                     multipart_body("X", [("userfile", "a.txt", flood_headers, b"hi")]))
check("part header flood", classify_raw(raw), {"php.oom.part_header_flood"})

# 4. php.oom.empty_file_parts (>=30 filename="")
parts = [(f"f{i}", "", "", b"") for i in range(35)]
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X")], multipart_body("X", parts))
check("empty file parts", classify_raw(raw), {"php.oom.empty_file_parts"})

# 5. php.oom.deep_nesting (>=16 [...] levels in a field name)
deep_name = "a" + "[x]" * 20
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X")],
                     multipart_body("X", [(deep_name, None, "", b"1")]))
check("deep nesting", classify_raw(raw), {"php.oom.deep_nesting"})

# 6. php.oom.large_body (> post_max_size)
big = b"A" * (9 * 1024 * 1024)
raw = build_request("POST", "/contact.php", [("Content-Type", "text/plain")], big)
check("large body", classify_raw(raw), {"php.oom.large_body"})

# 7. php.groom.oversized_cookie
raw = build_request("GET", "/", [("Cookie", "a=" + "x" * 7000)])
check("oversized cookie", classify_raw(raw), {"php.groom.oversized_cookie"})

# 8. php.groom.param_flood (query params)
qs = "&".join(f"p{i}=1" for i in range(1100))
raw = build_request("GET", f"/?{qs}", [])
check("param flood", classify_raw(raw), {"php.groom.param_flood"})

# 9. php.groom.filler (single repeated byte run)
raw = build_request("POST", "/contact.php", [("Content-Type", "text/plain")], b"B" * 500)
check("filler run", classify_raw(raw), {"php.groom.filler"})

# 10. php.ini.php_value_header
raw = build_request("GET", "/", [("PHP_VALUE", "memory_limit=999M")])
check("php_value header", classify_raw(raw), {"php.ini.php_value_header"})

# 11. recon.phpinfo
raw = build_request("GET", "/phpinfo.php", [])
check("phpinfo recon", classify_raw(raw), {"recon.phpinfo"})

# 12. recon.version_probe (HEAD)
raw = build_request("HEAD", "/", [])
check("HEAD probe", classify_raw(raw), {"recon.version_probe"})

# 13. payload.shell (structural marker, not a working exploit)
raw = build_request("GET", "/contact.php?cmd=" + "echo+/dev/tcp/EXAMPLE/4444+placeholder", [])
check("shell marker in query", classify_raw(raw), {"payload.shell"})

# 14. payload.webshell_upload (.php filename)
raw = build_request("POST", "/upload.php", [("Content-Type", "multipart/form-data; boundary=X")],
                     multipart_body("X", [("userfile", "shell.php", "", b"placeholder, not a working payload")]))
check("webshell upload filename", classify_raw(raw), {"payload.webshell_upload"})

# Negative: a completely normal request shouldn't pick up any trigger/payload/groom tags.
raw = build_request("GET", "/login.php", [("User-Agent", "Mozilla/5.0")])
check("normal GET has no bad tags", classify_raw(raw), expect_absent={
    "php.oom.chunked_multipart", "php.oom.part_header_flood", "php.oom.empty_file_parts",
    "php.oom.deep_nesting", "php.oom.large_body", "php.groom.oversized_cookie", "php.groom.param_flood",
    "php.groom.filler", "php.ini.php_value_header", "payload.shell", "payload.webshell_upload",
    "php.upload_progress",
})

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURE(S):")
    for f in FAILURES:
        print(" -", f)
    sys.exit(1)
print("all tagging tests passed")
