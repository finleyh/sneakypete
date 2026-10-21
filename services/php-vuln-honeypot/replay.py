#!/usr/bin/env python3
"""Replay tool (section 8): re-classifies a stored raw request after you've
tuned thresholds in app/config.py, without needing the live service.

Usage:
    python3 replay.py <sha256>                 # looks it up under STORE_DIR
    python3 replay.py /path/to/digest.gz        # or point at a file directly
    python3 replay.py --all                     # re-classify everything in STORE_DIR

Raw captures are stored as the original bytes (request line + headers,
original order/casing, then the request body up to the per-request cap),
gzip-compressed, named by their own sha256 -- see app/storage.py.
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "app"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "common"))

import config  # noqa: E402
import httpparse  # noqa: E402
import multipart  # noqa: E402
import tagging  # noqa: E402


async def _parse(raw: bytes) -> tuple[httpparse.Request, bytes, str]:
    reader = asyncio.StreamReader()
    reader.feed_data(raw)
    reader.feed_eof()
    req = await httpparse.read_request_head(reader)
    remaining = raw[len(req.raw_head):]
    framing, declared = httpparse.body_framing(req)
    body = remaining[:declared] if framing == "length" else remaining
    return req, body, framing


def classify_file(path: str) -> None:
    with gzip.open(path, "rb") as f:
        raw = f.read()
    req, body, framing = asyncio.run(_parse(raw))

    parts = None
    limit_tripped = False
    content_type = req.header("content-type") or ""
    if content_type.lower().startswith("multipart/form-data"):
        boundary = multipart.extract_boundary(content_type)
        if boundary:
            parts, limit_tripped = multipart.parse_multipart(body, boundary)

    tags = tagging.classify(req, body, req.header("content-length"), framing, parts, limit_tripped)
    print(f"{os.path.basename(path)}")
    print(f"  {req.method} {req.path}{'?' + req.query if req.query else ''}  ({len(raw)} bytes raw, framing={framing})")
    print(f"  tags: {sorted(tags) or '(none)'}")
    print(f"  cve:  {tagging.cve_hints(tags) or '(none)'}")
    if parts is not None:
        print(f"  multipart: {len(parts)} parts, header-flood={multipart.max_part_header_count(parts)}, "
              f"empty-file-parts={multipart.empty_filename_part_count(parts)}, "
              f"max-nesting={multipart.max_field_name_nesting(parts)}, limit_tripped={limit_tripped}")


def iter_store_files(root: str):
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith(".gz"):
                yield os.path.join(dirpath, f)


def resolve(target: str) -> str:
    if os.path.exists(target):
        return target
    candidate = os.path.join(config.STORE_DIR, target[:2], target[2:4], target + ".gz")
    if os.path.exists(candidate):
        return candidate
    raise SystemExit(f"not found: {target} (looked in {candidate})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="sha256 digest or path to a stored .gz capture")
    ap.add_argument("--all", action="store_true", help="re-classify every stored capture under STORE_DIR")
    ap.add_argument("--store-dir", default=config.STORE_DIR)
    args = ap.parse_args()

    if args.all:
        files = list(iter_store_files(args.store_dir))
        if not files:
            print(f"no stored captures under {args.store_dir}")
            return
        for path in files:
            classify_file(path)
            print()
    elif args.target:
        classify_file(resolve(args.target))
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
