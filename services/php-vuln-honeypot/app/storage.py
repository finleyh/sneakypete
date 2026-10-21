from __future__ import annotations

import datetime
import gzip
import hashlib
import logging
import os
from collections import defaultdict

import config

logger = logging.getLogger("honeypot.php.storage")


class CaptureStore:
    """Content-addressed, gzip-compressed raw-request store with a per-IP
    daily quota and a global disk quota. Once a cap is hit we stop writing
    bytes but keep returning a result so the caller can still log metadata
    (section 7: "stop storing, but keep logging metadata")."""

    def __init__(self, root: str = config.STORE_DIR):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self._global_bytes = self._scan_existing()
        self._per_ip_day: dict[tuple[str, str], int] = defaultdict(int)

    def _scan_existing(self) -> int:
        total = 0
        for dirpath, _dirs, files in os.walk(self.root):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(dirpath, f))
                except OSError:
                    pass
        return total

    def _today(self) -> str:
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    def _path_for(self, digest: str) -> str:
        # Two-level fanout so one directory doesn't accumulate huge listings.
        return os.path.join(self.root, digest[:2], digest[2:4], digest + ".gz")

    def put(self, src_ip: str, raw: bytes) -> dict:
        """Returns {"stored": bool, "sha256": str, "size": int, "stored_size": int|None, "reason": str|None}."""
        truncated = raw[: config.MAX_STORED_BODY_BYTES]
        digest = hashlib.sha256(truncated).hexdigest()
        result = {"stored": False, "sha256": digest, "size": len(raw), "stored_size": None, "reason": None}

        path = self._path_for(digest)
        if os.path.exists(path):
            result["stored"] = True
            result["stored_size"] = os.path.getsize(path)
            return result

        day_key = (src_ip, self._today())
        if self._per_ip_day[day_key] >= config.PER_IP_DAILY_QUOTA_BYTES:
            result["reason"] = "per_ip_daily_quota"
            return result
        if self._global_bytes >= config.GLOBAL_QUOTA_BYTES:
            result["reason"] = "global_quota"
            return result

        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + f".tmp{os.getpid()}"
        with gzip.open(tmp, "wb", compresslevel=6) as f:
            f.write(truncated)
        size_on_disk = os.path.getsize(tmp)
        os.replace(tmp, path)

        self._global_bytes += size_on_disk
        self._per_ip_day[day_key] += size_on_disk
        result["stored"] = True
        result["stored_size"] = size_on_disk
        return result
