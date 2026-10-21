from __future__ import annotations

import asyncio
import json
import os

import config


class JsonlSink:
    def __init__(self, path: str = config.JSONL_PATH):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._lock = asyncio.Lock()

    async def write(self, record: dict) -> None:
        line = json.dumps(record, default=str, separators=(",", ":")) + "\n"
        async with self._lock:
            with open(self.path, "a") as f:
                f.write(line)
