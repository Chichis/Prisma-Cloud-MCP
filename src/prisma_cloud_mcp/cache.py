from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class TTLCache:
    ttl_seconds: int
    _entries: dict[str, tuple[float, Any]] = field(default_factory=dict)

    def _is_valid(self, expires_at: float) -> bool:
        return time.time() < expires_at

    def get(self, key: str) -> Any | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if not self._is_valid(expires_at):
            self._entries.pop(key, None)
            return None
        return value

    def set(self, key: str, value: Any) -> None:
        self._entries[key] = (time.time() + self.ttl_seconds, value)

    @staticmethod
    def hash_key(tool_name: str, payload: dict[str, Any]) -> str:
        normalized = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256(f"{tool_name}:{normalized}".encode()).hexdigest()
