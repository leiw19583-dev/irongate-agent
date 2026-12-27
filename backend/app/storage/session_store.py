"""Pluggable server-side session store supporting immediate JWT revocation."""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod


class SessionStore(ABC):
    """Stores active JWT session IDs (jti) with TTL for immediate logout revocation."""

    @abstractmethod
    def register(self, jti: str, username: str, ttl_seconds: int) -> None:
        """Mark a session jti as active until TTL expires."""

    @abstractmethod
    def is_active(self, jti: str) -> bool:
        """Return True only if jti exists and has not expired or been revoked."""

    @abstractmethod
    def revoke(self, jti: str) -> None:
        """Immediately revoke an active session jti."""


class InMemorySessionStore(SessionStore):
    """Zero-dependency thread-safe in-memory session store for local dev & tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[str, float]] = {}

    def register(self, jti: str, username: str, ttl_seconds: int) -> None:
        expires_at = time.monotonic() + max(1, ttl_seconds)
        with self._lock:
            self._sessions[jti] = (username, expires_at)

    def is_active(self, jti: str) -> bool:
        now = time.monotonic()
        with self._lock:
            entry = self._sessions.get(jti)
            if entry is None:
                return False
            _, expires_at = entry
            if now >= expires_at:
                del self._sessions[jti]
                return False
            return True

    def revoke(self, jti: str) -> None:
        with self._lock:
            self._sessions.pop(jti, None)


class RedisSessionStore(SessionStore):
    """Redis-backed session store for multi-worker Docker/production deployments."""

    def __init__(self, redis_url: str, key_prefix: str = "irongate:session:") -> None:
        import redis  # Imported lazily so local dev works even if Redis server is offline

        self._client = redis.Redis.from_url(redis_url, decode_responses=True)
        self._prefix = key_prefix

    def register(self, jti: str, username: str, ttl_seconds: int) -> None:
        self._client.setex(f"{self._prefix}{jti}", max(1, ttl_seconds), username)

    def is_active(self, jti: str) -> bool:
        return bool(self._client.exists(f"{self._prefix}{jti}"))

    def revoke(self, jti: str) -> None:
        self._client.delete(f"{self._prefix}{jti}")
