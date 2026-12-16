from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import re
import uuid

from django.core.cache import cache

AGENT_DELAYS_CACHE_PREFIX = "tasknexus:vpn:agent_delays:"
REFRESH_LOCK_KEY = "tasknexus:vpn:subscription_refresh_lock"
REFRESH_LOCK_TTL_SECONDS = 60
DELAYS_TTL_SECONDS = 3600

URL_CREDENTIAL_PATTERN = re.compile(r"https?://[^\s'\"<>]+")
BEARER_PATTERN = re.compile(r"Bearer\s+\S+", re.IGNORECASE)


def sanitize_error(error: Exception | str) -> str:
    text = str(error or "").strip()
    text = URL_CREDENTIAL_PATTERN.sub("[已脱敏地址]", text)
    text = BEARER_PATTERN.sub("Bearer ***", text)
    return text[:300] or "VPN 操作失败。"


def _agent_delays_key(agent_id: int) -> str:
    return f"{AGENT_DELAYS_CACHE_PREFIX}{agent_id}"


def get_agent_delays(agent_id: int) -> dict[str, int | None]:
    cached = cache.get(_agent_delays_key(agent_id))
    return dict(cached) if isinstance(cached, dict) else {}


def set_agent_delays(
    agent_id: int,
    delays: dict[str, int | None],
    *,
    ttl_seconds: int = DELAYS_TTL_SECONDS,
) -> None:
    cache.set(_agent_delays_key(agent_id), dict(delays), timeout=ttl_seconds)


def clear_node_metadata() -> None:
    from .subscription import NODE_METADATA_CACHE_KEY

    cache.delete(NODE_METADATA_CACHE_KEY)


@contextmanager
def refresh_lock(
    lock_key: str = REFRESH_LOCK_KEY,
    ttl_seconds: int = REFRESH_LOCK_TTL_SECONDS,
) -> Iterator[bool]:
    token = uuid.uuid4().hex
    acquired = bool(cache.add(lock_key, token, timeout=ttl_seconds))
    try:
        yield acquired
    finally:
        if acquired and cache.get(lock_key) == token:
            cache.delete(lock_key)
