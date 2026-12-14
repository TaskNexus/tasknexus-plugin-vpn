from __future__ import annotations

import re
from typing import Any

from django.core.cache import cache
from django.utils import timezone

STATUS_CACHE_KEY = "tasknexus:vpn:status"
DELAYS_CACHE_KEY = "tasknexus:vpn:node_delays"
STATUS_TTL_SECONDS = 60
DELAYS_TTL_SECONDS = 3600

URL_CREDENTIAL_PATTERN = re.compile(r"https?://[^\s'\"<>]+")
BEARER_PATTERN = re.compile(r"Bearer\s+\S+", re.IGNORECASE)


def now_iso() -> str:
    return timezone.now().isoformat()


def sanitize_error(error: Exception | str) -> str:
    text = str(error or "").strip()
    text = URL_CREDENTIAL_PATTERN.sub("[已脱敏地址]", text)
    text = BEARER_PATTERN.sub("Bearer ***", text)
    return text[:300] or "VPN 网关同步失败。"


def default_status(*, enabled: bool = False, error: str = "") -> dict[str, Any]:
    return {
        "enabled": enabled,
        "ready": False,
        "node": "",
        "delay_ms": None,
        "checked_at": "",
        "error": error,
    }


def get_status() -> dict[str, Any]:
    cached = cache.get(STATUS_CACHE_KEY)
    if isinstance(cached, dict):
        return {
            "enabled": bool(cached.get("enabled", False)),
            "ready": bool(cached.get("ready", False)),
            "node": str(cached.get("node") or ""),
            "delay_ms": cached.get("delay_ms"),
            "checked_at": str(cached.get("checked_at") or ""),
            "error": str(cached.get("error") or ""),
        }
    return default_status(enabled=False, error="尚未同步 VPN 状态。")


def set_status(
    *,
    enabled: bool,
    ready: bool,
    node: str = "",
    delay_ms: int | None = None,
    error: str = "",
    ttl: int = STATUS_TTL_SECONDS,
) -> dict[str, Any]:
    payload = {
        "enabled": bool(enabled),
        "ready": bool(ready),
        "node": str(node or ""),
        "delay_ms": delay_ms,
        "checked_at": now_iso(),
        "error": str(error or ""),
    }
    cache.set(STATUS_CACHE_KEY, payload, timeout=ttl)
    return payload


def mark_unhealthy(error: Exception | str, *, enabled: bool = True, ttl: int = STATUS_TTL_SECONDS) -> dict[str, Any]:
    return set_status(
        enabled=enabled,
        ready=False,
        node="",
        delay_ms=None,
        error=sanitize_error(error),
        ttl=ttl,
    )


def get_node_delays() -> dict[str, int | None]:
    cached = cache.get(DELAYS_CACHE_KEY)
    return dict(cached) if isinstance(cached, dict) else {}


def set_node_delays(delays: dict[str, int | None], *, ttl: int = DELAYS_TTL_SECONDS) -> None:
    cache.set(DELAYS_CACHE_KEY, dict(delays), timeout=ttl)
