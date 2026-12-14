from __future__ import annotations

from contextlib import contextmanager
import logging
import threading
import time
from typing import Any, Iterator
import uuid

from django.core.cache import cache
from django.db import close_old_connections

from . import status_cache, subscription
from .config_schema import load_global_config
from .mihomo import MihomoClient
from .render import PROXY_GROUP_NAME, marker_domain, render, render_bootstrap

logger = logging.getLogger("django")

RECONCILE_LOCK_KEY = "tasknexus:vpn:reconcile_lock"
RECONCILE_LOCK_TTL_SECONDS = 60
MARKER_CHECK_INTERVAL_SECONDS = 5
PROBE_INTERVAL_SECONDS = 30


@contextmanager
def redis_lock(lock_key: str = RECONCILE_LOCK_KEY, ttl: int = RECONCILE_LOCK_TTL_SECONDS) -> Iterator[bool]:
    token = uuid.uuid4().hex
    acquired = bool(cache.add(lock_key, token, timeout=ttl))
    try:
        yield acquired
    finally:
        if acquired and cache.get(lock_key) == token:
            cache.delete(lock_key)


def reconcile_once(*, run_probe: bool = True, force_refresh: bool = False) -> dict[str, Any]:
    config, decrypted_urls, decrypted_manual = load_global_config()
    client = MihomoClient()
    if not config["enabled"]:
        if not client.is_reject_all():
            client.put_config(render_bootstrap())
        return status_cache.set_status(
            enabled=False,
            ready=False,
            node="",
            delay_ms=None,
            error="VPN 总开关未启用。",
        )

    nodes = subscription.get_nodes(
        config,
        decrypted_urls,
        decrypted_manual,
        force_refresh=force_refresh,
    )
    payload, digest = render(config, nodes)
    expected_marker = marker_domain(digest)
    if client.current_marker() != expected_marker:
        client.put_config(payload)
        node_names = {node["name"] for node in nodes}
        selected = config["selected_node"]
        if selected and selected in node_names:
            target_node = selected
        else:
            target_node = nodes[0]["name"]
            if selected:
                logger.warning("VPN 已选节点 %s 不在新节点列表中，自动回退到 %s", selected, target_node)
        client.select(PROXY_GROUP_NAME, target_node)
        client.assert_auth_required()
        run_probe = True

    if run_probe:
        probe_result = client.probe(config["health_check_url"])
        return status_cache.set_status(
            enabled=True,
            ready=bool(probe_result["ready"]),
            node=str(probe_result["node"]),
            delay_ms=probe_result["delay_ms"],
            error=str(probe_result["error"]),
        )
    return status_cache.get_status()


def trigger_reconcile(*, force_refresh: bool = False) -> dict[str, Any]:
    with redis_lock(RECONCILE_LOCK_KEY, ttl=RECONCILE_LOCK_TTL_SECONDS) as acquired:
        if not acquired:
            return status_cache.get_status()
        try:
            return reconcile_once(run_probe=True, force_refresh=force_refresh)
        except Exception as exc:
            logger.warning("VPN 同步失败：%s", status_cache.sanitize_error(exc))
            return status_cache.mark_unhealthy(exc, enabled=True)


def run_reconciler(stop_event: threading.Event) -> None:
    last_probe = 0.0
    while not stop_event.is_set():
        try:
            close_old_connections()
            with redis_lock(RECONCILE_LOCK_KEY, ttl=RECONCILE_LOCK_TTL_SECONDS) as acquired:
                if acquired:
                    now = time.monotonic()
                    need_probe = last_probe == 0.0 or (now - last_probe) >= PROBE_INTERVAL_SECONDS
                    reconcile_once(run_probe=need_probe)
                    if need_probe:
                        last_probe = now
        except Exception as exc:
            logger.exception("VPN 后台同步异常")
            status_cache.mark_unhealthy(exc, enabled=True)
        finally:
            close_old_connections()
        stop_event.wait(MARKER_CHECK_INTERVAL_SECONDS)
