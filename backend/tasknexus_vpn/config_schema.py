from __future__ import annotations

import logging
import re
from typing import Any

from plugin_system.base import PluginGlobalConfigHandler
from plugin_system.crypto import decrypt_secret, encrypt_secret

from .errors import VpnConfigError
from .subscription import parse_manual_proxies_yaml

logger = logging.getLogger("django")

PLUGIN_ID = "vpn"
SECRET_MASK = "***"
SECRET_KEEP_SENTINEL = "__TN_SECRET_KEEP__"
SUBSCRIPTION_SECRET_PREFIX = "subscription_url:"
MANUAL_PROXIES_SECRET = "manual_proxies"
DEFAULT_HEALTH_CHECK_URL = "https://www.gstatic.com/generate_204"

URL_PATTERN = re.compile(r"^https?://[^\s'\"`]+$")
DOMAIN_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "subscriptions": [],
    "selected_node": "",
    "direct_domains": [],
    "health_check_url": DEFAULT_HEALTH_CHECK_URL,
}


def _subscription_secret_key(name: str) -> str:
    return f"{SUBSCRIPTION_SECRET_PREFIX}{name}"


def _clean_text(value: Any) -> str:
    return str(value or "").strip()


def _validate_http_url(value: str, field_name: str) -> str:
    if not URL_PATTERN.match(value):
        raise VpnConfigError(f"{field_name} 必须是合法的 http(s) 地址。")
    return value


def _validate_direct_domains(raw_domains: Any) -> list[str]:
    if raw_domains in (None, ""):
        return []
    if not isinstance(raw_domains, list):
        raise VpnConfigError("direct_domains 必须是域名列表。")
    domains: list[str] = []
    seen: set[str] = set()
    for item in raw_domains:
        domain = _clean_text(item).lower().lstrip(".")
        if not domain:
            continue
        if not DOMAIN_PATTERN.match(domain):
            raise VpnConfigError(f"直连域名格式不合法：{domain}")
        if domain not in seen:
            seen.add(domain)
            domains.append(domain)
    return domains


def normalize_global_config(
    raw_config: Any,
    existing_secrets: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    existing = existing_secrets if isinstance(existing_secrets, dict) else {}
    raw = raw_config if isinstance(raw_config, dict) else {}

    enabled = bool(raw.get("enabled", False))
    health_check_url = _clean_text(raw.get("health_check_url")) or DEFAULT_HEALTH_CHECK_URL
    _validate_http_url(health_check_url, "health_check_url")

    selected_node = _clean_text(raw.get("selected_node"))
    if any(character in selected_node for character in ("\x00", "\r", "\n")):
        raise VpnConfigError("selected_node 不能包含控制字符。")

    direct_domains = _validate_direct_domains(raw.get("direct_domains"))

    raw_subscriptions = raw.get("subscriptions") or []
    if not isinstance(raw_subscriptions, list):
        raise VpnConfigError("subscriptions 必须是列表。")

    subscriptions: list[dict[str, Any]] = []
    next_secrets: dict[str, str] = {}
    seen_names: set[str] = set()
    for index, item in enumerate(raw_subscriptions):
        if not isinstance(item, dict):
            raise VpnConfigError(f"subscriptions[{index}] 必须是对象。")
        name = _clean_text(item.get("name"))
        if not name or len(name) > 64 or any(character in name for character in ("\x00", "\r", "\n", "/")):
            raise VpnConfigError(f"subscriptions[{index}].name 不合法（长度 1-64，不能含 '/' 或控制字符）。")
        if name in seen_names:
            raise VpnConfigError(f"订阅名称重复：{name}。")
        seen_names.add(name)

        raw_hours = item.get("refresh_hours", 12)
        try:
            refresh_hours = int(raw_hours)
        except (TypeError, ValueError):
            raise VpnConfigError(f"订阅 {name} 的刷新周期必须是整数。") from None
        if not 1 <= refresh_hours <= 168:
            raise VpnConfigError(f"订阅 {name} 的刷新周期必须在 1 到 168 小时之间。")

        secret_key = _subscription_secret_key(name)
        raw_url = item.get("url", SECRET_KEEP_SENTINEL)
        if raw_url in (SECRET_MASK, SECRET_KEEP_SENTINEL):
            preserved = existing.get(secret_key)
            if not isinstance(preserved, str) or not preserved:
                raise VpnConfigError(f"订阅 {name} 缺少订阅地址。")
            next_secrets[secret_key] = preserved
        else:
            url_text = _clean_text(raw_url)
            if not url_text:
                raise VpnConfigError(f"订阅 {name} 的地址不能为空。")
            _validate_http_url(url_text, f"订阅 {name} 的地址")
            next_secrets[secret_key] = encrypt_secret(url_text)

        subscriptions.append({"name": name, "refresh_hours": refresh_hours})

    raw_manual = raw.get("manual_proxies", SECRET_KEEP_SENTINEL)
    if raw_manual in (SECRET_MASK, SECRET_KEEP_SENTINEL):
        preserved_manual = existing.get(MANUAL_PROXIES_SECRET)
        if isinstance(preserved_manual, str) and preserved_manual:
            next_secrets[MANUAL_PROXIES_SECRET] = preserved_manual
    else:
        manual_text = str(raw_manual or "").strip()
        if manual_text:
            parse_manual_proxies_yaml(manual_text)
            next_secrets[MANUAL_PROXIES_SECRET] = encrypt_secret(manual_text)

    normalized = {
        "enabled": enabled,
        "subscriptions": subscriptions,
        "selected_node": selected_node,
        "direct_domains": direct_domains,
        "health_check_url": health_check_url,
    }
    return normalized, next_secrets


def serialize_global_config(config: dict[str, Any], secrets: dict[str, Any]) -> dict[str, Any]:
    stored = config if isinstance(config, dict) else {}
    stored_secrets = secrets if isinstance(secrets, dict) else {}
    subscriptions = []
    for item in stored.get("subscriptions") or []:
        if not isinstance(item, dict):
            continue
        name = _clean_text(item.get("name"))
        if not name:
            continue
        subscriptions.append(
            {
                "name": name,
                "url": SECRET_MASK if stored_secrets.get(_subscription_secret_key(name)) else "",
                "refresh_hours": int(item.get("refresh_hours") or 12),
            }
        )
    return {
        "enabled": bool(stored.get("enabled", False)),
        "subscriptions": subscriptions,
        "manual_proxies": SECRET_MASK if stored_secrets.get(MANUAL_PROXIES_SECRET) else "",
        "selected_node": _clean_text(stored.get("selected_node")),
        "direct_domains": list(stored.get("direct_domains") or []),
        "health_check_url": _clean_text(stored.get("health_check_url")) or DEFAULT_HEALTH_CHECK_URL,
    }


def load_global_config() -> tuple[dict[str, Any], dict[str, str], str]:
    from plugin_system.models import PluginGlobalConfig

    record = PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).first()
    if record is None:
        return dict(DEFAULT_CONFIG), {}, ""
    config = record.config if isinstance(record.config, dict) else {}
    secrets = record.secrets if isinstance(record.secrets, dict) else {}
    normalized = {
        "enabled": bool(config.get("enabled", False)),
        "subscriptions": list(config.get("subscriptions") or []),
        "selected_node": _clean_text(config.get("selected_node")),
        "direct_domains": list(config.get("direct_domains") or []),
        "health_check_url": _clean_text(config.get("health_check_url")) or DEFAULT_HEALTH_CHECK_URL,
    }
    decrypted_urls: dict[str, str] = {}
    for item in normalized["subscriptions"]:
        name = _clean_text(item.get("name"))
        encrypted = secrets.get(_subscription_secret_key(name))
        if isinstance(encrypted, str) and encrypted:
            decrypted_urls[name] = decrypt_secret(encrypted)
    encrypted_manual = secrets.get(MANUAL_PROXIES_SECRET)
    decrypted_manual = decrypt_secret(encrypted_manual) if isinstance(encrypted_manual, str) and encrypted_manual else ""
    return normalized, decrypted_urls, decrypted_manual


def update_selected_node(node_name: str) -> None:
    from plugin_system.models import PluginGlobalConfig

    record = PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).first()
    if record is None:
        PluginGlobalConfig.objects.create(
            plugin_id=PLUGIN_ID,
            config={**DEFAULT_CONFIG, "selected_node": node_name},
            secrets={},
        )
        return
    next_config = dict(record.config) if isinstance(record.config, dict) else dict(DEFAULT_CONFIG)
    next_config["selected_node"] = node_name
    record.config = next_config
    record.save(update_fields=["config", "updated_at"])


class VpnGlobalConfigHandler(PluginGlobalConfigHandler):
    plugin_id = PLUGIN_ID

    def get_default_config(self) -> dict[str, Any]:
        return {
            **DEFAULT_CONFIG,
            "subscriptions": [],
            "manual_proxies": "",
            "direct_domains": [],
        }

    def serialize_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return serialize_global_config(config, {})

    def serialize_with_secrets(self, config: dict[str, Any], secrets: dict[str, Any]) -> dict[str, Any]:
        return serialize_global_config(config, secrets)

    def validate_config(self, config: object) -> dict[str, Any]:
        normalized, _ = normalize_global_config(config, {})
        return normalized

    def validate_and_split(
        self,
        raw_config: object,
        existing_config: dict[str, Any],
        existing_secrets: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, str]]:
        return normalize_global_config(raw_config, existing_secrets)

    def after_save(self, config: dict[str, Any]) -> None:
        from .reconciler import trigger_reconcile

        try:
            trigger_reconcile(force_refresh=False)
        except Exception:
            logger.exception("保存 VPN 配置后触发立即同步失败")
