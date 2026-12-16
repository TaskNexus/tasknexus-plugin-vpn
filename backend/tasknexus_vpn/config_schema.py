from __future__ import annotations

import logging
import re
from secrets import randbelow, token_urlsafe
from typing import Any

from django.db import transaction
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
AGENT_PROXY_PASSWORD_PREFIX = "agent_proxy_password_"
AGENT_CONTROLLER_SECRET_PREFIX = "agent_controller_secret_"
DEFAULT_HEALTH_CHECK_URL = "https://www.gstatic.com/generate_204"
PORT_RANGE_START = 20000
PORT_RANGE_END = 49999
MIN_CONFIGURED_PORT = 1024
MAX_CONFIGURED_PORT = 65535
UNSET = object()

URL_PATTERN = re.compile(r"^https?://[^\s'\"`]+$")
DOMAIN_PATTERN = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")


def default_agent_entry() -> dict[str, Any]:
    return {
        "enabled": False,
        "selected_node": "",
        "inject_for_tasks": False,
        "proxy_port": None,
        "controller_port": None,
    }


def default_config() -> dict[str, Any]:
    return {
        "mihomo_version": "",
        "subscriptions": [],
        "direct_domains": [],
        "health_check_url": DEFAULT_HEALTH_CHECK_URL,
        "agents": {},
    }


def _subscription_secret_key(name: str) -> str:
    return f"{SUBSCRIPTION_SECRET_PREFIX}{name}"


def agent_proxy_password_key(agent_id: int | str) -> str:
    return f"{AGENT_PROXY_PASSWORD_PREFIX}{agent_id}"


def agent_controller_secret_key(agent_id: int | str) -> str:
    return f"{AGENT_CONTROLLER_SECRET_PREFIX}{agent_id}"


def _clean_text(value: Any) -> str:
    return str(value or "").strip()


def _validate_http_url(value: str, field_name: str) -> str:
    if not URL_PATTERN.match(value):
        raise VpnConfigError(f"{field_name} 必须是合法的 http(s) 地址。")
    return value


def _validate_node_name(value: Any, field_name: str = "selected_node") -> str:
    if not isinstance(value, str):
        raise VpnConfigError(f"{field_name} 必须是字符串。")
    cleaned = value.strip()
    if any(character in cleaned for character in ("\x00", "\r", "\n")):
        raise VpnConfigError(f"{field_name} 不能包含控制字符。")
    return cleaned


def _validate_mihomo_version(value: Any) -> str:
    cleaned = _clean_text(value)
    if cleaned and not VERSION_PATTERN.match(cleaned):
        raise VpnConfigError("mihomo_version 版本号格式不合法。")
    return cleaned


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


def _validate_port(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise VpnConfigError(f"{field_name} 必须是整数端口。")
    if not MIN_CONFIGURED_PORT <= value <= MAX_CONFIGURED_PORT:
        raise VpnConfigError(f"{field_name} 必须在 {MIN_CONFIGURED_PORT} 到 {MAX_CONFIGURED_PORT} 之间。")
    return value


def _validate_agent_id_key(raw_key: Any) -> str:
    key = str(raw_key).strip()
    if not key.isdigit():
        raise VpnConfigError(f"agents 中的 Agent 标识不合法：{raw_key}")
    numeric = int(key)
    if numeric <= 0 or str(numeric) != key:
        raise VpnConfigError(f"agents 中的 Agent 标识不合法：{raw_key}")
    return key


def _extract_agent_entry(raw_entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "enabled": bool(raw_entry.get("enabled", False)),
        "selected_node": _clean_text(raw_entry.get("selected_node")),
        "inject_for_tasks": bool(raw_entry.get("inject_for_tasks", False)),
        "proxy_port": raw_entry.get("proxy_port"),
        "controller_port": raw_entry.get("controller_port"),
    }


def extract_config(raw_config: dict[str, Any]) -> dict[str, Any]:
    raw_agents = raw_config.get("agents")
    agents: dict[str, dict[str, Any]] = {}
    if isinstance(raw_agents, dict):
        for raw_key, raw_entry in raw_agents.items():
            key = str(raw_key).strip()
            if key.isdigit() and int(key) > 0:
                agents[str(int(key))] = _extract_agent_entry(raw_entry)
    return {
        "mihomo_version": _clean_text(raw_config.get("mihomo_version")),
        "subscriptions": [dict(item) for item in (raw_config.get("subscriptions") or [])],
        "direct_domains": list(raw_config.get("direct_domains") or []),
        "health_check_url": _clean_text(raw_config.get("health_check_url")) or DEFAULT_HEALTH_CHECK_URL,
        "agents": agents,
    }


def _collect_used_ports(agents: dict[str, dict[str, Any]]) -> set[int]:
    used: set[int] = set()
    for entry in agents.values():
        if entry["proxy_port"] is not None:
            used.add(entry["proxy_port"])
        if entry["controller_port"] is not None:
            used.add(entry["controller_port"])
    return used


def _allocate_port(excluded_ports: set[int]) -> int:
    span = PORT_RANGE_END - PORT_RANGE_START + 1
    if len(excluded_ports) >= span:
        raise VpnConfigError("可用本地代理端口范围已耗尽。")
    while True:
        candidate = PORT_RANGE_START + randbelow(span)
        if candidate not in excluded_ports:
            excluded_ports.add(candidate)
            return candidate


def _normalize_agent_entry(
    agent_id_text: str,
    raw_entry: Any,
    existing_entry: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(raw_entry, dict):
        raise VpnConfigError(f"agents[{agent_id_text}] 必须是对象。")
    if "enabled" in raw_entry:
        if not isinstance(raw_entry["enabled"], bool):
            raise VpnConfigError(f"agents[{agent_id_text}].enabled 必须是布尔值。")
        enabled = raw_entry["enabled"]
    else:
        enabled = existing_entry["enabled"]

    if "inject_for_tasks" in raw_entry:
        if not isinstance(raw_entry["inject_for_tasks"], bool):
            raise VpnConfigError(f"agents[{agent_id_text}].inject_for_tasks 必须是布尔值。")
        inject_for_tasks = raw_entry["inject_for_tasks"]
    else:
        inject_for_tasks = existing_entry["inject_for_tasks"]

    if "selected_node" in raw_entry:
        selected_node = _validate_node_name(raw_entry["selected_node"], f"agents[{agent_id_text}].selected_node")
    else:
        selected_node = existing_entry["selected_node"]

    proxy_port = (
        _validate_port(raw_entry["proxy_port"], f"agents[{agent_id_text}].proxy_port")
        if "proxy_port" in raw_entry and raw_entry["proxy_port"] is not None
        else existing_entry["proxy_port"]
    )
    controller_port = (
        _validate_port(raw_entry["controller_port"], f"agents[{agent_id_text}].controller_port")
        if "controller_port" in raw_entry and raw_entry["controller_port"] is not None
        else existing_entry["controller_port"]
    )
    if proxy_port is not None and controller_port is not None and proxy_port == controller_port:
        raise VpnConfigError(f"agents[{agent_id_text}] 的代理端口与控制端口不能相同。")

    return {
        "enabled": enabled,
        "selected_node": selected_node,
        "inject_for_tasks": inject_for_tasks,
        "proxy_port": proxy_port,
        "controller_port": controller_port,
    }


def _ensure_agent_credentials(
    agent_id_text: str,
    entry: dict[str, Any],
    next_secrets: dict[str, str],
    existing_secrets: dict[str, Any],
    used_ports: set[int],
) -> None:
    password_key = agent_proxy_password_key(agent_id_text)
    controller_key = agent_controller_secret_key(agent_id_text)

    preserved_password = existing_secrets.get(password_key)
    if isinstance(preserved_password, str) and preserved_password:
        next_secrets[password_key] = preserved_password
    preserved_controller = existing_secrets.get(controller_key)
    if isinstance(preserved_controller, str) and preserved_controller:
        next_secrets[controller_key] = preserved_controller

    if not entry["enabled"]:
        return

    if entry["proxy_port"] is None:
        entry["proxy_port"] = _allocate_port(used_ports)
    if entry["controller_port"] is None:
        entry["controller_port"] = _allocate_port(used_ports)
    if password_key not in next_secrets:
        next_secrets[password_key] = encrypt_secret(token_urlsafe(24))
    if controller_key not in next_secrets:
        next_secrets[controller_key] = encrypt_secret(token_urlsafe(24))


def normalize_global_config(
    raw_config: Any,
    existing_config: dict[str, Any] | None = None,
    existing_secrets: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    if not isinstance(raw_config, dict):
        raise VpnConfigError("VPN 配置必须是对象。")
    existing = extract_config(existing_config or {})
    stored_secrets = existing_secrets or {}

    mihomo_version = _validate_mihomo_version(raw_config.get("mihomo_version", existing["mihomo_version"]))
    health_check_url = _clean_text(raw_config.get("health_check_url")) or DEFAULT_HEALTH_CHECK_URL
    _validate_http_url(health_check_url, "health_check_url")
    direct_domains = _validate_direct_domains(raw_config.get("direct_domains"))

    raw_subscriptions = raw_config.get("subscriptions")
    if raw_subscriptions is None:
        raw_subscriptions = []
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
        if isinstance(raw_hours, bool) or not 1 <= refresh_hours <= 168:
            raise VpnConfigError(f"订阅 {name} 的刷新周期必须在 1 到 168 小时之间。")

        secret_key = _subscription_secret_key(name)
        raw_url = item.get("url", SECRET_KEEP_SENTINEL)
        if raw_url in (SECRET_MASK, SECRET_KEEP_SENTINEL):
            preserved = stored_secrets.get(secret_key)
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

    raw_manual = raw_config.get("manual_proxies", SECRET_KEEP_SENTINEL)
    if raw_manual in (SECRET_MASK, SECRET_KEEP_SENTINEL):
        preserved_manual = stored_secrets.get(MANUAL_PROXIES_SECRET)
        if isinstance(preserved_manual, str) and preserved_manual:
            next_secrets[MANUAL_PROXIES_SECRET] = preserved_manual
    else:
        manual_text = str(raw_manual or "").strip()
        if manual_text:
            parse_manual_proxies_yaml(manual_text)
            next_secrets[MANUAL_PROXIES_SECRET] = encrypt_secret(manual_text)

    if "agents" in raw_config:
        raw_agents = raw_config["agents"]
        if not isinstance(raw_agents, dict):
            raise VpnConfigError("agents 必须是对象。")
        normalized_agents: dict[str, dict[str, Any]] = {}
        for raw_key, raw_entry in raw_agents.items():
            agent_id_text = _validate_agent_id_key(raw_key)
            previous_entry = existing["agents"].get(agent_id_text, default_agent_entry())
            normalized_agents[agent_id_text] = _normalize_agent_entry(agent_id_text, raw_entry, previous_entry)
        used_ports = _collect_used_ports(normalized_agents)
        for agent_id_text, entry in normalized_agents.items():
            _ensure_agent_credentials(agent_id_text, entry, next_secrets, stored_secrets, used_ports)
    else:
        normalized_agents = {key: dict(value) for key, value in existing["agents"].items()}
        for key, value in stored_secrets.items():
            if (
                key.startswith((AGENT_PROXY_PASSWORD_PREFIX, AGENT_CONTROLLER_SECRET_PREFIX))
                and isinstance(value, str)
                and value
            ):
                next_secrets[key] = value

    normalized = {
        "mihomo_version": mihomo_version,
        "subscriptions": subscriptions,
        "direct_domains": direct_domains,
        "health_check_url": health_check_url,
        "agents": normalized_agents,
    }
    return normalized, next_secrets


def serialize_global_config(config: dict[str, Any], encrypted_secrets: dict[str, Any]) -> dict[str, Any]:
    stored = extract_config(config)
    subscriptions = [
        {
            "name": item["name"],
            "url": SECRET_MASK if encrypted_secrets.get(_subscription_secret_key(item["name"])) else "",
            "refresh_hours": int(item["refresh_hours"]),
        }
        for item in stored["subscriptions"]
    ]
    agents = {
        agent_id_text: {
            "enabled": entry["enabled"],
            "selected_node": entry["selected_node"],
            "inject_for_tasks": entry["inject_for_tasks"],
            "proxy_port": entry["proxy_port"],
            "controller_port": entry["controller_port"],
        }
        for agent_id_text, entry in stored["agents"].items()
    }
    return {
        "mihomo_version": stored["mihomo_version"],
        "subscriptions": subscriptions,
        "manual_proxies": SECRET_MASK if encrypted_secrets.get(MANUAL_PROXIES_SECRET) else "",
        "direct_domains": stored["direct_domains"],
        "health_check_url": stored["health_check_url"],
        "agents": agents,
    }


def decrypt_agent_secrets(agent_id: int | str, encrypted_secrets: dict[str, Any]) -> dict[str, str]:
    encrypted_password = encrypted_secrets.get(agent_proxy_password_key(agent_id), "")
    encrypted_controller = encrypted_secrets.get(agent_controller_secret_key(agent_id), "")
    return {
        "proxy_password": decrypt_secret(encrypted_password) if encrypted_password else "",
        "controller_secret": decrypt_secret(encrypted_controller) if encrypted_controller else "",
    }


def load_config_only() -> dict[str, Any]:
    from plugin_system.models import PluginGlobalConfig

    record = PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).only("config").first()
    if record is None:
        return default_config()
    return extract_config(record.config)


def load_config_and_secrets() -> tuple[dict[str, Any], dict[str, Any]]:
    from plugin_system.models import PluginGlobalConfig

    record = PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).first()
    if record is None:
        return default_config(), {}
    return extract_config(record.config), dict(record.secrets)


def load_global_config() -> tuple[dict[str, Any], dict[str, str], str]:
    config, decrypted_urls, decrypted_manual, _ = load_global_bundle()
    return config, decrypted_urls, decrypted_manual


def load_global_bundle() -> tuple[dict[str, Any], dict[str, str], str, dict[str, Any]]:
    config, encrypted_secrets = load_config_and_secrets()
    decrypted_urls: dict[str, str] = {}
    for item in config["subscriptions"]:
        name = item["name"]
        encrypted = encrypted_secrets.get(_subscription_secret_key(name), "")
        if encrypted:
            decrypted_urls[name] = decrypt_secret(encrypted)
    encrypted_manual = encrypted_secrets.get(MANUAL_PROXIES_SECRET, "")
    decrypted_manual = decrypt_secret(encrypted_manual) if encrypted_manual else ""
    return config, decrypted_urls, decrypted_manual, encrypted_secrets


def update_agent_config(
    agent_id: int,
    *,
    enabled: Any = UNSET,
    selected_node: Any = UNSET,
    inject_for_tasks: Any = UNSET,
) -> tuple[dict[str, Any], dict[str, Any]]:
    from plugin_system.models import PluginGlobalConfig

    agent_id_text = _validate_agent_id_key(agent_id)
    patch_entry: dict[str, Any] = {}
    if enabled is not UNSET:
        patch_entry["enabled"] = enabled
    if selected_node is not UNSET:
        patch_entry["selected_node"] = selected_node
    if inject_for_tasks is not UNSET:
        patch_entry["inject_for_tasks"] = inject_for_tasks

    with transaction.atomic():
        record = PluginGlobalConfig.objects.select_for_update().filter(plugin_id=PLUGIN_ID).first()
        if record is None:
            record, _ = PluginGlobalConfig.objects.get_or_create(
                plugin_id=PLUGIN_ID,
                defaults={"config": default_config(), "secrets": {}},
            )
            record = PluginGlobalConfig.objects.select_for_update().get(pk=record.pk)

        current_config = extract_config(record.config)
        current_secrets = dict(record.secrets)
        existing_entry = current_config["agents"].get(agent_id_text, default_agent_entry())
        updated_entry = _normalize_agent_entry(agent_id_text, patch_entry, existing_entry)
        used_ports = _collect_used_ports(current_config["agents"])
        _ensure_agent_credentials(agent_id_text, updated_entry, current_secrets, current_secrets, used_ports)

        current_config["agents"][agent_id_text] = updated_entry
        record.config = current_config
        record.secrets = current_secrets
        record.save(update_fields=["config", "secrets", "updated_at"])
        return current_config, updated_entry


def update_mihomo_version(version: str) -> dict[str, Any]:
    from plugin_system.models import PluginGlobalConfig

    cleaned_version = _validate_mihomo_version(version)
    with transaction.atomic():
        record = PluginGlobalConfig.objects.select_for_update().filter(plugin_id=PLUGIN_ID).first()
        if record is None:
            record, _ = PluginGlobalConfig.objects.get_or_create(
                plugin_id=PLUGIN_ID,
                defaults={"config": default_config(), "secrets": {}},
            )
            record = PluginGlobalConfig.objects.select_for_update().get(pk=record.pk)

        current_config = extract_config(record.config)
        current_config["mihomo_version"] = cleaned_version
        record.config = current_config
        record.save(update_fields=["config", "updated_at"])
        return current_config


class VpnGlobalConfigHandler(PluginGlobalConfigHandler):
    plugin_id = PLUGIN_ID

    def get_default_config(self) -> dict[str, Any]:
        return {
            **default_config(),
            "manual_proxies": "",
        }

    def serialize_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return serialize_global_config(config, {})

    def serialize_with_secrets(self, config: dict[str, Any], secrets: dict[str, Any]) -> dict[str, Any]:
        return serialize_global_config(config, secrets)

    def validate_config(self, config: object) -> dict[str, Any]:
        normalized, _ = normalize_global_config(config, {}, {})
        return normalized

    def validate_and_split(
        self,
        raw_config: object,
        existing_config: dict[str, Any],
        existing_secrets: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, str]]:
        return normalize_global_config(raw_config, existing_config, existing_secrets)

    def after_save(self, config: dict[str, Any]) -> None:
        from .services import sync_enabled_agents

        try:
            sync_enabled_agents(extract_config(config))
        except Exception:
            logger.exception("保存 VPN 配置后触发 Agent 模块同步失败")
