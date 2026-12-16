from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlparse

from plugin_system.sdk.services import get_service
from plugin_system.sdk.tasks import get_site_url

from . import status_cache, subscription
from .config_schema import (
    decrypt_agent_secrets,
    default_agent_entry,
    load_config_and_secrets,
    load_config_only,
    load_global_bundle,
    update_mihomo_version,
)
from .errors import VpnConfigError
from .render import PROXY_GROUP_NAME, render_for_agent

MIHOMO_MODULE_ID = "vpn.mihomo"
MIHOMO_ENTRY = ["mihomo", "-d", "{{DATA_DIR}}", "-f", "{{CONFIG_DIR}}/config.yaml"]
MIHOMO_RELEASE_BASE = "https://github.com/MetaCubeX/mihomo/releases/download/v{version}"
MIHOMO_URLS_BY_PLATFORM: dict[str, str] = {
    "linux-x64": f"{MIHOMO_RELEASE_BASE}/mihomo-linux-amd64-v{{version}}.gz",
    "linux-arm64": f"{MIHOMO_RELEASE_BASE}/mihomo-linux-arm64-v{{version}}.gz",
    "darwin-arm64": f"{MIHOMO_RELEASE_BASE}/mihomo-darwin-arm64-v{{version}}.gz",
    "darwin-x64": f"{MIHOMO_RELEASE_BASE}/mihomo-darwin-amd64-v{{version}}.gz",
    "windows-x64": f"{MIHOMO_RELEASE_BASE}/mihomo-windows-amd64-v{{version}}.zip",
}
DEFAULT_NO_PROXY = (
    "127.0.0.1",
    "localhost",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)


def get_modules_service() -> Any:
    return get_service("client_agent.modules")


def find_mihomo_module_state(modules_state: list[dict[str, Any]]) -> dict[str, Any] | None:
    for entry in modules_state:
        if entry.get("id") == MIHOMO_MODULE_ID:
            return entry
    return None


def evaluate_agent_status(
    agent_config: dict[str, Any] | None,
    agent_info: dict[str, Any] | None,
    module_state: dict[str, Any] | None,
) -> dict[str, Any]:
    entry = agent_config if agent_config is not None else default_agent_entry()
    enabled = bool(entry["enabled"])
    proxy_port = entry["proxy_port"]
    configured_node = entry["selected_node"]
    online = agent_info is not None and agent_info["status"] == "ONLINE"
    has_vpn_feature = agent_info is not None and "vpn" in (agent_info.get("features") or [])
    state = str(module_state.get("state") or "stopped") if module_state is not None else "stopped"
    health = module_state.get("health") if module_state is not None else None
    health_ok = isinstance(health, dict) and health.get("ok") is True
    healthy = enabled and online and state == "running" and health_ok

    if not enabled:
        node = ""
        delay_ms = None
        error = "该 Agent 未启用 VPN。"
    else:
        reported_node = str(health.get("node") or "").strip() if isinstance(health, dict) else ""
        node = reported_node or configured_node
        delay_ms = health.get("delay_ms") if isinstance(health, dict) else None
        if healthy:
            error = ""
        elif agent_info is None:
            error = "Agent 不存在或已吊销。"
        elif not has_vpn_feature:
            error = "该 Agent 未开启 vpn 功能。"
        elif not online:
            error = "Agent 当前离线。"
        elif module_state is None:
            error = "mihomo 模块尚未下发或未运行。"
        elif state != "running":
            error = status_cache.sanitize_error(module_state.get("error") or f"mihomo 模块状态为 {state}。")
        else:
            health_error = health.get("error") if isinstance(health, dict) else ""
            error = status_cache.sanitize_error(health_error or "mihomo 健康检查未通过。")

    return {
        "enabled": enabled,
        "healthy": healthy,
        "node": node,
        "delay_ms": delay_ms,
        "state": state,
        "error": error,
        "proxy_port": proxy_port,
    }


def _build_no_proxy(direct_domains: list[str]) -> str:
    entries = list(DEFAULT_NO_PROXY)
    seen = set(entries)

    site_url = get_site_url()
    if site_url:
        hostname = urlparse(site_url).hostname
        if hostname:
            normalized_host = hostname.strip().lower()
            if normalized_host and normalized_host not in seen:
                seen.add(normalized_host)
                entries.append(normalized_host)

    for domain in direct_domains:
        normalized_domain = domain.strip().lower().lstrip(".")
        if normalized_domain and normalized_domain not in seen:
            seen.add(normalized_domain)
            entries.append(normalized_domain)

    return ",".join(entries)


def sync_enabled_agents(config: dict[str, Any] | None = None) -> list[int]:
    modules = get_modules_service()
    if modules is None:
        return []
    current_config = config if config is not None else load_config_only()
    synced: list[int] = []
    for agent_id_text, entry in current_config["agents"].items():
        if not entry["enabled"]:
            continue
        agent_id = int(agent_id_text)
        if modules.trigger_sync(agent_id):
            synced.append(agent_id)
    return synced


def build_duplicate_node_warnings(agent_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in agent_items:
        selected_node = item["selected_node"]
        if item["enabled"] and selected_node:
            grouped.setdefault(selected_node, []).append(item)

    warnings: list[dict[str, Any]] = []
    for node_name, members in sorted(grouped.items()):
        if len(members) < 2:
            continue
        agent_names = [member["name"] for member in members]
        warnings.append(
            {
                "node": node_name,
                "agent_ids": [member["id"] for member in members],
                "agent_names": agent_names,
                "message": f"节点 {node_name} 被多个已启用的 Agent 共享：{'、'.join(agent_names)}。",
            }
        )
    return warnings


class EgressService:
    def status(self, agent_id: int) -> dict[str, Any]:
        config = load_config_only()
        agent_config = config["agents"].get(str(agent_id))
        modules = get_modules_service()
        if modules is None:
            return evaluate_agent_status(agent_config, None, None)
        agent_info = modules.get_agent_info(agent_id)
        module_state = modules.get_agent_module_state(agent_id, MIHOMO_MODULE_ID)
        return evaluate_agent_status(agent_config, agent_info, module_state)

    def proxy_env(self, agent_id: int, *, for_task: bool = False) -> dict[str, str]:
        config, encrypted_secrets = load_config_and_secrets()
        agent_config = config["agents"].get(str(agent_id))
        if agent_config is None or not agent_config["enabled"]:
            return {}
        if for_task and not agent_config["inject_for_tasks"]:
            return {}
        proxy_port = agent_config["proxy_port"]
        agent_secrets = decrypt_agent_secrets(agent_id, encrypted_secrets)
        proxy_password = agent_secrets["proxy_password"]
        if not proxy_port or not proxy_password:
            return {}
        encoded_password = quote(proxy_password, safe="")
        proxy_url = f"http://agent:{encoded_password}@127.0.0.1:{proxy_port}"
        no_proxy = _build_no_proxy(config["direct_domains"])
        return {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "ALL_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "all_proxy": proxy_url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
        }


class VpnModuleProvider:
    def get_module_specs(self, agent: dict[str, Any]) -> list[dict[str, Any]]:
        if "vpn" not in (agent.get("features") or []):
            return []
        config, decrypted_urls, decrypted_manual, encrypted_secrets = load_global_bundle()
        agent_id_text = str(agent["id"])
        agent_config = config["agents"].get(agent_id_text)
        if agent_config is None or not agent_config["enabled"]:
            return []
        mihomo_version = config["mihomo_version"]
        if not mihomo_version:
            return []
        nodes = subscription.get_nodes(config, decrypted_urls, decrypted_manual, force_refresh=False)
        if not nodes:
            return []
        agent_secrets = decrypt_agent_secrets(agent_id_text, encrypted_secrets)
        if (
            agent_config["proxy_port"] is None
            or agent_config["controller_port"] is None
            or not agent_secrets["proxy_password"]
            or not agent_secrets["controller_secret"]
        ):
            return []
        rendered_yaml, metadata = render_for_agent(config, agent_secrets, nodes, agent_id_text)
        return [
            {
                "id": MIHOMO_MODULE_ID,
                "kind": "service",
                "version": mihomo_version,
                "requires": [],
                "bins": {"mihomo": "mihomo"},
                "entry": list(MIHOMO_ENTRY),
                "check": [],
                "config_files": [
                    {
                        "path": "config.yaml",
                        "content": rendered_yaml,
                        "mode": "0600",
                        "secret": True,
                    }
                ],
                "health_probe": {
                    "type": "mihomo_controller",
                    "controller_url": f"http://127.0.0.1:{metadata['controller_port']}",
                    "secret": agent_secrets["controller_secret"],
                    "group": PROXY_GROUP_NAME,
                    "test_url": config["health_check_url"],
                },
            }
        ]

    def get_module_catalog(self) -> list[dict[str, Any]]:
        config = load_config_only()
        return [
            {
                "id": MIHOMO_MODULE_ID,
                "name": "mihomo 代理核心",
                "kind": "service",
                "source_type": "url",
                "urls_by_platform": dict(MIHOMO_URLS_BY_PLATFORM),
                "binary_name": "mihomo",
                "bins": {"mihomo": "mihomo"},
                "entry": list(MIHOMO_ENTRY),
                "default_version": config["mihomo_version"],
            }
        ]

    def set_module_version(self, module_id: str, version: str) -> str:
        if module_id != MIHOMO_MODULE_ID:
            raise ValueError(f"不支持更新模块：{module_id}")
        try:
            updated_config = update_mihomo_version(version)
        except VpnConfigError as error:
            raise ValueError(str(error)) from error
        sync_enabled_agents(updated_config)
        return updated_config["mihomo_version"]


egress_service = EgressService()
vpn_module_provider = VpnModuleProvider()
