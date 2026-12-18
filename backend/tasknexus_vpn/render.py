from __future__ import annotations

import hashlib
import json
from typing import Any

import yaml

from .errors import VpnConfigError

PROXY_GROUP_NAME = "出口"

PRIVATE_CIDRS_V4 = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "0.0.0.0/8",
)
PRIVATE_CIDRS_V6 = (
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


def compute_config_digest(body: dict[str, Any]) -> str:
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _order_nodes(nodes: list[dict[str, Any]], selected_node: str) -> list[dict[str, Any]]:
    if not selected_node:
        return list(nodes)
    for index, node in enumerate(nodes):
        if node["name"] == selected_node:
            return [node, *nodes[:index], *nodes[index + 1 :]]
    return list(nodes)


def render_for_agent(
    config: dict[str, Any],
    agent_secrets: dict[str, str],
    nodes: list[dict[str, Any]],
    agent_id: int | str,
) -> tuple[str, dict[str, Any]]:
    if not nodes:
        raise VpnConfigError("没有可用节点，拒绝生成配置。")

    agent_key = str(agent_id)
    agent_config = config["agents"].get(agent_key)
    if agent_config is None:
        raise VpnConfigError(f"Agent {agent_key} 未配置 VPN。")

    proxy_port = agent_config.get("proxy_port")
    controller_port = agent_config.get("controller_port")
    if proxy_port is None or controller_port is None or proxy_port == controller_port:
        raise VpnConfigError(f"Agent {agent_key} 缺少有效的本地代理端口或控制端口。")

    proxy_password = agent_secrets.get("proxy_password", "").strip()
    controller_secret = agent_secrets.get("controller_secret", "").strip()
    if not proxy_password or not controller_secret:
        raise VpnConfigError(f"Agent {agent_key} 缺少代理密码或控制接口密钥。")

    ordered_nodes = _order_nodes(nodes, agent_config.get("selected_node", ""))
    effective_node = ordered_nodes[0]["name"]

    rules = [f"IP-CIDR,{cidr},REJECT,no-resolve" for cidr in PRIVATE_CIDRS_V4]
    rules += [f"IP-CIDR6,{cidr},REJECT,no-resolve" for cidr in PRIVATE_CIDRS_V6]
    rules += [f"DOMAIN-SUFFIX,{domain},DIRECT" for domain in config["direct_domains"]]
    rules.append(f"MATCH,{PROXY_GROUP_NAME}")

    body: dict[str, Any] = {
        "mixed-port": proxy_port,
        "bind-address": "127.0.0.1",
        "allow-lan": False,
        "authentication": [f"agent:{proxy_password}"],
        "external-controller": f"127.0.0.1:{controller_port}",
        "secret": controller_secret,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "tcp-concurrent": True,
        "profile": {"store-selected": False},
        "proxies": ordered_nodes,
        "proxy-groups": [
            {
                "name": PROXY_GROUP_NAME,
                "type": "select",
                "proxies": [node["name"] for node in ordered_nodes],
            }
        ],
        "rules": rules,
    }
    rendered_yaml = yaml.safe_dump(body, allow_unicode=True, sort_keys=False)
    metadata = {
        "agent_id": int(agent_key),
        "selected_node": effective_node,
        "proxy_port": proxy_port,
        "controller_port": controller_port,
        "node_count": len(ordered_nodes),
        "digest": compute_config_digest(body),
    }
    return rendered_yaml, metadata
