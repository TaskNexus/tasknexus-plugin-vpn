from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import yaml

from .errors import VpnConfigError

PROXY_GROUP_NAME = "出口"
MARKER_SUFFIX = ".tasknexus.invalid"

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


def required_gateway_env() -> tuple[str, str, str]:
    controller_secret = (os.environ.get("CONTROLLER_SECRET") or "").strip()
    runner_password = (os.environ.get("RUNNER_PROXY_PASSWORD") or "").strip()
    services_password = (os.environ.get("SERVICES_PROXY_PASSWORD") or "").strip()
    missing = [
        name
        for name, value in (
            ("CONTROLLER_SECRET", controller_secret),
            ("RUNNER_PROXY_PASSWORD", runner_password),
            ("SERVICES_PROXY_PASSWORD", services_password),
        )
        if not value
    ]
    if missing:
        raise VpnConfigError(f"缺少网关凭据环境变量（{', '.join(missing)}），拒绝生成配置。")
    return controller_secret, runner_password, services_password


def base_config() -> dict[str, Any]:
    controller_secret, runner_password, services_password = required_gateway_env()
    return {
        "mixed-port": 7890,
        "allow-lan": True,
        "bind-address": "*",
        "authentication": [
            f"runner:{runner_password}",
            f"services:{services_password}",
        ],
        "external-controller": "0.0.0.0:9090",
        "secret": controller_secret,
        "log-level": "warning",
        "ipv6": False,
        "profile": {"store-selected": True},
    }


def render_bootstrap() -> str:
    body = base_config()
    body["proxies"] = []
    body["rules"] = ["MATCH,REJECT"]
    return yaml.safe_dump(body, allow_unicode=True, sort_keys=False)


def compute_config_digest(body: dict[str, Any], rules: list[str]) -> str:
    canonical = json.dumps(
        {"body": body, "rules": rules},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def marker_domain(digest: str) -> str:
    return f"{digest}{MARKER_SUFFIX}"


def render(config: dict[str, Any], nodes: list[dict[str, Any]]) -> tuple[str, str]:
    if not nodes:
        raise VpnConfigError("没有可用节点，拒绝下发配置。")
    body = base_config()
    body["proxies"] = nodes
    body["proxy-groups"] = [
        {
            "name": PROXY_GROUP_NAME,
            "type": "select",
            "proxies": [node["name"] for node in nodes],
        }
    ]
    rules = [f"IP-CIDR,{cidr},REJECT,no-resolve" for cidr in PRIVATE_CIDRS_V4]
    rules += [f"IP-CIDR6,{cidr},REJECT,no-resolve" for cidr in PRIVATE_CIDRS_V6]
    rules += [f"DOMAIN-SUFFIX,{domain},DIRECT" for domain in config["direct_domains"]]
    rules.append(f"MATCH,{PROXY_GROUP_NAME}")
    digest = compute_config_digest(body, rules)
    rules.insert(0, f"DOMAIN,{marker_domain(digest)},REJECT")
    body["rules"] = rules
    return yaml.safe_dump(body, allow_unicode=True, sort_keys=False), digest
