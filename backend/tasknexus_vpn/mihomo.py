from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

import httpx

from .errors import VpnConfigError, VpnControllerError
from .render import PROXY_GROUP_NAME

DEFAULT_CONTROLLER_URL = "http://vpn-gateway:9090"
CONTROLLER_TIMEOUT_SECONDS = 5.0


def controller_url() -> str:
    return (os.environ.get("VPN_CONTROLLER_URL") or DEFAULT_CONTROLLER_URL).strip().rstrip("/")


def controller_secret() -> str:
    secret = (os.environ.get("CONTROLLER_SECRET") or "").strip()
    if not secret:
        raise VpnConfigError("未配置 CONTROLLER_SECRET 环境变量。")
    return secret


class MihomoClient:
    def __init__(self, base_url: str | None = None, secret: str | None = None, timeout: float = CONTROLLER_TIMEOUT_SECONDS):
        self.base_url = (base_url or controller_url()).strip().rstrip("/")
        self.secret = secret if secret is not None else controller_secret()
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.secret}"}

    def _client(self, *, timeout: float | None = None) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            headers=self._headers(),
            timeout=timeout or self.timeout,
            trust_env=False,
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        try:
            with self._client(timeout=timeout) as client:
                response = client.request(method, path, params=params, json=json_body)
                response.raise_for_status()
                if not response.content:
                    return {}
                return response.json()
        except httpx.HTTPStatusError as exc:
            raise VpnControllerError(f"mihomo 接口 {method} {path} 返回 HTTP {exc.response.status_code}") from exc
        except httpx.HTTPError as exc:
            raise VpnControllerError(f"连接 mihomo 网关失败：{exc.__class__.__name__}") from exc
        except ValueError as exc:
            raise VpnControllerError("mihomo 接口返回了无法解析的 JSON。") from exc

    def version(self) -> dict[str, Any]:
        return self._request_json("GET", "/version")

    def put_config(self, payload: str) -> None:
        self._request_json(
            "PUT",
            "/configs",
            params={"force": "true"},
            json_body={"path": "", "payload": payload},
            timeout=max(self.timeout, 10.0),
        )

    def get_rules(self) -> list[dict[str, Any]]:
        data = self._request_json("GET", "/rules")
        rules = data.get("rules")
        return rules if isinstance(rules, list) else []

    def current_marker(self) -> str:
        rules = self.get_rules()
        if not rules:
            return ""
        first = rules[0]
        return str(first.get("payload") or "").strip() if isinstance(first, dict) else ""

    def is_reject_all(self) -> bool:
        rules = self.get_rules()
        if len(rules) != 1 or not isinstance(rules[0], dict):
            return False
        rule_type = str(rules[0].get("type") or "").strip().lower()
        proxy = str(rules[0].get("proxy") or "").strip().upper()
        return rule_type == "match" and proxy == "REJECT"

    def select(self, group_name: str, node_name: str) -> None:
        encoded_group = quote(group_name, safe="")
        self._request_json("PUT", f"/proxies/{encoded_group}", json_body={"name": node_name})

    def get_group(self, group_name: str = PROXY_GROUP_NAME) -> dict[str, Any]:
        encoded_group = quote(group_name, safe="")
        return self._request_json("GET", f"/proxies/{encoded_group}")

    def test_delay(self, node_name: str, health_check_url: str, *, timeout_ms: int = 5000) -> int | None:
        encoded_node = quote(node_name, safe="")
        try:
            data = self._request_json(
                "GET",
                f"/proxies/{encoded_node}/delay",
                params={"url": health_check_url, "timeout": timeout_ms},
                timeout=max(self.timeout, (timeout_ms / 1000.0) + 3.0),
            )
        except VpnControllerError:
            return None
        delay = data.get("delay")
        return int(delay) if isinstance(delay, (int, float)) and not isinstance(delay, bool) else None

    def get_connections(self) -> dict[str, Any]:
        return self._request_json("GET", "/connections")

    def assert_auth_required(self) -> None:
        try:
            with httpx.Client(base_url=self.base_url, timeout=self.timeout, trust_env=False) as client:
                response = client.get("/version")
        except httpx.HTTPError as exc:
            raise VpnControllerError(f"校验 mihomo 鉴权失败：{exc.__class__.__name__}") from exc
        if response.status_code != 401:
            raise VpnControllerError(
                f"安全校验失败：未带 secret 请求 /version 返回 HTTP {response.status_code}，期望 401。"
            )

    def probe(self, health_check_url: str) -> dict[str, Any]:
        group = self.get_group(PROXY_GROUP_NAME)
        current_node = str(group.get("now") or "").strip()
        if not current_node:
            return {
                "ready": False,
                "node": "",
                "delay_ms": None,
                "error": "出口组未选中可用节点。",
            }
        delay_ms = self.test_delay(current_node, health_check_url)
        if delay_ms is None:
            return {
                "ready": False,
                "node": current_node,
                "delay_ms": None,
                "error": f"当前节点 {current_node} 健康检查超时或不可达。",
            }
        return {
            "ready": True,
            "node": current_node,
            "delay_ms": delay_ms,
            "error": "",
        }
