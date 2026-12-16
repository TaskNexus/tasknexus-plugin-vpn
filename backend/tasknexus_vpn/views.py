from __future__ import annotations

from typing import Any

from config.permissions import check_platform_permission
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import services, status_cache, subscription
from .config_schema import (
    UNSET,
    default_agent_entry,
    load_config_only,
    load_global_config,
    update_agent_config,
)
from .errors import VpnConfigError, VpnError

DEFAULT_DELAY_TEST_TIMEOUT_MS = 5000
MIN_DELAY_TEST_TIMEOUT_MS = 1000
MAX_DELAY_TEST_TIMEOUT_MS = 30000
MIN_ACTION_TIMEOUT_SECONDS = 20
MAX_ACTION_TIMEOUT_SECONDS = 120


def _require_modules_service() -> tuple[Any | None, Response | None]:
    modules = services.get_modules_service()
    if modules is None:
        return None, Response({"error": "客户端代理模块服务未就绪。"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    return modules, None


def _require_vpn_agent(agent_id: int) -> tuple[Any | None, dict[str, Any] | None, Response | None]:
    modules, error_response = _require_modules_service()
    if error_response is not None:
        return None, None, error_response
    agent_info = modules.get_agent_info(agent_id)
    if agent_info is None:
        return None, None, Response({"error": "Agent 不存在或已吊销。"}, status=status.HTTP_404_NOT_FOUND)
    if "vpn" not in (agent_info.get("features") or []):
        return None, None, Response({"error": "该 Agent 未开启 vpn 功能。"}, status=status.HTTP_400_BAD_REQUEST)
    return modules, agent_info, None


def _serialize_agent_item(
    agent_info: dict[str, Any],
    agent_config: dict[str, Any] | None,
) -> dict[str, Any]:
    entry = agent_config if agent_config is not None else default_agent_entry()
    module_state = services.find_mihomo_module_state(agent_info.get("modules_state") or [])
    evaluated = services.evaluate_agent_status(entry, agent_info, module_state)
    return {
        "id": agent_info["id"],
        "name": agent_info["name"],
        "status": agent_info["status"],
        "online": agent_info["status"] == "ONLINE",
        "os": agent_info.get("os", ""),
        "arch": agent_info.get("arch", ""),
        "enabled": entry["enabled"],
        "selected_node": entry["selected_node"],
        "inject_for_tasks": entry["inject_for_tasks"],
        "proxy_port": entry["proxy_port"],
        "controller_port": entry["controller_port"],
        "healthy": evaluated["healthy"],
        "state": evaluated["state"],
        "module_version": str(module_state.get("version") or "") if module_state is not None else "",
        "node": evaluated["node"],
        "delay_ms": evaluated["delay_ms"],
        "error": evaluated["error"],
        "delays": status_cache.get_agent_delays(agent_info["id"]),
    }


def _parse_delay_value(value: Any) -> int | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    return None


class VpnAdminAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        check_platform_permission(request.user, "platform.plugin_manage")


class VpnAgentsStatusView(VpnAdminAPIView):
    def get(self, request):
        modules, error_response = _require_modules_service()
        if error_response is not None:
            return error_response
        config = load_config_only()
        vpn_agents = modules.list_agents(feature="vpn")
        items = [
            _serialize_agent_item(agent_info, config["agents"].get(str(agent_info["id"])))
            for agent_info in vpn_agents
        ]
        return Response(
            {
                "mihomo_version": config["mihomo_version"],
                "agents": items,
                "duplicate_node_warnings": services.build_duplicate_node_warnings(items),
            }
        )


class VpnAgentConfigView(VpnAdminAPIView):
    def _apply_update(self, request, agent_id: int) -> Response:
        modules, agent_info, error_response = _require_vpn_agent(agent_id)
        if error_response is not None:
            return error_response
        payload = request.data
        if not isinstance(payload, dict):
            return Response({"error": "请求体必须是 JSON 对象。"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            _, updated_entry = update_agent_config(
                agent_id,
                enabled=payload["enabled"] if "enabled" in payload else UNSET,
                selected_node=payload["selected_node"] if "selected_node" in payload else UNSET,
                inject_for_tasks=payload["inject_for_tasks"] if "inject_for_tasks" in payload else UNSET,
            )
        except VpnConfigError as error:
            return Response({"error": str(error)}, status=status.HTTP_400_BAD_REQUEST)

        synced = bool(modules.trigger_sync(agent_id))
        serialized = _serialize_agent_item(agent_info, updated_entry)
        return Response({**serialized, "synced": synced})

    def patch(self, request, agent_id: int):
        return self._apply_update(request, agent_id)

    def put(self, request, agent_id: int):
        return self._apply_update(request, agent_id)


class VpnAgentSyncView(VpnAdminAPIView):
    def post(self, request, agent_id: int):
        modules, agent_info, error_response = _require_vpn_agent(agent_id)
        if error_response is not None:
            return error_response
        if agent_info["status"] != "ONLINE":
            return Response(
                {"error": f"Agent {agent_info['name']} 当前离线，无法下发同步。"},
                status=status.HTTP_409_CONFLICT,
            )
        synced = bool(modules.trigger_sync(agent_id))
        return Response({"agent_id": agent_id, "synced": synced})


class VpnAgentTestDelaysView(VpnAdminAPIView):
    def post(self, request, agent_id: int):
        modules, _, error_response = _require_vpn_agent(agent_id)
        if error_response is not None:
            return error_response
        config, decrypted_urls, decrypted_manual = load_global_config()
        agent_config = config["agents"].get(str(agent_id))
        if agent_config is None or not agent_config["enabled"]:
            return Response({"error": "该 Agent 未启用 VPN，无法测速。"}, status=status.HTTP_400_BAD_REQUEST)

        payload = request.data if isinstance(request.data, dict) else {}
        explicit_nodes = "nodes" in payload and payload["nodes"] is not None
        if explicit_nodes:
            raw_nodes = payload["nodes"]
            if not isinstance(raw_nodes, list):
                return Response({"error": "nodes 必须是节点名称列表。"}, status=status.HTTP_400_BAD_REQUEST)
            node_names: list[str] = []
            seen: set[str] = set()
            for item in raw_nodes:
                if not isinstance(item, str) or not item.strip():
                    return Response({"error": "nodes 中的节点名称必须是非空字符串。"}, status=status.HTTP_400_BAD_REQUEST)
                name = item.strip()
                if name not in seen:
                    seen.add(name)
                    node_names.append(name)
        else:
            cached_metadata = subscription.load_cached_node_metadata()
            if cached_metadata:
                node_names = [item["name"] for item in cached_metadata]
            else:
                try:
                    nodes = subscription.get_nodes(config, decrypted_urls, decrypted_manual, force_refresh=False)
                except VpnError as error:
                    return Response({"error": status_cache.sanitize_error(error)}, status=status.HTTP_502_BAD_GATEWAY)
                node_names = [node["name"] for node in nodes]

        if not node_names:
            return Response(
                {"error": "暂无可测速的节点，请先配置订阅或手填节点并刷新。"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        raw_timeout = payload.get("timeout_ms", DEFAULT_DELAY_TEST_TIMEOUT_MS)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int):
            return Response({"error": "timeout_ms 必须是整数毫秒。"}, status=status.HTTP_400_BAD_REQUEST)
        if not MIN_DELAY_TEST_TIMEOUT_MS <= raw_timeout <= MAX_DELAY_TEST_TIMEOUT_MS:
            return Response(
                {"error": f"timeout_ms 必须在 {MIN_DELAY_TEST_TIMEOUT_MS} 到 {MAX_DELAY_TEST_TIMEOUT_MS} 之间。"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        estimated_seconds = int(len(node_names) * (raw_timeout / 1000.0 + 1.0)) + 5
        action_timeout = max(MIN_ACTION_TIMEOUT_SECONDS, min(MAX_ACTION_TIMEOUT_SECONDS, estimated_seconds))
        try:
            action_result = modules.invoke_action(
                agent_id,
                services.MIHOMO_MODULE_ID,
                "test_delays",
                {
                    "nodes": node_names,
                    "test_url": config["health_check_url"],
                    "timeout_ms": raw_timeout,
                },
                timeout_seconds=action_timeout,
            )
        except LookupError as error:
            return Response({"error": str(error)}, status=status.HTTP_404_NOT_FOUND)
        except TimeoutError as error:
            return Response({"error": str(error)}, status=status.HTTP_504_GATEWAY_TIMEOUT)
        except RuntimeError as error:
            return Response({"error": str(error)}, status=status.HTTP_409_CONFLICT)

        if not action_result.get("ok"):
            return Response(
                {"error": status_cache.sanitize_error(action_result.get("error") or "节点测速失败。")},
                status=status.HTTP_502_BAD_GATEWAY,
            )

        raw_delays = (action_result.get("result") or {}).get("delays") or {}
        measured = {name: _parse_delay_value(raw_delays.get(name)) for name in node_names}
        if explicit_nodes:
            cached_delays = status_cache.get_agent_delays(agent_id)
            cached_delays.update(measured)
            status_cache.set_agent_delays(agent_id, cached_delays)
        else:
            status_cache.set_agent_delays(agent_id, measured)
        return Response({"agent_id": agent_id, "delays": measured})


class VpnNodesView(VpnAdminAPIView):
    def get(self, request):
        raw_agent_id = request.query_params.get("agent_id", "").strip()
        delays: dict[str, int | None] = {}
        if raw_agent_id:
            if not raw_agent_id.isdigit() or int(raw_agent_id) <= 0:
                return Response({"error": "agent_id 必须是正整数。"}, status=status.HTTP_400_BAD_REQUEST)
            delays = status_cache.get_agent_delays(int(raw_agent_id))

        cached_metadata = subscription.load_cached_node_metadata()
        items = [
            {
                "name": metadata["name"],
                "type": metadata["type"],
                "source": metadata["source"],
                "delay_ms": delays.get(metadata["name"]),
            }
            for metadata in cached_metadata
        ]
        return Response({"nodes": items})


class VpnSubscriptionRefreshView(VpnAdminAPIView):
    def post(self, request):
        with status_cache.refresh_lock() as acquired:
            if not acquired:
                return Response(
                    {"error": "当前已有订阅刷新任务正在执行，请稍后再试。"},
                    status=status.HTTP_409_CONFLICT,
                )
            config, decrypted_urls, decrypted_manual = load_global_config()
            try:
                nodes = subscription.get_nodes(
                    config,
                    decrypted_urls,
                    decrypted_manual,
                    force_refresh=True,
                )
            except VpnError as error:
                return Response({"error": status_cache.sanitize_error(error)}, status=status.HTTP_502_BAD_GATEWAY)
            if not nodes and not config["subscriptions"] and not decrypted_manual.strip():
                status_cache.clear_node_metadata()
            synced_agent_ids = services.sync_enabled_agents(config)
        return Response({"node_count": len(nodes), "synced_agent_ids": synced_agent_ids})
