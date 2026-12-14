from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from config.permissions import check_platform_permission
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import reconciler, status_cache, subscription
from .config_schema import load_global_config, update_selected_node
from .errors import VpnError
from .mihomo import MihomoClient
from .render import PROXY_GROUP_NAME

MAX_DELAY_TEST_WORKERS = 8


class VpnAdminAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        check_platform_permission(request.user, "platform.plugin_manage")


class VpnStatusView(VpnAdminAPIView):
    def get(self, request):
        current = status_cache.get_status()
        upload_total = 0
        download_total = 0
        if current["enabled"]:
            try:
                connections_data = MihomoClient().get_connections()
                upload_total = int(connections_data.get("uploadTotal") or 0)
                download_total = int(connections_data.get("downloadTotal") or 0)
            except VpnError:
                pass
        return Response(
            {
                **current,
                "upload_total": upload_total,
                "download_total": download_total,
            }
        )


class VpnNodesView(VpnAdminAPIView):
    def get(self, request):
        config, _, _ = load_global_config()
        cached_metadata = subscription.load_cached_node_metadata()
        metadata_by_name = {item["name"]: item for item in cached_metadata}
        delays = status_cache.get_node_delays()
        current_node = config["selected_node"]
        group_nodes: list[str] = []
        if config["enabled"]:
            try:
                group = MihomoClient().get_group(PROXY_GROUP_NAME)
                current_node = str(group.get("now") or current_node).strip()
                raw_all = group.get("all")
                if isinstance(raw_all, list):
                    group_nodes = [str(item) for item in raw_all if isinstance(item, str)]
            except VpnError:
                pass
        ordered_names = group_nodes or [item["name"] for item in cached_metadata]
        items = []
        for name in ordered_names:
            meta = metadata_by_name.get(name, {})
            items.append(
                {
                    "name": name,
                    "type": meta.get("type", ""),
                    "source": meta.get("source", ""),
                    "delay_ms": delays.get(name),
                    "selected": name == current_node,
                }
            )
        return Response({"current_node": current_node, "nodes": items})


class VpnNodeSelectView(VpnAdminAPIView):
    def post(self, request):
        node_name = str((request.data or {}).get("name") or "").strip()
        if not node_name:
            return Response({"error": "节点名称不能为空。"}, status=status.HTTP_400_BAD_REQUEST)
        config, _, _ = load_global_config()
        if not config["enabled"]:
            return Response({"error": "VPN 总开关未启用，无法切换节点。"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            client = MihomoClient()
            group = client.get_group(PROXY_GROUP_NAME)
            available = group.get("all") if isinstance(group.get("all"), list) else []
            if available and node_name not in available:
                return Response({"error": f"节点 {node_name} 不在当前可用列表内。"}, status=status.HTTP_400_BAD_REQUEST)
            client.select(PROXY_GROUP_NAME, node_name)
            update_selected_node(node_name)
            probe_result = client.probe(config["health_check_url"])
            next_status = status_cache.set_status(
                enabled=True,
                ready=bool(probe_result["ready"]),
                node=str(probe_result["node"]),
                delay_ms=probe_result["delay_ms"],
                error=str(probe_result["error"]),
            )
        except VpnError as exc:
            return Response({"error": status_cache.sanitize_error(exc)}, status=status.HTTP_502_BAD_GATEWAY)
        return Response(next_status)


class VpnNodesTestView(VpnAdminAPIView):
    def post(self, request):
        config, _, _ = load_global_config()
        if not config["enabled"]:
            return Response({"error": "VPN 总开关未启用，无法测速。"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            client = MihomoClient()
            group = client.get_group(PROXY_GROUP_NAME)
            names = [str(item) for item in (group.get("all") or []) if isinstance(item, str)]
        except VpnError as exc:
            return Response({"error": status_cache.sanitize_error(exc)}, status=status.HTTP_502_BAD_GATEWAY)

        results: dict[str, int | None] = {}
        health_url = config["health_check_url"]
        if names:
            with ThreadPoolExecutor(max_workers=min(MAX_DELAY_TEST_WORKERS, len(names))) as pool:
                futures = {
                    pool.submit(client.test_delay, name, health_url): name
                    for name in names
                }
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        results[name] = future.result()
                    except Exception:
                        results[name] = None
        status_cache.set_node_delays(results)
        return Response({"delays": results})


class VpnSubscriptionRefreshView(VpnAdminAPIView):
    def post(self, request):
        with reconciler.redis_lock() as acquired:
            if not acquired:
                return Response(
                    {"error": "当前已有同步任务正在执行，请稍后再试。"},
                    status=status.HTTP_409_CONFLICT,
                )
            try:
                next_status = reconciler.reconcile_once(run_probe=True, force_refresh=True)
            except VpnError as exc:
                unhealthy = status_cache.mark_unhealthy(exc, enabled=True)
                return Response(unhealthy, status=status.HTTP_502_BAD_GATEWAY)
        return Response(next_status)


class VpnConnectionsView(VpnAdminAPIView):
    def get(self, request):
        config, _, _ = load_global_config()
        if not config["enabled"]:
            return Response({"upload_total": 0, "download_total": 0, "connections": []})
        try:
            raw = MihomoClient().get_connections()
        except VpnError as exc:
            return Response({"error": status_cache.sanitize_error(exc)}, status=status.HTTP_502_BAD_GATEWAY)
        sanitized_items: list[dict[str, Any]] = []
        for item in raw.get("connections") or []:
            if not isinstance(item, dict):
                continue
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            host = str(metadata.get("host") or metadata.get("destinationIP") or "").strip()
            destination_port = str(metadata.get("destinationPort") or "").strip()
            target = f"{host}:{destination_port}" if host and destination_port else host
            rule = str(item.get("rule") or "").strip()
            rule_payload = str(item.get("rulePayload") or "").strip()
            sanitized_items.append(
                {
                    "id": str(item.get("id") or ""),
                    "host": target,
                    "rule": f"{rule}({rule_payload})" if rule and rule_payload else rule,
                    "upload": int(item.get("upload") or 0),
                    "download": int(item.get("download") or 0),
                    "start": str(item.get("start") or ""),
                }
            )
        return Response(
            {
                "upload_total": int(raw.get("uploadTotal") or 0),
                "download_total": int(raw.get("downloadTotal") or 0),
                "connections": sanitized_items,
            }
        )
