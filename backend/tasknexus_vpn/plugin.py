from __future__ import annotations

from typing import Any

from plugin_system.base import PluginBackgroundWorker, PluginUrlMount, TaskNexusPlugin

PLUGIN_ID = "vpn"


class VpnPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "VPN 出口"
    version = "0.1.0"
    description = "统一管理 mihomo VPN 出口网关的订阅、节点切换与健康状态。"

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_vpn.apps.TaskNexusVpnConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [PluginUrlMount(prefix="api/vpn/", urlconf="tasknexus_vpn.urls")]

    def get_background_workers(self) -> list[PluginBackgroundWorker]:
        from .reconciler import run_reconciler

        return [
            PluginBackgroundWorker(
                name="vpn_reconciler",
                target=run_reconciler,
                description="检查 mihomo 配置并按需重新下发",
            )
        ]

    def get_global_config_handler(self):
        from .config_schema import VpnGlobalConfigHandler

        return VpnGlobalConfigHandler()

    def get_services(self) -> dict[str, Any]:
        from .services import egress_service

        return {"vpn.egress": egress_service}
