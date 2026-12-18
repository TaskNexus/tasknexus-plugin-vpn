from __future__ import annotations

from typing import Any

from plugin_system.base import PluginUrlMount, TaskNexusPlugin

PLUGIN_ID = "vpn"


class VpnPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "VPN 出口"
    version = "0.3.2"
    description = "为 TaskNexus Agent 提供本机 VPN 出口"

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_vpn.apps.TaskNexusVpnConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [PluginUrlMount(prefix="api/vpn/", urlconf="tasknexus_vpn.urls")]

    def get_global_config_handler(self):
        from .config_schema import VpnGlobalConfigHandler

        return VpnGlobalConfigHandler()

    def get_services(self) -> dict[str, Any]:
        from .services import egress_service, vpn_module_provider

        return {
            "vpn.egress": egress_service,
            "agent.module_provider.vpn": vpn_module_provider,
        }
