from django.urls import path

from .views import (
    VpnAgentConfigView,
    VpnAgentSyncView,
    VpnAgentTestDelaysView,
    VpnAgentsStatusView,
    VpnNodesView,
    VpnSubscriptionRefreshView,
)

urlpatterns = [
    path("status/", VpnAgentsStatusView.as_view(), name="vpn-status"),
    path("agents/", VpnAgentsStatusView.as_view(), name="vpn-agents"),
    path("agents/<int:agent_id>/", VpnAgentConfigView.as_view(), name="vpn-agent-config"),
    path("agents/<int:agent_id>/sync/", VpnAgentSyncView.as_view(), name="vpn-agent-sync"),
    path("agents/<int:agent_id>/test-delays/", VpnAgentTestDelaysView.as_view(), name="vpn-agent-test-delays"),
    path("nodes/", VpnNodesView.as_view(), name="vpn-nodes"),
    path("subscriptions/refresh/", VpnSubscriptionRefreshView.as_view(), name="vpn-subscriptions-refresh"),
]
