from django.urls import path

from .views import (
    VpnConnectionsView,
    VpnNodeSelectView,
    VpnNodesTestView,
    VpnNodesView,
    VpnStatusView,
    VpnSubscriptionRefreshView,
)

urlpatterns = [
    path("status/", VpnStatusView.as_view(), name="vpn-status"),
    path("nodes/", VpnNodesView.as_view(), name="vpn-nodes"),
    path("nodes/select/", VpnNodeSelectView.as_view(), name="vpn-node-select"),
    path("nodes/test/", VpnNodesTestView.as_view(), name="vpn-nodes-test"),
    path("subscriptions/refresh/", VpnSubscriptionRefreshView.as_view(), name="vpn-subscriptions-refresh"),
    path("connections/", VpnConnectionsView.as_view(), name="vpn-connections"),
]
