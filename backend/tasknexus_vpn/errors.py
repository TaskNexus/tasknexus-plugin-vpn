from __future__ import annotations


class VpnError(Exception):
    pass


class VpnConfigError(VpnError):
    pass


class VpnSubscriptionError(VpnError):
    pass


class VpnControllerError(VpnError):
    pass
