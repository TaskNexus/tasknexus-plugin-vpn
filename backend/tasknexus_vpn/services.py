from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

from . import status_cache

DEFAULT_PROXY_HOST = "vpn-gateway"
DEFAULT_PROXY_PORT = 7890


class EgressService:
    def status(self) -> dict[str, Any]:
        return status_cache.get_status()

    def is_ready(self) -> bool:
        current = self.status()
        return bool(current.get("enabled")) and bool(current.get("ready"))

    def proxy_url(self) -> str | None:
        if not self.is_ready():
            return None
        password = (os.environ.get("SERVICES_PROXY_PASSWORD") or "").strip()
        if not password:
            return None
        host = (os.environ.get("VPN_PROXY_HOST") or DEFAULT_PROXY_HOST).strip()
        port = int((os.environ.get("VPN_PROXY_PORT") or str(DEFAULT_PROXY_PORT)).strip())
        encoded_password = quote(password, safe="")
        return f"http://services:{encoded_password}@{host}:{port}"


egress_service = EgressService()
