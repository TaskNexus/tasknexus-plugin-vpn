from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx
import yaml
from django.core.cache import cache

from .errors import VpnSubscriptionError
from .render import PROXY_GROUP_NAME

logger = logging.getLogger("django")

MAX_SUBSCRIPTION_BYTES = 5 * 1024 * 1024
MAX_TOTAL_NODES = 500
FETCH_TIMEOUT_SECONDS = 10.0
SUBSCRIPTION_USER_AGENT = "clash.meta"
FALLBACK_CACHE_TTL_SECONDS = 7 * 24 * 3600

RESERVED_NODE_NAMES = frozenset(
    {
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
        PROXY_GROUP_NAME.upper(),
    }
)

BLOCKED_NETWORKS_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
BLOCKED_NETWORKS_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

SUPPORTED_PROXY_TYPES = frozenset(
    {
        "ss",
        "ssr",
        "vmess",
        "vless",
        "trojan",
        "snell",
        "http",
        "socks5",
        "hysteria",
        "hysteria2",
        "tuic",
        "wireguard",
        "anytls",
        "ssh",
    }
)

FORBIDDEN_PROXY_KEYS = frozenset(
    {
        "interface-name",
        "routing-mark",
        "dialer-proxy",
    }
)

URI_SCHEMES = ("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://")

SUBSCRIPTION_CACHE_PREFIX = "tasknexus:vpn:sub:"
SUBSCRIPTION_FALLBACK_PREFIX = "tasknexus:vpn:sub_fallback:"
NODE_METADATA_CACHE_KEY = "tasknexus:vpn:node_meta"


def _is_blocked_server(server: str) -> bool:
    host = server.strip().lower().rstrip(".")
    if not host or any(character in host for character in ("\x00", "\r", "\n", " ")):
        return True
    if host == "localhost" or host.endswith((".cluster.local", ".localhost", ".local")):
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return any(address in network for network in BLOCKED_NETWORKS_V4)
    if address.ipv4_mapped is not None:
        return any(address.ipv4_mapped in network for network in BLOCKED_NETWORKS_V4)
    return any(address in network for network in BLOCKED_NETWORKS_V6)


def _decode_base64_text(raw: str) -> str:
    cleaned = "".join(raw.strip().split())
    padding = (-len(cleaned)) % 4
    padded = cleaned + ("=" * padding)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except Exception:
        return base64.b64decode(padded.encode("ascii")).decode("utf-8")


def _first_query(query: dict[str, list[str]], key: str, default: str = "") -> str:
    values = query.get(key)
    return values[0].strip() if values and values[0] else default


def _as_bool_flag(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_vmess_uri(uri: str) -> dict[str, Any]:
    encoded = uri[len("vmess://"):].strip()
    data = json.loads(_decode_base64_text(encoded))
    node: dict[str, Any] = {
        "name": str(data.get("ps") or f"vmess-{data.get('add', '')}").strip(),
        "type": "vmess",
        "server": str(data.get("add") or "").strip(),
        "port": int(data.get("port") or 0),
        "uuid": str(data.get("id") or "").strip(),
        "alterId": int(data.get("aid") or 0),
        "cipher": str(data.get("scy") or "auto").strip() or "auto",
        "udp": True,
    }
    tls_value = str(data.get("tls") or "").strip().lower()
    if tls_value in {"tls", "1", "true"}:
        node["tls"] = True
        servername = str(data.get("sni") or data.get("host") or "").strip()
        if servername:
            node["servername"] = servername
    fingerprint = str(data.get("fp") or "").strip()
    if fingerprint:
        node["client-fingerprint"] = fingerprint
    alpn = str(data.get("alpn") or "").strip()
    if alpn:
        node["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    network = str(data.get("net") or "tcp").strip().lower()
    if network == "ws":
        node["network"] = "ws"
        ws_options: dict[str, Any] = {"path": str(data.get("path") or "/").strip() or "/"}
        host_header = str(data.get("host") or "").strip()
        if host_header:
            ws_options["headers"] = {"Host": host_header}
        node["ws-opts"] = ws_options
    elif network == "grpc":
        node["network"] = "grpc"
        service_name = str(data.get("path") or "").strip()
        if service_name:
            node["grpc-opts"] = {"grpc-service-name": service_name}
    return node


def _parse_vless_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    query = parse_qs(parsed.query)
    name = unquote(parsed.fragment).strip() or f"vless-{parsed.hostname or ''}"
    node: dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": str(parsed.hostname or "").strip(),
        "port": int(parsed.port or 0),
        "uuid": unquote(parsed.username or "").strip(),
        "udp": True,
    }
    flow = _first_query(query, "flow")
    if flow:
        node["flow"] = flow
    security = _first_query(query, "security").lower()
    if security in {"tls", "reality"}:
        node["tls"] = True
        servername = _first_query(query, "sni") or _first_query(query, "host")
        if servername:
            node["servername"] = servername
        fingerprint = _first_query(query, "fp")
        if fingerprint:
            node["client-fingerprint"] = fingerprint
        alpn = _first_query(query, "alpn")
        if alpn:
            node["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
        if _as_bool_flag(_first_query(query, "allowInsecure")):
            node["skip-cert-verify"] = True
        if security == "reality":
            reality_options: dict[str, str] = {}
            public_key = _first_query(query, "pbk")
            short_id = _first_query(query, "sid")
            if public_key:
                reality_options["public-key"] = public_key
            if short_id:
                reality_options["short-id"] = short_id
            if reality_options:
                node["reality-opts"] = reality_options
    transport = _first_query(query, "type", "tcp").lower()
    if transport == "ws":
        node["network"] = "ws"
        ws_options: dict[str, Any] = {"path": _first_query(query, "path", "/")}
        host_header = _first_query(query, "host")
        if host_header:
            ws_options["headers"] = {"Host": host_header}
        node["ws-opts"] = ws_options
    elif transport == "grpc":
        node["network"] = "grpc"
        service_name = _first_query(query, "serviceName")
        if service_name:
            node["grpc-opts"] = {"grpc-service-name": service_name}
    return node


def _parse_trojan_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    query = parse_qs(parsed.query)
    name = unquote(parsed.fragment).strip() or f"trojan-{parsed.hostname or ''}"
    node: dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": str(parsed.hostname or "").strip(),
        "port": int(parsed.port or 0),
        "password": unquote(parsed.username or "").strip(),
        "udp": True,
    }
    sni = _first_query(query, "sni") or _first_query(query, "peer")
    if sni:
        node["sni"] = sni
    fingerprint = _first_query(query, "fp")
    if fingerprint:
        node["client-fingerprint"] = fingerprint
    if _as_bool_flag(_first_query(query, "allowInsecure")):
        node["skip-cert-verify"] = True
    alpn = _first_query(query, "alpn")
    if alpn:
        node["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    transport = _first_query(query, "type", "tcp").lower()
    if transport == "ws":
        node["network"] = "ws"
        ws_options: dict[str, Any] = {"path": _first_query(query, "path", "/")}
        host_header = _first_query(query, "host")
        if host_header:
            ws_options["headers"] = {"Host": host_header}
        node["ws-opts"] = ws_options
    elif transport == "grpc":
        node["network"] = "grpc"
        service_name = _first_query(query, "serviceName")
        if service_name:
            node["grpc-opts"] = {"grpc-service-name": service_name}
    return node


def _parse_ss_uri(uri: str) -> dict[str, Any]:
    body = uri[len("ss://"):]
    main_part, _, fragment = body.partition("#")
    name = unquote(fragment).strip()
    if "@" not in main_part:
        decoded = _decode_base64_text(main_part.split("?", 1)[0])
        userinfo, _, hostport = decoded.rpartition("@")
        cipher, _, password = userinfo.partition(":")
        parsed_host = urlparse(f"ss://{hostport}")
        server = str(parsed_host.hostname or "").strip()
        port = int(parsed_host.port or 0)
    else:
        parsed = urlparse(uri)
        raw_userinfo = unquote(parsed.username or "")
        if parsed.password is not None:
            cipher = raw_userinfo
            password = unquote(parsed.password)
        else:
            decoded_userinfo = _decode_base64_text(raw_userinfo)
            cipher, _, password = decoded_userinfo.partition(":")
        server = str(parsed.hostname or "").strip()
        port = int(parsed.port or 0)
    return {
        "name": name or f"ss-{server}",
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher.strip(),
        "password": password,
        "udp": True,
    }


def _parse_hysteria2_uri(uri: str) -> dict[str, Any]:
    normalized = "hysteria2://" + uri.split("://", 1)[1]
    parsed = urlparse(normalized)
    query = parse_qs(parsed.query)
    name = unquote(parsed.fragment).strip() or f"hy2-{parsed.hostname or ''}"
    password = unquote(parsed.username or "")
    if parsed.password is not None:
        password = f"{password}:{unquote(parsed.password)}"
    node: dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": str(parsed.hostname or "").strip(),
        "port": int(parsed.port or 0),
        "password": password,
    }
    sni = _first_query(query, "sni")
    if sni:
        node["sni"] = sni
    if _as_bool_flag(_first_query(query, "insecure")):
        node["skip-cert-verify"] = True
    obfs = _first_query(query, "obfs")
    if obfs:
        node["obfs"] = obfs
        obfs_password = _first_query(query, "obfs-password")
        if obfs_password:
            node["obfs-password"] = obfs_password
    ports = _first_query(query, "mport")
    if ports:
        node["ports"] = ports
    return node


def _parse_uri_line(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    lowered = stripped.lower()
    if lowered.startswith("vmess://"):
        return _parse_vmess_uri(stripped)
    if lowered.startswith("vless://"):
        return _parse_vless_uri(stripped)
    if lowered.startswith("trojan://"):
        return _parse_trojan_uri(stripped)
    if lowered.startswith("ss://"):
        return _parse_ss_uri(stripped)
    if lowered.startswith(("hysteria2://", "hy2://")):
        return _parse_hysteria2_uri(stripped)
    return None


def _parse_uri_list(text: str) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not line.lower().startswith(URI_SCHEMES):
            continue
        try:
            parsed = _parse_uri_line(line)
        except Exception:
            continue
        if parsed is not None:
            nodes.append(parsed)
    return nodes


def parse_subscription_payload(raw_text: str) -> list[dict[str, Any]]:
    text = raw_text.strip()
    if not text:
        return []
    direct_uris = _parse_uri_list(text)
    if direct_uris:
        return direct_uris
    try:
        parsed_yaml = yaml.safe_load(text)
    except yaml.YAMLError:
        parsed_yaml = None
    if isinstance(parsed_yaml, dict) and isinstance(parsed_yaml.get("proxies"), list):
        return [item for item in parsed_yaml["proxies"] if isinstance(item, dict)]
    if isinstance(parsed_yaml, list) and any(isinstance(item, dict) for item in parsed_yaml):
        return [item for item in parsed_yaml if isinstance(item, dict)]
    try:
        decoded = _decode_base64_text(text)
    except Exception:
        return []
    return _parse_uri_list(decoded)


def parse_manual_proxies_yaml(raw_yaml: str) -> list[dict[str, Any]]:
    text = raw_yaml.strip()
    if not text:
        return []
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise VpnSubscriptionError(f"手填节点 YAML 格式错误：{exc}") from exc
    if isinstance(parsed, dict) and isinstance(parsed.get("proxies"), list):
        items = parsed["proxies"]
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise VpnSubscriptionError("手填节点 YAML 必须是 Clash proxies 列表或包含 proxies 键的对象。")
    nodes = [item for item in items if isinstance(item, dict)]
    sanitized = sanitize_nodes(nodes, source_label="manual")
    if not sanitized:
        raise VpnSubscriptionError("手填节点 YAML 中没有合法可用的节点。")
    return sanitized


def sanitize_node(raw_node: dict[str, Any]) -> dict[str, Any] | None:
    name = str(raw_node.get("name") or "").strip()
    if not name or any(character in name for character in ("\x00", "\r", "\n")):
        return None
    if name.upper() in RESERVED_NODE_NAMES:
        return None
    proxy_type = str(raw_node.get("type") or "").strip().lower()
    if proxy_type not in SUPPORTED_PROXY_TYPES:
        return None
    server = str(raw_node.get("server") or "").strip()
    if _is_blocked_server(server):
        return None
    raw_port = raw_node.get("port")
    if isinstance(raw_port, bool):
        return None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    cleaned = {
        str(key): value
        for key, value in raw_node.items()
        if isinstance(key, str) and key not in FORBIDDEN_PROXY_KEYS
    }
    cleaned["name"] = name
    cleaned["type"] = proxy_type
    cleaned["server"] = server
    cleaned["port"] = port
    return cleaned


def sanitize_nodes(raw_nodes: list[dict[str, Any]], *, source_label: str = "") -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for raw_node in raw_nodes:
        if not isinstance(raw_node, dict):
            continue
        cleaned = sanitize_node(raw_node)
        if cleaned is not None:
            result.append(cleaned)
    return result


def deduplicate_and_limit_nodes(
    sourced_groups: list[tuple[str, list[dict[str, Any]]]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    merged: list[dict[str, Any]] = []
    metadata: list[dict[str, str]] = []
    used_names: set[str] = set()
    for source_name, nodes in sourced_groups:
        for node in nodes:
            if len(merged) >= MAX_TOTAL_NODES:
                return merged, metadata
            candidate_name = node["name"]
            if candidate_name in used_names:
                prefixed = f"{source_name}/{candidate_name}" if source_name else candidate_name
                if prefixed not in used_names:
                    candidate_name = prefixed
                else:
                    suffix = 2
                    while f"{prefixed} #{suffix}" in used_names:
                        suffix += 1
                    candidate_name = f"{prefixed} #{suffix}"
            used_names.add(candidate_name)
            copied = dict(node)
            copied["name"] = candidate_name
            merged.append(copied)
            metadata.append(
                {
                    "name": candidate_name,
                    "type": copied["type"],
                    "source": source_name,
                }
            )
    return merged, metadata


def fetch_subscription_nodes(url: str, *, source_name: str = "") -> list[dict[str, Any]]:
    headers = {"User-Agent": SUBSCRIPTION_USER_AGENT}
    chunks = bytearray()
    try:
        with httpx.Client(trust_env=False, timeout=FETCH_TIMEOUT_SECONDS, follow_redirects=True) as client:
            with client.stream("GET", url, headers=headers) as response:
                response.raise_for_status()
                for chunk in response.iter_bytes():
                    chunks.extend(chunk)
                    if len(chunks) > MAX_SUBSCRIPTION_BYTES:
                        raise VpnSubscriptionError("订阅响应体超过 5 MiB 上限，已拒绝解析。")
    except VpnSubscriptionError:
        raise
    except httpx.HTTPError as exc:
        raise VpnSubscriptionError(f"拉取订阅 {source_name or ''} 失败：{exc.__class__.__name__}") from exc
    raw_text = bytes(chunks).decode("utf-8", errors="replace")
    parsed = parse_subscription_payload(raw_text)
    return sanitize_nodes(parsed, source_label=source_name)


def _subscription_cache_keys(name: str, url: str) -> tuple[str, str]:
    fingerprint = hashlib.sha256(f"{name}:{url}".encode("utf-8")).hexdigest()[:16]
    return f"{SUBSCRIPTION_CACHE_PREFIX}{fingerprint}", f"{SUBSCRIPTION_FALLBACK_PREFIX}{fingerprint}"


def load_cached_node_metadata() -> list[dict[str, str]]:
    cached = cache.get(NODE_METADATA_CACHE_KEY)
    return cached if isinstance(cached, list) else []


def get_nodes(
    config: dict[str, Any],
    decrypted_subscription_urls: dict[str, str],
    decrypted_manual_proxies: str,
    *,
    force_refresh: bool = False,
) -> list[dict[str, Any]]:
    sourced_groups: list[tuple[str, list[dict[str, Any]]]] = []
    for subscription in config.get("subscriptions") or []:
        name = subscription["name"]
        refresh_hours = int(subscription["refresh_hours"])
        url = decrypted_subscription_urls.get(name, "")
        if not url:
            continue
        fresh_key, fallback_key = _subscription_cache_keys(name, url)
        cached_nodes = None if force_refresh else cache.get(fresh_key)
        if isinstance(cached_nodes, list):
            sourced_groups.append((name, cached_nodes))
            continue
        try:
            fetched = fetch_subscription_nodes(url, source_name=name)
            if fetched:
                cache.set(fresh_key, fetched, timeout=max(300, refresh_hours * 3600))
                cache.set(fallback_key, fetched, timeout=FALLBACK_CACHE_TTL_SECONDS)
                sourced_groups.append((name, fetched))
                continue
            logger.warning("VPN 订阅 %s 返回空节点列表，尝试沿用上次缓存", name)
        except Exception as exc:
            logger.warning("VPN 订阅 %s 刷新失败：%s", name, exc)
        fallback_nodes = cache.get(fallback_key)
        if isinstance(fallback_nodes, list) and fallback_nodes:
            sourced_groups.append((name, fallback_nodes))

    if decrypted_manual_proxies.strip():
        manual_nodes = parse_manual_proxies_yaml(decrypted_manual_proxies)
        sourced_groups.append(("manual", manual_nodes))

    merged, metadata = deduplicate_and_limit_nodes(sourced_groups)
    if metadata:
        cache.set(NODE_METADATA_CACHE_KEY, metadata, timeout=FALLBACK_CACHE_TTL_SECONDS)
    return merged


def now_timestamp() -> float:
    return time.time()
