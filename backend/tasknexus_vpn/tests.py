from __future__ import annotations

import base64
import json
import os
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import RefreshToken
import yaml

from plugin_system.models import PluginGlobalConfig
from users.models import User

from . import reconciler, status_cache, subscription
from .config_schema import SECRET_MASK, VpnGlobalConfigHandler, load_global_config
from .errors import VpnConfigError, VpnControllerError, VpnSubscriptionError
from .mihomo import MihomoClient
from .render import PROXY_GROUP_NAME, marker_domain, render, render_bootstrap
from .services import egress_service

GATEWAY_ENV = {
    "CONTROLLER_SECRET": "ctrl-secret-123456",
    "RUNNER_PROXY_PASSWORD": "runner-pwd-123456",
    "SERVICES_PROXY_PASSWORD": "services-pwd-123456",
    "VPN_CONTROLLER_URL": "http://vpn-gateway:9090",
}

TEST_CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "vpn-plugin-tests",
    }
}


@override_settings(CACHES=TEST_CACHES)
class VpnRenderTests(TestCase):
    def tearDown(self):
        cache.clear()

    def test_render_rejects_missing_gateway_env(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(VpnConfigError):
                render_bootstrap()
            with self.assertRaises(VpnConfigError):
                render({"direct_domains": []}, [{"name": "hk-1", "type": "trojan", "server": "1.2.3.4", "port": 443}])

    def test_render_rejects_empty_nodes(self):
        with patch.dict(os.environ, GATEWAY_ENV, clear=False):
            with self.assertRaises(VpnConfigError):
                render({"direct_domains": []}, [])

    def test_render_places_private_cidrs_before_direct_domains_and_no_direct_in_group(self):
        nodes = [
            {"name": "hk-01", "type": "trojan", "server": "1.2.3.4", "port": 443, "password": "secret"},
            {"name": "jp-01", "type": "vmess", "server": "5.6.7.8", "port": 443, "uuid": "u-1"},
        ]
        with patch.dict(os.environ, GATEWAY_ENV, clear=False):
            payload, digest = render({"direct_domains": ["npmmirror.com"]}, nodes)
        parsed = yaml.safe_load(payload)
        self.assertEqual(parsed["secret"], GATEWAY_ENV["CONTROLLER_SECRET"])
        self.assertIn("runner:runner-pwd-123456", parsed["authentication"])
        self.assertIn("services:services-pwd-123456", parsed["authentication"])
        groups = parsed["proxy-groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["name"], PROXY_GROUP_NAME)
        self.assertEqual(groups[0]["type"], "select")
        self.assertEqual(groups[0]["proxies"], ["hk-01", "jp-01"])
        self.assertNotIn("DIRECT", groups[0]["proxies"])

        rules = parsed["rules"]
        self.assertEqual(rules[0], f"DOMAIN,{marker_domain(digest)},REJECT")
        loopback_index = rules.index("IP-CIDR,127.0.0.0/8,REJECT,no-resolve")
        direct_index = rules.index("DOMAIN-SUFFIX,npmmirror.com,DIRECT")
        self.assertLess(loopback_index, direct_index)
        self.assertEqual(rules[-1], f"MATCH,{PROXY_GROUP_NAME}")


@override_settings(CACHES=TEST_CACHES)
class VpnSubscriptionTests(TestCase):
    def tearDown(self):
        cache.clear()

    def test_parse_base64_uris_all_protocols(self):
        vmess_payload = base64.b64encode(
            json.dumps(
                {
                    "ps": "VMess HK",
                    "add": "203.0.113.10",
                    "port": 443,
                    "id": "11111111-1111-1111-1111-111111111111",
                    "aid": 0,
                    "net": "ws",
                    "host": "vmess.example.com",
                    "path": "/ws",
                    "tls": "tls",
                }
            ).encode("utf-8")
        ).decode("ascii")
        ss_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:ss-pass").decode("ascii").rstrip("=")
        lines = [
            f"vmess://{vmess_payload}",
            "vless://22222222-2222-2222-2222-222222222222@203.0.113.11:443?security=reality&sni=example.com&pbk=pub123&sid=ab12&type=tcp#VLESS%20JP",
            "trojan://trojan-pass@203.0.113.12:443?sni=tr.example.com#Trojan%20SG",
            f"ss://{ss_userinfo}@203.0.113.13:8388#SS%20US",
            "hy2://hy2-pass@203.0.113.14:8443?sni=hy2.example.com&obfs=salamander&obfs-password=obf#HY2%20KR",
        ]
        encoded_sub = base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
        parsed = subscription.parse_subscription_payload(encoded_sub)
        cleaned = subscription.sanitize_nodes(parsed)
        by_type = {item["type"]: item for item in cleaned}
        self.assertEqual(set(by_type.keys()), {"vmess", "vless", "trojan", "ss", "hysteria2"})
        self.assertEqual(by_type["vmess"]["network"], "ws")
        self.assertEqual(by_type["vless"]["reality-opts"]["public-key"], "pub123")
        self.assertEqual(by_type["trojan"]["sni"], "tr.example.com")
        self.assertEqual(by_type["ss"]["cipher"], "aes-256-gcm")
        self.assertEqual(by_type["hysteria2"]["obfs-password"], "obf")

    def test_sanitize_filters_private_loopback_reserved_and_forbidden_keys(self):
        raw_nodes = [
            {"name": "ok-node", "type": "trojan", "server": "203.0.113.20", "port": 443, "dialer-proxy": "x"},
            {"name": "loopback", "type": "trojan", "server": "127.0.0.1", "port": 9090},
            {"name": "private10", "type": "trojan", "server": "10.96.0.1", "port": 443},
            {"name": "cgnat", "type": "trojan", "server": "100.64.0.5", "port": 443},
            {"name": "k8s-svc", "type": "trojan", "server": "backend.tasknexus.svc.cluster.local", "port": 8000},
            {"name": "DIRECT", "type": "trojan", "server": "203.0.113.21", "port": 443},
            {"name": PROXY_GROUP_NAME, "type": "trojan", "server": "203.0.113.22", "port": 443},
        ]
        cleaned = subscription.sanitize_nodes(raw_nodes)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(cleaned[0]["name"], "ok-node")
        self.assertNotIn("dialer-proxy", cleaned[0])

    def test_deduplicate_nodes_across_sources(self):
        node_a = {"name": "HK 01", "type": "trojan", "server": "203.0.113.1", "port": 443}
        node_b = {"name": "HK 01", "type": "trojan", "server": "203.0.113.2", "port": 443}
        merged, metadata = subscription.deduplicate_and_limit_nodes([("subA", [node_a]), ("subB", [node_b])])
        self.assertEqual([item["name"] for item in merged], ["HK 01", "subB/HK 01"])
        self.assertEqual(metadata[1]["source"], "subB")

    def test_subscription_fallback_when_refresh_fails(self):
        config = {"subscriptions": [{"name": "main", "refresh_hours": 1}]}
        urls = {"main": "https://sub.example.com/clash"}
        first_nodes = [{"name": "HK 01", "type": "trojan", "server": "203.0.113.30", "port": 443}]
        with patch.object(subscription, "fetch_subscription_nodes", return_value=first_nodes):
            nodes = subscription.get_nodes(config, urls, "")
            self.assertEqual(len(nodes), 1)
        with patch.object(subscription, "fetch_subscription_nodes", side_effect=VpnSubscriptionError("timeout")):
            nodes_after_failure = subscription.get_nodes(config, urls, "", force_refresh=True)
            self.assertEqual(len(nodes_after_failure), 1)
            self.assertEqual(nodes_after_failure[0]["name"], "HK 01")


@override_settings(CACHES=TEST_CACHES)
class VpnConfigAndReconcilerTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_config_handler_encrypts_and_masks_secrets(self):
        handler = VpnGlobalConfigHandler()
        manual_yaml = "- name: 手填节点\n  type: trojan\n  server: 203.0.113.99\n  port: 443\n  password: p1\n"
        normalized, secrets = handler.validate_and_split(
            {
                "enabled": True,
                "subscriptions": [{"name": "airport", "url": "https://secret.example.com/sub?token=abc", "refresh_hours": 6}],
                "manual_proxies": manual_yaml,
                "direct_domains": ["npmmirror.com"],
            },
            {},
            {},
        )
        self.assertNotIn("url", normalized["subscriptions"][0])
        serialized = handler.serialize_with_secrets(normalized, secrets)
        self.assertEqual(serialized["subscriptions"][0]["url"], SECRET_MASK)
        self.assertEqual(serialized["manual_proxies"], SECRET_MASK)

        _, kept_secrets = handler.validate_and_split(
            {
                "enabled": True,
                "subscriptions": [{"name": "airport", "url": SECRET_MASK, "refresh_hours": 12}],
                "manual_proxies": SECRET_MASK,
                "direct_domains": [],
            },
            normalized,
            secrets,
        )
        self.assertEqual(kept_secrets, secrets)

    def test_reconcile_push_fallback_node_and_disable_rollback(self):
        handler = VpnGlobalConfigHandler()
        manual_yaml = "- name: JP 01\n  type: trojan\n  server: 203.0.113.50\n  port: 443\n  password: p1\n"
        normalized, secrets = handler.validate_and_split(
            {
                "enabled": True,
                "manual_proxies": manual_yaml,
                "selected_node": "deleted-node",
            },
            {},
            {},
        )
        PluginGlobalConfig.objects.create(plugin_id="vpn", config=normalized, secrets=secrets)

        fake_client = MagicMock(spec=MihomoClient)
        fake_client.current_marker.return_value = ""
        fake_client.probe.return_value = {"ready": True, "node": "JP 01", "delay_ms": 88, "error": ""}
        fake_client.is_reject_all.return_value = False

        with patch.dict(os.environ, GATEWAY_ENV, clear=False), patch.object(
            reconciler, "MihomoClient", return_value=fake_client
        ):
            status_data = reconciler.reconcile_once(run_probe=True)
            self.assertTrue(status_data["ready"])
            self.assertEqual(status_data["node"], "JP 01")
            fake_client.select.assert_called_once_with(PROXY_GROUP_NAME, "JP 01")
            fake_client.assert_auth_required.assert_called_once()
            self.assertTrue(egress_service.is_ready())
            self.assertEqual(egress_service.proxy_url(), "http://services:services-pwd-123456@vpn-gateway:7890")

            PluginGlobalConfig.objects.filter(plugin_id="vpn").update(config={**normalized, "enabled": False})
            disabled_status = reconciler.reconcile_once(run_probe=True)
            self.assertFalse(disabled_status["enabled"])
            self.assertFalse(disabled_status["ready"])
            self.assertFalse(egress_service.is_ready())
            self.assertIsNone(egress_service.proxy_url())
            self.assertEqual(fake_client.put_config.call_count, 2)
            bootstrap_yaml = yaml.safe_load(fake_client.put_config.call_args.args[0])
            self.assertEqual(bootstrap_yaml["rules"], ["MATCH,REJECT"])

    def test_trigger_reconcile_marks_unhealthy_with_sanitized_error(self):
        PluginGlobalConfig.objects.create(
            plugin_id="vpn",
            config={"enabled": True, "subscriptions": [], "selected_node": "", "direct_domains": [], "health_check_url": "https://www.gstatic.com/generate_204"},
            secrets={},
        )
        with patch.dict(os.environ, GATEWAY_ENV, clear=False), patch.object(
            reconciler,
            "reconcile_once",
            side_effect=VpnControllerError("访问 https://sub.example.com?token=secret Bearer abc 失败"),
        ):
            result = reconciler.trigger_reconcile()
            self.assertFalse(result["ready"])
            self.assertNotIn("token=secret", result["error"])
            self.assertNotIn("Bearer abc", result["error"])


@override_settings(CACHES=TEST_CACHES)
class VpnApiViewTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.owner = User.objects.create_user(username="vpn_owner", password="pwd", platform_role="OWNER")
        self.developer = User.objects.create_user(username="vpn_dev", password="pwd", platform_role="DEVELOPER")

    def tearDown(self):
        cache.clear()

    def _auth(self, user: User):
        token = str(RefreshToken.for_user(user).access_token)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")

    def test_non_owner_is_forbidden(self):
        self._auth(self.developer)
        response = self.client.get("/api/vpn/status/")
        self.assertEqual(response.status_code, 403)

    def test_status_nodes_select_and_connections_sanitization(self):
        self._auth(self.owner)
        PluginGlobalConfig.objects.create(
            plugin_id="vpn",
            config={
                "enabled": True,
                "subscriptions": [],
                "selected_node": "HK 01",
                "direct_domains": [],
                "health_check_url": "https://www.gstatic.com/generate_204",
            },
            secrets={},
        )
        status_cache.set_status(enabled=True, ready=True, node="HK 01", delay_ms=42)
        cache.set(subscription.NODE_METADATA_CACHE_KEY, [{"name": "HK 01", "type": "trojan", "source": "main"}])

        fake_client = MagicMock(spec=MihomoClient)
        fake_client.get_connections.return_value = {
            "uploadTotal": 1024,
            "downloadTotal": 2048,
            "connections": [
                {
                    "id": "c1",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-12-14T00:00:00Z",
                    "rule": "Match",
                    "rulePayload": "",
                    "chains": ["HK 01", "出口"],
                    "metadata": {
                        "host": "api.anthropic.com",
                        "destinationPort": "443",
                        "sourceIP": "10.244.1.9",
                    },
                }
            ],
        }
        fake_client.get_group.return_value = {"now": "HK 01", "all": ["HK 01", "JP 01"]}
        fake_client.probe.return_value = {"ready": True, "node": "JP 01", "delay_ms": 65, "error": ""}

        with patch.dict(os.environ, GATEWAY_ENV, clear=False), patch(
            "tasknexus_vpn.views.MihomoClient", return_value=fake_client
        ):
            status_resp = self.client.get("/api/vpn/status/")
            self.assertEqual(status_resp.status_code, 200)
            self.assertEqual(status_resp.data["upload_total"], 1024)
            self.assertEqual(status_resp.data["download_total"], 2048)

            nodes_resp = self.client.get("/api/vpn/nodes/")
            self.assertEqual(nodes_resp.status_code, 200)
            self.assertEqual(len(nodes_resp.data["nodes"]), 2)
            self.assertNotIn("server", nodes_resp.data["nodes"][0])
            self.assertNotIn("password", nodes_resp.data["nodes"][0])

            select_resp = self.client.post("/api/vpn/nodes/select/", {"name": "JP 01"}, format="json")
            self.assertEqual(select_resp.status_code, 200)
            self.assertEqual(select_resp.data["node"], "JP 01")
            reloaded_config, _, _ = load_global_config()
            self.assertEqual(reloaded_config["selected_node"], "JP 01")

            conn_resp = self.client.get("/api/vpn/connections/")
            self.assertEqual(conn_resp.status_code, 200)
            conn_item = conn_resp.data["connections"][0]
            self.assertEqual(conn_item["host"], "api.anthropic.com:443")
            self.assertNotIn("sourceIP", conn_item)
            self.assertNotIn("chains", conn_item)
