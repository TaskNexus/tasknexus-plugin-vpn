from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.parse import quote

from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import RefreshToken
import yaml

from plugin_system.crypto import decrypt_secret
from plugin_system.models import PluginGlobalConfig
from users.models import User

from . import status_cache, subscription
from .config_schema import (
    PLUGIN_ID,
    PORT_RANGE_END,
    PORT_RANGE_START,
    SECRET_MASK,
    VpnGlobalConfigHandler,
    agent_controller_secret_key,
    agent_proxy_password_key,
    update_agent_config,
)
from .errors import VpnConfigError, VpnSubscriptionError
from .render import PROXY_GROUP_NAME, render_for_agent
from .services import MIHOMO_MODULE_ID, egress_service, vpn_module_provider

TEST_CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "vpn-plugin-tests",
    }
}

SAMPLE_NODES: list[dict[str, Any]] = [
    {"name": "hk-01", "type": "trojan", "server": "203.0.113.10", "port": 443, "password": "sample-trojan-password"},
    {"name": "jp-01", "type": "vmess", "server": "203.0.113.11", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111"},
]

MANUAL_NODES_YAML = (
    "- name: hk-01\n"
    "  type: trojan\n"
    "  server: 203.0.113.10\n"
    "  port: 443\n"
    "  password: sample-password-1\n"
    "- name: jp-01\n"
    "  type: trojan\n"
    "  server: 203.0.113.11\n"
    "  port: 443\n"
    "  password: sample-password-2\n"
)


def _make_config(*, selected_node: str = "hk-01", direct_domains: list[str] | None = None) -> dict[str, Any]:
    return {
        "mihomo_version": "1.19.0",
        "subscriptions": [],
        "direct_domains": direct_domains or [],
        "health_check_url": "https://www.gstatic.com/generate_204",
        "agents": {
            "7": {
                "enabled": True,
                "selected_node": selected_node,
                "inject_for_tasks": False,
                "proxy_port": 24001,
                "controller_port": 24002,
            }
        },
    }


def _make_agent_secrets() -> dict[str, str]:
    return {
        "proxy_password": "proxy-secret-value+with/chars",
        "controller_secret": "controller-secret-value",
    }


@override_settings(CACHES=TEST_CACHES)
class VpnRenderTests(TestCase):
    def tearDown(self):
        cache.clear()

    def test_render_rejects_empty_nodes_and_missing_credentials(self):
        with self.assertRaises(VpnConfigError):
            render_for_agent(_make_config(), _make_agent_secrets(), [], 7)
        with self.assertRaises(VpnConfigError):
            render_for_agent(_make_config(), {}, SAMPLE_NODES, 7)
        with self.assertRaises(VpnConfigError):
            render_for_agent(_make_config(), _make_agent_secrets(), SAMPLE_NODES, 999)

    def test_render_for_agent_binds_loopback_and_orders_rules(self):
        payload, metadata = render_for_agent(
            _make_config(selected_node="hk-01", direct_domains=["npmmirror.com"]),
            _make_agent_secrets(),
            SAMPLE_NODES,
            7,
        )
        parsed = yaml.safe_load(payload)
        self.assertEqual(parsed["mixed-port"], 24001)
        self.assertEqual(parsed["bind-address"], "127.0.0.1")
        self.assertIs(parsed["allow-lan"], False)
        self.assertEqual(parsed["authentication"], ["agent:proxy-secret-value+with/chars"])
        self.assertEqual(parsed["external-controller"], "127.0.0.1:24002")
        self.assertEqual(parsed["secret"], "controller-secret-value")
        self.assertEqual(parsed["mode"], "rule")
        self.assertIs(parsed["tcp-concurrent"], True)
        self.assertEqual(parsed["profile"], {"store-selected": False})
        self.assertEqual([node["name"] for node in parsed["proxies"]], ["hk-01", "jp-01"])

        groups = parsed["proxy-groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["name"], PROXY_GROUP_NAME)
        self.assertEqual(groups[0]["type"], "select")
        self.assertEqual(groups[0]["proxies"], ["hk-01", "jp-01"])
        self.assertNotIn("DIRECT", groups[0]["proxies"])

        rules = parsed["rules"]
        loopback_index = rules.index("IP-CIDR,127.0.0.0/8,REJECT,no-resolve")
        rfc1918_index = rules.index("IP-CIDR,192.168.0.0/16,REJECT,no-resolve")
        ipv6_index = rules.index("IP-CIDR6,fe80::/10,REJECT,no-resolve")
        direct_index = rules.index("DOMAIN-SUFFIX,npmmirror.com,DIRECT")
        self.assertLess(loopback_index, direct_index)
        self.assertLess(rfc1918_index, direct_index)
        self.assertLess(ipv6_index, direct_index)
        self.assertEqual(rules[-1], f"MATCH,{PROXY_GROUP_NAME}")
        self.assertEqual(metadata["selected_node"], "hk-01")
        self.assertEqual(metadata["agent_id"], 7)

    def test_changing_selected_node_updates_yaml_and_digest(self):
        first_yaml, first_metadata = render_for_agent(
            _make_config(selected_node="hk-01"),
            _make_agent_secrets(),
            SAMPLE_NODES,
            7,
        )
        second_yaml, second_metadata = render_for_agent(
            _make_config(selected_node="jp-01"),
            _make_agent_secrets(),
            SAMPLE_NODES,
            7,
        )
        self.assertNotEqual(first_yaml, second_yaml)
        self.assertNotEqual(first_metadata["digest"], second_metadata["digest"])
        parsed_second = yaml.safe_load(second_yaml)
        self.assertEqual([node["name"] for node in parsed_second["proxies"]], ["jp-01", "hk-01"])
        self.assertEqual(parsed_second["proxy-groups"][0]["proxies"], ["jp-01", "hk-01"])
        self.assertEqual(second_metadata["selected_node"], "jp-01")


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
        encoded_subscription = base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
        parsed = subscription.parse_subscription_payload(encoded_subscription)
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
            {"name": "k8s-service", "type": "trojan", "server": "backend.tasknexus.svc.cluster.local", "port": 8000},
            {"name": "DIRECT", "type": "trojan", "server": "203.0.113.21", "port": 443},
            {"name": PROXY_GROUP_NAME, "type": "trojan", "server": "203.0.113.22", "port": 443},
        ]
        cleaned = subscription.sanitize_nodes(raw_nodes)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(cleaned[0]["name"], "ok-node")
        self.assertNotIn("dialer-proxy", cleaned[0])

    def test_deduplicate_nodes_across_sources(self):
        node_first = {"name": "HK 01", "type": "trojan", "server": "203.0.113.1", "port": 443}
        node_second = {"name": "HK 01", "type": "trojan", "server": "203.0.113.2", "port": 443}
        merged, metadata = subscription.deduplicate_and_limit_nodes(
            [("sourceA", [node_first]), ("sourceB", [node_second])]
        )
        self.assertEqual([item["name"] for item in merged], ["HK 01", "sourceB/HK 01"])
        self.assertEqual(metadata[1]["source"], "sourceB")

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
class VpnConfigAndServiceTests(TestCase):
    def setUp(self):
        cache.clear()
        PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).delete()

    def tearDown(self):
        cache.clear()

    def test_config_handler_preserves_secrets_and_agents_and_never_leaks_credentials(self):
        handler = VpnGlobalConfigHandler()
        normalized, stored_secrets = handler.validate_and_split(
            {
                "mihomo_version": "1.19.0",
                "subscriptions": [{"name": "airport", "url": "https://secret.example.com/sub?token=abc", "refresh_hours": 6}],
                "manual_proxies": MANUAL_NODES_YAML,
                "direct_domains": ["npmmirror.com"],
            },
            {},
            {},
        )
        self.assertNotIn("url", normalized["subscriptions"][0])
        PluginGlobalConfig.objects.create(plugin_id=PLUGIN_ID, config=normalized, secrets=stored_secrets)

        _, entry = update_agent_config(3, enabled=True, selected_node="hk-01", inject_for_tasks=True)
        self.assertGreaterEqual(entry["proxy_port"], PORT_RANGE_START)
        self.assertLessEqual(entry["proxy_port"], PORT_RANGE_END)
        self.assertGreaterEqual(entry["controller_port"], PORT_RANGE_START)
        self.assertLessEqual(entry["controller_port"], PORT_RANGE_END)
        self.assertNotEqual(entry["proxy_port"], entry["controller_port"])

        record = PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID)
        password_ciphertext = record.secrets[agent_proxy_password_key(3)]
        controller_ciphertext = record.secrets[agent_controller_secret_key(3)]
        self.assertTrue(decrypt_secret(password_ciphertext))
        self.assertTrue(decrypt_secret(controller_ciphertext))

        _, updated_entry = update_agent_config(3, selected_node="jp-01")
        self.assertEqual(updated_entry["proxy_port"], entry["proxy_port"])
        self.assertEqual(updated_entry["controller_port"], entry["controller_port"])

        record.refresh_from_db()
        serialized = handler.serialize_with_secrets(record.config, record.secrets)
        self.assertEqual(serialized["subscriptions"][0]["url"], SECRET_MASK)
        self.assertEqual(serialized["manual_proxies"], SECRET_MASK)
        self.assertNotIn("proxy_password", serialized["agents"]["3"])
        self.assertNotIn("controller_secret", serialized["agents"]["3"])

        next_config, next_secrets = handler.validate_and_split(
            {
                "mihomo_version": "1.19.1",
                "subscriptions": [{"name": "airport", "url": SECRET_MASK, "refresh_hours": 12}],
                "manual_proxies": SECRET_MASK,
                "direct_domains": [],
            },
            record.config,
            record.secrets,
        )
        self.assertEqual(next_config["agents"]["3"]["proxy_port"], entry["proxy_port"])
        self.assertEqual(next_secrets[agent_proxy_password_key(3)], password_ciphertext)
        self.assertEqual(next_secrets[agent_controller_secret_key(3)], controller_ciphertext)

    def test_module_provider_emits_only_for_vpn_feature_and_enabled_agent(self):
        handler = VpnGlobalConfigHandler()
        normalized, stored_secrets = handler.validate_and_split(
            {"mihomo_version": "1.19.0", "manual_proxies": MANUAL_NODES_YAML, "direct_domains": ["npmmirror.com"]},
            {},
            {},
        )
        PluginGlobalConfig.objects.create(plugin_id=PLUGIN_ID, config=normalized, secrets=stored_secrets)
        update_agent_config(10, enabled=True, selected_node="jp-01")
        update_agent_config(11, enabled=False, selected_node="hk-01")

        self.assertEqual(vpn_module_provider.get_module_specs({"id": 10, "features": ["ai"]}), [])
        self.assertEqual(vpn_module_provider.get_module_specs({"id": 11, "features": ["vpn"]}), [])
        self.assertEqual(vpn_module_provider.get_module_specs({"id": 12, "features": ["vpn"]}), [])

        specs = vpn_module_provider.get_module_specs({"id": 10, "features": ["vpn", "ai"]})
        self.assertEqual(len(specs), 1)
        spec = specs[0]
        self.assertEqual(spec["id"], MIHOMO_MODULE_ID)
        self.assertEqual(spec["kind"], "service")
        self.assertEqual(spec["version"], "1.19.0")
        self.assertEqual(spec["bins"], {"mihomo": "mihomo"})
        self.assertEqual(spec["config_files"][0]["path"], "config.yaml")
        self.assertEqual(spec["config_files"][0]["mode"], "0600")
        self.assertIs(spec["config_files"][0]["secret"], True)
        self.assertEqual(spec["health_probe"]["type"], "mihomo_controller")
        self.assertEqual(spec["health_probe"]["group"], PROXY_GROUP_NAME)
        rendered = yaml.safe_load(spec["config_files"][0]["content"])
        self.assertEqual(rendered["proxy-groups"][0]["proxies"][0], "jp-01")
        self.assertEqual(spec["health_probe"]["controller_url"], f"http://{rendered['external-controller']}")
        self.assertEqual(spec["health_probe"]["secret"], rendered["secret"])

        PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).update(
            config={**PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID).config, "mihomo_version": ""}
        )
        self.assertEqual(vpn_module_provider.get_module_specs({"id": 10, "features": ["vpn"]}), [])

        catalog = vpn_module_provider.get_module_catalog()
        self.assertEqual(len(catalog), 1)
        self.assertEqual(catalog[0]["id"], MIHOMO_MODULE_ID)
        self.assertEqual(catalog[0]["kind"], "service")
        self.assertEqual(catalog[0]["source_type"], "url")
        self.assertEqual(catalog[0]["binary_name"], "mihomo")
        self.assertIn("linux-x64", catalog[0]["urls_by_platform"])
        self.assertIn("darwin-arm64", catalog[0]["urls_by_platform"])
        self.assertIn("windows-x64", catalog[0]["urls_by_platform"])

    def test_set_module_version_preserves_secrets_and_syncs_enabled_agents(self):
        handler = VpnGlobalConfigHandler()
        normalized, stored_secrets = handler.validate_and_split(
            {
                "mihomo_version": "1.19.0",
                "subscriptions": [{"name": "airport", "url": "https://sub.example.com/a", "refresh_hours": 12}],
                "manual_proxies": MANUAL_NODES_YAML,
                "direct_domains": ["npmmirror.com"],
            },
            {},
            {},
        )
        PluginGlobalConfig.objects.create(plugin_id=PLUGIN_ID, config=normalized, secrets=stored_secrets)
        update_agent_config(10, enabled=True, selected_node="jp-01")
        update_agent_config(11, enabled=False, selected_node="hk-01")
        before_secrets = dict(PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID).secrets)

        fake_modules = MagicMock()
        fake_modules.trigger_sync.return_value = True
        with patch("tasknexus_vpn.services.get_modules_service", return_value=fake_modules):
            saved = vpn_module_provider.set_module_version(MIHOMO_MODULE_ID, "1.19.2")
            self.assertEqual(saved, "1.19.2")
            record = PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID)
            self.assertEqual(record.config["mihomo_version"], "1.19.2")
            self.assertEqual(record.config["direct_domains"], ["npmmirror.com"])
            self.assertTrue(record.config["agents"]["10"]["enabled"])
            self.assertEqual(record.secrets, before_secrets)
            fake_modules.trigger_sync.assert_called_once_with(10)

            fake_modules.trigger_sync.reset_mock()
            cleared = vpn_module_provider.set_module_version(MIHOMO_MODULE_ID, "")
            self.assertEqual(cleared, "")
            record.refresh_from_db()
            self.assertEqual(record.config["mihomo_version"], "")
            self.assertEqual(record.secrets, before_secrets)
            fake_modules.trigger_sync.assert_called_once_with(10)

            with self.assertRaises(ValueError):
                vpn_module_provider.set_module_version("vpn.other", "1.0.0")
            with self.assertRaises(ValueError):
                vpn_module_provider.set_module_version(MIHOMO_MODULE_ID, "bad version!")

    def test_proxy_env_respects_enabled_inject_for_tasks_and_no_proxy(self):
        handler = VpnGlobalConfigHandler()
        normalized, stored_secrets = handler.validate_and_split(
            {"mihomo_version": "1.19.0", "direct_domains": ["npmmirror.com"]},
            {},
            {},
        )
        PluginGlobalConfig.objects.create(plugin_id=PLUGIN_ID, config=normalized, secrets=stored_secrets)
        self.assertEqual(egress_service.proxy_env(5, for_task=False), {})

        _, entry = update_agent_config(5, enabled=True, inject_for_tasks=False)
        record = PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID)
        raw_password = decrypt_secret(record.secrets[agent_proxy_password_key(5)])
        expected_url = f"http://agent:{quote(raw_password, safe='')}@127.0.0.1:{entry['proxy_port']}"

        with patch("tasknexus_vpn.services.get_site_url", return_value="https://platform.example.com:8443"):
            self.assertEqual(egress_service.proxy_env(5, for_task=True), {})
            environment = egress_service.proxy_env(5, for_task=False)
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                self.assertEqual(environment[key], expected_url)
            self.assertEqual(environment["NO_PROXY"], environment["no_proxy"])
            no_proxy_items = environment["NO_PROXY"].split(",")
            for required_entry in (
                "127.0.0.1",
                "localhost",
                "::1",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "platform.example.com",
                "npmmirror.com",
            ):
                self.assertIn(required_entry, no_proxy_items)

            update_agent_config(5, inject_for_tasks=True)
            task_environment = egress_service.proxy_env(5, for_task=True)
            self.assertEqual(task_environment["HTTPS_PROXY"], expected_url)

            update_agent_config(5, enabled=False)
            self.assertEqual(egress_service.proxy_env(5, for_task=False), {})

    def test_status_reflects_online_running_and_health_probe(self):
        fake_modules = MagicMock()
        with patch("tasknexus_vpn.services.get_modules_service", return_value=fake_modules):
            fake_modules.get_agent_info.return_value = {"id": 8, "status": "ONLINE", "features": ["vpn"]}
            fake_modules.get_agent_module_state.return_value = None
            disabled = egress_service.status(8)
            self.assertFalse(disabled["enabled"])
            self.assertFalse(disabled["healthy"])

            _, entry = update_agent_config(8, enabled=True, selected_node="hk-01")

            stopped = egress_service.status(8)
            self.assertTrue(stopped["enabled"])
            self.assertFalse(stopped["healthy"])
            self.assertEqual(stopped["proxy_port"], entry["proxy_port"])

            fake_modules.get_agent_module_state.return_value = {
                "id": MIHOMO_MODULE_ID,
                "state": "running",
                "error": "",
                "health": {"ok": False, "error": "连接 https://secret.example.com Bearer tok 失败"},
            }
            failed_probe = egress_service.status(8)
            self.assertFalse(failed_probe["healthy"])
            self.assertNotIn("secret.example.com", failed_probe["error"])
            self.assertNotIn("Bearer tok", failed_probe["error"])

            fake_modules.get_agent_module_state.return_value = {
                "id": MIHOMO_MODULE_ID,
                "state": "running",
                "error": "",
                "health": {"ok": True, "node": "hk-01", "delay_ms": 42, "error": ""},
            }
            healthy = egress_service.status(8)
            self.assertTrue(healthy["healthy"])
            self.assertEqual(healthy["node"], "hk-01")
            self.assertEqual(healthy["delay_ms"], 42)
            self.assertEqual(healthy["state"], "running")
            self.assertEqual(healthy["error"], "")

            fake_modules.get_agent_info.return_value = {"id": 8, "status": "OFFLINE", "features": ["vpn"]}
            offline = egress_service.status(8)
            self.assertFalse(offline["healthy"])


@override_settings(CACHES=TEST_CACHES)
class VpnApiViewTests(APITestCase):
    def setUp(self):
        cache.clear()
        PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).delete()
        self.owner = User.objects.create_user(username="vpn_owner", password="test-password-1", platform_role="OWNER")
        self.developer = User.objects.create_user(
            username="vpn_dev", password="test-password-2", platform_role="DEVELOPER"
        )

    def tearDown(self):
        cache.clear()

    def _authenticate(self, user: User):
        token = str(RefreshToken.for_user(user).access_token)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")

    def test_non_owner_is_forbidden(self):
        self._authenticate(self.developer)
        response = self.client.get("/api/vpn/agents/")
        self.assertEqual(response.status_code, 403)

    def test_agent_endpoints_and_duplicate_warnings(self):
        self._authenticate(self.owner)
        handler = VpnGlobalConfigHandler()
        normalized, stored_secrets = handler.validate_and_split(
            {"mihomo_version": "1.19.0", "manual_proxies": MANUAL_NODES_YAML},
            {},
            {},
        )
        PluginGlobalConfig.objects.create(plugin_id=PLUGIN_ID, config=normalized, secrets=stored_secrets)
        cache.set(
            subscription.NODE_METADATA_CACHE_KEY,
            [
                {"name": "hk-01", "type": "trojan", "source": "manual"},
                {"name": "jp-01", "type": "trojan", "source": "manual"},
            ],
        )

        agent_first = {
            "id": 1,
            "name": "agent-alpha",
            "status": "ONLINE",
            "os": "linux",
            "arch": "x64",
            "features": ["vpn"],
            "modules_state": [
                {
                    "id": MIHOMO_MODULE_ID,
                    "version": "1.19.0",
                    "state": "running",
                    "error": "",
                    "health": {"ok": True, "node": "hk-01", "delay_ms": 35, "error": ""},
                }
            ],
        }
        agent_second = {
            "id": 2,
            "name": "agent-beta",
            "status": "OFFLINE",
            "os": "darwin",
            "arch": "arm64",
            "features": ["vpn"],
            "modules_state": [],
        }
        agent_plain = {
            "id": 3,
            "name": "agent-plain",
            "status": "ONLINE",
            "os": "linux",
            "arch": "x64",
            "features": ["ai"],
            "modules_state": [],
        }
        agents_by_id = {1: agent_first, 2: agent_second, 3: agent_plain}

        fake_modules = MagicMock()
        fake_modules.list_agents.return_value = [agent_first, agent_second]
        fake_modules.get_agent_info.side_effect = lambda agent_id: agents_by_id.get(agent_id)
        fake_modules.trigger_sync.side_effect = lambda agent_id: agent_id == 1
        fake_modules.invoke_action.return_value = {
            "module_id": MIHOMO_MODULE_ID,
            "ok": True,
            "result": {"delays": {"hk-01": 31, "jp-01": None}},
            "error": "",
        }

        with patch("tasknexus_vpn.services.get_modules_service", return_value=fake_modules):
            rejected = self.client.patch("/api/vpn/agents/3/", {"enabled": True}, format="json")
            self.assertEqual(rejected.status_code, 400)

            missing = self.client.patch("/api/vpn/agents/99/", {"enabled": True}, format="json")
            self.assertEqual(missing.status_code, 404)

            first_patch = self.client.patch(
                "/api/vpn/agents/1/",
                {"enabled": True, "selected_node": "hk-01", "inject_for_tasks": True},
                format="json",
            )
            self.assertEqual(first_patch.status_code, 200)
            self.assertTrue(first_patch.data["enabled"])
            self.assertTrue(first_patch.data["synced"])
            self.assertNotIn("proxy_password", first_patch.data)
            self.assertNotIn("controller_secret", first_patch.data)
            fake_modules.trigger_sync.assert_called_with(1)

            second_patch = self.client.patch(
                "/api/vpn/agents/2/",
                {"enabled": True, "selected_node": "hk-01"},
                format="json",
            )
            self.assertEqual(second_patch.status_code, 200)
            self.assertFalse(second_patch.data["synced"])

            list_response = self.client.get("/api/vpn/agents/")
            self.assertEqual(list_response.status_code, 200)
            self.assertEqual(len(list_response.data["agents"]), 2)
            self.assertEqual(len(list_response.data["duplicate_node_warnings"]), 1)
            self.assertEqual(list_response.data["duplicate_node_warnings"][0]["node"], "hk-01")
            self.assertEqual(list_response.data["duplicate_node_warnings"][0]["agent_ids"], [1, 2])

            delay_response = self.client.post("/api/vpn/agents/1/test-delays/", {}, format="json")
            self.assertEqual(delay_response.status_code, 200)
            self.assertEqual(delay_response.data["delays"], {"hk-01": 31, "jp-01": None})
            self.assertEqual(status_cache.get_agent_delays(1), {"hk-01": 31, "jp-01": None})

            sync_offline = self.client.post("/api/vpn/agents/2/sync/", {}, format="json")
            self.assertEqual(sync_offline.status_code, 409)

            sync_online = self.client.post("/api/vpn/agents/1/sync/", {}, format="json")
            self.assertEqual(sync_online.status_code, 200)
            self.assertTrue(sync_online.data["synced"])

            nodes_response = self.client.get("/api/vpn/nodes/?agent_id=1")
            self.assertEqual(nodes_response.status_code, 200)
            self.assertEqual(nodes_response.data["nodes"][0]["delay_ms"], 31)
            self.assertNotIn("server", nodes_response.data["nodes"][0])
            self.assertNotIn("password", nodes_response.data["nodes"][0])

            fake_modules.trigger_sync.reset_mock()
            refresh_response = self.client.post("/api/vpn/subscriptions/refresh/", {}, format="json")
            self.assertEqual(refresh_response.status_code, 200)
            self.assertEqual(refresh_response.data["node_count"], 2)
            self.assertEqual(refresh_response.data["synced_agent_ids"], [1])
