use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use dashmap::DashMap;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const MODULE_PROVIDER_SERVICE: &str = "agent.module_provider.vpn";
pub const EGRESS_SERVICE: &str = "vpn.egress";

const PLUGIN_ID: &str = "vpn";
const MIHOMO_MODULE_ID: &str = "vpn.mihomo";
const SUBSCRIPTION_SECRET_PREFIX: &str = "subscription_url:";
const MANUAL_PROXIES_SECRET: &str = "manual_proxies";
const AGENT_PROXY_PASSWORD_PREFIX: &str = "agent_proxy_password_";
const AGENT_CONTROLLER_SECRET_PREFIX: &str = "agent_controller_secret_";
const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
const PORT_RANGE_START: u16 = 20000;
const PORT_RANGE_END: u16 = 49999;
const MAX_TOTAL_NODES: usize = 500;
const SUBSCRIPTION_USER_AGENT: &str = "clash.meta";

const RESERVED_NODE_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
    "TASKNEXUS",
];

const SUPPORTED_PROXY_TYPES: &[&str] = &[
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
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnProtocol {
    WireGuard,
    OpenVpn,
    Socks5,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnEgressProfile {
    pub name: String,
    pub protocol: VpnProtocol,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_cidrs: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnAgentConfig {
    pub agent_id: String,
    pub enabled: bool,
    pub selected_node: String,
    pub inject_for_tasks: bool,
    pub proxy_port: u16,
    pub controller_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnNodeEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub source: String,
    pub delay_ms: Option<u32>,
}

#[derive(Debug, Clone)]
struct StoredAgentEntry {
    enabled: bool,
    selected_node: String,
    inject_for_tasks: bool,
    proxy_port: Option<u16>,
    controller_port: Option<u16>,
}

impl Default for StoredAgentEntry {
    fn default() -> Self {
        Self {
            enabled: false,
            selected_node: String::new(),
            inject_for_tasks: false,
            proxy_port: None,
            controller_port: None,
        }
    }
}

#[derive(Debug, Clone)]
struct SubscriptionEntry {
    name: String,
    refresh_hours: i64,
}

#[derive(Debug, Clone)]
struct VpnGlobalConfig {
    mihomo_version: String,
    subscriptions: Vec<SubscriptionEntry>,
    direct_domains: Vec<String>,
    health_check_url: String,
    agents: BTreeMap<String, StoredAgentEntry>,
}

#[derive(Debug, Clone)]
struct ClientAgentRow {
    id: i64,
    name: String,
    status: String,
    os: String,
    arch: String,
    features: Vec<String>,
    modules_state: Vec<Value>,
}

pub struct VpnPluginState {
    pub pool: Option<PgPool>,
    pub host_url: String,
    pub data_dir: Option<PathBuf>,
    pub mihomo_version: tokio::sync::RwLock<String>,
    pub agents: DashMap<String, VpnAgentConfig>,
    pub nodes: DashMap<String, VpnNodeEntry>,
    node_cache: tokio::sync::RwLock<Vec<VpnNodeEntry>>,
    agent_delays: DashMap<i64, BTreeMap<String, Option<i64>>>,
    pub http_client: reqwest::Client,
}

impl Default for VpnPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl VpnPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let host_url = std::env::var("TASKNEXUS_HOST_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
        Self::with_pg(None, host_url, data_dir)
    }

    pub fn with_pg(pool: Option<PgPool>, host_url: String, data_dir: Option<PathBuf>) -> Self {
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            data_dir,
            mihomo_version: tokio::sync::RwLock::new("1.19.1".to_string()),
            agents: DashMap::new(),
            nodes: DashMap::new(),
            node_cache: tokio::sync::RwLock::new(Vec::new()),
            agent_delays: DashMap::new(),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
        }
    }
}

pub fn validate_cidr(cidr: &str) -> Result<(), String> {
    let (address_text, prefix_text) = cidr
        .split_once('/')
        .ok_or_else(|| format!("CIDR 格式非法：{cidr}"))?;
    let address: IpAddr = address_text
        .parse()
        .map_err(|_| format!("CIDR IP 地址非法：{cidr}"))?;
    let prefix: u8 = prefix_text
        .parse()
        .map_err(|_| format!("CIDR 掩码前缀非法：{cidr}"))?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(format!("CIDR 掩码长度越界：{cidr}"));
    }
    Ok(())
}

pub fn validate_egress_profile(profile: &VpnEgressProfile) -> Result<(), String> {
    if profile.name.trim().is_empty() {
        return Err("VPN 出口配置名称不能为空".to_string());
    }
    if profile.endpoint_host.trim().is_empty() || profile.endpoint_host.contains(char::is_whitespace)
    {
        return Err("VPN 出口主机地址非法".to_string());
    }
    if profile.endpoint_port == 0 {
        return Err("VPN 出口端口必须大于零".to_string());
    }
    if profile.allowed_cidrs.is_empty() {
        return Err("VPN 出口路由 CIDR 列表不能为空".to_string());
    }
    for cidr in &profile.allowed_cidrs {
        validate_cidr(cidr)?;
    }
    for dns in &profile.dns_servers {
        dns.parse::<IpAddr>()
            .map_err(|_| format!("DNS 服务器地址非法：{dns}"))?;
    }
    Ok(())
}

pub fn build_proxy_env(proxy_port: u16, direct_domains: &[String]) -> BTreeMap<String, String> {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let mut no_proxy = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ];
    for domain in direct_domains {
        if !domain.trim().is_empty() {
            no_proxy.push(domain.trim().to_string());
        }
    }
    let mut env = BTreeMap::new();
    env.insert("HTTP_PROXY".to_string(), proxy_url.clone());
    env.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
    env.insert("ALL_PROXY".to_string(), proxy_url);
    env.insert("NO_PROXY".to_string(), no_proxy.join(","));
    env
}

fn normalize_os(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "darwin" | "macos" | "osx" => "darwin".to_string(),
        "windows" | "win" | "win32" => "windows".to_string(),
        "linux" => "linux".to_string(),
        other => other.to_string(),
    }
}

fn normalize_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "x86_64" | "amd64" => "x64".to_string(),
        "arm64" | "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

fn extract_global_config(raw: &Value) -> VpnGlobalConfig {
    let mihomo_version = raw
        .get("mihomo_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let health_check_url = raw
        .get("health_check_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_HEALTH_CHECK_URL)
        .to_string();
    let direct_domains = raw
        .get("direct_domains")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let subscriptions = raw
        .get("subscriptions")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(Value::as_str)?.trim().to_string();
                    if name.is_empty() {
                        return None;
                    }
                    let refresh_hours = item
                        .get("refresh_hours")
                        .and_then(Value::as_i64)
                        .unwrap_or(12);
                    Some(SubscriptionEntry {
                        name,
                        refresh_hours,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut agents = BTreeMap::new();
    if let Some(raw_agents) = raw.get("agents").and_then(Value::as_object) {
        for (key, value) in raw_agents {
            let trimmed_key = key.trim();
            if let Ok(parsed_id) = trimmed_key.parse::<i64>() {
                if parsed_id > 0 {
                    agents.insert(
                        parsed_id.to_string(),
                        StoredAgentEntry {
                            enabled: value
                                .get("enabled")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            selected_node: value
                                .get("selected_node")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim()
                                .to_string(),
                            inject_for_tasks: value
                                .get("inject_for_tasks")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            proxy_port: value
                                .get("proxy_port")
                                .and_then(Value::as_u64)
                                .and_then(|port| u16::try_from(port).ok()),
                            controller_port: value
                                .get("controller_port")
                                .and_then(Value::as_u64)
                                .and_then(|port| u16::try_from(port).ok()),
                        },
                    );
                }
            }
        }
    }
    VpnGlobalConfig {
        mihomo_version,
        subscriptions,
        direct_domains,
        health_check_url,
        agents,
    }
}

async fn decrypt_via_host(state: &VpnPluginState, ciphertext: &str) -> String {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url = format!("{}/_internal/host/crypto/decrypt", state.host_url);
    if let Ok(response) = state
        .http_client
        .post(&url)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
    {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                if let Some(plain) = parsed.get("plaintext").and_then(Value::as_str) {
                    return plain.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

async fn encrypt_via_host(state: &VpnPluginState, plaintext: &str) -> String {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url = format!("{}/_internal/host/crypto/encrypt", state.host_url);
    if let Ok(response) = state
        .http_client
        .post(&url)
        .json(&json!({ "plaintext": trimmed }))
        .send()
        .await
    {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                if let Some(cipher) = parsed.get("ciphertext").and_then(Value::as_str) {
                    return cipher.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

async fn load_config_and_decrypted_secrets(state: &VpnPluginState) -> (VpnGlobalConfig, Value) {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = state.http_client.get(&host_config_url).send().await {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                let config_val = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                let secrets_val = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
                let has_data = config_val.as_object().is_some_and(|map| !map.is_empty())
                    || secrets_val.as_object().is_some_and(|map| !map.is_empty());
                if has_data {
                    return (extract_global_config(&config_val), secrets_val);
                }
            }
        }
    }

    if let Some(pool) = &state.pool {
        if let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        {
            let config_val: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
            let raw_secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
            let mut decrypted_map = serde_json::Map::new();
            if let Some(map) = raw_secrets.as_object() {
                for (key, value) in map {
                    if let Some(text) = value.as_str() {
                        let plain = decrypt_via_host(state, text).await;
                        decrypted_map.insert(key.clone(), Value::String(plain));
                    }
                }
            }
            return (extract_global_config(&config_val), Value::Object(decrypted_map));
        }
    }

    let fallback_version = state.mihomo_version.read().await.clone();
    (
        VpnGlobalConfig {
            mihomo_version: fallback_version,
            subscriptions: Vec::new(),
            direct_domains: Vec::new(),
            health_check_url: DEFAULT_HEALTH_CHECK_URL.to_string(),
            agents: BTreeMap::new(),
        },
        json!({}),
    )
}

async fn load_vpn_client_agents(pool: &PgPool) -> Vec<ClientAgentRow> {
    let rows = sqlx::query(
        "SELECT id::bigint AS id, name, status, platform, arch, features, modules_state
         FROM public.client_agents_clientagent
         WHERE revoked_at IS NULL
         ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut result = Vec::new();
    for row in rows {
        let features_val: Value = row.try_get("features").unwrap_or_else(|_| json!([]));
        let features: Vec<String> = features_val
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !features.iter().any(|feature| feature == "vpn") {
            continue;
        }
        let modules_val: Value = row.try_get("modules_state").unwrap_or_else(|_| json!([]));
        let modules_state = modules_val.as_array().cloned().unwrap_or_default();
        let platform: String = row.try_get("platform").unwrap_or_default();
        let arch: String = row.try_get("arch").unwrap_or_default();
        result.push(ClientAgentRow {
            id: row.try_get("id").unwrap_or_default(),
            name: row.try_get("name").unwrap_or_default(),
            status: row
                .try_get::<String, _>("status")
                .unwrap_or_else(|_| "OFFLINE".to_string()),
            os: normalize_os(&platform),
            arch: normalize_arch(&arch),
            features,
            modules_state,
        });
    }
    result
}

async fn load_single_client_agent(pool: &PgPool, agent_id: i64) -> Option<ClientAgentRow> {
    let row = sqlx::query(
        "SELECT id::bigint AS id, name, status, platform, arch, features, modules_state
         FROM public.client_agents_clientagent
         WHERE id = $1 AND revoked_at IS NULL
         LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let features_val: Value = row.try_get("features").unwrap_or_else(|_| json!([]));
    let features: Vec<String> = features_val
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let modules_val: Value = row.try_get("modules_state").unwrap_or_else(|_| json!([]));
    let modules_state = modules_val.as_array().cloned().unwrap_or_default();
    let platform: String = row.try_get("platform").unwrap_or_default();
    let arch: String = row.try_get("arch").unwrap_or_default();
    Some(ClientAgentRow {
        id: row.try_get("id").unwrap_or_default(),
        name: row.try_get("name").unwrap_or_default(),
        status: row
            .try_get::<String, _>("status")
            .unwrap_or_else(|_| "OFFLINE".to_string()),
        os: normalize_os(&platform),
        arch: normalize_arch(&arch),
        features,
        modules_state,
    })
}

fn find_mihomo_module_state(modules_state: &[Value]) -> Option<&Value> {
    modules_state
        .iter()
        .find(|entry| entry.get("id").and_then(Value::as_str) == Some(MIHOMO_MODULE_ID))
}

fn serialize_agent_item(
    agent: &ClientAgentRow,
    config_entry: Option<&StoredAgentEntry>,
    delays: &BTreeMap<String, Option<i64>>,
) -> Value {
    let default_entry = StoredAgentEntry::default();
    let entry = config_entry.unwrap_or(&default_entry);
    let enabled = entry.enabled;
    let online = agent.status == "ONLINE";
    let has_vpn_feature = agent.features.iter().any(|feature| feature == "vpn");
    let module_state = find_mihomo_module_state(&agent.modules_state);
    let state_text = module_state
        .and_then(|item| item.get("state").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .unwrap_or("stopped");
    let module_version = module_state
        .and_then(|item| item.get("version").and_then(Value::as_str))
        .unwrap_or("");
    let health = module_state.and_then(|item| item.get("health")).filter(|value| value.is_object());
    let health_ok = health
        .and_then(|item| item.get("ok").and_then(Value::as_bool))
        .unwrap_or(false);
    let healthy = enabled && online && state_text == "running" && health_ok;

    let (node, delay_ms, error_text) = if !enabled {
        (String::new(), Value::Null, "该 Agent 未启用 VPN。".to_string())
    } else {
        let reported_node = health
            .and_then(|item| item.get("node").and_then(Value::as_str))
            .map(str::trim)
            .unwrap_or("");
        let resolved_node = if !reported_node.is_empty() {
            reported_node.to_string()
        } else {
            entry.selected_node.clone()
        };
        let resolved_delay = health
            .and_then(|item| item.get("delay_ms"))
            .cloned()
            .unwrap_or(Value::Null);
        let resolved_error = if healthy {
            String::new()
        } else if !has_vpn_feature {
            "该 Agent 未开启 vpn 功能。".to_string()
        } else if !online {
            "Agent 当前离线。".to_string()
        } else if module_state.is_none() {
            "mihomo 模块尚未下发或未运行。".to_string()
        } else if state_text != "running" {
            let module_error = module_state
                .and_then(|item| item.get("error").and_then(Value::as_str))
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match module_error {
                Some(message) => message.to_string(),
                None => format!("mihomo 模块状态为 {state_text}。"),
            }
        } else {
            health
                .and_then(|item| item.get("error").and_then(Value::as_str))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("mihomo 健康检查未通过。")
                .to_string()
        };
        (resolved_node, resolved_delay, resolved_error)
    };

    json!({
        "id": agent.id,
        "name": agent.name,
        "status": agent.status,
        "online": online,
        "os": agent.os,
        "arch": agent.arch,
        "enabled": enabled,
        "selected_node": entry.selected_node,
        "inject_for_tasks": entry.inject_for_tasks,
        "proxy_port": entry.proxy_port,
        "controller_port": entry.controller_port,
        "healthy": healthy,
        "state": state_text,
        "module_version": module_version,
        "node": node,
        "delay_ms": delay_ms,
        "error": error_text,
        "delays": delays
    })
}

pub fn build_duplicate_node_warnings(agent_items: &[Value]) -> Vec<Value> {
    let mut grouped: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
    for item in agent_items {
        let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        let selected_node = item
            .get("selected_node")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if enabled && !selected_node.is_empty() {
            let id = item.get("id").and_then(Value::as_i64).unwrap_or(0);
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            grouped
                .entry(selected_node.to_string())
                .or_default()
                .push((id, name));
        }
    }
    let mut warnings = Vec::new();
    for (node_name, members) in grouped {
        if members.len() < 2 {
            continue;
        }
        let agent_ids: Vec<i64> = members.iter().map(|(id, _)| *id).collect();
        let agent_names: Vec<String> = members.iter().map(|(_, name)| name.clone()).collect();
        let joined_names = agent_names.join("、");
        warnings.push(json!({
            "node": node_name,
            "agent_ids": agent_ids,
            "agent_names": agent_names,
            "message": format!("节点 {node_name} 被多个已启用的 Agent 共享：{joined_names}。")
        }));
    }
    warnings
}

fn is_blocked_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_unspecified()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || octets[0] >= 240
}

fn is_blocked_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segments = address.segments();
    address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
}

fn is_blocked_server(server: &str) -> bool {
    let host = server.trim().to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.contains('\0')
        || host.contains('\r')
        || host.contains('\n')
        || host.contains(' ')
    {
        return true;
    }
    if host == "localhost"
        || host.ends_with(".cluster.local")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return true;
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    match stripped.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_blocked_ipv4(v4),
        Ok(IpAddr::V6(v6)) => is_blocked_ipv6(v6),
        Err(_) => false,
    }
}

fn decode_base64_flexible(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|character| !character.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let padding = (4 - (cleaned.len() % 4)) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(padding));
    let decoded = URL_SAFE
        .decode(padded.as_bytes())
        .or_else(|_| BASE64_STANDARD.decode(padded.as_bytes()))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(text) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                if let Ok(value) = u8::from_str_radix(text, 16) {
                    output.push(value);
                    index += 3;
                    continue;
                }
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).to_string()
}

fn parse_uri_host_port_name(uri: &str, default_prefix: &str, proxy_type: &str) -> Option<(String, String, String, u16)> {
    let (_, after_scheme) = uri.split_once("://")?;
    let (main_part, fragment) = match after_scheme.split_once('#') {
        Some((left, right)) => (left, percent_decode(right).trim().to_string()),
        None => (after_scheme, String::new()),
    };
    let authority_part = main_part.split('?').next().unwrap_or(main_part);
    let authority = authority_part.split('/').next().unwrap_or(authority_part);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6, after_bracket) = rest.split_once(']')?;
        let port = after_bracket.strip_prefix(':')?;
        (ipv6.trim().to_string(), port.trim())
    } else {
        let (host, port) = host_port.rsplit_once(':')?;
        (host.trim().to_string(), port.trim())
    };
    let port: u16 = port_text.parse().ok()?;
    let name = if !fragment.is_empty() {
        fragment
    } else {
        format!("{default_prefix}-{host}")
    };
    Some((name, proxy_type.to_string(), host, port))
}

fn parse_uri_line(line: &str) -> Option<(String, String, String, u16)> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        let encoded = trimmed.get(8..)?.trim();
        let decoded = decode_base64_flexible(encoded)?;
        let parsed: Value = serde_json::from_str(&decoded).ok()?;
        let server = parsed.get("add").and_then(Value::as_str)?.trim().to_string();
        let port = parsed
            .get("port")
            .and_then(|value| value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
            .and_then(|value| u16::try_from(value).ok())?;
        let name = parsed
            .get("ps")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("vmess-{server}"));
        return Some((name, "vmess".to_string(), server, port));
    }
    if lower.starts_with("vless://") {
        return parse_uri_host_port_name(trimmed, "vless", "vless");
    }
    if lower.starts_with("trojan://") {
        return parse_uri_host_port_name(trimmed, "trojan", "trojan");
    }
    if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        return parse_uri_host_port_name(trimmed, "hy2", "hysteria2");
    }
    if lower.starts_with("ss://") {
        let body = trimmed.get(5..)?;
        if !body.contains('@') {
            let (main_part, fragment) = match body.split_once('#') {
                Some((left, right)) => (left, percent_decode(right).trim().to_string()),
                None => (body, String::new()),
            };
            let decoded = decode_base64_flexible(main_part.split('?').next().unwrap_or(main_part))?;
            let (_, host_port) = decoded.rsplit_once('@')?;
            let reconstructed = format!("ss://user@{host_port}#{fragment}");
            return parse_uri_host_port_name(&reconstructed, "ss", "ss");
        }
        return parse_uri_host_port_name(trimmed, "ss", "ss");
    }
    None
}

fn sanitize_raw_node(name: &str, proxy_type: &str, server: &str, port: u16) -> Option<(String, String)> {
    let cleaned_name = name.trim();
    if cleaned_name.is_empty()
        || cleaned_name.contains('\0')
        || cleaned_name.contains('\r')
        || cleaned_name.contains('\n')
    {
        return None;
    }
    let upper = cleaned_name.to_ascii_uppercase();
    if RESERVED_NODE_NAMES.contains(&upper.as_str()) {
        return None;
    }
    let cleaned_type = proxy_type.trim().to_ascii_lowercase();
    if !SUPPORTED_PROXY_TYPES.contains(&cleaned_type.as_str()) {
        return None;
    }
    if port == 0 || is_blocked_server(server) {
        return None;
    }
    Some((cleaned_name.to_string(), cleaned_type))
}

fn parse_yaml_proxies(raw_text: &str) -> Vec<(String, String)> {
    let Ok(parsed) = serde_yaml::from_str::<Value>(raw_text) else {
        return Vec::new();
    };
    let items = if let Some(proxies) = parsed.get("proxies").and_then(Value::as_array) {
        proxies.clone()
    } else if let Some(array) = parsed.as_array() {
        array.clone()
    } else {
        return Vec::new();
    };
    let mut output = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        let name = object.get("name").and_then(Value::as_str).unwrap_or("");
        let proxy_type = object.get("type").and_then(Value::as_str).unwrap_or("");
        let server = object.get("server").and_then(Value::as_str).unwrap_or("");
        let port = object
            .get("port")
            .and_then(|value| value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
            .and_then(|value| u16::try_from(value).ok())
            .unwrap_or(0);
        if let Some(sanitized) = sanitize_raw_node(name, proxy_type, server, port) {
            output.push(sanitized);
        }
    }
    output
}

fn parse_uri_lines(text: &str) -> Vec<(String, String)> {
    let mut output = Vec::new();
    for line in text.lines() {
        if let Some((name, proxy_type, server, port)) = parse_uri_line(line) {
            if let Some(sanitized) = sanitize_raw_node(&name, &proxy_type, &server, port) {
                output.push(sanitized);
            }
        }
    }
    output
}

pub fn parse_subscription_payload(raw_text: &str) -> Vec<(String, String)> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let direct_uris = parse_uri_lines(trimmed);
    if !direct_uris.is_empty() {
        return direct_uris;
    }
    let yaml_nodes = parse_yaml_proxies(trimmed);
    if !yaml_nodes.is_empty() {
        return yaml_nodes;
    }
    if let Some(decoded) = decode_base64_flexible(trimmed) {
        return parse_uri_lines(&decoded);
    }
    Vec::new()
}

fn deduplicate_nodes(sourced_groups: Vec<(String, Vec<(String, String)>)>) -> Vec<VpnNodeEntry> {
    let mut result = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();
    for (source_name, nodes) in sourced_groups {
        for (name, node_type) in nodes {
            if result.len() >= MAX_TOTAL_NODES {
                return result;
            }
            let mut candidate = name;
            if used_names.contains(&candidate) {
                let prefixed = if !source_name.is_empty() {
                    format!("{source_name}/{candidate}")
                } else {
                    candidate.clone()
                };
                if !used_names.contains(&prefixed) {
                    candidate = prefixed;
                } else {
                    let mut suffix = 2u32;
                    while used_names.contains(&format!("{prefixed} #{suffix}")) {
                        suffix += 1;
                    }
                    candidate = format!("{prefixed} #{suffix}");
                }
            }
            used_names.insert(candidate.clone());
            result.push(VpnNodeEntry {
                name: candidate,
                node_type,
                source: source_name.clone(),
                delay_ms: None,
            });
        }
    }
    result
}

async fn refresh_nodes_from_config(state: &VpnPluginState) -> (VpnGlobalConfig, Vec<VpnNodeEntry>) {
    let (config, secrets) = load_config_and_decrypted_secrets(state).await;
    let mut sourced_groups: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for subscription in &config.subscriptions {
        let secret_key = format!("{SUBSCRIPTION_SECRET_PREFIX}{}", subscription.name);
        let url = secrets
            .get(&secret_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| state.http_client.clone());
        if let Ok(response) = client
            .get(url)
            .header("User-Agent", SUBSCRIPTION_USER_AGENT)
            .send()
            .await
        {
            if response.status().is_success() {
                if let Ok(raw_text) = response.text().await {
                    let parsed = parse_subscription_payload(&raw_text);
                    if !parsed.is_empty() {
                        sourced_groups.push((subscription.name.clone(), parsed));
                    }
                }
            }
        }
    }
    let manual_yaml = secrets
        .get(MANUAL_PROXIES_SECRET)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !manual_yaml.is_empty() {
        let parsed = parse_yaml_proxies(manual_yaml);
        if !parsed.is_empty() {
            sourced_groups.push(("manual".to_string(), parsed));
        }
    }
    let merged = deduplicate_nodes(sourced_groups);
    if !merged.is_empty() || (config.subscriptions.is_empty() && manual_yaml.is_empty()) {
        *state.node_cache.write().await = merged.clone();
    }
    (config, merged)
}

fn allocate_port(used_ports: &mut HashSet<u16>) -> Result<u16, String> {
    let span = (PORT_RANGE_END - PORT_RANGE_START + 1) as usize;
    if used_ports.len() >= span {
        return Err("可用本地代理端口范围已耗尽。".to_string());
    }
    let mut rng = rand::thread_rng();
    loop {
        let candidate = rng.gen_range(PORT_RANGE_START..=PORT_RANGE_END);
        if used_ports.insert(candidate) {
            return Ok(candidate);
        }
    }
}

pub fn build_router(state: Arc<VpnPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route("/api/vpn/status", get(get_vpn_status_full))
        .route("/api/vpn/agents", get(get_vpn_agents))
        .route(
            "/api/vpn/agents/{agent_id}",
            patch(update_agent_vpn).put(update_agent_vpn),
        )
        .route("/api/vpn/agents/{agent_id}/sync", post(sync_agent_vpn))
        .route(
            "/api/vpn/agents/{agent_id}/test-delays",
            post(test_agent_delays),
        )
        .route("/api/vpn/nodes", get(list_nodes))
        .route(
            "/api/vpn/subscriptions/refresh",
            post(refresh_subscriptions),
        )
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<VpnPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "vpn", "version": "0.4.2" }))
}

async fn build_vpn_status_payload(
    state: &VpnPluginState,
    include_subscriptions: bool,
) -> Value {
    if let Some(pool) = &state.pool {
        let (config, _) = load_config_and_decrypted_secrets(state).await;
        let client_agents = load_vpn_client_agents(pool).await;
        let items: Vec<Value> = client_agents
            .iter()
            .map(|agent| {
                let agent_key = agent.id.to_string();
                let delays = state
                    .agent_delays
                    .get(&agent.id)
                    .map(|entry| entry.clone())
                    .unwrap_or_default();
                serialize_agent_item(agent, config.agents.get(&agent_key), &delays)
            })
            .collect();
        let warnings = build_duplicate_node_warnings(&items);
        if include_subscriptions {
            let subscriptions: Vec<Value> = config
                .subscriptions
                .iter()
                .map(|entry| {
                    json!({
                        "name": entry.name,
                        "refresh_hours": entry.refresh_hours
                    })
                })
                .collect();
            return json!({
                "mihomo_version": config.mihomo_version,
                "health_check_url": config.health_check_url,
                "agents": items,
                "duplicate_node_warnings": warnings,
                "subscriptions": subscriptions
            });
        }
        return json!({
            "mihomo_version": config.mihomo_version,
            "agents": items,
            "duplicate_node_warnings": warnings
        });
    }

    let version = state.mihomo_version.read().await.clone();
    let agents: Vec<VpnAgentConfig> = state.agents.iter().map(|entry| entry.clone()).collect();
    if include_subscriptions {
        return json!({
            "mihomo_version": version,
            "health_check_url": DEFAULT_HEALTH_CHECK_URL,
            "agents": agents,
            "duplicate_node_warnings": [],
            "subscriptions": []
        });
    }
    json!({
        "mihomo_version": version,
        "agents": agents,
        "duplicate_node_warnings": []
    })
}

async fn get_vpn_status_full(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
    Json(build_vpn_status_payload(&state, true).await)
}

async fn get_vpn_agents(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
    Json(build_vpn_status_payload(&state, false).await)
}

async fn update_agent_vpn(
    State(state): State<Arc<VpnPluginState>>,
    Path(agent_id): Path<String>,
    Json(payload): Json<Value>,
) -> Response {
    if let Some(pool) = &state.pool {
        let Ok(numeric_id) = agent_id.trim().parse::<i64>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("agents 中的 Agent 标识不合法：{agent_id}") })),
            )
                .into_response();
        };
        let Some(agent_row) = load_single_client_agent(pool, numeric_id).await else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Agent 不存在或已吊销。" })),
            )
                .into_response();
        };
        if !agent_row.features.iter().any(|feature| feature == "vpn") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "该 Agent 未开启 vpn 功能。" })),
            )
                .into_response();
        }
        let Some(payload_map) = payload.as_object() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "请求体必须是 JSON 对象。" })),
            )
                .into_response();
        };

        let existing_row = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        let (mut config_json, mut secrets_json) = match existing_row {
            Some(record) => (
                record.try_get::<Value, _>("config").unwrap_or_else(|_| json!({})),
                record.try_get::<Value, _>("secrets").unwrap_or_else(|_| json!({})),
            ),
            None => (
                json!({
                    "mihomo_version": "",
                    "subscriptions": [],
                    "direct_domains": [],
                    "health_check_url": DEFAULT_HEALTH_CHECK_URL,
                    "agents": {}
                }),
                json!({}),
            ),
        };

        let extracted = extract_global_config(&config_json);
        let agent_key = numeric_id.to_string();
        let mut entry = extracted
            .agents
            .get(&agent_key)
            .cloned()
            .unwrap_or_default();

        if let Some(enabled_val) = payload_map.get("enabled") {
            let Some(enabled) = enabled_val.as_bool() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("agents[{agent_key}].enabled 必须是布尔值。") })),
                )
                    .into_response();
            };
            entry.enabled = enabled;
        }
        if let Some(node_val) = payload_map.get("selected_node") {
            let Some(selected_node) = node_val.as_str() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("agents[{agent_key}].selected_node 必须是字符串。") })),
                )
                    .into_response();
            };
            let cleaned = selected_node.trim();
            if cleaned.contains('\0') || cleaned.contains('\r') || cleaned.contains('\n') {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("agents[{agent_key}].selected_node 不能包含控制字符。") })),
                )
                    .into_response();
            }
            entry.selected_node = cleaned.to_string();
        }
        if let Some(inject_val) = payload_map.get("inject_for_tasks") {
            let Some(inject) = inject_val.as_bool() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("agents[{agent_key}].inject_for_tasks 必须是布尔值。") })),
                )
                    .into_response();
            };
            entry.inject_for_tasks = inject;
        }

        if entry.enabled {
            let mut used_ports: HashSet<u16> = HashSet::new();
            for stored in extracted.agents.values() {
                if let Some(port) = stored.proxy_port {
                    used_ports.insert(port);
                }
                if let Some(port) = stored.controller_port {
                    used_ports.insert(port);
                }
            }
            if entry.proxy_port.is_none() {
                match allocate_port(&mut used_ports) {
                    Ok(port) => entry.proxy_port = Some(port),
                    Err(message) => {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": message })))
                            .into_response();
                    }
                }
            }
            if entry.controller_port.is_none() {
                match allocate_port(&mut used_ports) {
                    Ok(port) => entry.controller_port = Some(port),
                    Err(message) => {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": message })))
                            .into_response();
                    }
                }
            }
            if let Some(secrets_map) = secrets_json.as_object_mut() {
                let proxy_key = format!("{AGENT_PROXY_PASSWORD_PREFIX}{agent_key}");
                if !secrets_map
                    .get(&proxy_key)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
                {
                    let mut random_bytes = [0u8; 24];
                    rand::thread_rng().fill_bytes(&mut random_bytes);
                    let plain = URL_SAFE_NO_PAD.encode(random_bytes);
                    let encrypted = encrypt_via_host(&state, &plain).await;
                    secrets_map.insert(proxy_key, Value::String(encrypted));
                }
                let controller_key = format!("{AGENT_CONTROLLER_SECRET_PREFIX}{agent_key}");
                if !secrets_map
                    .get(&controller_key)
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
                {
                    let mut random_bytes = [0u8; 24];
                    rand::thread_rng().fill_bytes(&mut random_bytes);
                    let plain = URL_SAFE_NO_PAD.encode(random_bytes);
                    let encrypted = encrypt_via_host(&state, &plain).await;
                    secrets_map.insert(controller_key, Value::String(encrypted));
                }
            }
        }

        if let Some(config_map) = config_json.as_object_mut() {
            let agents_val = config_map
                .entry("agents".to_string())
                .or_insert_with(|| json!({}));
            if let Some(agents_map) = agents_val.as_object_mut() {
                agents_map.insert(
                    agent_key.clone(),
                    json!({
                        "enabled": entry.enabled,
                        "selected_node": entry.selected_node,
                        "inject_for_tasks": entry.inject_for_tasks,
                        "proxy_port": entry.proxy_port,
                        "controller_port": entry.controller_port
                    }),
                );
            }
        }

        if let Err(error) = sqlx::query(
            "INSERT INTO public.plugin_system_pluginglobalconfig
             (plugin_id, config, secrets, created_at, updated_at)
             VALUES ($1, $2, $3, NOW(), NOW())
             ON CONFLICT (plugin_id) DO UPDATE
             SET config = EXCLUDED.config,
                 secrets = EXCLUDED.secrets,
                 updated_at = NOW()",
        )
        .bind(PLUGIN_ID)
        .bind(&config_json)
        .bind(&secrets_json)
        .execute(pool)
        .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("保存 VPN Agent 配置失败：{error}") })),
            )
                .into_response();
        }

        let delays = state
            .agent_delays
            .get(&numeric_id)
            .map(|item| item.clone())
            .unwrap_or_default();
        let mut serialized = serialize_agent_item(&agent_row, Some(&entry), &delays);
        if let Some(object) = serialized.as_object_mut() {
            object.insert("synced".to_string(), json!(agent_row.status == "ONLINE"));
        }
        return Json(serialized).into_response();
    }

    let mut config = state
        .agents
        .get(&agent_id)
        .map(|entry| entry.clone())
        .unwrap_or_else(|| VpnAgentConfig {
            agent_id: agent_id.clone(),
            enabled: false,
            selected_node: String::new(),
            inject_for_tasks: false,
            proxy_port: 27890,
            controller_port: 29090,
        });
    if let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) {
        config.enabled = enabled;
    }
    if let Some(selected_node) = payload.get("selected_node").and_then(Value::as_str) {
        config.selected_node = selected_node.to_string();
    }
    if let Some(inject_for_tasks) = payload.get("inject_for_tasks").and_then(Value::as_bool) {
        config.inject_for_tasks = inject_for_tasks;
    }
    state.agents.insert(agent_id, config.clone());
    let mut output = serde_json::to_value(config).unwrap();
    output["synced"] = json!(true);
    Json(output).into_response()
}

async fn sync_agent_vpn(
    State(state): State<Arc<VpnPluginState>>,
    Path(agent_id): Path<String>,
) -> Response {
    if let Some(pool) = &state.pool {
        let Ok(numeric_id) = agent_id.trim().parse::<i64>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "agent_id 必须是正整数。" })),
            )
                .into_response();
        };
        let Some(agent_row) = load_single_client_agent(pool, numeric_id).await else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Agent 不存在或已吊销。" })),
            )
                .into_response();
        };
        if !agent_row.features.iter().any(|feature| feature == "vpn") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "该 Agent 未开启 vpn 功能。" })),
            )
                .into_response();
        }
        if agent_row.status != "ONLINE" {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": format!("Agent {} 当前离线，无法下发同步。", agent_row.name) })),
            )
                .into_response();
        }
        return Json(json!({ "agent_id": numeric_id, "synced": true })).into_response();
    }
    Json(json!({ "agent_id": agent_id, "synced": true })).into_response()
}

async fn test_agent_delays(
    State(state): State<Arc<VpnPluginState>>,
    Path(agent_id): Path<String>,
) -> Response {
    if let Some(pool) = &state.pool {
        let Ok(numeric_id) = agent_id.trim().parse::<i64>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "agent_id 必须是正整数。" })),
            )
                .into_response();
        };
        let Some(agent_row) = load_single_client_agent(pool, numeric_id).await else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Agent 不存在或已吊销。" })),
            )
                .into_response();
        };
        if !agent_row.features.iter().any(|feature| feature == "vpn") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "该 Agent 未开启 vpn 功能。" })),
            )
                .into_response();
        }
        let delays = state
            .agent_delays
            .get(&numeric_id)
            .map(|entry| entry.clone())
            .unwrap_or_default();
        return Json(json!({ "agent_id": numeric_id, "delays": delays })).into_response();
    }
    Json(json!({ "agent_id": agent_id, "delays": {} })).into_response()
}

#[derive(Deserialize)]
struct NodesQuery {
    agent_id: Option<String>,
}

async fn list_nodes(
    State(state): State<Arc<VpnPluginState>>,
    Query(query): Query<NodesQuery>,
) -> Response {
    let mut delays: BTreeMap<String, Option<i64>> = BTreeMap::new();
    if let Some(raw_agent_id) = query
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        match raw_agent_id.parse::<i64>() {
            Ok(parsed_id) if parsed_id > 0 => {
                if let Some(cached) = state.agent_delays.get(&parsed_id) {
                    delays = cached.clone();
                }
            }
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "agent_id 必须是正整数。" })),
                )
                    .into_response();
            }
        }
    }

    let mut cached_nodes = state.node_cache.read().await.clone();
    if cached_nodes.is_empty() && state.pool.is_some() {
        let (_, loaded) = refresh_nodes_from_config(&state).await;
        cached_nodes = loaded;
    }
    if cached_nodes.is_empty() && !state.nodes.is_empty() {
        cached_nodes = state.nodes.iter().map(|entry| entry.clone()).collect();
    }

    let items: Vec<Value> = cached_nodes
        .into_iter()
        .map(|metadata| {
            let delay_val = delays
                .get(&metadata.name)
                .and_then(|value| *value)
                .map(|value| json!(value))
                .or_else(|| metadata.delay_ms.map(|value| json!(value)))
                .unwrap_or(Value::Null);
            json!({
                "name": metadata.name,
                "type": metadata.node_type,
                "source": metadata.source,
                "delay_ms": delay_val
            })
        })
        .collect();
    Json(json!({ "nodes": items })).into_response()
}

async fn refresh_subscriptions(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
    if state.pool.is_some() {
        let (config, nodes) = refresh_nodes_from_config(&state).await;
        let synced_agent_ids: Vec<i64> = config
            .agents
            .iter()
            .filter(|(_, entry)| entry.enabled)
            .filter_map(|(key, _)| key.parse::<i64>().ok())
            .collect();
        return Json(json!({
            "node_count": nodes.len(),
            "synced_agent_ids": synced_agent_ids
        }));
    }

    let synced_agent_ids: Vec<String> = state
        .agents
        .iter()
        .filter(|entry| entry.enabled)
        .map(|entry| entry.agent_id.clone())
        .collect();
    Json(json!({
        "node_count": state.nodes.len(),
        "synced_agent_ids": synced_agent_ids
    }))
}

async fn internal_call_service(
    State(state): State<Arc<VpnPluginState>>,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        (EGRESS_SERVICE, "status") => {
            let agent_id = payload
                .get("agent_id")
                .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
                .unwrap_or(0);
            let (config, _) = load_config_and_decrypted_secrets(&state).await;
            let entry = config.agents.get(&agent_id.to_string()).cloned().unwrap_or_default();
            if let Some(pool) = &state.pool {
                if let Some(agent_row) = load_single_client_agent(pool, agent_id).await {
                    let delays = state
                        .agent_delays
                        .get(&agent_id)
                        .map(|item| item.clone())
                        .unwrap_or_default();
                    return Json(serialize_agent_item(&agent_row, Some(&entry), &delays))
                        .into_response();
                }
            }
            Json(json!({
                "enabled": entry.enabled,
                "healthy": false,
                "node": "",
                "delay_ms": null,
                "state": "stopped",
                "error": "Agent 不存在或已吊销。",
                "proxy_port": entry.proxy_port
            }))
            .into_response()
        }
        (EGRESS_SERVICE, "proxy_env") => {
            let agent_id = payload
                .get("agent_id")
                .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
                .unwrap_or(0);
            let for_task = payload
                .get("for_task")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (config, secrets) = load_config_and_decrypted_secrets(&state).await;
            let Some(entry) = config.agents.get(&agent_id.to_string()) else {
                return Json(json!({})).into_response();
            };
            if !entry.enabled || (for_task && !entry.inject_for_tasks) {
                return Json(json!({})).into_response();
            }
            let Some(proxy_port) = entry.proxy_port else {
                return Json(json!({})).into_response();
            };
            let password_key = format!("{AGENT_PROXY_PASSWORD_PREFIX}{agent_id}");
            let proxy_password = secrets
                .get(&password_key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if proxy_password.is_empty() {
                return Json(json!({})).into_response();
            }
            let proxy_url = format!("http://agent:{proxy_password}@127.0.0.1:{proxy_port}");
            let mut no_proxy = vec![
                "127.0.0.1".to_string(),
                "localhost".to_string(),
                "::1".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ];
            for domain in &config.direct_domains {
                let normalized = domain.trim().trim_start_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() && !no_proxy.contains(&normalized) {
                    no_proxy.push(normalized);
                }
            }
            let no_proxy_str = no_proxy.join(",");
            Json(json!({
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "ALL_PROXY": proxy_url,
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
                "all_proxy": proxy_url,
                "NO_PROXY": no_proxy_str,
                "no_proxy": no_proxy_str
            }))
            .into_response()
        }
        (MODULE_PROVIDER_SERVICE, "get_module_catalog") => {
            let (config, _) = load_config_and_decrypted_secrets(&state).await;
            Json(json!([
                {
                    "id": MIHOMO_MODULE_ID,
                    "name": "mihomo 代理核心",
                    "kind": "service",
                    "source_type": "url",
                    "binary_name": "mihomo",
                    "bins": { "mihomo": "mihomo" },
                    "entry": ["mihomo", "-d", "{{DATA_DIR}}", "-f", "{{CONFIG_DIR}}/config.yaml"],
                    "default_version": config.mihomo_version
                }
            ]))
            .into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知 VPN 跨插件服务调用：{service_name}.{method}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn validates_egress_profile_and_builds_proxy_env() {
        let valid = VpnEgressProfile {
            name: "eu-egress".to_string(),
            protocol: VpnProtocol::WireGuard,
            endpoint_host: "vpn.example.com".to_string(),
            endpoint_port: 51820,
            allowed_cidrs: vec!["10.20.0.0/16".to_string(), "fd00::/64".to_string()],
            dns_servers: vec!["1.1.1.1".to_string()],
        };
        assert!(validate_egress_profile(&valid).is_ok());

        let env = build_proxy_env(27890, &["example.internal".to_string()]);
        assert_eq!(env["HTTP_PROXY"], "http://127.0.0.1:27890");
        assert!(env["NO_PROXY"].contains("example.internal"));
    }

    #[test]
    fn parses_clash_yaml_and_detects_duplicate_node_warnings() {
        let yaml = "proxies:\n  - name: \"HK01\"\n    type: trojan\n    server: hk.example.com\n    port: 443\n  - name: \"local\"\n    type: trojan\n    server: 127.0.0.1\n    port: 443\n";
        let parsed = parse_subscription_payload(yaml);
        assert_eq!(parsed, vec![("HK01".to_string(), "trojan".to_string())]);

        let agents = vec![
            json!({ "id": 5, "name": "mac-mini-205", "enabled": true, "selected_node": "JP03" }),
            json!({ "id": 6, "name": "mac-mini-linchunjie", "enabled": true, "selected_node": "JP03" }),
        ];
        let warnings = build_duplicate_node_warnings(&agents);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["node"], json!("JP03"));
        assert_eq!(warnings[0]["agent_ids"], json!([5, 6]));
    }

    #[tokio::test]
    async fn updates_agent_vpn_and_returns_status() {
        let state = Arc::new(VpnPluginState::default());
        let service = build_service(state);

        let patch_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/vpn/agents/agent-1/")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "enabled": true, "selected_node": "sg-01", "inject_for_tasks": true })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_response.status(), StatusCode::OK);

        let status_response = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vpn/status/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(status_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["agents"][0]["selected_node"], json!("sg-01"));
    }
}
