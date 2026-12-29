pub mod auth;
pub mod config;
pub mod host_rpc;
pub mod render;
pub mod subscription;

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};
use tracing::warn;
use url::Url;

use crate::auth::{authenticate_admin_request, verify_internal_token};
use crate::config::{
    AgentConfigPatch, StoredAgentEntry, extract_agent_secrets, extract_decrypted_manual_proxies,
    extract_decrypted_subscription_urls, extract_global_config, load_config_and_decrypted_secrets,
    load_site_url, normalize_global_config, serialize_global_config, update_agent_config,
    update_mihomo_version,
};
use crate::host_rpc::{
    invoke_agent_module_action, sync_enabled_agents, trigger_agent_module_sync,
    trigger_agent_module_sync_strict,
};
use crate::render::{PROXY_GROUP_NAME, render_for_agent};
use crate::subscription::{
    CachedNodeMetadata, CachedNodes, clear_node_metadata, get_nodes, load_cached_node_metadata,
    sanitize_error,
};

pub use crate::render::render_for_agent as render_mihomo_config_for_agent;
pub use crate::subscription::{
    deduplicate_and_limit_nodes, parse_manual_proxies_yaml, parse_subscription_payload,
    sanitize_node, sanitize_nodes,
};

pub const MODULE_PROVIDER_SERVICE: &str = "agent.module_provider.vpn";
pub const EGRESS_SERVICE: &str = "vpn.egress";
pub const PLUGIN_ID: &str = "vpn";
pub const MIHOMO_MODULE_ID: &str = "vpn.mihomo";

const DEFAULT_DELAY_TEST_TIMEOUT_MS: i64 = 5000;
const MIN_DELAY_TEST_TIMEOUT_MS: i64 = 1000;
const MAX_DELAY_TEST_TIMEOUT_MS: i64 = 30000;
const MIN_ACTION_TIMEOUT_SECONDS: u64 = 20;
const MAX_ACTION_TIMEOUT_SECONDS: u64 = 120;
const DELAYS_TTL_SECONDS: i64 = 3600;

const DEFAULT_NO_PROXY: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

const MIHOMO_ENTRY: &[&str] = &[
    "mihomo",
    "-d",
    "{{DATA_DIR}}",
    "-f",
    "{{CONFIG_DIR}}/config.yaml",
];

const RFC3986_UNRESERVED_ESCAPE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnNodeEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub source: String,
    pub delay_ms: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ClientAgentRow {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub os: String,
    pub arch: String,
    pub features: Vec<String>,
    pub modules_state: Vec<Value>,
}

#[derive(Debug, Clone)]
struct CachedDelays {
    delays: BTreeMap<String, Option<i64>>,
    expires_at: DateTime<Utc>,
}

pub struct VpnPluginState {
    pub pool: Option<PgPool>,
    pub host_url: String,
    pub internal_token: String,
    pub data_dir: Option<PathBuf>,
    pub site_url: Option<String>,
    pub mihomo_version: tokio::sync::RwLock<String>,
    pub agents: DashMap<String, VpnAgentConfig>,
    pub nodes: DashMap<String, VpnNodeEntry>,
    pub memory_config: tokio::sync::RwLock<Value>,
    pub memory_secrets: tokio::sync::RwLock<Value>,
    pub memory_write_lock: tokio::sync::Mutex<()>,
    pub memory_client_agents: DashMap<i64, ClientAgentRow>,
    pub node_cache: tokio::sync::RwLock<Option<CachedNodeMetadata>>,
    pub subscription_fresh_cache: DashMap<String, CachedNodes>,
    pub subscription_fallback_cache: DashMap<String, CachedNodes>,
    agent_delays: DashMap<i64, CachedDelays>,
    pub refresh_lock: tokio::sync::Mutex<()>,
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
        let internal_token = std::env::var("PLUGIN_INTERNAL_TOKEN").unwrap_or_default();
        Self::with_pg_and_token(None, host_url, data_dir, internal_token)
    }

    pub fn with_pg(pool: Option<PgPool>, host_url: String, data_dir: Option<PathBuf>) -> Self {
        let internal_token = std::env::var("PLUGIN_INTERNAL_TOKEN").unwrap_or_default();
        Self::with_pg_and_token(pool, host_url, data_dir, internal_token)
    }

    pub fn with_pg_and_token(
        pool: Option<PgPool>,
        host_url: String,
        data_dir: Option<PathBuf>,
        internal_token: String,
    ) -> Self {
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            internal_token,
            data_dir,
            site_url: None,
            mihomo_version: tokio::sync::RwLock::new(String::new()),
            agents: DashMap::new(),
            nodes: DashMap::new(),
            memory_config: tokio::sync::RwLock::new(json!({})),
            memory_secrets: tokio::sync::RwLock::new(json!({})),
            memory_write_lock: tokio::sync::Mutex::new(()),
            memory_client_agents: DashMap::new(),
            node_cache: tokio::sync::RwLock::new(None),
            subscription_fresh_cache: DashMap::new(),
            subscription_fallback_cache: DashMap::new(),
            agent_delays: DashMap::new(),
            refresh_lock: tokio::sync::Mutex::new(()),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("初始化 VPN 插件 HTTP 客户端失败"),
        }
    }

    pub fn get_agent_delays(&self, agent_id: i64) -> BTreeMap<String, Option<i64>> {
        if let Some(entry) = self.agent_delays.get(&agent_id)
            && Utc::now() < entry.expires_at
        {
            return entry.delays.clone();
        }
        BTreeMap::new()
    }

    pub fn set_agent_delays(&self, agent_id: i64, delays: BTreeMap<String, Option<i64>>) {
        self.agent_delays.insert(
            agent_id,
            CachedDelays {
                delays,
                expires_at: Utc::now() + ChronoDuration::seconds(DELAYS_TTL_SECONDS),
            },
        );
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
    if profile.endpoint_host.trim().is_empty()
        || profile.endpoint_host.contains(char::is_whitespace)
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

pub fn encode_proxy_userinfo(value: &str) -> String {
    utf8_percent_encode(value, RFC3986_UNRESERVED_ESCAPE_SET).to_string()
}

pub fn build_no_proxy(direct_domains: &[String], site_url: Option<&str>) -> String {
    let mut entries: Vec<String> = DEFAULT_NO_PROXY
        .iter()
        .map(|entry| (*entry).to_string())
        .collect();
    let mut seen: HashSet<String> = entries.iter().cloned().collect();

    if let Some(raw_site_url) = site_url.map(str::trim).filter(|value| !value.is_empty())
        && let Ok(parsed) = Url::parse(raw_site_url)
        && let Some(host) = parsed.host_str()
    {
        let normalized_host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if !normalized_host.is_empty() && seen.insert(normalized_host.clone()) {
            entries.push(normalized_host);
        }
    }

    for domain in direct_domains {
        let normalized_domain = domain
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches('.')
            .to_string();
        if !normalized_domain.is_empty() && seen.insert(normalized_domain.clone()) {
            entries.push(normalized_domain);
        }
    }

    entries.join(",")
}

pub fn build_proxy_env_with_auth(
    proxy_port: u16,
    proxy_username: &str,
    proxy_password: &str,
    direct_domains: &[String],
    site_url: Option<&str>,
) -> BTreeMap<String, String> {
    let encoded_username = encode_proxy_userinfo(proxy_username);
    let encoded_password = encode_proxy_userinfo(proxy_password);
    let proxy_url = format!("http://{encoded_username}:{encoded_password}@127.0.0.1:{proxy_port}");
    let no_proxy = build_no_proxy(direct_domains, site_url);
    let mut environment = BTreeMap::new();
    environment.insert("HTTP_PROXY".to_string(), proxy_url.clone());
    environment.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
    environment.insert("ALL_PROXY".to_string(), proxy_url.clone());
    environment.insert("http_proxy".to_string(), proxy_url.clone());
    environment.insert("https_proxy".to_string(), proxy_url.clone());
    environment.insert("all_proxy".to_string(), proxy_url);
    environment.insert("NO_PROXY".to_string(), no_proxy.clone());
    environment.insert("no_proxy".to_string(), no_proxy);
    environment
}

pub fn build_proxy_env(proxy_port: u16, direct_domains: &[String]) -> BTreeMap<String, String> {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let no_proxy = build_no_proxy(direct_domains, None);
    let mut environment = BTreeMap::new();
    environment.insert("HTTP_PROXY".to_string(), proxy_url.clone());
    environment.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
    environment.insert("ALL_PROXY".to_string(), proxy_url.clone());
    environment.insert("http_proxy".to_string(), proxy_url.clone());
    environment.insert("https_proxy".to_string(), proxy_url.clone());
    environment.insert("all_proxy".to_string(), proxy_url);
    environment.insert("NO_PROXY".to_string(), no_proxy.clone());
    environment.insert("no_proxy".to_string(), no_proxy);
    environment
}

fn error_response(status: StatusCode, message: String) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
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

async fn load_vpn_client_agents(state: &VpnPluginState) -> Vec<ClientAgentRow> {
    if let Some(pool) = &state.pool {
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
            let features_value: Value = row.try_get("features").unwrap_or_else(|_| json!([]));
            let features: Vec<String> = features_value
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
            let modules_value: Value = row.try_get("modules_state").unwrap_or_else(|_| json!([]));
            let modules_state = modules_value.as_array().cloned().unwrap_or_default();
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
        return result;
    }

    let mut result: Vec<ClientAgentRow> = state
        .memory_client_agents
        .iter()
        .map(|entry| entry.clone())
        .filter(|agent| agent.features.iter().any(|feature| feature == "vpn"))
        .collect();
    result.sort_by(|left, right| left.name.cmp(&right.name));
    result
}

async fn load_single_client_agent(state: &VpnPluginState, agent_id: i64) -> Option<ClientAgentRow> {
    if let Some(pool) = &state.pool {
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

        let features_value: Value = row.try_get("features").unwrap_or_else(|_| json!([]));
        let features: Vec<String> = features_value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let modules_value: Value = row.try_get("modules_state").unwrap_or_else(|_| json!([]));
        let modules_state = modules_value.as_array().cloned().unwrap_or_default();
        let platform: String = row.try_get("platform").unwrap_or_default();
        let arch: String = row.try_get("arch").unwrap_or_default();
        return Some(ClientAgentRow {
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

    state
        .memory_client_agents
        .get(&agent_id)
        .map(|entry| entry.clone())
}

fn find_mihomo_module_state(modules_state: &[Value]) -> Option<&Value> {
    modules_state
        .iter()
        .find(|entry| entry.get("id").and_then(Value::as_str) == Some(MIHOMO_MODULE_ID))
}

pub fn evaluate_agent_status(
    config_entry: Option<&StoredAgentEntry>,
    agent: Option<&ClientAgentRow>,
) -> Value {
    let default_entry = StoredAgentEntry::default();
    let entry = config_entry.unwrap_or(&default_entry);
    let enabled = entry.enabled;
    let online = agent.is_some_and(|info| info.status == "ONLINE");
    let has_vpn_feature =
        agent.is_some_and(|info| info.features.iter().any(|feature| feature == "vpn"));
    let module_state = agent.and_then(|info| find_mihomo_module_state(&info.modules_state));
    let state_text = module_state
        .and_then(|item| item.get("state").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .unwrap_or("stopped");
    let health = module_state
        .and_then(|item| item.get("health"))
        .filter(|value| value.is_object());
    let health_ok = health
        .and_then(|item| item.get("ok").and_then(Value::as_bool))
        .unwrap_or(false);
    let healthy = enabled && online && state_text == "running" && health_ok;

    let (node, delay_ms, error_text) = if !enabled {
        (
            String::new(),
            Value::Null,
            "该 Agent 未启用 VPN。".to_string(),
        )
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
        } else if agent.is_none() {
            "Agent 不存在或已吊销。".to_string()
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
                Some(message) => sanitize_error(message),
                None => format!("mihomo 模块状态为 {state_text}。"),
            }
        } else {
            let health_error = health
                .and_then(|item| item.get("error").and_then(Value::as_str))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("mihomo 健康检查未通过。");
            sanitize_error(health_error)
        };
        (resolved_node, resolved_delay, resolved_error)
    };

    json!({
        "enabled": enabled,
        "healthy": healthy,
        "node": node,
        "delay_ms": delay_ms,
        "state": state_text,
        "error": error_text,
        "proxy_port": entry.proxy_port
    })
}

fn serialize_agent_item(
    agent: &ClientAgentRow,
    config_entry: Option<&StoredAgentEntry>,
    delays: &BTreeMap<String, Option<i64>>,
) -> Value {
    let default_entry = StoredAgentEntry::default();
    let entry = config_entry.unwrap_or(&default_entry);
    let module_state = find_mihomo_module_state(&agent.modules_state);
    let module_version = module_state
        .and_then(|item| item.get("version").and_then(Value::as_str))
        .unwrap_or("");
    let evaluated = evaluate_agent_status(Some(entry), Some(agent));

    json!({
        "id": agent.id,
        "name": agent.name,
        "status": agent.status,
        "online": agent.status == "ONLINE",
        "os": agent.os,
        "arch": agent.arch,
        "enabled": entry.enabled,
        "selected_node": entry.selected_node,
        "inject_for_tasks": entry.inject_for_tasks,
        "proxy_port": entry.proxy_port,
        "controller_port": entry.controller_port,
        "healthy": evaluated["healthy"],
        "state": evaluated["state"],
        "module_version": module_version,
        "node": evaluated["node"],
        "delay_ms": evaluated["delay_ms"],
        "error": evaluated["error"],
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

fn parse_delay_value(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Bool(_) => None,
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|float_value| float_value as i64)),
        _ => None,
    }
}

fn parse_payload_agent_id(payload: &Value) -> Option<i64> {
    payload
        .get("agent_id")
        .or_else(|| payload.get("client_agent_id"))
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
        })
        .filter(|agent_id| *agent_id > 0)
}

fn mihomo_urls_by_platform() -> Value {
    json!({
        "linux-x64": "https://github.com/MetaCubeX/mihomo/releases/download/v{version}/mihomo-linux-amd64-v{version}.gz",
        "linux-arm64": "https://github.com/MetaCubeX/mihomo/releases/download/v{version}/mihomo-linux-arm64-v{version}.gz",
        "darwin-arm64": "https://github.com/MetaCubeX/mihomo/releases/download/v{version}/mihomo-darwin-arm64-v{version}.gz",
        "darwin-x64": "https://github.com/MetaCubeX/mihomo/releases/download/v{version}/mihomo-darwin-amd64-v{version}.gz",
        "windows-x64": "https://github.com/MetaCubeX/mihomo/releases/download/v{version}/mihomo-windows-amd64-v{version}.zip"
    })
}

pub fn build_router(state: Arc<VpnPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/_internal/manifest", get(internal_manifest))
        .route(
            "/_internal/config/global/serialize",
            post(internal_config_global_serialize),
        )
        .route(
            "/_internal/config/global/validate_and_split",
            post(internal_config_global_validate_and_split),
        )
        .route(
            "/_internal/config/global/after_save",
            post(internal_config_global_after_save),
        )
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
    Json(json!({
        "ok": true,
        "plugin_id": PLUGIN_ID,
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_manifest(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": PLUGIN_ID }));
    Json(manifest).into_response()
}

async fn internal_config_global_serialize(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let raw_config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let raw_secrets = body.get("secrets").cloned().unwrap_or_else(|| json!({}));
    let serialized = serialize_global_config(&raw_config, &raw_secrets);
    Json(json!({ "config": serialized })).into_response()
}

async fn internal_config_global_validate_and_split(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let raw_config = body
        .get("raw_config")
        .or_else(|| body.get("config"))
        .cloned()
        .unwrap_or(Value::Null);
    let existing_config = body
        .get("existing_config")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let existing_secrets = body
        .get("existing_secrets")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match normalize_global_config(&state, &raw_config, &existing_config, &existing_secrets).await {
        Ok((config, secrets)) => {
            Json(json!({ "config": config, "secrets": secrets })).into_response()
        }
        Err(error) => {
            let status = if error.contains("加密") {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::BAD_REQUEST
            };
            error_response(status, error)
        }
    }
}

async fn internal_config_global_after_save(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let raw_config = body.get("config").unwrap_or(&body);
    let config = extract_global_config(raw_config);
    let synced_agent_ids = sync_enabled_agents(&state, &config).await;
    Json(json!({ "ok": true, "synced_agent_ids": synced_agent_ids })).into_response()
}

async fn build_vpn_status_payload(
    state: &VpnPluginState,
    include_subscriptions: bool,
) -> Value {
    let (config, _) = load_config_and_decrypted_secrets(state).await;
    let client_agents = load_vpn_client_agents(state).await;
    let items: Vec<Value> = client_agents
        .iter()
        .map(|agent| {
            let agent_key = agent.id.to_string();
            let delays = state.get_agent_delays(agent.id);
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
    json!({
        "mihomo_version": config.mihomo_version,
        "agents": items,
        "duplicate_node_warnings": warnings
    })
}

async fn get_vpn_status_full(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    Json(build_vpn_status_payload(&state, true).await).into_response()
}

async fn get_vpn_agents(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    Json(build_vpn_status_payload(&state, false).await).into_response()
}

async fn require_vpn_agent(
    state: &VpnPluginState,
    raw_agent_id: &str,
) -> Result<(i64, ClientAgentRow), (StatusCode, String)> {
    let numeric_id = raw_agent_id
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("agents 中的 Agent 标识不合法：{raw_agent_id}"),
            )
        })?;
    let agent = load_single_client_agent(state, numeric_id)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Agent 不存在或已吊销。".to_string()))?;
    if !agent.features.iter().any(|feature| feature == "vpn") {
        return Err((
            StatusCode::BAD_REQUEST,
            "该 Agent 未开启 vpn 功能。".to_string(),
        ));
    }
    Ok((numeric_id, agent))
}

async fn update_agent_vpn(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    let (numeric_id, agent_row) = match require_vpn_agent(&state, &agent_id).await {
        Ok(found) => found,
        Err((status, message)) => return error_response(status, message),
    };
    let Some(payload_map) = payload.as_object() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "请求体必须是 JSON 对象。".to_string(),
        );
    };
    let patch = AgentConfigPatch {
        enabled: payload_map.get("enabled").cloned(),
        selected_node: payload_map.get("selected_node").cloned(),
        inject_for_tasks: payload_map.get("inject_for_tasks").cloned(),
    };
    let (_, updated_entry) = match update_agent_config(&state, numeric_id, &patch).await {
        Ok(updated) => updated,
        Err((status, message)) => return error_response(status, message),
    };

    let synced = trigger_agent_module_sync(&state, numeric_id).await;
    let delays = state.get_agent_delays(numeric_id);
    let mut serialized = serialize_agent_item(&agent_row, Some(&updated_entry), &delays);
    if let Some(object) = serialized.as_object_mut() {
        object.insert("synced".to_string(), json!(synced));
    }
    Json(serialized).into_response()
}

async fn sync_agent_vpn(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    let (numeric_id, agent_row) = match require_vpn_agent(&state, &agent_id).await {
        Ok(found) => found,
        Err((status, message)) => return error_response(status, message),
    };
    if agent_row.status != "ONLINE" {
        return error_response(
            StatusCode::CONFLICT,
            format!("Agent {} 当前离线，无法下发同步。", agent_row.name),
        );
    }
    match trigger_agent_module_sync_strict(&state, numeric_id).await {
        Ok(synced) => Json(json!({ "agent_id": numeric_id, "synced": synced })).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn test_agent_delays(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    let (numeric_id, _) = match require_vpn_agent(&state, &agent_id).await {
        Ok(found) => found,
        Err((status, message)) => return error_response(status, message),
    };
    let (config, decrypted_secrets) = load_config_and_decrypted_secrets(&state).await;
    let agent_config = config.agents.get(&numeric_id.to_string());
    if agent_config.is_none_or(|entry| !entry.enabled) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "该 Agent 未启用 VPN，无法测速。".to_string(),
        );
    }

    let payload: Value = if body.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "请求体必须是合法的 JSON 对象。".to_string(),
                );
            }
        }
    };
    let payload_map = payload.as_object().cloned().unwrap_or_default();

    let explicit_nodes = payload_map
        .get("nodes")
        .is_some_and(|value| !value.is_null());
    let node_names: Vec<String> = if explicit_nodes {
        let Some(raw_nodes) = payload_map.get("nodes").and_then(Value::as_array) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "nodes 必须是节点名称列表。".to_string(),
            );
        };
        let mut names = Vec::with_capacity(raw_nodes.len());
        let mut seen = HashSet::new();
        for item in raw_nodes {
            let Some(name_text) = item.as_str().map(str::trim).filter(|value| !value.is_empty())
            else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "nodes 中的节点名称必须是非空字符串。".to_string(),
                );
            };
            if seen.insert(name_text.to_string()) {
                names.push(name_text.to_string());
            }
        }
        names
    } else {
        let cached_metadata = load_cached_node_metadata(&state).await;
        if !cached_metadata.is_empty() {
            cached_metadata.into_iter().map(|item| item.name).collect()
        } else {
            let decrypted_urls = extract_decrypted_subscription_urls(&config, &decrypted_secrets);
            let decrypted_manual = extract_decrypted_manual_proxies(&decrypted_secrets);
            let nodes = match get_nodes(
                &state,
                &config,
                &decrypted_urls,
                &decrypted_manual,
                false,
            )
            .await
            {
                Ok(loaded) => loaded,
                Err(error) => {
                    return error_response(StatusCode::BAD_GATEWAY, sanitize_error(&error));
                }
            };
            nodes
                .iter()
                .filter_map(|node| node.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        }
    };

    if node_names.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "暂无可测速的节点，请先配置订阅或手填节点并刷新。".to_string(),
        );
    }

    let timeout_ms = match payload_map.get("timeout_ms") {
        None => DEFAULT_DELAY_TEST_TIMEOUT_MS,
        Some(Value::Bool(_)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "timeout_ms 必须是整数毫秒。".to_string(),
            );
        }
        Some(Value::Number(number)) => match number.as_i64() {
            Some(parsed) => parsed,
            None => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "timeout_ms 必须是整数毫秒。".to_string(),
                );
            }
        },
        Some(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "timeout_ms 必须是整数毫秒。".to_string(),
            );
        }
    };
    if !(MIN_DELAY_TEST_TIMEOUT_MS..=MAX_DELAY_TEST_TIMEOUT_MS).contains(&timeout_ms) {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!(
                "timeout_ms 必须在 {MIN_DELAY_TEST_TIMEOUT_MS} 到 {MAX_DELAY_TEST_TIMEOUT_MS} 之间。"
            ),
        );
    }

    let estimated_seconds =
        (node_names.len() as f64 * (timeout_ms as f64 / 1000.0 + 1.0)) as u64 + 5;
    let action_timeout =
        estimated_seconds.clamp(MIN_ACTION_TIMEOUT_SECONDS, MAX_ACTION_TIMEOUT_SECONDS);

    let action_result = match invoke_agent_module_action(
        &state,
        numeric_id,
        MIHOMO_MODULE_ID,
        "test_delays",
        json!({
            "nodes": node_names,
            "test_url": config.health_check_url,
            "timeout_ms": timeout_ms
        }),
        action_timeout,
    )
    .await
    {
        Ok(result) => result,
        Err((status, message)) => return error_response(status, message),
    };

    if action_result.get("ok").and_then(Value::as_bool) == Some(false) {
        let error_message = action_result
            .get("error")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("节点测速失败。");
        return error_response(StatusCode::BAD_GATEWAY, sanitize_error(error_message));
    }

    let raw_delays = action_result
        .get("result")
        .and_then(|result| result.get("delays"))
        .or_else(|| action_result.get("delays"))
        .and_then(Value::as_object);

    let mut measured = BTreeMap::new();
    for name in &node_names {
        let delay = raw_delays.and_then(|map| parse_delay_value(map.get(name)));
        measured.insert(name.clone(), delay);
    }

    if explicit_nodes {
        let mut cached_delays = state.get_agent_delays(numeric_id);
        for (name, delay) in &measured {
            cached_delays.insert(name.clone(), *delay);
        }
        state.set_agent_delays(numeric_id, cached_delays);
    } else {
        state.set_agent_delays(numeric_id, measured.clone());
    }

    Json(json!({ "agent_id": numeric_id, "delays": measured })).into_response()
}

#[derive(Deserialize)]
struct NodesQuery {
    agent_id: Option<String>,
}

async fn list_nodes(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Query(query): Query<NodesQuery>,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }

    let mut delays: BTreeMap<String, Option<i64>> = BTreeMap::new();
    if let Some(raw_agent_id) = query
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        match raw_agent_id.parse::<i64>() {
            Ok(parsed_id) if parsed_id > 0 => {
                delays = state.get_agent_delays(parsed_id);
            }
            _ => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "agent_id 必须是正整数。".to_string(),
                );
            }
        }
    }

    let mut cached_metadata = load_cached_node_metadata(&state).await;
    if cached_metadata.is_empty() {
        let (config, decrypted_secrets) = load_config_and_decrypted_secrets(&state).await;
        let decrypted_urls = extract_decrypted_subscription_urls(&config, &decrypted_secrets);
        let decrypted_manual = extract_decrypted_manual_proxies(&decrypted_secrets);
        if !decrypted_urls.is_empty() || !decrypted_manual.trim().is_empty() {
            let _ = get_nodes(&state, &config, &decrypted_urls, &decrypted_manual, false).await;
            cached_metadata = load_cached_node_metadata(&state).await;
        }
    }
    if cached_metadata.is_empty() && !state.nodes.is_empty() {
        cached_metadata = state.nodes.iter().map(|entry| entry.clone()).collect();
    }

    let items: Vec<Value> = cached_metadata
        .into_iter()
        .map(|metadata| {
            let delay_value = delays
                .get(&metadata.name)
                .and_then(|value| *value)
                .map(|value| json!(value))
                .or_else(|| metadata.delay_ms.map(|value| json!(value)))
                .unwrap_or(Value::Null);
            json!({
                "name": metadata.name,
                "type": metadata.node_type,
                "source": metadata.source,
                "delay_ms": delay_value
            })
        })
        .collect();
    Json(json!({ "nodes": items })).into_response()
}

async fn refresh_subscriptions(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) =
        authenticate_admin_request(state.pool.as_ref(), &state.internal_token, &headers).await
    {
        return error_response(status, message);
    }
    let Ok(_lock_guard) = state.refresh_lock.try_lock() else {
        return error_response(
            StatusCode::CONFLICT,
            "当前已有订阅刷新任务正在执行，请稍后再试。".to_string(),
        );
    };

    let (config, decrypted_secrets) = load_config_and_decrypted_secrets(&state).await;
    let decrypted_urls = extract_decrypted_subscription_urls(&config, &decrypted_secrets);
    let decrypted_manual = extract_decrypted_manual_proxies(&decrypted_secrets);

    let nodes = match get_nodes(&state, &config, &decrypted_urls, &decrypted_manual, true).await {
        Ok(loaded) => loaded,
        Err(error) => {
            return error_response(StatusCode::BAD_GATEWAY, sanitize_error(&error));
        }
    };

    if nodes.is_empty() && config.subscriptions.is_empty() && decrypted_manual.trim().is_empty() {
        clear_node_metadata(&state).await;
    }
    let synced_agent_ids = sync_enabled_agents(&state, &config).await;

    Json(json!({
        "node_count": nodes.len(),
        "synced_agent_ids": synced_agent_ids
    }))
    .into_response()
}

async fn handle_egress_status(state: &VpnPluginState, payload: &Value) -> Response {
    let Some(agent_id) = parse_payload_agent_id(payload) else {
        return Json(evaluate_agent_status(None, None)).into_response();
    };
    let (config, _) = load_config_and_decrypted_secrets(state).await;
    let agent_config = config.agents.get(&agent_id.to_string());
    let agent_row = load_single_client_agent(state, agent_id).await;
    Json(evaluate_agent_status(agent_config, agent_row.as_ref())).into_response()
}

async fn handle_egress_proxy_env(state: &VpnPluginState, payload: &Value) -> Response {
    let Some(agent_id) = parse_payload_agent_id(payload) else {
        return Json(json!({})).into_response();
    };
    let for_task = payload
        .get("for_task")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (config, decrypted_secrets) = load_config_and_decrypted_secrets(state).await;
    let Some(entry) = config.agents.get(&agent_id.to_string()) else {
        return Json(json!({})).into_response();
    };
    if !entry.enabled || (for_task && !entry.inject_for_tasks) {
        return Json(json!({})).into_response();
    }
    let Some(proxy_port) = entry.proxy_port else {
        return Json(json!({})).into_response();
    };
    let agent_secrets = extract_agent_secrets(agent_id, &decrypted_secrets);
    if agent_secrets.proxy_password.is_empty() {
        return Json(json!({})).into_response();
    }
    let site_url = load_site_url(state).await;
    let environment = build_proxy_env_with_auth(
        proxy_port,
        "agent",
        &agent_secrets.proxy_password,
        &config.direct_domains,
        site_url.as_deref(),
    );
    Json(json!(environment)).into_response()
}

async fn handle_get_module_catalog(state: &VpnPluginState) -> Response {
    let (config, _) = load_config_and_decrypted_secrets(state).await;
    Json(json!([
        {
            "id": MIHOMO_MODULE_ID,
            "name": "mihomo 代理核心",
            "kind": "service",
            "source_type": "url",
            "urls_by_platform": mihomo_urls_by_platform(),
            "binary_name": "mihomo",
            "bins": { "mihomo": "mihomo" },
            "entry": MIHOMO_ENTRY,
            "default_version": config.mihomo_version
        }
    ]))
    .into_response()
}

async fn handle_get_module_specs(state: &VpnPluginState, payload: &Value) -> Response {
    let agent = payload.get("agent").unwrap_or(payload);
    let has_vpn_feature = agent
        .get("features")
        .and_then(Value::as_array)
        .is_some_and(|features| {
            features
                .iter()
                .any(|feature| feature.as_str() == Some("vpn"))
        });
    if !has_vpn_feature {
        return Json(json!([])).into_response();
    }
    let Some(agent_id) = agent
        .get("id")
        .or_else(|| agent.get("agent_id"))
        .or_else(|| agent.get("client_agent_id"))
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
        })
        .filter(|value| *value > 0)
    else {
        return Json(json!([])).into_response();
    };

    let (config, decrypted_secrets) = load_config_and_decrypted_secrets(state).await;
    let agent_id_text = agent_id.to_string();
    let Some(agent_config) = config.agents.get(&agent_id_text) else {
        return Json(json!([])).into_response();
    };
    if !agent_config.enabled || config.mihomo_version.is_empty() {
        return Json(json!([])).into_response();
    }
    if agent_config.proxy_port.is_none() || agent_config.controller_port.is_none() {
        return Json(json!([])).into_response();
    }
    let agent_secrets = extract_agent_secrets(agent_id, &decrypted_secrets);
    if agent_secrets.proxy_password.is_empty() || agent_secrets.controller_secret.is_empty() {
        return Json(json!([])).into_response();
    }

    let decrypted_urls = extract_decrypted_subscription_urls(&config, &decrypted_secrets);
    let decrypted_manual = extract_decrypted_manual_proxies(&decrypted_secrets);
    let nodes = match get_nodes(state, &config, &decrypted_urls, &decrypted_manual, false).await {
        Ok(loaded) if !loaded.is_empty() => loaded,
        Ok(_) => return Json(json!([])).into_response(),
        Err(error) => {
            warn!("生成 Agent #{agent_id} mihomo 模块配置时拉取节点失败：{}", sanitize_error(&error));
            return Json(json!([])).into_response();
        }
    };

    let (rendered_yaml, metadata) = match render_for_agent(&config, &agent_secrets, &nodes, agent_id)
    {
        Ok(rendered) => rendered,
        Err(error) => {
            warn!("渲染 Agent #{agent_id} mihomo 配置失败：{error}");
            return Json(json!([])).into_response();
        }
    };

    Json(json!([
        {
            "id": MIHOMO_MODULE_ID,
            "kind": "service",
            "version": config.mihomo_version,
            "requires": [],
            "bins": { "mihomo": "mihomo" },
            "entry": MIHOMO_ENTRY,
            "check": [],
            "config_files": [
                {
                    "path": "config.yaml",
                    "content": rendered_yaml,
                    "mode": "0600",
                    "secret": true
                }
            ],
            "health_probe": {
                "type": "mihomo_controller",
                "controller_url": format!("http://127.0.0.1:{}", metadata.controller_port),
                "secret": agent_secrets.controller_secret,
                "group": PROXY_GROUP_NAME,
                "test_url": config.health_check_url
            }
        }
    ]))
    .into_response()
}

async fn handle_set_module_version(state: &VpnPluginState, payload: &Value) -> Response {
    let module_id = payload
        .get("module_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if module_id != MIHOMO_MODULE_ID {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("不支持更新模块：{module_id}"),
        );
    }
    let version = payload
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let updated_config = match update_mihomo_version(state, version).await {
        Ok(updated) => updated,
        Err((status, message)) => return error_response(status, message),
    };
    sync_enabled_agents(state, &updated_config).await;
    Json(json!({
        "module_id": MIHOMO_MODULE_ID,
        "version": updated_config.mihomo_version
    }))
    .into_response()
}

async fn internal_call_service(
    State(state): State<Arc<VpnPluginState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_internal_token(&headers, &state.internal_token) {
        return error_response(status, message);
    }
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));

    match (service_name.as_str(), method) {
        (EGRESS_SERVICE, "status") => handle_egress_status(&state, &payload).await,
        (EGRESS_SERVICE, "proxy_env") => handle_egress_proxy_env(&state, &payload).await,
        (MODULE_PROVIDER_SERVICE, "get_module_catalog") => handle_get_module_catalog(&state).await,
        (MODULE_PROVIDER_SERVICE, "get_module_specs") => {
            handle_get_module_specs(&state, &payload).await
        }
        (MODULE_PROVIDER_SERVICE, "set_module_version") => {
            handle_set_module_version(&state, &payload).await
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            format!("未知 VPN 跨插件服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests;
