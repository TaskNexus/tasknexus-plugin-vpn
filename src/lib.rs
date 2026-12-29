use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::{get, patch, post},
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const MODULE_PROVIDER_SERVICE: &str = "agent.module_provider.vpn";
pub const EGRESS_SERVICE: &str = "vpn.egress";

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
    pub node_type: String,
    pub source: String,
    pub delay_ms: Option<u32>,
}

pub struct VpnPluginState {
    pub data_dir: Option<PathBuf>,
    pub mihomo_version: tokio::sync::RwLock<String>,
    pub agents: DashMap<String, VpnAgentConfig>,
    pub nodes: DashMap<String, VpnNodeEntry>,
}

impl Default for VpnPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl VpnPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            mihomo_version: tokio::sync::RwLock::new("1.19.1".to_string()),
            agents: DashMap::new(),
            nodes: DashMap::new(),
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

pub fn build_router(state: Arc<VpnPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/api/vpn/status", get(get_vpn_status))
        .route("/api/vpn/agents", get(get_vpn_status))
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
    Json(json!({ "ok": true, "plugin_id": "vpn", "version": "0.4.1" }))
}

async fn get_vpn_status(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
    let version = state.mihomo_version.read().await.clone();
    let agents: Vec<VpnAgentConfig> = state.agents.iter().map(|entry| entry.clone()).collect();
    Json(json!({
        "mihomo_version": version,
        "agents": agents,
        "duplicate_node_warnings": []
    }))
}

async fn update_agent_vpn(
    State(state): State<Arc<VpnPluginState>>,
    Path(agent_id): Path<String>,
    Json(payload): Json<Value>,
) -> Json<Value> {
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
    Json(output)
}

async fn sync_agent_vpn(Path(agent_id): Path<String>) -> Json<Value> {
    Json(json!({ "agent_id": agent_id, "synced": true }))
}

async fn test_agent_delays(Path(agent_id): Path<String>) -> Json<Value> {
    Json(json!({ "agent_id": agent_id, "delays": {} }))
}

async fn list_nodes(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
    let items: Vec<VpnNodeEntry> = state.nodes.iter().map(|entry| entry.clone()).collect();
    Json(json!({ "nodes": items }))
}

async fn refresh_subscriptions(State(state): State<Arc<VpnPluginState>>) -> Json<Value> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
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

    #[tokio::test]
    async fn updates_agent_vpn_and_returns_status() {
        let state = Arc::new(VpnPluginState::default());
        let service = build_service(state);

        let patch_res = service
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
        assert_eq!(patch_res.status(), StatusCode::OK);

        let status_res = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vpn/status/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(status_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["agents"][0]["selected_node"], json!("sg-01"));
    }
}
