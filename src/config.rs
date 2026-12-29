use std::collections::{BTreeMap, HashSet};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{Rng, RngCore};
use serde_json::{Map, Value, json};
use sqlx::Row;

use crate::subscription::{parse_manual_proxies_yaml, sanitize_error};
use crate::{PLUGIN_ID, VpnPluginState};

pub const SECRET_MASK: &str = "***";
pub const SECRET_KEEP_SENTINEL: &str = "__TN_SECRET_KEEP__";
pub const SUBSCRIPTION_SECRET_PREFIX: &str = "subscription_url:";
pub const MANUAL_PROXIES_SECRET: &str = "manual_proxies";
pub const AGENT_PROXY_PASSWORD_PREFIX: &str = "agent_proxy_password_";
pub const AGENT_CONTROLLER_SECRET_PREFIX: &str = "agent_controller_secret_";
pub const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
pub const PORT_RANGE_START: u16 = 20000;
pub const PORT_RANGE_END: u16 = 49999;
pub const MIN_CONFIGURED_PORT: u16 = 1024;
pub const MAX_CONFIGURED_PORT: u16 = 65535;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredAgentEntry {
    pub enabled: bool,
    pub selected_node: String,
    pub inject_for_tasks: bool,
    pub proxy_port: Option<u16>,
    pub controller_port: Option<u16>,
}

impl StoredAgentEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "selected_node": self.selected_node,
            "inject_for_tasks": self.inject_for_tasks,
            "proxy_port": self.proxy_port,
            "controller_port": self.controller_port
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEntry {
    pub name: String,
    pub refresh_hours: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnGlobalConfig {
    pub mihomo_version: String,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub direct_domains: Vec<String>,
    pub health_check_url: String,
    pub agents: BTreeMap<String, StoredAgentEntry>,
}

impl Default for VpnGlobalConfig {
    fn default() -> Self {
        Self {
            mihomo_version: String::new(),
            subscriptions: Vec::new(),
            direct_domains: Vec::new(),
            health_check_url: DEFAULT_HEALTH_CHECK_URL.to_string(),
            agents: BTreeMap::new(),
        }
    }
}

impl VpnGlobalConfig {
    pub fn to_json(&self) -> Value {
        let subscriptions: Vec<Value> = self
            .subscriptions
            .iter()
            .map(|entry| {
                json!({
                    "name": entry.name,
                    "refresh_hours": entry.refresh_hours
                })
            })
            .collect();
        let mut agents = Map::new();
        for (agent_id, entry) in &self.agents {
            agents.insert(agent_id.clone(), entry.to_json());
        }
        json!({
            "mihomo_version": self.mihomo_version,
            "subscriptions": subscriptions,
            "direct_domains": self.direct_domains,
            "health_check_url": self.health_check_url,
            "agents": Value::Object(agents)
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentSecrets {
    pub proxy_password: String,
    pub controller_secret: String,
}

#[derive(Debug, Clone, Default)]
pub struct AgentConfigPatch {
    pub enabled: Option<Value>,
    pub selected_node: Option<Value>,
    pub inject_for_tasks: Option<Value>,
}

pub fn subscription_secret_key(name: &str) -> String {
    format!("{SUBSCRIPTION_SECRET_PREFIX}{name}")
}

pub fn agent_proxy_password_key(agent_id: &str) -> String {
    format!("{AGENT_PROXY_PASSWORD_PREFIX}{agent_id}")
}

pub fn agent_controller_secret_key(agent_id: &str) -> String {
    format!("{AGENT_CONTROLLER_SECRET_PREFIX}{agent_id}")
}

pub fn default_config_json() -> Value {
    VpnGlobalConfig::default().to_json()
}

fn clean_text_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(other) => other.to_string().trim().to_string(),
    }
}

pub fn validate_http_url(value: &str, field_name: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let tail = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(remainder) = tail else {
        return Err(format!("{field_name} 必须是合法的 http(s) 地址。"));
    };
    if remainder.is_empty()
        || trimmed.chars().any(|character| {
            character.is_whitespace() || matches!(character, '\'' | '"' | '`')
        })
    {
        return Err(format!("{field_name} 必须是合法的 http(s) 地址。"));
    }
    Ok(trimmed.to_string())
}

pub fn validate_node_name(value: &Value, field_name: &str) -> Result<String, String> {
    let Some(text) = value.as_str() else {
        return Err(format!("{field_name} 必须是字符串。"));
    };
    let cleaned = text.trim();
    if cleaned.contains('\0') || cleaned.contains('\r') || cleaned.contains('\n') {
        return Err(format!("{field_name} 不能包含控制字符。"));
    }
    Ok(cleaned.to_string())
}

pub fn validate_mihomo_version(value: &str) -> Result<String, String> {
    let cleaned = value.trim();
    if cleaned.is_empty() {
        return Ok(String::new());
    }
    let bytes = cleaned.as_bytes();
    if bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return Err("mihomo_version 版本号格式不合法。".to_string());
    }
    if !bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
    {
        return Err("mihomo_version 版本号格式不合法。".to_string());
    }
    Ok(cleaned.to_string())
}

fn is_valid_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in labels {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return false;
        }
    }
    true
}

pub fn validate_direct_domains(raw_domains: Option<&Value>) -> Result<Vec<String>, String> {
    match raw_domains {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::String(text)) if text.is_empty() => return Ok(Vec::new()),
        _ => {}
    }
    let Some(items) = raw_domains.and_then(Value::as_array) else {
        return Err("direct_domains 必须是域名列表。".to_string());
    };
    let mut domains = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let cleaned = clean_text_value(Some(item))
            .to_ascii_lowercase()
            .trim_start_matches('.')
            .to_string();
        if cleaned.is_empty() {
            continue;
        }
        if !is_valid_domain(&cleaned) {
            return Err(format!("直连域名格式不合法：{cleaned}"));
        }
        if seen.insert(cleaned.clone()) {
            domains.push(cleaned);
        }
    }
    Ok(domains)
}

pub fn validate_port(value: &Value, field_name: &str) -> Result<Option<u16>, String> {
    if value.is_null() {
        return Ok(None);
    }
    if value.is_boolean() {
        return Err(format!("{field_name} 必须是整数端口。"));
    }
    let Some(port_i64) = value.as_i64() else {
        return Err(format!("{field_name} 必须是整数端口。"));
    };
    if !(i64::from(MIN_CONFIGURED_PORT)..=i64::from(MAX_CONFIGURED_PORT)).contains(&port_i64) {
        return Err(format!(
            "{field_name} 必须在 {MIN_CONFIGURED_PORT} 到 {MAX_CONFIGURED_PORT} 之间。"
        ));
    }
    Ok(Some(port_i64 as u16))
}

pub fn validate_agent_id_key(raw_key: &str) -> Result<String, String> {
    let key = raw_key.trim();
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("agents 中的 Agent 标识不合法：{raw_key}"));
    }
    let Ok(numeric) = key.parse::<i64>() else {
        return Err(format!("agents 中的 Agent 标识不合法：{raw_key}"));
    };
    if numeric <= 0 || numeric.to_string() != key {
        return Err(format!("agents 中的 Agent 标识不合法：{raw_key}"));
    }
    Ok(key.to_string())
}

pub fn extract_global_config(raw: &Value) -> VpnGlobalConfig {
    let mihomo_version = clean_text_value(raw.get("mihomo_version"));
    let raw_health_url = clean_text_value(raw.get("health_check_url"));
    let health_check_url = if raw_health_url.is_empty() {
        DEFAULT_HEALTH_CHECK_URL.to_string()
    } else {
        raw_health_url
    };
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
        for (raw_key, value) in raw_agents {
            let trimmed_key = raw_key.trim();
            if let Ok(parsed_id) = trimmed_key.parse::<i64>()
                && parsed_id > 0
                && value.is_object()
            {
                agents.insert(
                    parsed_id.to_string(),
                    StoredAgentEntry {
                        enabled: value
                            .get("enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        selected_node: clean_text_value(value.get("selected_node")),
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
    VpnGlobalConfig {
        mihomo_version,
        subscriptions,
        direct_domains,
        health_check_url,
        agents,
    }
}

fn collect_used_ports(agents: &BTreeMap<String, StoredAgentEntry>) -> HashSet<u16> {
    let mut used = HashSet::new();
    for entry in agents.values() {
        if let Some(port) = entry.proxy_port {
            used.insert(port);
        }
        if let Some(port) = entry.controller_port {
            used.insert(port);
        }
    }
    used
}

pub fn allocate_port(used_ports: &mut HashSet<u16>) -> Result<u16, String> {
    let span = usize::from(PORT_RANGE_END - PORT_RANGE_START) + 1;
    if used_ports.len() >= span {
        return Err("可用本地代理端口范围已耗尽。".to_string());
    }
    let mut generator = rand::thread_rng();
    loop {
        let candidate = generator.gen_range(PORT_RANGE_START..=PORT_RANGE_END);
        if used_ports.insert(candidate) {
            return Ok(candidate);
        }
    }
}

fn generate_random_secret() -> String {
    let mut random_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut random_bytes);
    URL_SAFE_NO_PAD.encode(random_bytes)
}

fn normalize_agent_entry(
    agent_id_text: &str,
    raw_entry: &Value,
    existing_entry: &StoredAgentEntry,
) -> Result<StoredAgentEntry, String> {
    let Some(object) = raw_entry.as_object() else {
        return Err(format!("agents[{agent_id_text}] 必须是对象。"));
    };

    let enabled = match object.get("enabled") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("agents[{agent_id_text}].enabled 必须是布尔值。"))?,
        None => existing_entry.enabled,
    };
    let inject_for_tasks = match object.get("inject_for_tasks") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("agents[{agent_id_text}].inject_for_tasks 必须是布尔值。"))?,
        None => existing_entry.inject_for_tasks,
    };
    let selected_node = match object.get("selected_node") {
        Some(value) => validate_node_name(value, &format!("agents[{agent_id_text}].selected_node"))?,
        None => existing_entry.selected_node.clone(),
    };
    let proxy_port = match object.get("proxy_port") {
        Some(value) if !value.is_null() => {
            validate_port(value, &format!("agents[{agent_id_text}].proxy_port"))?
        }
        _ => existing_entry.proxy_port,
    };
    let controller_port = match object.get("controller_port") {
        Some(value) if !value.is_null() => validate_port(
            value,
            &format!("agents[{agent_id_text}].controller_port"),
        )?,
        _ => existing_entry.controller_port,
    };
    if let (Some(proxy), Some(controller)) = (proxy_port, controller_port)
        && proxy == controller
    {
        return Err(format!(
            "agents[{agent_id_text}] 的代理端口与控制端口不能相同。"
        ));
    }

    Ok(StoredAgentEntry {
        enabled,
        selected_node,
        inject_for_tasks,
        proxy_port,
        controller_port,
    })
}

fn attach_internal_token(
    request: reqwest::RequestBuilder,
    internal_token: &str,
) -> reqwest::RequestBuilder {
    let trimmed = internal_token.trim();
    if trimmed.is_empty() {
        request
    } else {
        request.header("x-tasknexus-plugin-token", trimmed)
    }
}

pub async fn encrypt_via_host(state: &VpnPluginState, plaintext: &str) -> Result<String, String> {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/encrypt", state.host_url);
    let response = attach_internal_token(state.http_client.post(&url), &state.internal_token)
        .json(&json!({ "plaintext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主加密服务失败：{}", sanitize_error(&error.to_string())))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主加密服务返回异常状态（HTTP {}），已拒绝明文存储。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主加密服务响应失败：{error}"))?;
    let ciphertext = parsed
        .get("ciphertext")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "宿主加密服务未返回有效密文，已拒绝明文存储。".to_string())?;
    Ok(ciphertext.to_string())
}

pub async fn decrypt_via_host(state: &VpnPluginState, ciphertext: &str) -> Result<String, String> {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/decrypt", state.host_url);
    let response = attach_internal_token(state.http_client.post(&url), &state.internal_token)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主解密服务失败：{}", sanitize_error(&error.to_string())))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主解密服务返回异常状态（HTTP {}）。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主解密服务响应失败：{error}"))?;
    let plaintext = parsed
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or_else(|| "宿主解密服务未返回有效明文。".to_string())?;
    Ok(plaintext.trim().to_string())
}

async fn ensure_agent_credentials(
    state: &VpnPluginState,
    agent_id_text: &str,
    entry: &mut StoredAgentEntry,
    next_secrets: &mut Map<String, Value>,
    existing_secrets: &Map<String, Value>,
    used_ports: &mut HashSet<u16>,
) -> Result<(), String> {
    let password_key = agent_proxy_password_key(agent_id_text);
    let controller_key = agent_controller_secret_key(agent_id_text);

    if let Some(preserved_password) = existing_secrets
        .get(&password_key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        next_secrets.insert(
            password_key.clone(),
            Value::String(preserved_password.to_string()),
        );
    }
    if let Some(preserved_controller) = existing_secrets
        .get(&controller_key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        next_secrets.insert(
            controller_key.clone(),
            Value::String(preserved_controller.to_string()),
        );
    }

    if !entry.enabled {
        return Ok(());
    }

    if entry.proxy_port.is_none() {
        entry.proxy_port = Some(allocate_port(used_ports)?);
    }
    if entry.controller_port.is_none() {
        entry.controller_port = Some(allocate_port(used_ports)?);
    }
    if !next_secrets.contains_key(&password_key) {
        let encrypted = encrypt_via_host(state, &generate_random_secret()).await?;
        next_secrets.insert(password_key, Value::String(encrypted));
    }
    if !next_secrets.contains_key(&controller_key) {
        let encrypted = encrypt_via_host(state, &generate_random_secret()).await?;
        next_secrets.insert(controller_key, Value::String(encrypted));
    }
    Ok(())
}

pub async fn normalize_global_config(
    state: &VpnPluginState,
    raw_config: &Value,
    existing_config: &Value,
    existing_secrets: &Value,
) -> Result<(Value, Value), String> {
    let Some(raw_object) = raw_config.as_object() else {
        return Err("VPN 配置必须是对象。".to_string());
    };
    let existing = extract_global_config(existing_config);
    let stored_secrets = existing_secrets.as_object().cloned().unwrap_or_default();

    let raw_version = match raw_object.get("mihomo_version") {
        Some(value) => clean_text_value(Some(value)),
        None => existing.mihomo_version.clone(),
    };
    let mihomo_version = validate_mihomo_version(&raw_version)?;

    let raw_health = clean_text_value(raw_object.get("health_check_url"));
    let health_check_url = if raw_health.is_empty() {
        DEFAULT_HEALTH_CHECK_URL.to_string()
    } else {
        raw_health
    };
    validate_http_url(&health_check_url, "health_check_url")?;

    let direct_domains = validate_direct_domains(raw_object.get("direct_domains"))?;

    let raw_subscriptions = match raw_object.get("subscriptions") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err("subscriptions 必须是列表。".to_string()),
    };

    let mut subscriptions = Vec::with_capacity(raw_subscriptions.len());
    let mut next_secrets = Map::new();
    let mut seen_names = HashSet::new();

    for (index, item) in raw_subscriptions.iter().enumerate() {
        let Some(item_object) = item.as_object() else {
            return Err(format!("subscriptions[{index}] 必须是对象。"));
        };
        let name = clean_text_value(item_object.get("name"));
        if name.is_empty()
            || name.chars().count() > 64
            || name.contains('\0')
            || name.contains('\r')
            || name.contains('\n')
            || name.contains('/')
        {
            return Err(format!(
                "subscriptions[{index}].name 不合法（长度 1-64，不能含 '/' 或控制字符）。"
            ));
        }
        if !seen_names.insert(name.clone()) {
            return Err(format!("订阅名称重复：{name}。"));
        }

        let refresh_hours = match item_object.get("refresh_hours") {
            None | Some(Value::Null) => 12i64,
            Some(Value::Bool(_)) => {
                return Err(format!("订阅 {name} 的刷新周期必须在 1 到 168 小时之间。"));
            }
            Some(Value::Number(number)) => number
                .as_i64()
                .ok_or_else(|| format!("订阅 {name} 的刷新周期必须是整数。"))?,
            Some(Value::String(text)) => text
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("订阅 {name} 的刷新周期必须是整数。"))?,
            Some(_) => return Err(format!("订阅 {name} 的刷新周期必须是整数。")),
        };
        if !(1..=168).contains(&refresh_hours) {
            return Err(format!("订阅 {name} 的刷新周期必须在 1 到 168 小时之间。"));
        }

        let secret_key = subscription_secret_key(&name);
        let raw_url_value = item_object.get("url");
        let keep_existing = match raw_url_value {
            None => true,
            Some(Value::String(text)) => {
                text == SECRET_MASK || text == SECRET_KEEP_SENTINEL
            }
            _ => false,
        };
        if keep_existing {
            let preserved = stored_secrets
                .get(&secret_key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("订阅 {name} 缺少订阅地址。"))?;
            next_secrets.insert(secret_key, Value::String(preserved.to_string()));
        } else {
            let url_text = clean_text_value(raw_url_value);
            if url_text.is_empty() {
                return Err(format!("订阅 {name} 的地址不能为空。"));
            }
            validate_http_url(&url_text, &format!("订阅 {name} 的地址"))?;
            let encrypted = encrypt_via_host(state, &url_text).await?;
            next_secrets.insert(secret_key, Value::String(encrypted));
        }

        subscriptions.push(SubscriptionEntry {
            name,
            refresh_hours,
        });
    }

    let raw_manual_value = raw_object.get("manual_proxies");
    let keep_manual = match raw_manual_value {
        None => true,
        Some(Value::String(text)) => text == SECRET_MASK || text == SECRET_KEEP_SENTINEL,
        _ => false,
    };
    if keep_manual {
        if let Some(preserved_manual) = stored_secrets
            .get(MANUAL_PROXIES_SECRET)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            next_secrets.insert(
                MANUAL_PROXIES_SECRET.to_string(),
                Value::String(preserved_manual.to_string()),
            );
        }
    } else {
        let manual_text = clean_text_value(raw_manual_value);
        if !manual_text.is_empty() {
            parse_manual_proxies_yaml(&manual_text)?;
            let encrypted = encrypt_via_host(state, &manual_text).await?;
            next_secrets.insert(MANUAL_PROXIES_SECRET.to_string(), Value::String(encrypted));
        }
    }

    let normalized_agents = if let Some(raw_agents_value) = raw_object.get("agents") {
        let Some(raw_agents_map) = raw_agents_value.as_object() else {
            return Err("agents 必须是对象。".to_string());
        };
        let mut next_agents = BTreeMap::new();
        for (raw_key, raw_entry) in raw_agents_map {
            let agent_id_text = validate_agent_id_key(raw_key)?;
            let previous_entry = existing
                .agents
                .get(&agent_id_text)
                .cloned()
                .unwrap_or_default();
            let normalized_entry = normalize_agent_entry(&agent_id_text, raw_entry, &previous_entry)?;
            next_agents.insert(agent_id_text, normalized_entry);
        }
        let mut used_ports = collect_used_ports(&next_agents);
        for (agent_id_text, entry) in &mut next_agents {
            ensure_agent_credentials(
                state,
                agent_id_text,
                entry,
                &mut next_secrets,
                &stored_secrets,
                &mut used_ports,
            )
            .await?;
        }
        next_agents
    } else {
        for (key, value) in &stored_secrets {
            if (key.starts_with(AGENT_PROXY_PASSWORD_PREFIX)
                || key.starts_with(AGENT_CONTROLLER_SECRET_PREFIX))
                && value.as_str().is_some_and(|text| !text.is_empty())
            {
                next_secrets.insert(key.clone(), value.clone());
            }
        }
        existing.agents
    };

    let normalized = VpnGlobalConfig {
        mihomo_version,
        subscriptions,
        direct_domains,
        health_check_url,
        agents: normalized_agents,
    };

    Ok((normalized.to_json(), Value::Object(next_secrets)))
}

pub fn serialize_global_config(config: &Value, encrypted_secrets: &Value) -> Value {
    let stored = extract_global_config(config);
    let subscriptions: Vec<Value> = stored
        .subscriptions
        .iter()
        .map(|item| {
            let has_url = encrypted_secrets
                .get(subscription_secret_key(&item.name))
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty());
            json!({
                "name": item.name,
                "url": if has_url { SECRET_MASK } else { "" },
                "refresh_hours": item.refresh_hours
            })
        })
        .collect();

    let mut agents = Map::new();
    for (agent_id_text, entry) in &stored.agents {
        agents.insert(agent_id_text.clone(), entry.to_json());
    }

    let has_manual = encrypted_secrets
        .get(MANUAL_PROXIES_SECRET)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());

    json!({
        "mihomo_version": stored.mihomo_version,
        "subscriptions": subscriptions,
        "manual_proxies": if has_manual { SECRET_MASK } else { "" },
        "direct_domains": stored.direct_domains,
        "health_check_url": stored.health_check_url,
        "agents": Value::Object(agents)
    })
}

async fn decrypt_secret_map(state: &VpnPluginState, raw_secrets: &Value) -> Value {
    let mut decrypted_map = Map::new();
    if let Some(map) = raw_secrets.as_object() {
        for (key, value) in map {
            if let Some(ciphertext) = value.as_str()
                && !ciphertext.trim().is_empty()
                && let Ok(plain) = decrypt_via_host(state, ciphertext).await
            {
                decrypted_map.insert(key.clone(), Value::String(plain));
            }
        }
    }
    Value::Object(decrypted_map)
}

pub async fn load_config_and_decrypted_secrets(state: &VpnPluginState) -> (VpnGlobalConfig, Value) {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = attach_internal_token(
        state.http_client.get(&host_config_url),
        &state.internal_token,
    )
    .send()
    .await
        && response.status().is_success()
        && let Ok(parsed) = response.json::<Value>().await
    {
        let config_value = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
        let secrets_value = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
        let has_data = config_value.as_object().is_some_and(|map| !map.is_empty())
            || secrets_value.as_object().is_some_and(|map| !map.is_empty());
        if has_data {
            return (extract_global_config(&config_value), secrets_value);
        }
    }

    if let Some(pool) = &state.pool
        && let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
    {
        let config_value: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
        let raw_secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
        let decrypted = decrypt_secret_map(state, &raw_secrets).await;
        return (extract_global_config(&config_value), decrypted);
    }

    let memory_config = state.memory_config.read().await.clone();
    let memory_secrets = state.memory_secrets.read().await.clone();
    let has_memory_data = memory_config.as_object().is_some_and(|map| !map.is_empty())
        || memory_secrets.as_object().is_some_and(|map| !map.is_empty());
    if has_memory_data {
        let decrypted = decrypt_secret_map(state, &memory_secrets).await;
        return (extract_global_config(&memory_config), decrypted);
    }

    let fallback_version = state.mihomo_version.read().await.clone();
    (
        VpnGlobalConfig {
            mihomo_version: fallback_version,
            ..VpnGlobalConfig::default()
        },
        json!({}),
    )
}

pub fn extract_decrypted_subscription_urls(
    config: &VpnGlobalConfig,
    decrypted_secrets: &Value,
) -> BTreeMap<String, String> {
    let mut urls = BTreeMap::new();
    for subscription in &config.subscriptions {
        let key = subscription_secret_key(&subscription.name);
        if let Some(url) = decrypted_secrets
            .get(&key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            urls.insert(subscription.name.clone(), url.to_string());
        }
    }
    urls
}

pub fn extract_decrypted_manual_proxies(decrypted_secrets: &Value) -> String {
    decrypted_secrets
        .get(MANUAL_PROXIES_SECRET)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn extract_agent_secrets(agent_id: i64, decrypted_secrets: &Value) -> AgentSecrets {
    let agent_id_text = agent_id.to_string();
    AgentSecrets {
        proxy_password: decrypted_secrets
            .get(agent_proxy_password_key(&agent_id_text))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        controller_secret: decrypted_secrets
            .get(agent_controller_secret_key(&agent_id_text))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
    }
}

pub async fn load_site_url(state: &VpnPluginState) -> Option<String> {
    if let Some(configured) = state
        .site_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(configured.trim_end_matches('/').to_string());
    }
    if let Some(pool) = &state.pool
        && let Ok(Some(config)) = sqlx::query_scalar::<_, Value>(
            "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
        )
        .fetch_optional(pool)
        .await
        && let Some(raw_site_url) = config
            .pointer("/site/site_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    {
        return Some(raw_site_url.trim_end_matches('/').to_string());
    }
    None
}

async fn apply_agent_patch_to_values(
    state: &VpnPluginState,
    agent_id_text: &str,
    patch: &AgentConfigPatch,
    current_config_value: &Value,
    current_secrets_value: &Value,
) -> Result<(VpnGlobalConfig, StoredAgentEntry, Value, Value), (StatusCode, String)> {
    let mut current_config = extract_global_config(current_config_value);
    let mut patch_map = Map::new();
    if let Some(enabled) = &patch.enabled {
        patch_map.insert("enabled".to_string(), enabled.clone());
    }
    if let Some(selected_node) = &patch.selected_node {
        patch_map.insert("selected_node".to_string(), selected_node.clone());
    }
    if let Some(inject_for_tasks) = &patch.inject_for_tasks {
        patch_map.insert("inject_for_tasks".to_string(), inject_for_tasks.clone());
    }

    let existing_entry = current_config
        .agents
        .get(agent_id_text)
        .cloned()
        .unwrap_or_default();
    let mut updated_entry = normalize_agent_entry(
        agent_id_text,
        &Value::Object(patch_map),
        &existing_entry,
    )
    .map_err(|error| (StatusCode::BAD_REQUEST, error))?;

    let mut used_ports = collect_used_ports(&current_config.agents);
    let stored_secrets = current_secrets_value.as_object().cloned().unwrap_or_default();
    let mut next_secrets = stored_secrets.clone();
    ensure_agent_credentials(
        state,
        agent_id_text,
        &mut updated_entry,
        &mut next_secrets,
        &stored_secrets,
        &mut used_ports,
    )
    .await
    .map_err(|error| {
        let status = if error.contains("加密") {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, error)
    })?;

    current_config
        .agents
        .insert(agent_id_text.to_string(), updated_entry.clone());
    let next_config_json = current_config.to_json();
    let next_secrets_json = Value::Object(next_secrets);
    Ok((
        current_config,
        updated_entry,
        next_config_json,
        next_secrets_json,
    ))
}

pub async fn update_agent_config(
    state: &VpnPluginState,
    agent_id: i64,
    patch: &AgentConfigPatch,
) -> Result<(VpnGlobalConfig, StoredAgentEntry), (StatusCode, String)> {
    let agent_id_text = validate_agent_id_key(&agent_id.to_string())
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;

    if let Some(pool) = &state.pool {
        let mut transaction = pool.begin().await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("开启 VPN 配置事务失败：{error}"),
            )
        })?;

        sqlx::query(
            "INSERT INTO public.plugin_system_pluginglobalconfig
             (plugin_id, config, secrets, created_at, updated_at)
             VALUES ($1, $2, '{}'::jsonb, NOW(), NOW())
             ON CONFLICT (plugin_id) DO NOTHING",
        )
        .bind(PLUGIN_ID)
        .bind(default_config_json())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("初始化 VPN 全局配置记录失败：{error}"),
            )
        })?;

        let locked_row = sqlx::query(
            "SELECT config, secrets
             FROM public.plugin_system_pluginglobalconfig
             WHERE plugin_id = $1
             FOR UPDATE",
        )
        .bind(PLUGIN_ID)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("锁定 VPN 全局配置记录失败：{error}"),
            )
        })?;

        let current_config_value: Value = locked_row.try_get("config").unwrap_or_else(|_| json!({}));
        let current_secrets_value: Value =
            locked_row.try_get("secrets").unwrap_or_else(|_| json!({}));

        let (updated_config, updated_entry, next_config_json, next_secrets_json) =
            apply_agent_patch_to_values(
                state,
                &agent_id_text,
                patch,
                &current_config_value,
                &current_secrets_value,
            )
            .await?;

        sqlx::query(
            "UPDATE public.plugin_system_pluginglobalconfig
             SET config = $2, secrets = $3, updated_at = NOW()
             WHERE plugin_id = $1",
        )
        .bind(PLUGIN_ID)
        .bind(&next_config_json)
        .bind(&next_secrets_json)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("保存 VPN Agent 配置失败：{error}"),
            )
        })?;

        transaction.commit().await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("提交 VPN Agent 配置事务失败：{error}"),
            )
        })?;

        return Ok((updated_config, updated_entry));
    }

    let _guard = state.memory_write_lock.lock().await;
    let current_config_value = state.memory_config.read().await.clone();
    let current_secrets_value = state.memory_secrets.read().await.clone();
    let (updated_config, updated_entry, next_config_json, next_secrets_json) =
        apply_agent_patch_to_values(
            state,
            &agent_id_text,
            patch,
            &current_config_value,
            &current_secrets_value,
        )
        .await?;
    *state.memory_config.write().await = next_config_json;
    *state.memory_secrets.write().await = next_secrets_json;
    Ok((updated_config, updated_entry))
}

pub async fn update_mihomo_version(
    state: &VpnPluginState,
    version: &str,
) -> Result<VpnGlobalConfig, (StatusCode, String)> {
    let cleaned_version = validate_mihomo_version(version)
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;

    if let Some(pool) = &state.pool {
        let mut transaction = pool.begin().await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("开启 VPN 版本更新事务失败：{error}"),
            )
        })?;

        sqlx::query(
            "INSERT INTO public.plugin_system_pluginglobalconfig
             (plugin_id, config, secrets, created_at, updated_at)
             VALUES ($1, $2, '{}'::jsonb, NOW(), NOW())
             ON CONFLICT (plugin_id) DO NOTHING",
        )
        .bind(PLUGIN_ID)
        .bind(default_config_json())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("初始化 VPN 全局配置记录失败：{error}"),
            )
        })?;

        let locked_row = sqlx::query(
            "SELECT config
             FROM public.plugin_system_pluginglobalconfig
             WHERE plugin_id = $1
             FOR UPDATE",
        )
        .bind(PLUGIN_ID)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("锁定 VPN 全局配置记录失败：{error}"),
            )
        })?;

        let current_config_value: Value = locked_row.try_get("config").unwrap_or_else(|_| json!({}));
        let mut current_config = extract_global_config(&current_config_value);
        current_config.mihomo_version = cleaned_version;
        let next_config_json = current_config.to_json();

        sqlx::query(
            "UPDATE public.plugin_system_pluginglobalconfig
             SET config = $2, updated_at = NOW()
             WHERE plugin_id = $1",
        )
        .bind(PLUGIN_ID)
        .bind(&next_config_json)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("更新 mihomo 版本配置失败：{error}"),
            )
        })?;

        transaction.commit().await.map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("提交 mihomo 版本更新事务失败：{error}"),
            )
        })?;

        return Ok(current_config);
    }

    let _guard = state.memory_write_lock.lock().await;
    let current_config_value = state.memory_config.read().await.clone();
    let mut current_config = extract_global_config(&current_config_value);
    current_config.mihomo_version = cleaned_version.clone();
    *state.memory_config.write().await = current_config.to_json();
    *state.mihomo_version.write().await = cleaned_version;
    Ok(current_config)
}
