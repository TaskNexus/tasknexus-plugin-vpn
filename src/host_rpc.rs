use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::VpnPluginState;
use crate::config::VpnGlobalConfig;
use crate::subscription::sanitize_error;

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

pub async fn trigger_agent_module_sync_strict(
    state: &VpnPluginState,
    agent_id: i64,
) -> Result<bool, (StatusCode, String)> {
    let url = format!(
        "{}/_internal/host/client-agents/{agent_id}/modules-sync",
        state.host_url
    );
    let response = attach_internal_token(state.http_client.post(&url), &state.internal_token)
        .json(&json!({}))
        .send()
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                sanitize_error(&format!("调用宿主模块同步接口失败：{error}")),
            )
        })?;

    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
    if status.is_success() {
        let synced = parsed
            .get("dispatched")
            .or_else(|| parsed.get("synced"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        return Ok(synced);
    }

    let message = parsed
        .get("error")
        .or_else(|| parsed.get("detail"))
        .and_then(Value::as_str)
        .map(sanitize_error)
        .unwrap_or_else(|| format!("宿主模块同步接口返回异常状态（HTTP {}）。", status.as_u16()));

    let mapped_status = match status.as_u16() {
        404 => StatusCode::NOT_FOUND,
        409 => StatusCode::CONFLICT,
        504 => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    Err((mapped_status, message))
}

pub async fn trigger_agent_module_sync(state: &VpnPluginState, agent_id: i64) -> bool {
    matches!(trigger_agent_module_sync_strict(state, agent_id).await, Ok(true))
}

pub async fn sync_enabled_agents(state: &VpnPluginState, config: &VpnGlobalConfig) -> Vec<i64> {
    let mut synced = Vec::new();
    for (agent_id_text, entry) in &config.agents {
        if !entry.enabled {
            continue;
        }
        let Ok(agent_id) = agent_id_text.parse::<i64>() else {
            continue;
        };
        if trigger_agent_module_sync(state, agent_id).await {
            synced.push(agent_id);
        }
    }
    synced
}

pub async fn invoke_agent_module_action(
    state: &VpnPluginState,
    agent_id: i64,
    module_id: &str,
    action: &str,
    parameters: Value,
    timeout_seconds: u64,
) -> Result<Value, (StatusCode, String)> {
    let url = format!(
        "{}/_internal/host/client-agents/{agent_id}/module-action",
        state.host_url
    );
    let response = attach_internal_token(state.http_client.post(&url), &state.internal_token)
        .timeout(Duration::from_secs(timeout_seconds.saturating_add(5)))
        .json(&json!({
            "module_id": module_id,
            "action": action,
            "params": parameters,
            "timeout_seconds": timeout_seconds
        }))
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!("等待 Agent #{agent_id} 执行模块动作 {module_id}.{action} 超时。"),
                )
            } else {
                (
                    StatusCode::BAD_GATEWAY,
                    sanitize_error(&format!("调用宿主模块动作接口失败：{error}")),
                )
            }
        })?;

    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or_else(|_| json!({}));
    if status.is_success() {
        return Ok(parsed);
    }

    let message = parsed
        .get("error")
        .or_else(|| parsed.get("detail"))
        .and_then(Value::as_str)
        .map(sanitize_error)
        .unwrap_or_else(|| format!("宿主模块动作接口返回异常状态（HTTP {}）。", status.as_u16()));

    let mapped_status = match status.as_u16() {
        400 => StatusCode::BAD_REQUEST,
        404 => StatusCode::NOT_FOUND,
        409 => StatusCode::CONFLICT,
        504 => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    Err((mapped_status, message))
}
