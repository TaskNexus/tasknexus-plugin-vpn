use std::collections::{HashMap, HashSet};

use axum::http::{HeaderMap, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use sqlx::{PgPool, Row};

use crate::PLUGIN_ID;

pub const VPN_MANAGE_ACTION: &str = "vpn.manage";
const PLATFORM_PLUGIN_MANAGE_ACTION: &str = "platform.plugin_manage";
const DEFAULT_VPN_MANAGE_ROLE: &str = "MAINTAINER";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub id: i64,
    pub username: String,
    pub platform_role: String,
    pub is_superuser: bool,
}

impl AuthenticatedCaller {
    pub fn is_platform_owner(&self) -> bool {
        self.is_superuser
            || matches!(
                self.platform_role.trim().to_ascii_uppercase().as_str(),
                "OWNER" | "SUPER_ADMIN"
            )
    }
}

#[derive(Debug, Clone, Default)]
pub struct PluginActionRule {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
}

impl PluginActionRule {
    pub fn is_configured(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PluginAccessPolicy {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
    pub action_permissions: HashMap<String, PluginActionRule>,
}

pub fn decode_header_value(raw: &str) -> String {
    percent_decode_str(raw.trim())
        .decode_utf8_lossy()
        .into_owned()
}

pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left_byte, &right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

pub fn verify_internal_token(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "未配置插件内部鉴权令牌，拒绝访问内部接口。".to_string(),
        ));
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equal(provided.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "插件内部鉴权令牌缺失或校验失败。".to_string(),
        ));
    }
    Ok(())
}

pub fn verify_proxy_token_if_configured(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    if expected_token.trim().is_empty() {
        return Ok(());
    }
    verify_internal_token(headers, expected_token)
}

pub fn extract_header_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|user_id| *user_id > 0)
}

pub fn extract_header_username(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .map(decode_header_value)
        .unwrap_or_default()
}

pub fn extract_header_role(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-role")
        .or_else(|| headers.get("x-tasknexus-platform-role"))
        .and_then(|value| value.to_str().ok())
        .map(decode_header_value)
        .map(|role| role.trim().to_ascii_uppercase())
        .unwrap_or_default()
}

pub fn role_rank(role: &str) -> i32 {
    match role.trim().to_ascii_uppercase().as_str() {
        "REPORTER" => 0,
        "DEVELOPER" => 1,
        "MAINTAINER" => 2,
        "OWNER" | "SUPER_ADMIN" => 3,
        _ => -1,
    }
}

fn parse_role_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|role| role.trim().to_ascii_uppercase())
                .filter(|role| !role.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_user_id_set(value: &Value) -> HashSet<i64> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|entry| {
                    entry
                        .as_i64()
                        .or_else(|| entry.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
                })
                .filter(|user_id| *user_id > 0)
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_access_policy(
    allowed_roles: &Value,
    allowed_user_ids: &Value,
    action_permissions: &Value,
) -> PluginAccessPolicy {
    let mut rules = HashMap::new();
    if let Some(entries) = action_permissions.as_object() {
        for (action_key, rule_value) in entries {
            if let Some(rule_object) = rule_value.as_object() {
                let rule = PluginActionRule {
                    allowed_roles: rule_object
                        .get("allowed_roles")
                        .map(parse_role_list)
                        .unwrap_or_default(),
                    allowed_user_ids: rule_object
                        .get("allowed_user_ids")
                        .map(parse_user_id_set)
                        .unwrap_or_default(),
                };
                if rule.is_configured() {
                    rules.insert(action_key.trim().to_string(), rule);
                }
            }
        }
    }
    PluginAccessPolicy {
        allowed_roles: parse_role_list(allowed_roles),
        allowed_user_ids: parse_user_id_set(allowed_user_ids),
        action_permissions: rules,
    }
}

pub fn evaluate_vpn_manage_permission(
    caller: &AuthenticatedCaller,
    policy: &PluginAccessPolicy,
    platform_matrix_override: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if caller.is_platform_owner() {
        return Ok(());
    }

    let plugin_restricted =
        !policy.allowed_roles.is_empty() || !policy.allowed_user_ids.is_empty();
    if plugin_restricted {
        let user_allowed = policy.allowed_user_ids.contains(&caller.id);
        let role_allowed = policy
            .allowed_roles
            .iter()
            .any(|role| role.eq_ignore_ascii_case(&caller.platform_role));
        if !user_allowed && !role_allowed {
            return Err((
                StatusCode::FORBIDDEN,
                "当前用户无权访问 VPN 出口插件。".to_string(),
            ));
        }
    }

    if let Some(action_rule) = policy.action_permissions.get(VPN_MANAGE_ACTION)
        && action_rule.is_configured()
    {
        let user_allowed = action_rule.allowed_user_ids.contains(&caller.id);
        let role_allowed = action_rule
            .allowed_roles
            .iter()
            .any(|role| role.eq_ignore_ascii_case(&caller.platform_role));
        if user_allowed || role_allowed {
            return Ok(());
        }
        return Err((
            StatusCode::FORBIDDEN,
            format!("无权执行操作：{VPN_MANAGE_ACTION}。"),
        ));
    }

    let required_role = platform_matrix_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_VPN_MANAGE_ROLE);

    if role_rank(&caller.platform_role) >= role_rank(required_role) {
        return Ok(());
    }

    Err((
        StatusCode::FORBIDDEN,
        format!("权限不足，执行 {VPN_MANAGE_ACTION} 需要至少 {required_role} 角色。"),
    ))
}

async fn load_active_caller(
    pool: &PgPool,
    user_id: i64,
    fallback_username: &str,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id, username, platform_role, is_superuser, is_active
         FROM public.users_user
         WHERE id = $1
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询用户身份信息失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::UNAUTHORIZED, "认证用户不存在。".to_string()))?;

    let is_active: bool = row.try_get("is_active").unwrap_or(false);
    if !is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }

    let stored_username: String = row.try_get("username").unwrap_or_default();
    let username = if !fallback_username.trim().is_empty() {
        fallback_username.trim().to_string()
    } else {
        stored_username
    };
    let platform_role: String = row
        .try_get("platform_role")
        .unwrap_or_else(|_| String::new());
    let is_superuser: bool = row.try_get("is_superuser").unwrap_or(false);

    Ok(AuthenticatedCaller {
        id: row.try_get("id").unwrap_or(user_id),
        username,
        platform_role: platform_role.trim().to_ascii_uppercase(),
        is_superuser,
    })
}

async fn load_plugin_access_policy(pool: &PgPool) -> Result<PluginAccessPolicy, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT allowed_roles, allowed_user_ids, action_permissions
         FROM public.plugin_system_installedplugin
         WHERE plugin_id = $1
         LIMIT 1",
    )
    .bind(PLUGIN_ID)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询 VPN 插件访问策略失败：{error}"),
        )
    })?;
    match row {
        Some(record) => {
            let allowed_roles: Value = record
                .try_get("allowed_roles")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let allowed_user_ids: Value = record
                .try_get("allowed_user_ids")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let action_permissions: Value = record
                .try_get("action_permissions")
                .unwrap_or_else(|_| Value::Object(Default::default()));
            Ok(parse_access_policy(
                &allowed_roles,
                &allowed_user_ids,
                &action_permissions,
            ))
        }
        None => Ok(PluginAccessPolicy::default()),
    }
}

async fn load_platform_matrix_override(pool: &PgPool) -> Result<Option<String>, (StatusCode, String)> {
    let config: Option<Value> = sqlx::query_scalar(
        "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询平台权限矩阵配置失败：{error}"),
        )
    })?;
    let override_role = config
        .as_ref()
        .and_then(|value| {
            value
                .pointer(&format!("/permission_matrix/{VPN_MANAGE_ACTION}"))
                .or_else(|| {
                    value.pointer(&format!("/permission_matrix/{PLATFORM_PLUGIN_MANAGE_ACTION}"))
                })
        })
        .and_then(Value::as_str)
        .map(|role| role.trim().to_ascii_uppercase())
        .filter(|role| !role.is_empty());
    Ok(override_role)
}

pub async fn authenticate_admin_request(
    pool: Option<&PgPool>,
    internal_token: &str,
    headers: &HeaderMap,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    verify_proxy_token_if_configured(headers, internal_token)?;
    let user_id = extract_header_user_id(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            "未认证或缺少用户身份请求头 x-tasknexus-user-id。".to_string(),
        )
    })?;
    let header_username = extract_header_username(headers);
    match pool {
        Some(active_pool) => {
            let caller = load_active_caller(active_pool, user_id, &header_username).await?;
            let policy = load_plugin_access_policy(active_pool).await?;
            let matrix_override = load_platform_matrix_override(active_pool).await?;
            evaluate_vpn_manage_permission(&caller, &policy, matrix_override.as_deref())?;
            Ok(caller)
        }
        None => {
            let caller = AuthenticatedCaller {
                id: user_id,
                username: header_username,
                platform_role: extract_header_role(headers),
                is_superuser: false,
            };
            evaluate_vpn_manage_permission(&caller, &PluginAccessPolicy::default(), None)?;
            Ok(caller)
        }
    }
}
