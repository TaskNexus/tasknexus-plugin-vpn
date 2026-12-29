use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tracing::warn;
use url::{Host, Url};

use crate::config::VpnGlobalConfig;
use crate::render::PROXY_GROUP_NAME;
use crate::{VpnNodeEntry, VpnPluginState};

pub const MAX_SUBSCRIPTION_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_TOTAL_NODES: usize = 500;
pub const FETCH_TIMEOUT_SECONDS: u64 = 10;
pub const SUBSCRIPTION_USER_AGENT: &str = "clash.meta";
pub const FALLBACK_CACHE_TTL_SECONDS: i64 = 7 * 24 * 3600;

const RESERVED_NODE_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
    PROXY_GROUP_NAME,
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

const FORBIDDEN_PROXY_KEYS: &[&str] = &["interface-name", "routing-mark", "dialer-proxy"];

const URI_SCHEMES: &[&str] = &[
    "vmess://",
    "vless://",
    "trojan://",
    "ss://",
    "hysteria2://",
    "hy2://",
];

#[derive(Debug, Clone)]
pub struct CachedNodes {
    pub nodes: Vec<Value>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CachedNodeMetadata {
    pub metadata: Vec<VpnNodeEntry>,
    pub expires_at: DateTime<Utc>,
}

fn scrub_urls(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let matched_http = lower_bytes[index..].starts_with(b"http://");
        let matched_https = lower_bytes[index..].starts_with(b"https://");
        if matched_http || matched_https {
            let prefix_length = if matched_https { 8 } else { 7 };
            let mut end = index + prefix_length;
            while end < bytes.len() {
                let character = input[end..].chars().next().unwrap_or(' ');
                if character.is_whitespace()
                    || matches!(character, '\'' | '"' | '<' | '>')
                {
                    break;
                }
                end += character.len_utf8();
            }
            if end > index + prefix_length {
                output.push_str("[已脱敏地址]");
                index = end;
                continue;
            }
        }
        let character = input[index..].chars().next().unwrap_or(' ');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn scrub_bearer_tokens(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut index = 0;
    while index < input.len() {
        if lower_bytes[index..].starts_with(b"bearer") {
            let mut cursor = index + 6;
            let mut saw_whitespace = false;
            while cursor < input.len() {
                let character = input[cursor..].chars().next().unwrap_or(' ');
                if character.is_whitespace() {
                    saw_whitespace = true;
                    cursor += character.len_utf8();
                } else {
                    break;
                }
            }
            if saw_whitespace && cursor < input.len() {
                let mut token_end = cursor;
                while token_end < input.len() {
                    let character = input[token_end..].chars().next().unwrap_or(' ');
                    if character.is_whitespace() {
                        break;
                    }
                    token_end += character.len_utf8();
                }
                if token_end > cursor {
                    output.push_str("Bearer ***");
                    index = token_end;
                    continue;
                }
            }
        }
        let character = input[index..].chars().next().unwrap_or(' ');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

pub fn sanitize_error(error_text: &str) -> String {
    let trimmed = error_text.trim();
    let without_urls = scrub_urls(trimmed);
    let without_bearer = scrub_bearer_tokens(&without_urls);
    let truncated: String = without_bearer.chars().take(300).collect();
    if truncated.trim().is_empty() {
        "VPN 操作失败。".to_string()
    } else {
        truncated
    }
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

pub fn is_blocked_server(server: &str) -> bool {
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

fn decode_base64_text(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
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

fn percent_decode(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn extract_host_string(parsed: &Url) -> String {
    match parsed.host() {
        Some(Host::Domain(domain)) => domain.trim().to_string(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => String::new(),
    }
}

fn collect_query_parameters(parsed: &Url) -> BTreeMap<String, String> {
    let mut query = BTreeMap::new();
    for (key, value) in parsed.query_pairs() {
        let trimmed = value.trim().to_string();
        if !trimmed.is_empty() {
            query.entry(key.into_owned()).or_insert(trimmed);
        }
    }
    query
}

fn first_query<'a>(query: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    query.get(key).map(String::as_str).unwrap_or("")
}

fn as_bool_flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_integer_field(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Bool(_) => None,
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn parse_string_field(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn parse_alpn_list(raw: &str) -> Vec<Value> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::String(item.to_string()))
        .collect()
}

fn apply_transport_options(
    node: &mut Map<String, Value>,
    transport: &str,
    path: &str,
    host: &str,
    grpc_service_name: &str,
) {
    match transport {
        "ws" => {
            node.insert("network".to_string(), json!("ws"));
            let mut ws_options = Map::new();
            let resolved_path = if path.is_empty() { "/" } else { path };
            ws_options.insert("path".to_string(), json!(resolved_path));
            if !host.is_empty() {
                ws_options.insert("headers".to_string(), json!({ "Host": host }));
            }
            node.insert("ws-opts".to_string(), Value::Object(ws_options));
        }
        "grpc" => {
            node.insert("network".to_string(), json!("grpc"));
            if !grpc_service_name.is_empty() {
                node.insert(
                    "grpc-opts".to_string(),
                    json!({ "grpc-service-name": grpc_service_name }),
                );
            }
        }
        "h2" => {
            node.insert("network".to_string(), json!("h2"));
            let mut h2_options = Map::new();
            let resolved_path = if path.is_empty() { "/" } else { path };
            h2_options.insert("path".to_string(), json!(resolved_path));
            if !host.is_empty() {
                let hosts: Vec<Value> = host
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(|item| Value::String(item.to_string()))
                    .collect();
                if !hosts.is_empty() {
                    h2_options.insert("host".to_string(), Value::Array(hosts));
                }
            }
            node.insert("h2-opts".to_string(), Value::Object(h2_options));
        }
        _ => {}
    }
}

fn parse_vmess_uri(uri: &str) -> Option<Value> {
    let encoded = uri.get("vmess://".len()..)?.trim();
    let decoded = decode_base64_text(encoded)?;
    let data: Value = serde_json::from_str(&decoded).ok()?;
    let object = data.as_object()?;

    let server = parse_string_field(object.get("add"));
    let port = parse_integer_field(object.get("port")).unwrap_or(0);
    let ps_name = parse_string_field(object.get("ps"));
    let name = if !ps_name.is_empty() {
        ps_name
    } else {
        format!("vmess-{server}")
    };
    let uuid = parse_string_field(object.get("id"));
    let alter_id = parse_integer_field(object.get("aid")).unwrap_or(0);
    let raw_cipher = parse_string_field(object.get("scy"));
    let cipher = if raw_cipher.is_empty() {
        "auto".to_string()
    } else {
        raw_cipher
    };

    let mut node = Map::new();
    node.insert("name".to_string(), json!(name));
    node.insert("type".to_string(), json!("vmess"));
    node.insert("server".to_string(), json!(server));
    node.insert("port".to_string(), json!(port));
    node.insert("uuid".to_string(), json!(uuid));
    node.insert("alterId".to_string(), json!(alter_id));
    node.insert("cipher".to_string(), json!(cipher));
    node.insert("udp".to_string(), json!(true));

    let tls_value = parse_string_field(object.get("tls")).to_ascii_lowercase();
    if matches!(tls_value.as_str(), "tls" | "1" | "true") {
        node.insert("tls".to_string(), json!(true));
        let sni = parse_string_field(object.get("sni"));
        let host = parse_string_field(object.get("host"));
        let servername = if !sni.is_empty() { sni } else { host };
        if !servername.is_empty() {
            node.insert("servername".to_string(), json!(servername));
        }
        let skip_cert = parse_string_field(
            object
                .get("skip-cert-verify")
                .or_else(|| object.get("allowInsecure")),
        );
        if as_bool_flag(&skip_cert) {
            node.insert("skip-cert-verify".to_string(), json!(true));
        }
    }

    let fingerprint = parse_string_field(object.get("fp"));
    if !fingerprint.is_empty() {
        node.insert("client-fingerprint".to_string(), json!(fingerprint));
    }

    let alpn = parse_string_field(object.get("alpn"));
    if !alpn.is_empty() {
        let items = parse_alpn_list(&alpn);
        if !items.is_empty() {
            node.insert("alpn".to_string(), Value::Array(items));
        }
    }

    let network = parse_string_field(object.get("net")).to_ascii_lowercase();
    let path = parse_string_field(object.get("path"));
    let host = parse_string_field(object.get("host"));
    apply_transport_options(&mut node, &network, &path, &host, &path);

    Some(Value::Object(node))
}

fn parse_vless_uri(uri: &str) -> Option<Value> {
    let parsed = Url::parse(uri).ok()?;
    let query = collect_query_parameters(&parsed);
    let server = extract_host_string(&parsed);
    let port = parsed.port().unwrap_or(0);
    let fragment = parsed
        .fragment()
        .map(percent_decode)
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let name = if !fragment.is_empty() {
        fragment
    } else {
        format!("vless-{server}")
    };
    let uuid = percent_decode(parsed.username()).trim().to_string();

    let mut node = Map::new();
    node.insert("name".to_string(), json!(name));
    node.insert("type".to_string(), json!("vless"));
    node.insert("server".to_string(), json!(server));
    node.insert("port".to_string(), json!(port));
    node.insert("uuid".to_string(), json!(uuid));
    node.insert("udp".to_string(), json!(true));

    let flow = first_query(&query, "flow");
    if !flow.is_empty() {
        node.insert("flow".to_string(), json!(flow));
    }

    let security = first_query(&query, "security").to_ascii_lowercase();
    if matches!(security.as_str(), "tls" | "reality") {
        node.insert("tls".to_string(), json!(true));
        let sni = first_query(&query, "sni");
        let host = first_query(&query, "host");
        let servername = if !sni.is_empty() { sni } else { host };
        if !servername.is_empty() {
            node.insert("servername".to_string(), json!(servername));
        }
        let fingerprint = first_query(&query, "fp");
        if !fingerprint.is_empty() {
            node.insert("client-fingerprint".to_string(), json!(fingerprint));
        }
        let alpn = first_query(&query, "alpn");
        if !alpn.is_empty() {
            let items = parse_alpn_list(alpn);
            if !items.is_empty() {
                node.insert("alpn".to_string(), Value::Array(items));
            }
        }
        if as_bool_flag(first_query(&query, "allowInsecure")) {
            node.insert("skip-cert-verify".to_string(), json!(true));
        }
        if security == "reality" {
            let mut reality_options = Map::new();
            let public_key = first_query(&query, "pbk");
            let short_id = first_query(&query, "sid");
            if !public_key.is_empty() {
                reality_options.insert("public-key".to_string(), json!(public_key));
            }
            if !short_id.is_empty() {
                reality_options.insert("short-id".to_string(), json!(short_id));
            }
            if !reality_options.is_empty() {
                node.insert("reality-opts".to_string(), Value::Object(reality_options));
            }
        }
    }

    let transport = first_query(&query, "type").to_ascii_lowercase();
    let path = first_query(&query, "path");
    let host = first_query(&query, "host");
    let service_name = first_query(&query, "serviceName");
    apply_transport_options(&mut node, &transport, path, host, service_name);

    Some(Value::Object(node))
}

fn parse_trojan_uri(uri: &str) -> Option<Value> {
    let parsed = Url::parse(uri).ok()?;
    let query = collect_query_parameters(&parsed);
    let server = extract_host_string(&parsed);
    let port = parsed.port().unwrap_or(0);
    let fragment = parsed
        .fragment()
        .map(percent_decode)
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let name = if !fragment.is_empty() {
        fragment
    } else {
        format!("trojan-{server}")
    };
    let password = percent_decode(parsed.username()).trim().to_string();

    let mut node = Map::new();
    node.insert("name".to_string(), json!(name));
    node.insert("type".to_string(), json!("trojan"));
    node.insert("server".to_string(), json!(server));
    node.insert("port".to_string(), json!(port));
    node.insert("password".to_string(), json!(password));
    node.insert("udp".to_string(), json!(true));

    let sni = first_query(&query, "sni");
    let peer = first_query(&query, "peer");
    let resolved_sni = if !sni.is_empty() { sni } else { peer };
    if !resolved_sni.is_empty() {
        node.insert("sni".to_string(), json!(resolved_sni));
    }
    let fingerprint = first_query(&query, "fp");
    if !fingerprint.is_empty() {
        node.insert("client-fingerprint".to_string(), json!(fingerprint));
    }
    if as_bool_flag(first_query(&query, "allowInsecure")) {
        node.insert("skip-cert-verify".to_string(), json!(true));
    }
    let alpn = first_query(&query, "alpn");
    if !alpn.is_empty() {
        let items = parse_alpn_list(alpn);
        if !items.is_empty() {
            node.insert("alpn".to_string(), Value::Array(items));
        }
    }

    let transport = first_query(&query, "type").to_ascii_lowercase();
    let path = first_query(&query, "path");
    let host = first_query(&query, "host");
    let service_name = first_query(&query, "serviceName");
    apply_transport_options(&mut node, &transport, path, host, service_name);

    Some(Value::Object(node))
}

fn parse_ss_uri(uri: &str) -> Option<Value> {
    let body = uri.get("ss://".len()..)?;
    let (main_part, fragment_raw) = match body.split_once('#') {
        Some((left, right)) => (left, right),
        None => (body, ""),
    };
    let name_fragment = percent_decode(fragment_raw).trim().to_string();

    let (server, port, cipher, password) = if !main_part.contains('@') {
        let encoded_part = main_part.split('?').next().unwrap_or(main_part);
        let decoded = decode_base64_text(encoded_part)?;
        let (userinfo, hostport) = decoded.rsplit_once('@')?;
        let (cipher_text, password_text) = userinfo.split_once(':')?;
        let parsed_host = Url::parse(&format!("ss://{hostport}")).ok()?;
        let server = extract_host_string(&parsed_host);
        let port = parsed_host.port().unwrap_or(0);
        (
            server,
            port,
            cipher_text.trim().to_string(),
            password_text.to_string(),
        )
    } else {
        let parsed = Url::parse(uri).ok()?;
        let raw_username = percent_decode(parsed.username());
        let (cipher_text, password_text) = if let Some(raw_password) = parsed.password() {
            (raw_username, percent_decode(raw_password))
        } else {
            let decoded_userinfo = decode_base64_text(&raw_username)?;
            let (left, right) = decoded_userinfo.split_once(':')?;
            (left.to_string(), right.to_string())
        };
        let server = extract_host_string(&parsed);
        let port = parsed.port().unwrap_or(0);
        (
            server,
            port,
            cipher_text.trim().to_string(),
            password_text,
        )
    };

    let name = if !name_fragment.is_empty() {
        name_fragment
    } else {
        format!("ss-{server}")
    };

    Some(json!({
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": true
    }))
}

fn parse_hysteria2_uri(uri: &str) -> Option<Value> {
    let (_, after_scheme) = uri.split_once("://")?;
    let normalized = format!("hysteria2://{after_scheme}");
    let parsed = Url::parse(&normalized).ok()?;
    let query = collect_query_parameters(&parsed);
    let server = extract_host_string(&parsed);
    let port = parsed.port().unwrap_or(0);
    let fragment = parsed
        .fragment()
        .map(percent_decode)
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let name = if !fragment.is_empty() {
        fragment
    } else {
        format!("hy2-{server}")
    };
    let mut password = percent_decode(parsed.username());
    if let Some(extra_password) = parsed.password() {
        password = format!("{password}:{}", percent_decode(extra_password));
    }

    let mut node = Map::new();
    node.insert("name".to_string(), json!(name));
    node.insert("type".to_string(), json!("hysteria2"));
    node.insert("server".to_string(), json!(server));
    node.insert("port".to_string(), json!(port));
    node.insert("password".to_string(), json!(password));

    let sni = first_query(&query, "sni");
    if !sni.is_empty() {
        node.insert("sni".to_string(), json!(sni));
    }
    if as_bool_flag(first_query(&query, "insecure"))
        || as_bool_flag(first_query(&query, "allowInsecure"))
    {
        node.insert("skip-cert-verify".to_string(), json!(true));
    }
    let obfs = first_query(&query, "obfs");
    if !obfs.is_empty() {
        node.insert("obfs".to_string(), json!(obfs));
        let obfs_password = first_query(&query, "obfs-password");
        if !obfs_password.is_empty() {
            node.insert("obfs-password".to_string(), json!(obfs_password));
        }
    }
    let ports = first_query(&query, "mport");
    if !ports.is_empty() {
        node.insert("ports".to_string(), json!(ports));
    }
    let alpn = first_query(&query, "alpn");
    if !alpn.is_empty() {
        let items = parse_alpn_list(alpn);
        if !items.is_empty() {
            node.insert("alpn".to_string(), Value::Array(items));
        }
    }

    Some(Value::Object(node))
}

pub fn parse_uri_line(line: &str) -> Option<Value> {
    let stripped = line.trim();
    let lowered = stripped.to_ascii_lowercase();
    if lowered.starts_with("vmess://") {
        return parse_vmess_uri(stripped);
    }
    if lowered.starts_with("vless://") {
        return parse_vless_uri(stripped);
    }
    if lowered.starts_with("trojan://") {
        return parse_trojan_uri(stripped);
    }
    if lowered.starts_with("ss://") {
        return parse_ss_uri(stripped);
    }
    if lowered.starts_with("hysteria2://") || lowered.starts_with("hy2://") {
        return parse_hysteria2_uri(stripped);
    }
    None
}

fn parse_uri_list(text: &str) -> Vec<Value> {
    let mut nodes = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let lowered = line.to_ascii_lowercase();
        if line.is_empty()
            || !URI_SCHEMES
                .iter()
                .any(|scheme| lowered.starts_with(scheme))
        {
            continue;
        }
        if let Some(parsed) = parse_uri_line(line) {
            nodes.push(parsed);
        }
    }
    nodes
}

pub fn parse_subscription_payload(raw_text: &str) -> Vec<Value> {
    let text = raw_text.trim();
    if text.is_empty() {
        return Vec::new();
    }
    let direct_uris = parse_uri_list(text);
    if !direct_uris.is_empty() {
        return direct_uris;
    }
    if let Ok(parsed_yaml) = serde_yaml::from_str::<Value>(text) {
        if let Some(proxies) = parsed_yaml.get("proxies").and_then(Value::as_array) {
            return proxies
                .iter()
                .filter(|item| item.is_object())
                .cloned()
                .collect();
        }
        if let Some(items) = parsed_yaml.as_array()
            && items.iter().any(Value::is_object)
        {
            return items
                .iter()
                .filter(|item| item.is_object())
                .cloned()
                .collect();
        }
    }
    if let Some(decoded) = decode_base64_text(text) {
        return parse_uri_list(&decoded);
    }
    Vec::new()
}

pub fn sanitize_node(raw_node: &Value) -> Option<Value> {
    let object = raw_node.as_object()?;
    let name = parse_string_field(object.get("name"));
    if name.is_empty()
        || name.contains('\0')
        || name.contains('\r')
        || name.contains('\n')
    {
        return None;
    }
    let upper_name = name.to_uppercase();
    if RESERVED_NODE_NAMES
        .iter()
        .any(|reserved| reserved.to_uppercase() == upper_name)
    {
        return None;
    }
    let proxy_type = parse_string_field(object.get("type")).to_ascii_lowercase();
    if !SUPPORTED_PROXY_TYPES.contains(&proxy_type.as_str()) {
        return None;
    }
    let server = parse_string_field(object.get("server"));
    if is_blocked_server(&server) {
        return None;
    }
    let raw_port = parse_integer_field(object.get("port"))?;
    if !(1..=65535).contains(&raw_port) {
        return None;
    }
    let port = raw_port as u16;

    let mut cleaned = Map::new();
    for (key, value) in object {
        if FORBIDDEN_PROXY_KEYS.contains(&key.as_str()) {
            continue;
        }
        cleaned.insert(key.clone(), value.clone());
    }
    cleaned.insert("name".to_string(), json!(name));
    cleaned.insert("type".to_string(), json!(proxy_type));
    cleaned.insert("server".to_string(), json!(server));
    cleaned.insert("port".to_string(), json!(port));
    Some(Value::Object(cleaned))
}

pub fn sanitize_nodes(raw_nodes: &[Value]) -> Vec<Value> {
    raw_nodes.iter().filter_map(sanitize_node).collect()
}

pub fn parse_manual_proxies_yaml(raw_yaml: &str) -> Result<Vec<Value>, String> {
    let text = raw_yaml.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_yaml::from_str(text)
        .map_err(|error| format!("手填节点 YAML 格式错误：{error}"))?;
    let items: &[Value] = if let Some(proxies) = parsed.get("proxies").and_then(Value::as_array) {
        proxies
    } else if let Some(array) = parsed.as_array() {
        array
    } else {
        return Err("手填节点 YAML 必须是 Clash proxies 列表或包含 proxies 键的对象。".to_string());
    };
    let object_nodes: Vec<Value> = items
        .iter()
        .filter(|item| item.is_object())
        .cloned()
        .collect();
    let sanitized = sanitize_nodes(&object_nodes);
    if sanitized.is_empty() {
        return Err("手填节点 YAML 中没有合法可用的节点。".to_string());
    }
    Ok(sanitized)
}

pub fn deduplicate_and_limit_nodes(
    sourced_groups: Vec<(String, Vec<Value>)>,
) -> (Vec<Value>, Vec<VpnNodeEntry>) {
    let mut merged = Vec::new();
    let mut metadata = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();

    for (source_name, nodes) in sourced_groups {
        for node in nodes {
            if merged.len() >= MAX_TOTAL_NODES {
                return (merged, metadata);
            }
            let Some(original_name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            let node_type = node
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut candidate_name = original_name.to_string();
            if used_names.contains(&candidate_name) {
                let prefixed = if !source_name.is_empty() {
                    format!("{source_name}/{candidate_name}")
                } else {
                    candidate_name.clone()
                };
                if !used_names.contains(&prefixed) {
                    candidate_name = prefixed;
                } else {
                    let mut suffix = 2u32;
                    while used_names.contains(&format!("{prefixed} #{suffix}")) {
                        suffix += 1;
                    }
                    candidate_name = format!("{prefixed} #{suffix}");
                }
            }
            used_names.insert(candidate_name.clone());
            let mut copied = node;
            if let Some(object) = copied.as_object_mut() {
                object.insert("name".to_string(), Value::String(candidate_name.clone()));
            }
            merged.push(copied);
            metadata.push(VpnNodeEntry {
                name: candidate_name,
                node_type,
                source: source_name.clone(),
                delay_ms: None,
            });
        }
    }
    (merged, metadata)
}

pub async fn fetch_subscription_nodes(
    url: &str,
    source_name: &str,
) -> Result<Vec<Value>, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECONDS))
        .build()
        .map_err(|error| format!("初始化订阅 HTTP 客户端失败：{}", sanitize_error(&error.to_string())))?;

    let mut response = client
        .get(url)
        .header("User-Agent", SUBSCRIPTION_USER_AGENT)
        .send()
        .await
        .map_err(|error| {
            let reason = if error.is_timeout() {
                "请求超时".to_string()
            } else if error.is_connect() {
                "连接失败".to_string()
            } else {
                sanitize_error(&error.to_string())
            };
            format!("拉取订阅 {source_name} 失败：{reason}")
        })?;

    if !response.status().is_success() {
        return Err(format!(
            "拉取订阅 {source_name} 失败：HTTP {}",
            response.status().as_u16()
        ));
    }

    if let Some(content_length) = response.content_length()
        && content_length as usize > MAX_SUBSCRIPTION_BYTES
    {
        return Err("订阅响应体超过 5 MiB 上限，已拒绝解析。".to_string());
    }

    let mut buffer = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        format!(
            "读取订阅 {source_name} 响应失败：{}",
            sanitize_error(&error.to_string())
        )
    })? {
        if buffer.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err("订阅响应体超过 5 MiB 上限，已拒绝解析。".to_string());
        }
        buffer.extend_from_slice(&chunk);
    }

    let raw_text = String::from_utf8_lossy(&buffer);
    let parsed = parse_subscription_payload(&raw_text);
    Ok(sanitize_nodes(&parsed))
}

pub fn subscription_cache_fingerprint(name: &str, url: &str) -> String {
    let digest = hex::encode(Sha256::digest(format!("{name}:{url}").as_bytes()));
    digest[..16].to_string()
}

pub async fn load_cached_node_metadata(state: &VpnPluginState) -> Vec<VpnNodeEntry> {
    let guard = state.node_cache.read().await;
    if let Some(cached) = guard.as_ref()
        && Utc::now() < cached.expires_at
    {
        return cached.metadata.clone();
    }
    Vec::new()
}

pub async fn clear_node_metadata(state: &VpnPluginState) {
    *state.node_cache.write().await = None;
}

pub async fn get_nodes(
    state: &VpnPluginState,
    config: &VpnGlobalConfig,
    decrypted_subscription_urls: &BTreeMap<String, String>,
    decrypted_manual_proxies: &str,
    force_refresh: bool,
) -> Result<Vec<Value>, String> {
    let mut sourced_groups: Vec<(String, Vec<Value>)> = Vec::new();
    let now = Utc::now();

    for subscription in &config.subscriptions {
        let name = subscription.name.as_str();
        let refresh_hours = subscription.refresh_hours;
        let url = decrypted_subscription_urls
            .get(name)
            .map(String::as_str)
            .unwrap_or("");
        if url.is_empty() {
            continue;
        }
        let fingerprint = subscription_cache_fingerprint(name, url);
        if !force_refresh
            && let Some(cached) = state.subscription_fresh_cache.get(&fingerprint)
            && now < cached.expires_at
        {
            sourced_groups.push((name.to_string(), cached.nodes.clone()));
            continue;
        }

        match fetch_subscription_nodes(url, name).await {
            Ok(fetched) if !fetched.is_empty() => {
                let fresh_ttl = (refresh_hours * 3600).max(300);
                state.subscription_fresh_cache.insert(
                    fingerprint.clone(),
                    CachedNodes {
                        nodes: fetched.clone(),
                        expires_at: now + ChronoDuration::seconds(fresh_ttl),
                    },
                );
                state.subscription_fallback_cache.insert(
                    fingerprint,
                    CachedNodes {
                        nodes: fetched.clone(),
                        expires_at: now + ChronoDuration::seconds(FALLBACK_CACHE_TTL_SECONDS),
                    },
                );
                sourced_groups.push((name.to_string(), fetched));
                continue;
            }
            Ok(_) => {
                warn!("VPN 订阅 {name} 返回空节点列表，尝试沿用上次缓存");
            }
            Err(error) => {
                warn!("VPN 订阅 {name} 刷新失败：{}", sanitize_error(&error));
            }
        }

        if let Some(fallback) = state.subscription_fallback_cache.get(&fingerprint)
            && now < fallback.expires_at
            && !fallback.nodes.is_empty()
        {
            sourced_groups.push((name.to_string(), fallback.nodes.clone()));
        }
    }

    if !decrypted_manual_proxies.trim().is_empty() {
        let manual_nodes = parse_manual_proxies_yaml(decrypted_manual_proxies)?;
        sourced_groups.push(("manual".to_string(), manual_nodes));
    }

    let (merged, metadata) = deduplicate_and_limit_nodes(sourced_groups);
    if !metadata.is_empty() {
        *state.node_cache.write().await = Some(CachedNodeMetadata {
            metadata,
            expires_at: now + ChronoDuration::seconds(FALLBACK_CACHE_TTL_SECONDS),
        });
    }
    Ok(merged)
}
