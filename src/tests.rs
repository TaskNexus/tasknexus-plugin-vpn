use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::{
    AuthenticatedCaller, PluginAccessPolicy, PluginActionRule, evaluate_vpn_manage_permission,
    extract_header_username, verify_internal_token,
};
use crate::config::{
    AGENT_CONTROLLER_SECRET_PREFIX, AGENT_PROXY_PASSWORD_PREFIX, AgentSecrets, MANUAL_PROXIES_SECRET,
    PORT_RANGE_END, PORT_RANGE_START, SECRET_MASK, SUBSCRIPTION_SECRET_PREFIX, StoredAgentEntry,
    VpnGlobalConfig, extract_global_config,
};
use crate::render::{PROXY_GROUP_NAME, render_for_agent};
use crate::subscription::{
    MAX_SUBSCRIPTION_BYTES, deduplicate_and_limit_nodes, fetch_subscription_nodes, get_nodes,
    parse_manual_proxies_yaml, parse_subscription_payload, sanitize_error, sanitize_nodes,
};
use crate::{
    ClientAgentRow, MIHOMO_MODULE_ID, VpnEgressProfile, VpnPluginState, VpnProtocol,
    build_duplicate_node_warnings, build_no_proxy, build_proxy_env_with_auth, build_service,
    validate_egress_profile,
};

const TEST_INTERNAL_TOKEN: &str = "vpn-internal-test-token";
const MANUAL_NODES_YAML: &str = "- name: hk-01\n  type: trojan\n  server: 203.0.113.10\n  port: 443\n  password: sample-password-1\n- name: jp-01\n  type: trojan\n  server: 203.0.113.11\n  port: 443\n  password: sample-password-2\n";

#[derive(Default)]
struct MockHostRecorder {
    synced_agent_ids: Mutex<Vec<i64>>,
    module_actions: Mutex<Vec<(i64, Value)>>,
    action_response: Mutex<Option<Value>>,
    fail_encrypt: Mutex<bool>,
    received_tokens: Mutex<Vec<String>>,
}

async fn spawn_mock_host(recorder: Arc<MockHostRecorder>) -> String {
    let router = Router::new()
        .route(
            "/_internal/host/crypto/encrypt",
            post(
                |State(state): State<Arc<MockHostRecorder>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    if let Some(token) = headers
                        .get("x-tasknexus-plugin-token")
                        .and_then(|value| value.to_str().ok())
                    {
                        state.received_tokens.lock().unwrap().push(token.to_string());
                    }
                    if *state.fail_encrypt.lock().unwrap() {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": "加密服务不可用" })),
                        );
                    }
                    let plaintext = body.get("plaintext").and_then(Value::as_str).unwrap_or("");
                    let encoded = URL_SAFE_NO_PAD.encode(plaintext.as_bytes());
                    (
                        StatusCode::OK,
                        Json(json!({ "ciphertext": format!("enc:{encoded}") })),
                    )
                },
            ),
        )
        .route(
            "/_internal/host/crypto/decrypt",
            post(
                |State(state): State<Arc<MockHostRecorder>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    if let Some(token) = headers
                        .get("x-tasknexus-plugin-token")
                        .and_then(|value| value.to_str().ok())
                    {
                        state.received_tokens.lock().unwrap().push(token.to_string());
                    }
                    let ciphertext = body
                        .get("ciphertext")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let Some(encoded) = ciphertext.strip_prefix("enc:") else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "密文格式非法" })),
                        );
                    };
                    let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "密文解码失败" })),
                        );
                    };
                    let plaintext = String::from_utf8(bytes).unwrap_or_default();
                    (StatusCode::OK, Json(json!({ "plaintext": plaintext })))
                },
            ),
        )
        .route(
            "/_internal/host/client-agents/{agent_id}/modules-sync",
            post(
                |State(state): State<Arc<MockHostRecorder>>,
                 headers: HeaderMap,
                 Path(agent_id): Path<i64>| async move {
                    if let Some(token) = headers
                        .get("x-tasknexus-plugin-token")
                        .and_then(|value| value.to_str().ok())
                    {
                        state.received_tokens.lock().unwrap().push(token.to_string());
                    }
                    state.synced_agent_ids.lock().unwrap().push(agent_id);
                    Json(json!({ "dispatched": true }))
                },
            ),
        )
        .route(
            "/_internal/host/client-agents/{agent_id}/module-action",
            post(
                |State(state): State<Arc<MockHostRecorder>>,
                 headers: HeaderMap,
                 Path(agent_id): Path<i64>,
                 Json(body): Json<Value>| async move {
                    if let Some(token) = headers
                        .get("x-tasknexus-plugin-token")
                        .and_then(|value| value.to_str().ok())
                    {
                        state.received_tokens.lock().unwrap().push(token.to_string());
                    }
                    state.module_actions.lock().unwrap().push((agent_id, body));
                    let response = state
                        .action_response
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| {
                            json!({
                                "module_id": MIHOMO_MODULE_ID,
                                "ok": true,
                                "result": { "delays": { "hk-01": 31, "jp-01": null } },
                                "error": ""
                            })
                        });
                    Json(response)
                },
            ),
        )
        .with_state(recorder);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{address}")
}

fn encrypt_mock_value(plaintext: &str) -> String {
    format!("enc:{}", URL_SAFE_NO_PAD.encode(plaintext.as_bytes()))
}

fn make_state(host_url: String) -> Arc<VpnPluginState> {
    Arc::new(VpnPluginState::with_pg_and_token(
        None,
        host_url,
        None,
        TEST_INTERNAL_TOKEN.to_string(),
    ))
}

fn make_render_config(selected_node: &str, direct_domains: Vec<&str>) -> VpnGlobalConfig {
    let mut agents = BTreeMap::new();
    agents.insert(
        "7".to_string(),
        StoredAgentEntry {
            enabled: true,
            selected_node: selected_node.to_string(),
            inject_for_tasks: false,
            proxy_port: Some(24001),
            controller_port: Some(24002),
        },
    );
    VpnGlobalConfig {
        mihomo_version: "1.19.0".to_string(),
        subscriptions: Vec::new(),
        direct_domains: direct_domains.into_iter().map(str::to_string).collect(),
        health_check_url: "https://www.gstatic.com/generate_204".to_string(),
        agents,
    }
}

fn make_agent_secrets() -> AgentSecrets {
    AgentSecrets {
        proxy_password: "proxy-secret-value+with/chars".to_string(),
        controller_secret: "controller-secret-value".to_string(),
    }
}

fn sample_nodes() -> Vec<Value> {
    vec![
        json!({
            "name": "hk-01",
            "type": "trojan",
            "server": "203.0.113.10",
            "port": 443,
            "password": "sample-trojan-password",
            "sni": "hk.example.com"
        }),
        json!({
            "name": "jp-01",
            "type": "vmess",
            "server": "203.0.113.11",
            "port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "alterId": 0,
            "cipher": "auto"
        }),
    ]
}

async fn response_json(response: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn parses_all_proxy_uri_protocols_preserving_full_fields() {
    let vmess_ws_payload = BASE64_STANDARD.encode(
        json!({
            "ps": "VMess HK",
            "add": "203.0.113.10",
            "port": 443,
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": 0,
            "scy": "aes-128-gcm",
            "net": "ws",
            "host": "vmess.example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "sni.vmess.example.com",
            "fp": "chrome",
            "alpn": "h2,http/1.1"
        })
        .to_string()
        .as_bytes(),
    );
    let vmess_h2_payload = BASE64_STANDARD.encode(
        json!({
            "ps": "VMess H2",
            "add": "203.0.113.15",
            "port": "8443",
            "id": "33333333-3333-3333-3333-333333333333",
            "net": "h2",
            "host": "h2a.example.com,h2b.example.com",
            "path": "/h2path",
            "tls": "tls"
        })
        .to_string()
        .as_bytes(),
    );
    let ss_sip002_userinfo = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:ss-pass-1");
    let ss_legacy_body = URL_SAFE_NO_PAD.encode(b"chacha20-ietf-poly1305:ss-pass-2@203.0.113.16:8389");
    let lines = [
        format!("vmess://{vmess_ws_payload}"),
        format!("vmess://{vmess_h2_payload}"),
        "vless://22222222-2222-2222-2222-222222222222@203.0.113.11:443?flow=xtls-rprx-vision&security=reality&sni=example.com&fp=firefox&pbk=pub123&sid=ab12&alpn=h2&type=grpc&serviceName=grpc-svc#VLESS%20JP".to_string(),
        "vless://44444444-4444-4444-4444-444444444444@203.0.113.17:443?security=tls&sni=vless-ws.example.com&type=ws&path=/vlessws&host=vless-ws.example.com#VLESS%20WS".to_string(),
        "trojan://trojan-pass@203.0.113.12:443?sni=tr.example.com&fp=safari&allowInsecure=1&type=ws&path=/trws&host=ws.tr.example.com#Trojan%20SG".to_string(),
        "trojan://trojan-grpc-pass@203.0.113.18:443?peer=tr-grpc.example.com&type=grpc&serviceName=tr-svc#Trojan%20GRPC".to_string(),
        format!("ss://{ss_sip002_userinfo}@203.0.113.13:8388#SS%20US"),
        format!("ss://{ss_legacy_body}#SS%20Legacy"),
        "ss://aes-128-gcm:plain-ss-pass@203.0.113.19:8390#SS%20Plain".to_string(),
        "hy2://user:hy2-pass@203.0.113.14:8443?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obf&mport=10000-20000#HY2%20KR".to_string(),
    ];
    let encoded_subscription = BASE64_STANDARD.encode(lines.join("\n").as_bytes());
    let parsed = parse_subscription_payload(&encoded_subscription);
    let cleaned = sanitize_nodes(&parsed);
    assert_eq!(cleaned.len(), 10);

    let by_name: HashMap<String, Value> = cleaned
        .into_iter()
        .map(|node| (node["name"].as_str().unwrap().to_string(), node))
        .collect();

    let vmess = &by_name["VMess HK"];
    assert_eq!(vmess["type"], json!("vmess"));
    assert_eq!(vmess["server"], json!("203.0.113.10"));
    assert_eq!(vmess["port"], json!(443));
    assert_eq!(vmess["uuid"], json!("11111111-1111-1111-1111-111111111111"));
    assert_eq!(vmess["cipher"], json!("aes-128-gcm"));
    assert_eq!(vmess["tls"], json!(true));
    assert_eq!(vmess["servername"], json!("sni.vmess.example.com"));
    assert_eq!(vmess["client-fingerprint"], json!("chrome"));
    assert_eq!(vmess["alpn"], json!(["h2", "http/1.1"]));
    assert_eq!(vmess["network"], json!("ws"));
    assert_eq!(vmess["ws-opts"]["path"], json!("/ws"));
    assert_eq!(vmess["ws-opts"]["headers"]["Host"], json!("vmess.example.com"));

    let vmess_h2 = &by_name["VMess H2"];
    assert_eq!(vmess_h2["network"], json!("h2"));
    assert_eq!(vmess_h2["h2-opts"]["path"], json!("/h2path"));
    assert_eq!(
        vmess_h2["h2-opts"]["host"],
        json!(["h2a.example.com", "h2b.example.com"])
    );

    let vless = &by_name["VLESS JP"];
    assert_eq!(vless["type"], json!("vless"));
    assert_eq!(vless["uuid"], json!("22222222-2222-2222-2222-222222222222"));
    assert_eq!(vless["flow"], json!("xtls-rprx-vision"));
    assert_eq!(vless["tls"], json!(true));
    assert_eq!(vless["servername"], json!("example.com"));
    assert_eq!(vless["client-fingerprint"], json!("firefox"));
    assert_eq!(vless["reality-opts"]["public-key"], json!("pub123"));
    assert_eq!(vless["reality-opts"]["short-id"], json!("ab12"));
    assert_eq!(vless["network"], json!("grpc"));
    assert_eq!(vless["grpc-opts"]["grpc-service-name"], json!("grpc-svc"));

    let trojan = &by_name["Trojan SG"];
    assert_eq!(trojan["password"], json!("trojan-pass"));
    assert_eq!(trojan["sni"], json!("tr.example.com"));
    assert_eq!(trojan["client-fingerprint"], json!("safari"));
    assert_eq!(trojan["skip-cert-verify"], json!(true));
    assert_eq!(trojan["network"], json!("ws"));
    assert_eq!(trojan["ws-opts"]["path"], json!("/trws"));
    assert_eq!(trojan["ws-opts"]["headers"]["Host"], json!("ws.tr.example.com"));

    let ss_sip002 = &by_name["SS US"];
    assert_eq!(ss_sip002["cipher"], json!("aes-256-gcm"));
    assert_eq!(ss_sip002["password"], json!("ss-pass-1"));
    assert_eq!(ss_sip002["server"], json!("203.0.113.13"));
    assert_eq!(ss_sip002["port"], json!(8388));

    let ss_legacy = &by_name["SS Legacy"];
    assert_eq!(ss_legacy["cipher"], json!("chacha20-ietf-poly1305"));
    assert_eq!(ss_legacy["password"], json!("ss-pass-2"));
    assert_eq!(ss_legacy["server"], json!("203.0.113.16"));
    assert_eq!(ss_legacy["port"], json!(8389));

    let ss_plain = &by_name["SS Plain"];
    assert_eq!(ss_plain["cipher"], json!("aes-128-gcm"));
    assert_eq!(ss_plain["password"], json!("plain-ss-pass"));

    let vless_ws = &by_name["VLESS WS"];
    assert_eq!(vless_ws["network"], json!("ws"));
    assert_eq!(vless_ws["ws-opts"]["path"], json!("/vlessws"));
    assert_eq!(vless_ws["ws-opts"]["headers"]["Host"], json!("vless-ws.example.com"));

    let trojan_grpc = &by_name["Trojan GRPC"];
    assert_eq!(trojan_grpc["sni"], json!("tr-grpc.example.com"));
    assert_eq!(trojan_grpc["network"], json!("grpc"));
    assert_eq!(trojan_grpc["grpc-opts"]["grpc-service-name"], json!("tr-svc"));

    let hy2 = &by_name["HY2 KR"];
    assert_eq!(hy2["type"], json!("hysteria2"));
    assert_eq!(hy2["password"], json!("user:hy2-pass"));
    assert_eq!(hy2["sni"], json!("hy2.example.com"));
    assert_eq!(hy2["skip-cert-verify"], json!(true));
    assert_eq!(hy2["obfs"], json!("salamander"));
    assert_eq!(hy2["obfs-password"], json!("obf"));
    assert_eq!(hy2["ports"], json!("10000-20000"));
}

#[test]
fn parses_clash_yaml_and_filters_private_reserved_and_forbidden_keys() {
    let yaml = "proxies:\n  - name: ok-node\n    type: trojan\n    server: 203.0.113.20\n    port: 443\n    password: secret-password\n    sni: ok.example.com\n    dialer-proxy: jump\n    routing-mark: 123\n    interface-name: eth0\n  - name: loopback\n    type: trojan\n    server: 127.0.0.1\n    port: 9090\n  - name: private10\n    type: trojan\n    server: 10.96.0.1\n    port: 443\n  - name: cgnat\n    type: trojan\n    server: 100.64.0.5\n    port: 443\n  - name: k8s-service\n    type: trojan\n    server: backend.tasknexus.svc.cluster.local\n    port: 8000\n  - name: DIRECT\n    type: trojan\n    server: 203.0.113.21\n    port: 443\n  - name: 出口\n    type: trojan\n    server: 203.0.113.22\n    port: 443\n";
    let parsed = parse_subscription_payload(yaml);
    let cleaned = sanitize_nodes(&parsed);
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned[0]["name"], json!("ok-node"));
    assert_eq!(cleaned[0]["password"], json!("secret-password"));
    assert_eq!(cleaned[0]["sni"], json!("ok.example.com"));
    assert!(cleaned[0].get("dialer-proxy").is_none());
    assert!(cleaned[0].get("routing-mark").is_none());
    assert!(cleaned[0].get("interface-name").is_none());

    let manual = parse_manual_proxies_yaml(MANUAL_NODES_YAML).unwrap();
    assert_eq!(manual.len(), 2);
    assert_eq!(manual[0]["password"], json!("sample-password-1"));

    let (merged, metadata) = deduplicate_and_limit_nodes(vec![
        ("sourceA".to_string(), vec![json!({ "name": "HK 01", "type": "trojan", "server": "203.0.113.1", "port": 443 })]),
        ("sourceB".to_string(), vec![json!({ "name": "HK 01", "type": "trojan", "server": "203.0.113.2", "port": 443 })]),
    ]);
    assert_eq!(merged[0]["name"], json!("HK 01"));
    assert_eq!(merged[1]["name"], json!("sourceB/HK 01"));
    assert_eq!(metadata[1].source, "sourceB");
}

#[test]
fn renders_mihomo_config_yaml_and_reorders_on_selected_node_change() {
    assert!(render_for_agent(&make_render_config("hk-01", vec![]), &make_agent_secrets(), &[], 7).is_err());
    assert!(render_for_agent(&make_render_config("hk-01", vec![]), &AgentSecrets::default(), &sample_nodes(), 7).is_err());
    assert!(render_for_agent(&make_render_config("hk-01", vec![]), &make_agent_secrets(), &sample_nodes(), 999).is_err());

    let (first_yaml, first_metadata) = render_for_agent(
        &make_render_config("hk-01", vec!["npmmirror.com"]),
        &make_agent_secrets(),
        &sample_nodes(),
        7,
    )
    .unwrap();

    let parsed: Value = serde_yaml::from_str(&first_yaml).unwrap();
    assert_eq!(parsed["mixed-port"], json!(24001));
    assert_eq!(parsed["bind-address"], json!("127.0.0.1"));
    assert_eq!(parsed["allow-lan"], json!(false));
    assert_eq!(parsed["authentication"], json!(["agent:proxy-secret-value+with/chars"]));
    assert_eq!(parsed["external-controller"], json!("127.0.0.1:24002"));
    assert_eq!(parsed["secret"], json!("controller-secret-value"));
    assert_eq!(parsed["mode"], json!("rule"));
    assert_eq!(parsed["log-level"], json!("warning"));
    assert_eq!(parsed["ipv6"], json!(false));
    assert_eq!(parsed["tcp-concurrent"], json!(true));
    assert_eq!(parsed["profile"], json!({ "store-selected": false }));
    assert_eq!(parsed["proxies"][0]["name"], json!("hk-01"));
    assert_eq!(parsed["proxies"][0]["password"], json!("sample-trojan-password"));
    assert_eq!(parsed["proxies"][0]["sni"], json!("hk.example.com"));
    assert_eq!(parsed["proxies"][1]["uuid"], json!("11111111-1111-1111-1111-111111111111"));

    let groups = parsed["proxy-groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["name"], json!(PROXY_GROUP_NAME));
    assert_eq!(groups[0]["type"], json!("select"));
    assert_eq!(groups[0]["proxies"], json!(["hk-01", "jp-01"]));

    let rules: Vec<String> = parsed["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect();
    let loopback_index = rules
        .iter()
        .position(|rule| rule == "IP-CIDR,127.0.0.0/8,REJECT,no-resolve")
        .unwrap();
    let rfc1918_index = rules
        .iter()
        .position(|rule| rule == "IP-CIDR,192.168.0.0/16,REJECT,no-resolve")
        .unwrap();
    let ipv6_index = rules
        .iter()
        .position(|rule| rule == "IP-CIDR6,fe80::/10,REJECT,no-resolve")
        .unwrap();
    let direct_index = rules
        .iter()
        .position(|rule| rule == "DOMAIN-SUFFIX,npmmirror.com,DIRECT")
        .unwrap();
    assert!(loopback_index < direct_index);
    assert!(rfc1918_index < direct_index);
    assert!(ipv6_index < direct_index);
    assert_eq!(rules.last().unwrap(), &format!("MATCH,{PROXY_GROUP_NAME}"));
    assert_eq!(first_metadata.selected_node, "hk-01");
    assert_eq!(first_metadata.agent_id, 7);

    let (second_yaml, second_metadata) = render_for_agent(
        &make_render_config("jp-01", vec![]),
        &make_agent_secrets(),
        &sample_nodes(),
        7,
    )
    .unwrap();
    assert_ne!(first_yaml, second_yaml);
    assert_ne!(first_metadata.digest, second_metadata.digest);
    let parsed_second: Value = serde_yaml::from_str(&second_yaml).unwrap();
    assert_eq!(parsed_second["proxies"][0]["name"], json!("jp-01"));
    assert_eq!(parsed_second["proxy-groups"][0]["proxies"], json!(["jp-01", "hk-01"]));
    assert_eq!(second_metadata.selected_node, "jp-01");
}

#[test]
fn builds_no_proxy_with_site_url_and_url_encoded_proxy_auth() {
    let valid = VpnEgressProfile {
        name: "eu-egress".to_string(),
        protocol: VpnProtocol::WireGuard,
        endpoint_host: "vpn.example.com".to_string(),
        endpoint_port: 51820,
        allowed_cidrs: vec!["10.20.0.0/16".to_string(), "fd00::/64".to_string()],
        dns_servers: vec!["1.1.1.1".to_string()],
    };
    assert!(validate_egress_profile(&valid).is_ok());

    let no_proxy = build_no_proxy(
        &[".NpmMirror.com".to_string(), "platform.example.com".to_string()],
        Some("https://platform.example.com:8443/api"),
    );
    let entries: Vec<&str> = no_proxy.split(',').collect();
    for required in [
        "127.0.0.1",
        "localhost",
        "::1",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "platform.example.com",
        "npmmirror.com",
    ] {
        assert!(entries.contains(&required), "missing {required} in {no_proxy}");
    }
    assert_eq!(
        entries
            .iter()
            .filter(|entry| **entry == "platform.example.com")
            .count(),
        1
    );

    let environment = build_proxy_env_with_auth(
        24001,
        "agent+1",
        "p@ss+word/with=chars:ok",
        &["npmmirror.com".to_string()],
        Some("https://platform.example.com:8443"),
    );
    let expected_url = "http://agent%2B1:p%40ss%2Bword%2Fwith%3Dchars%3Aok@127.0.0.1:24001";
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        assert_eq!(environment[key], expected_url);
    }
    assert_eq!(environment["NO_PROXY"], environment["no_proxy"]);
    assert!(environment["NO_PROXY"].contains("platform.example.com"));
}

#[test]
fn sanitizes_credentials_from_errors_and_decodes_username_header() {
    let scrubbed = sanitize_error(
        "连接 https://user:secret@sub.example.com/sub?token=abc Bearer super-secret-tok 失败",
    );
    assert!(!scrubbed.contains("sub.example.com"));
    assert!(!scrubbed.contains("super-secret-tok"));
    assert!(scrubbed.contains("[已脱敏地址]"));
    assert!(scrubbed.contains("Bearer ***"));

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-tasknexus-username",
        HeaderValue::from_static("%E5%BC%A0%E4%B8%89%20Admin"),
    );
    assert_eq!(extract_header_username(&headers), "张三 Admin");

    let mut policy = PluginAccessPolicy::default();
    policy.action_permissions.insert(
        "vpn.manage".to_string(),
        PluginActionRule {
            allowed_roles: vec!["OWNER".to_string()],
            allowed_user_ids: HashSet::from([99]),
        },
    );
    let developer = AuthenticatedCaller {
        id: 2,
        username: "dev".to_string(),
        platform_role: "DEVELOPER".to_string(),
        is_superuser: false,
    };
    let allowlisted_developer = AuthenticatedCaller {
        id: 99,
        username: "dev99".to_string(),
        platform_role: "DEVELOPER".to_string(),
        is_superuser: false,
    };
    assert!(evaluate_vpn_manage_permission(&developer, &policy, None).is_err());
    assert!(evaluate_vpn_manage_permission(&allowlisted_developer, &policy, None).is_ok());
}

#[tokio::test]
async fn global_config_validate_and_split_preserves_agents_and_encrypts_secrets() {
    let recorder = Arc::new(MockHostRecorder::default());
    let host_url = spawn_mock_host(recorder.clone()).await;
    let state = make_state(host_url);
    let service = build_service(state);

    let initial_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/config/global/validate_and_split")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "raw_config": {
                            "mihomo_version": "1.19.0",
                            "subscriptions": [
                                {
                                    "name": "airport",
                                    "url": "https://secret.example.com/sub?token=abc",
                                    "refresh_hours": 6
                                }
                            ],
                            "manual_proxies": MANUAL_NODES_YAML,
                            "direct_domains": ["npmmirror.com"],
                            "agents": {
                                "3": {
                                    "enabled": true,
                                    "selected_node": "hk-01",
                                    "inject_for_tasks": true
                                }
                            }
                        },
                        "existing_config": {},
                        "existing_secrets": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initial_response.status(), StatusCode::OK);
    let initial_body = response_json(initial_response).await;
    let saved_config = &initial_body["config"];
    let saved_secrets = &initial_body["secrets"];

    assert!(saved_config["subscriptions"][0].get("url").is_none());
    assert!(saved_config.get("manual_proxies").is_none());
    let proxy_port = saved_config["agents"]["3"]["proxy_port"].as_u64().unwrap() as u16;
    let controller_port = saved_config["agents"]["3"]["controller_port"].as_u64().unwrap() as u16;
    assert!((PORT_RANGE_START..=PORT_RANGE_END).contains(&proxy_port));
    assert!((PORT_RANGE_START..=PORT_RANGE_END).contains(&controller_port));
    assert_ne!(proxy_port, controller_port);

    let sub_cipher = saved_secrets[format!("{SUBSCRIPTION_SECRET_PREFIX}airport")]
        .as_str()
        .unwrap();
    assert!(sub_cipher.starts_with("enc:"));
    assert!(!sub_cipher.contains("secret.example.com"));
    assert!(
        saved_secrets[MANUAL_PROXIES_SECRET]
            .as_str()
            .unwrap()
            .starts_with("enc:")
    );
    let proxy_pw_cipher = saved_secrets[format!("{AGENT_PROXY_PASSWORD_PREFIX}3")]
        .as_str()
        .unwrap()
        .to_string();
    let controller_cipher = saved_secrets[format!("{AGENT_CONTROLLER_SECRET_PREFIX}3")]
        .as_str()
        .unwrap()
        .to_string();
    assert!(proxy_pw_cipher.starts_with("enc:"));
    assert!(controller_cipher.starts_with("enc:"));

    let serialize_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/config/global/serialize")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({ "config": saved_config, "secrets": saved_secrets }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(serialize_response.status(), StatusCode::OK);
    let serialized = response_json(serialize_response).await;
    assert_eq!(serialized["config"]["subscriptions"][0]["url"], json!(SECRET_MASK));
    assert_eq!(serialized["config"]["manual_proxies"], json!(SECRET_MASK));
    assert!(serialized["config"]["agents"]["3"].get("proxy_password").is_none());
    assert!(serialized["config"]["agents"]["3"].get("controller_secret").is_none());

    let next_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/config/global/validate_and_split")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "raw_config": {
                            "mihomo_version": "1.19.1",
                            "subscriptions": [
                                { "name": "airport", "url": SECRET_MASK, "refresh_hours": 12 }
                            ],
                            "manual_proxies": SECRET_MASK,
                            "direct_domains": []
                        },
                        "existing_config": saved_config,
                        "existing_secrets": saved_secrets
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(next_response.status(), StatusCode::OK);
    let next_body = response_json(next_response).await;
    assert_eq!(next_body["config"]["agents"]["3"]["proxy_port"], json!(proxy_port));
    assert_eq!(next_body["config"]["agents"]["3"]["controller_port"], json!(controller_port));
    assert_eq!(next_body["config"]["agents"]["3"]["enabled"], json!(true));
    assert_eq!(
        next_body["secrets"][format!("{AGENT_PROXY_PASSWORD_PREFIX}3")],
        json!(proxy_pw_cipher)
    );
    assert_eq!(
        next_body["secrets"][format!("{AGENT_CONTROLLER_SECRET_PREFIX}3")],
        json!(controller_cipher)
    );
    assert_eq!(
        next_body["secrets"][format!("{SUBSCRIPTION_SECRET_PREFIX}airport")],
        json!(sub_cipher)
    );

    let after_save_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/config/global/after_save")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(json!({ "config": next_body["config"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_save_response.status(), StatusCode::OK);
    let after_save_body = response_json(after_save_response).await;
    assert_eq!(after_save_body["synced_agent_ids"], json!([3]));
    assert_eq!(*recorder.synced_agent_ids.lock().unwrap(), vec![3]);

    *recorder.fail_encrypt.lock().unwrap() = true;
    let encrypt_fail_response = service
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/config/global/validate_and_split")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "raw_config": {
                            "subscriptions": [
                                { "name": "new-sub", "url": "https://sub.example.com/a", "refresh_hours": 6 }
                            ]
                        },
                        "existing_config": {},
                        "existing_secrets": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(encrypt_fail_response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn supports_egress_status_with_client_agent_id_and_module_provider_services() {
    let recorder = Arc::new(MockHostRecorder::default());
    let host_url = spawn_mock_host(recorder.clone()).await;
    let mut state_raw = VpnPluginState::with_pg_and_token(
        None,
        host_url,
        None,
        TEST_INTERNAL_TOKEN.to_string(),
    );
    state_raw.site_url = Some("https://platform.example.com:8443".to_string());
    let state = Arc::new(state_raw);

    *state.memory_config.write().await = json!({
        "mihomo_version": "1.19.0",
        "subscriptions": [],
        "direct_domains": ["npmmirror.com"],
        "health_check_url": "https://www.gstatic.com/generate_204",
        "agents": {
            "10": {
                "enabled": true,
                "selected_node": "jp-01",
                "inject_for_tasks": false,
                "proxy_port": 24010,
                "controller_port": 24011
            },
            "11": {
                "enabled": false,
                "selected_node": "hk-01",
                "inject_for_tasks": false,
                "proxy_port": null,
                "controller_port": null
            }
        }
    });
    *state.memory_secrets.write().await = json!({
        "manual_proxies": encrypt_mock_value(MANUAL_NODES_YAML),
        "agent_proxy_password_10": encrypt_mock_value("pass+with/special=chars"),
        "agent_controller_secret_10": encrypt_mock_value("ctrl-secret-10")
    });
    state.memory_client_agents.insert(
        10,
        ClientAgentRow {
            id: 10,
            name: "agent-alpha".to_string(),
            status: "ONLINE".to_string(),
            os: "linux".to_string(),
            arch: "x64".to_string(),
            features: vec!["vpn".to_string(), "ai".to_string()],
            modules_state: vec![json!({
                "id": MIHOMO_MODULE_ID,
                "version": "1.19.0",
                "state": "running",
                "error": "",
                "health": { "ok": true, "node": "jp-01", "delay_ms": 42, "error": "" }
            })],
        },
    );

    let service = build_service(state.clone());

    let status_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/vpn.egress/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "status",
                        "payload": { "client_agent_id": 10 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_body = response_json(status_response).await;
    assert_eq!(status_body["enabled"], json!(true));
    assert_eq!(status_body["healthy"], json!(true));
    assert_eq!(status_body["node"], json!("jp-01"));
    assert_eq!(status_body["delay_ms"], json!(42));
    assert_eq!(status_body["state"], json!("running"));
    assert_eq!(status_body["proxy_port"], json!(24010));
    assert_eq!(status_body["error"], json!(""));

    let status_by_agent_id = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/vpn.egress/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "status",
                        "payload": { "agent_id": 10 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response_json(status_by_agent_id).await["healthy"], json!(true));

    state.memory_client_agents.insert(
        12,
        ClientAgentRow {
            id: 12,
            name: "agent-unhealthy".to_string(),
            status: "ONLINE".to_string(),
            os: "linux".to_string(),
            arch: "x64".to_string(),
            features: vec!["vpn".to_string()],
            modules_state: vec![json!({
                "id": MIHOMO_MODULE_ID,
                "version": "1.19.0",
                "state": "running",
                "error": "",
                "health": {
                    "ok": false,
                    "error": "连接 https://secret.example.com Bearer tok123 失败"
                }
            })],
        },
    );
    if let Some(agents_map) = state
        .memory_config
        .write()
        .await
        .get_mut("agents")
        .and_then(Value::as_object_mut)
    {
        agents_map.insert(
            "12".to_string(),
            json!({
                "enabled": true,
                "selected_node": "hk-01",
                "inject_for_tasks": true,
                "proxy_port": 24012,
                "controller_port": 24013
            }),
        );
    }
    let unhealthy_status = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/vpn.egress/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "status",
                        "payload": { "client_agent_id": 12 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let unhealthy_body = response_json(unhealthy_status).await;
    assert_eq!(unhealthy_body["healthy"], json!(false));
    let unhealthy_error = unhealthy_body["error"].as_str().unwrap();
    assert!(!unhealthy_error.contains("secret.example.com"));
    assert!(!unhealthy_error.contains("tok123"));

    let env_task_disabled = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/vpn.egress/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "proxy_env",
                        "payload": { "client_agent_id": 10, "for_task": true }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response_json(env_task_disabled).await, json!({}));

    let env_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/vpn.egress/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "proxy_env",
                        "payload": { "client_agent_id": 10, "for_task": false }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let env_body = response_json(env_response).await;
    assert_eq!(
        env_body["HTTPS_PROXY"],
        json!("http://agent:pass%2Bwith%2Fspecial%3Dchars@127.0.0.1:24010")
    );
    assert!(env_body["NO_PROXY"].as_str().unwrap().contains("platform.example.com"));
    assert!(env_body["NO_PROXY"].as_str().unwrap().contains("npmmirror.com"));

    let catalog_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({ "method": "get_module_catalog", "payload": {} }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let catalog = response_json(catalog_response).await;
    assert_eq!(catalog[0]["id"], json!(MIHOMO_MODULE_ID));
    assert_eq!(catalog[0]["default_version"], json!("1.19.0"));
    assert!(catalog[0]["urls_by_platform"]["linux-x64"].is_string());
    assert!(catalog[0]["urls_by_platform"]["windows-x64"].is_string());

    let non_vpn_specs = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "get_module_specs",
                        "payload": { "agent": { "id": 10, "features": ["ai"] } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response_json(non_vpn_specs).await, json!([]));

    let specs_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "get_module_specs",
                        "payload": { "agent": { "id": 10, "features": ["vpn", "ai"] } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let specs = response_json(specs_response).await;
    assert_eq!(specs.as_array().unwrap().len(), 1);
    assert_eq!(specs[0]["id"], json!(MIHOMO_MODULE_ID));
    assert_eq!(specs[0]["version"], json!("1.19.0"));
    assert_eq!(specs[0]["config_files"][0]["path"], json!("config.yaml"));
    assert_eq!(specs[0]["config_files"][0]["mode"], json!("0600"));
    assert_eq!(specs[0]["config_files"][0]["secret"], json!(true));
    assert_eq!(specs[0]["health_probe"]["type"], json!("mihomo_controller"));
    assert_eq!(specs[0]["health_probe"]["controller_url"], json!("http://127.0.0.1:24011"));
    assert_eq!(specs[0]["health_probe"]["secret"], json!("ctrl-secret-10"));
    assert_eq!(specs[0]["health_probe"]["group"], json!(PROXY_GROUP_NAME));
    let rendered_yaml: Value =
        serde_yaml::from_str(specs[0]["config_files"][0]["content"].as_str().unwrap()).unwrap();
    assert_eq!(rendered_yaml["proxy-groups"][0]["proxies"][0], json!("jp-01"));
    assert_eq!(rendered_yaml["proxies"][0]["password"], json!("sample-password-2"));

    let set_version_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "set_module_version",
                        "payload": { "module_id": MIHOMO_MODULE_ID, "version": "1.19.2" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(set_version_response.status(), StatusCode::OK);
    let set_version_body = response_json(set_version_response).await;
    assert_eq!(set_version_body["version"], json!("1.19.2"));
    assert_eq!(*recorder.synced_agent_ids.lock().unwrap(), vec![10, 12]);

    let stored_after = extract_global_config(&*state.memory_config.read().await);
    assert_eq!(stored_after.mihomo_version, "1.19.2");
    assert_eq!(stored_after.direct_domains, vec!["npmmirror.com"]);
    assert!(stored_after.agents["10"].enabled);

    let invalid_module = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "set_module_version",
                        "payload": { "module_id": "vpn.other", "version": "1.0.0" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_module.status(), StatusCode::BAD_REQUEST);

    let invalid_version = service
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/_internal/services/agent.module_provider.vpn/call")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .body(Body::from(
                    json!({
                        "method": "set_module_version",
                        "payload": { "module_id": MIHOMO_MODULE_ID, "version": "bad version!" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_version.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn enforces_fail_closed_auth_admin_rbac_and_internal_tokens() {
    let recorder = Arc::new(MockHostRecorder::default());
    let host_url = spawn_mock_host(recorder).await;
    let state = make_state(host_url);
    let service = build_service(state);

    let health_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/_internal/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_response.status(), StatusCode::OK);
    let health = response_json(health_response).await;
    assert_eq!(health["version"], json!(env!("CARGO_PKG_VERSION")));

    let mut bad_headers = HeaderMap::new();
    assert!(verify_internal_token(&bad_headers, "").is_err());
    assert!(verify_internal_token(&bad_headers, TEST_INTERNAL_TOKEN).is_err());
    bad_headers.insert("x-tasknexus-plugin-token", HeaderValue::from_static("wrong"));
    assert!(verify_internal_token(&bad_headers, TEST_INTERNAL_TOKEN).is_err());

    for internal_uri in [
        "/_internal/config/global/serialize",
        "/_internal/config/global/validate_and_split",
        "/_internal/config/global/after_save",
        "/_internal/services/vpn.egress/call",
    ] {
        let unauthorized = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(internal_uri)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    }

    for (method, uri, body) in [
        ("GET", "/api/vpn/status/", ""),
        ("GET", "/api/vpn/agents/", ""),
        ("PATCH", "/api/vpn/agents/1/", "{}"),
        ("POST", "/api/vpn/agents/1/sync/", "{}"),
        ("POST", "/api/vpn/agents/1/test-delays/", "{}"),
        ("GET", "/api/vpn/nodes/", ""),
        ("POST", "/api/vpn/subscriptions/refresh/", "{}"),
    ] {
        let missing_uid = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_uid.status(), StatusCode::UNAUTHORIZED);

        let developer_forbidden = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                    .header("x-tasknexus-user-id", "2")
                    .header("x-tasknexus-role", "DEVELOPER")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(developer_forbidden.status(), StatusCode::FORBIDDEN);

        let missing_role_forbidden = service
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                    .header("x-tasknexus-user-id", "2")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_role_forbidden.status(), StatusCode::FORBIDDEN);
    }

    for allowed_role in ["OWNER", "MAINTAINER"] {
        let allowed = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vpn/agents/")
                    .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                    .header("x-tasknexus-user-id", "1")
                    .header("x-tasknexus-username", "%E7%AE%A1%E7%90%86%E5%91%98")
                    .header("x-tasknexus-role", allowed_role)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn executes_real_sync_and_test_delays_via_host_rpcs() {
    let recorder = Arc::new(MockHostRecorder::default());
    let host_url = spawn_mock_host(recorder.clone()).await;
    let state = make_state(host_url);

    *state.memory_config.write().await = json!({
        "mihomo_version": "1.19.0",
        "subscriptions": [],
        "direct_domains": [],
        "health_check_url": "https://www.gstatic.com/generate_204",
        "agents": {}
    });
    *state.memory_secrets.write().await = json!({
        "manual_proxies": encrypt_mock_value(MANUAL_NODES_YAML)
    });
    state.memory_client_agents.insert(
        1,
        ClientAgentRow {
            id: 1,
            name: "agent-online".to_string(),
            status: "ONLINE".to_string(),
            os: "linux".to_string(),
            arch: "x64".to_string(),
            features: vec!["vpn".to_string()],
            modules_state: vec![],
        },
    );
    state.memory_client_agents.insert(
        2,
        ClientAgentRow {
            id: 2,
            name: "agent-offline".to_string(),
            status: "OFFLINE".to_string(),
            os: "darwin".to_string(),
            arch: "arm64".to_string(),
            features: vec!["vpn".to_string()],
            modules_state: vec![],
        },
    );

    let service = build_service(state.clone());

    let patch_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/vpn/agents/1/")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "OWNER")
                .body(Body::from(
                    json!({ "enabled": true, "selected_node": "hk-01", "inject_for_tasks": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_response.status(), StatusCode::OK);
    let patched = response_json(patch_response).await;
    assert_eq!(patched["enabled"], json!(true));
    assert_eq!(patched["synced"], json!(true));
    assert_eq!(*recorder.synced_agent_ids.lock().unwrap(), vec![1]);

    let offline_sync = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/agents/2/sync/")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "OWNER")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(offline_sync.status(), StatusCode::CONFLICT);

    let online_sync = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/agents/1/sync/")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "OWNER")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(online_sync.status(), StatusCode::OK);
    assert_eq!(response_json(online_sync).await["synced"], json!(true));

    let delay_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/agents/1/test-delays/")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "MAINTAINER")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delay_response.status(), StatusCode::OK);
    let delay_body = response_json(delay_response).await;
    assert_eq!(delay_body["delays"]["hk-01"], json!(31));
    assert_eq!(delay_body["delays"]["jp-01"], Value::Null);
    {
        let recorded_actions = recorder.module_actions.lock().unwrap();
        assert_eq!(recorded_actions.len(), 1);
        assert_eq!(recorded_actions[0].0, 1);
        assert_eq!(recorded_actions[0].1["module_id"], json!(MIHOMO_MODULE_ID));
        assert_eq!(recorded_actions[0].1["action"], json!("test_delays"));
    }

    let nodes_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/vpn/nodes/?agent_id=1")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "OWNER")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nodes_response.status(), StatusCode::OK);
    let nodes_body = response_json(nodes_response).await;
    assert_eq!(nodes_body["nodes"][0]["name"], json!("hk-01"));
    assert_eq!(nodes_body["nodes"][0]["delay_ms"], json!(31));
    assert!(nodes_body["nodes"][0].get("password").is_none());

    *recorder.action_response.lock().unwrap() = Some(json!({
        "module_id": MIHOMO_MODULE_ID,
        "ok": true,
        "result": { "delays": { "jp-01": 58 } },
        "error": ""
    }));
    let partial_delay_response = service
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/agents/1/test-delays/")
                .header("content-type", "application/json")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "MAINTAINER")
                .body(Body::from(json!({ "nodes": ["jp-01"] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(partial_delay_response.status(), StatusCode::OK);
    let cached_after_partial = state.get_agent_delays(1);
    assert_eq!(cached_after_partial.get("hk-01"), Some(&Some(31)));
    assert_eq!(cached_after_partial.get("jp-01"), Some(&Some(58)));

    let _held_lock = state.refresh_lock.lock().await;
    let locked_refresh = service
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/subscriptions/refresh/")
                .header("x-tasknexus-plugin-token", TEST_INTERNAL_TOKEN)
                .header("x-tasknexus-user-id", "1")
                .header("x-tasknexus-role", "OWNER")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_refresh.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn enforces_subscription_size_limit_and_seven_day_fallback_cache() {
    let should_fail = Arc::new(Mutex::new(false));
    let fail_flag = should_fail.clone();
    let sub_router = Router::new()
        .route(
            "/ok",
            get(move || {
                let flag = fail_flag.clone();
                async move {
                    if *flag.lock().unwrap() {
                        (StatusCode::INTERNAL_SERVER_ERROR, "upstream down".to_string())
                    } else {
                        (StatusCode::OK, MANUAL_NODES_YAML.to_string())
                    }
                }
            }),
        )
        .route(
            "/oversized",
            get(|| async {
                let oversized = "a".repeat(MAX_SUBSCRIPTION_BYTES + 1024);
                (StatusCode::OK, oversized)
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, sub_router).await.unwrap();
    });

    let oversized_error = fetch_subscription_nodes(
        &format!("http://{address}/oversized?token=secret-token"),
        "big-sub",
    )
    .await
    .unwrap_err();
    assert!(oversized_error.contains("5 MiB"));
    assert!(!oversized_error.contains("secret-token"));

    let state = make_state("http://127.0.0.1:9".to_string());
    let config = extract_global_config(&json!({
        "subscriptions": [{ "name": "main", "refresh_hours": 1 }]
    }));
    let mut urls = BTreeMap::new();
    urls.insert("main".to_string(), format!("http://{address}/ok"));

    let first_nodes = get_nodes(&state, &config, &urls, "", true).await.unwrap();
    assert_eq!(first_nodes.len(), 2);

    *should_fail.lock().unwrap() = true;
    let fallback_nodes = get_nodes(&state, &config, &urls, "", true).await.unwrap();
    assert_eq!(fallback_nodes.len(), 2);
    assert_eq!(fallback_nodes[0]["name"], json!("hk-01"));
    assert_eq!(fallback_nodes[0]["password"], json!("sample-password-1"));

    let duplicate_warnings = build_duplicate_node_warnings(&[
        json!({ "id": 5, "name": "agent-a", "enabled": true, "selected_node": "JP03" }),
        json!({ "id": 6, "name": "agent-b", "enabled": true, "selected_node": "JP03" }),
    ]);
    assert_eq!(duplicate_warnings.len(), 1);
    assert_eq!(duplicate_warnings[0]["node"], json!("JP03"));
    assert_eq!(duplicate_warnings[0]["agent_ids"], json!([5, 6]));

    let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
    assert_eq!(manifest["permissions"]["vpn.manage"], json!("MAINTAINER"));
    assert_eq!(manifest["permission_groups"][0]["key"], json!("vpn"));
    assert_eq!(manifest["services"][0]["name"], json!("vpn.egress"));
    assert_eq!(
        manifest["services"][1]["methods"],
        json!(["get_module_catalog", "get_module_specs", "set_module_version"])
    );
}
