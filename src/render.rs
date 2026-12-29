use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::{AgentSecrets, VpnGlobalConfig};

pub const PROXY_GROUP_NAME: &str = "出口";

pub const PRIVATE_CIDRS_V4: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "0.0.0.0/8",
];

pub const PRIVATE_CIDRS_V6: &[&str] = &["::1/128", "fc00::/7", "fe80::/10"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMetadata {
    pub agent_id: i64,
    pub selected_node: String,
    pub proxy_port: u16,
    pub controller_port: u16,
    pub node_count: usize,
    pub digest: String,
}

pub fn compute_config_digest(body: &Value) -> String {
    let canonical = serde_json::to_string(body).expect("序列化 Mihomo 配置摘要失败");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

fn order_nodes(nodes: &[Value], selected_node: &str) -> Vec<Value> {
    if selected_node.is_empty() {
        return nodes.to_vec();
    }
    for (index, node) in nodes.iter().enumerate() {
        if node.get("name").and_then(Value::as_str) == Some(selected_node) {
            let mut ordered = Vec::with_capacity(nodes.len());
            ordered.push(node.clone());
            ordered.extend_from_slice(&nodes[..index]);
            ordered.extend_from_slice(&nodes[index + 1..]);
            return ordered;
        }
    }
    nodes.to_vec()
}

pub fn render_for_agent(
    config: &VpnGlobalConfig,
    agent_secrets: &AgentSecrets,
    nodes: &[Value],
    agent_id: i64,
) -> Result<(String, RenderedMetadata), String> {
    if nodes.is_empty() {
        return Err("没有可用节点，拒绝生成配置。".to_string());
    }

    let agent_key = agent_id.to_string();
    let agent_config = config
        .agents
        .get(&agent_key)
        .ok_or_else(|| format!("Agent {agent_key} 未配置 VPN。"))?;

    let (Some(proxy_port), Some(controller_port)) =
        (agent_config.proxy_port, agent_config.controller_port)
    else {
        return Err(format!(
            "Agent {agent_key} 缺少有效的本地代理端口或控制端口。"
        ));
    };
    if proxy_port == controller_port {
        return Err(format!(
            "Agent {agent_key} 缺少有效的本地代理端口或控制端口。"
        ));
    }

    let proxy_password = agent_secrets.proxy_password.trim();
    let controller_secret = agent_secrets.controller_secret.trim();
    if proxy_password.is_empty() || controller_secret.is_empty() {
        return Err(format!("Agent {agent_key} 缺少代理密码或控制接口密钥。"));
    }

    let ordered_nodes = order_nodes(nodes, &agent_config.selected_node);
    let effective_node = ordered_nodes[0]
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let ordered_names: Vec<String> = ordered_nodes
        .iter()
        .filter_map(|node| node.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();

    let mut rules = Vec::with_capacity(
        PRIVATE_CIDRS_V4.len() + PRIVATE_CIDRS_V6.len() + config.direct_domains.len() + 1,
    );
    for cidr in PRIVATE_CIDRS_V4 {
        rules.push(format!("IP-CIDR,{cidr},REJECT,no-resolve"));
    }
    for cidr in PRIVATE_CIDRS_V6 {
        rules.push(format!("IP-CIDR6,{cidr},REJECT,no-resolve"));
    }
    for domain in &config.direct_domains {
        rules.push(format!("DOMAIN-SUFFIX,{domain},DIRECT"));
    }
    rules.push(format!("MATCH,{PROXY_GROUP_NAME}"));

    let json_body = json!({
        "mixed-port": proxy_port,
        "bind-address": "127.0.0.1",
        "allow-lan": false,
        "authentication": [format!("agent:{proxy_password}")],
        "external-controller": format!("127.0.0.1:{controller_port}"),
        "secret": controller_secret,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": false,
        "tcp-concurrent": true,
        "profile": { "store-selected": false },
        "proxies": ordered_nodes,
        "proxy-groups": [
            {
                "name": PROXY_GROUP_NAME,
                "type": "select",
                "proxies": ordered_names
            }
        ],
        "rules": rules
    });

    let mut yaml_mapping = serde_yaml::Mapping::new();
    let insert_yaml = |mapping: &mut serde_yaml::Mapping, key: &str, value: Value| -> Result<(), String> {
        let yaml_value = serde_yaml::to_value(value)
            .map_err(|error| format!("序列化 Mihomo YAML 字段 {key} 失败：{error}"))?;
        mapping.insert(serde_yaml::Value::String(key.to_string()), yaml_value);
        Ok(())
    };
    insert_yaml(&mut yaml_mapping, "mixed-port", json!(proxy_port))?;
    insert_yaml(&mut yaml_mapping, "bind-address", json!("127.0.0.1"))?;
    insert_yaml(&mut yaml_mapping, "allow-lan", json!(false))?;
    insert_yaml(
        &mut yaml_mapping,
        "authentication",
        json!([format!("agent:{proxy_password}")]),
    )?;
    insert_yaml(
        &mut yaml_mapping,
        "external-controller",
        json!(format!("127.0.0.1:{controller_port}")),
    )?;
    insert_yaml(&mut yaml_mapping, "secret", json!(controller_secret))?;
    insert_yaml(&mut yaml_mapping, "mode", json!("rule"))?;
    insert_yaml(&mut yaml_mapping, "log-level", json!("warning"))?;
    insert_yaml(&mut yaml_mapping, "ipv6", json!(false))?;
    insert_yaml(&mut yaml_mapping, "tcp-concurrent", json!(true))?;
    insert_yaml(
        &mut yaml_mapping,
        "profile",
        json!({ "store-selected": false }),
    )?;
    insert_yaml(
        &mut yaml_mapping,
        "proxies",
        Value::Array(ordered_nodes.clone()),
    )?;
    insert_yaml(
        &mut yaml_mapping,
        "proxy-groups",
        json!([
            {
                "name": PROXY_GROUP_NAME,
                "type": "select",
                "proxies": ordered_names
            }
        ]),
    )?;
    insert_yaml(&mut yaml_mapping, "rules", json!(rules))?;

    let rendered_yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(yaml_mapping))
        .map_err(|error| format!("渲染 Mihomo YAML 失败：{error}"))?;

    let metadata = RenderedMetadata {
        agent_id,
        selected_node: effective_node,
        proxy_port,
        controller_port,
        node_count: ordered_nodes.len(),
        digest: compute_config_digest(&json_body),
    };
    Ok((rendered_yaml, metadata))
}
