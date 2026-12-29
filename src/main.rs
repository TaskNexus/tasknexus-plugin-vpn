use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::ServiceExt;
use tasknexus_plugin_vpn::{VpnPluginState, build_service};
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();
    let bind_addr: SocketAddr = std::env::var("PLUGIN_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18111".to_string())
        .parse()?;
    let data_dir = std::env::var("PLUGIN_DATA_DIR").ok().map(PathBuf::from);
    let state = Arc::new(VpnPluginState::new(data_dir));
    let service = build_service(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!("TaskNexus VPN 出口插件 Worker 已启动：{bind_addr}");
    axum::serve(
        listener,
        ServiceExt::<axum::extract::Request>::into_make_service(service),
    )
    .await?;
    Ok(())
}
