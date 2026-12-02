use std::error::Error;
use std::net::{Ipv6Addr, SocketAddr};

use panel_web::config::PanelConfig;
use panel_web::db;
use panel_web::security::hash_password;
use panel_web::server::{AppState, serve};
use panel_web::templates::TemplateEngine;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = PanelConfig::load()?;
    let initial_hash = config
        .admin_password
        .as_deref()
        .map(hash_password)
        .transpose()?;
    db::initialize(
        &config.database_path,
        &config.admin_login,
        initial_hash.as_deref(),
    )?;

    let templates = TemplateEngine::embedded()?;
    let state = AppState::new(config, templates);
    state.audit.setup()?;

    let bind = std::env::var("PANEL_BIND").unwrap_or_else(|_| "0.0.0.0".to_owned());
    let port = std::env::var("PANEL_PORT").unwrap_or_else(|_| "5000".to_owned());
    let socket_address = if bind.parse::<Ipv6Addr>().is_ok() {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    };
    let address: SocketAddr = socket_address.parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!("AWG Console Rust panel listening on {address}");
    serve(listener, state).await?;
    Ok(())
}
