#![allow(dead_code, clippy::collapsible_if, clippy::collapsible_match)]

mod actions;
mod admin;
mod api_keys;
mod audit;
mod auth;
mod dev_mode;
mod journal;
mod mcp;
mod metadata;
mod notify;
mod policy;
mod radarr;
mod rules;
mod runtime;
mod seerr_admin;
mod settings_store;
mod sonarr;
mod tautulli;
#[cfg(test)]
mod tests;
mod util;
mod version;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

fn parse_bind_and_port(env: &HashMap<String, String>) -> Result<SocketAddr, String> {
    let host = env
        .get("RELAY_BIND")
        .map(String::as_str)
        .unwrap_or("127.0.0.1");
    let ip: IpAddr = if host == "localhost" {
        IpAddr::from([127, 0, 0, 1])
    } else {
        host.parse::<IpAddr>()
            .map_err(|_| "Invalid RELAY_BIND".to_string())?
    };
    let raw_port = env.get("RELAY_PORT").map(String::as_str).unwrap_or("8787");
    if raw_port.is_empty()
        || raw_port.len() > 5
        || raw_port.starts_with('0')
        || !raw_port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("Invalid RELAY_PORT".to_string());
    }
    let port: u16 = raw_port
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| "Invalid RELAY_PORT".to_string())?;
    Ok(SocketAddr::new(ip, port))
}

async fn run_healthcheck() -> ExitCode {
    let port = std::env::var("RELAY_PORT").unwrap_or_else(|_| "8787".to_string());
    let url = format!("http://127.0.0.1:{port}/healthz");
    let client = metadata::build_http_client(2.5);
    match client.get(&url).send().await {
        Ok(r) if r.status().as_u16() == 200 => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

fn run_tcp_check(addr: &str) -> ExitCode {
    let Ok(sock) = addr.parse::<SocketAddr>() else {
        return ExitCode::FAILURE;
    };
    match TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().map(String::as_str) == Some("--version") {
        println!("relayarr {} ({})", version::VERSION, version::get_revision());
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("--hash-password") {
        use std::io::Read;
        let mut pw = String::new();
        if std::io::stdin().read_to_string(&mut pw).is_err() {
            eprintln!("Failed to read password from stdin");
            return ExitCode::from(2);
        }
        let trimmed = pw.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 8 {
            eprintln!("Password must be at least 8 characters");
            return ExitCode::from(2);
        }
        println!("{}", auth::hash_password(trimmed));
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("--healthcheck") {
        return run_healthcheck().await;
    }
    if args.first().map(String::as_str) == Some("--tcp-check") {
        let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:8788");
        return run_tcp_check(addr);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    if args.first().map(String::as_str) == Some("mcp") {
        return match mcp::run_mcp().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }

    if args.first().map(String::as_str) == Some("dev") {
        return match dev_mode::run_dev(&args[1..]).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }

    let check_only = match args.as_slice() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => {
            eprintln!("Usage: relayarr [--check | --healthcheck | --tcp-check <addr> | --version | mcp | dev [--reset]]");
            return ExitCode::from(2);
        }
    };

    let env: HashMap<String, String> = std::env::vars().collect();
    let bind_addr = match parse_bind_and_port(&env) {
        Ok(a) => a,
        Err(_) => {
            eprintln!("Combined gateway configuration invalid.");
            return ExitCode::from(2);
        }
    };

    if check_only {
        match runtime::load_gateway_runtime(&env, None, None) {
            Ok(_) => {
                println!("{}", json!({ "status": "configured" }));
                return ExitCode::SUCCESS;
            }
            Err(_) => {
                eprintln!("Combined gateway configuration invalid.");
                return ExitCode::from(2);
            }
        }
    }

    let state = match runtime::GatewayState::new(env) {
        Ok(s) => Arc::new(s),
        Err(_) => {
            eprintln!("Gateway startup refused; invalid configuration or state.");
            return ExitCode::from(2);
        }
    };

    let router = admin::build_router(state);
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(_) => {
            eprintln!("Gateway startup refused; unable to bind address.");
            return ExitCode::from(2);
        }
    };

    tracing::info!(
        "Relayarr {} ({}) listening on {}",
        version::VERSION,
        version::get_revision(),
        bind_addr
    );

    if let Err(e) = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        eprintln!("Server error: {e}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
