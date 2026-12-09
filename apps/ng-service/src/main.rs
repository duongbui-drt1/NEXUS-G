#![forbid(unsafe_code)]

//! NGService — NEXUS GUARD 1.0 Background Windows Service binary.

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(false)
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("NGService {}", ng_core::APP_VERSION);
        return;
    }

    tracing::info!(
        banner = %ng_engine::engine_banner(),
        windows_build = ng_win::is_windows_build(),
        "NGService foundation binary initialized"
    );

    if args.iter().any(|a| a == "--self-check") {
        println!("OK {}", ng_core::APP_VERSION);
        return;
    }

    if args.iter().any(|a| a == "--console") {
        tracing::info!("Running in --console mode; awaiting Ctrl+C");
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "Failed listening for shutdown signal");
        }
    }
}
