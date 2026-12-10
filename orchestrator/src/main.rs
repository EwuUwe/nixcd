mod api;
mod auth;
mod config;
mod container;
mod deploy;
mod error;
mod naming;
mod nix;

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::api::AppState;
use crate::auth::JwksAuthVerifier;
use crate::config::Config;
use crate::container::SystemdNspawnBackend;
use crate::deploy::DeployService;
use crate::nix::SystemNixBackend;

#[derive(Debug, Parser)]
#[command(
    name = "nixcd",
    version,
    about = "Stateless Nix-native CD orchestrator"
)]
struct Cli {
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[tokio::main]
async fn main() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    if let Err(err) = run().await {
        tracing::error!(error = %err, "nixcd exited with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let config = Arc::new(Config::from_file(&cli.config)?);

    let verifier = Arc::new(JwksAuthVerifier::new(
        config.oidc.issuer.clone(),
        config.oidc.audience.clone(),
        config.oidc.effective_jwks_url(),
    )?);

    let nix_backend = Arc::new(SystemNixBackend::new(
        config.server.profiles_dir.clone(),
        config.profiles.max_generations,
        config.server.realise_timeout_secs,
    ));

    let container_backend = Arc::new(SystemdNspawnBackend::new(
        config.server.containers_conf_dir.clone(),
        config.server.sockets_dir.clone(),
        config.containers.subnet,
    ));

    let deployer = Arc::new(DeployService::new(
        config.server.scheme.clone(),
        config.server.domain.clone(),
        nix_backend,
        container_backend,
    ));

    let state = AppState {
        config: Arc::clone(&config),
        verifier,
        deployer,
    };

    let app = api::router(state);
    let listener = tokio::net::TcpListener::bind(config.server.listen_address).await?;
    tracing::info!(
        listen_address = %config.server.listen_address,
        domain = %config.server.domain,
        "nixcd listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
