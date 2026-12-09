use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

use bastion_mcp::approval::generate_vapid_keypair;
use bastion_mcp::build_default_app;
use bastion_mcp::config::AppConfig;
use bastion_mcp::web::auth::hash_password;

#[derive(Parser)]
#[command(
    name = "bastion-mcp",
    version,
    about = "AI-Native multi-host cloud bastion with MCP Streamable HTTP and PWA Web Push approval"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Configuration directory containing bastion.toml, hosts.toml, and policies.toml
    #[arg(short, long, default_value = "./config", global = true)]
    config_dir: PathBuf,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the BastionMCP HTTP server (default)
    Serve,
    /// Generate a fresh P-256 VAPID keypair for Web Push notifications
    GenVapid,
    /// Hash an administrator password using Argon2id for bastion.toml
    HashPassword {
        /// Plaintext password (if omitted, reads from stdin)
        #[arg(short, long)]
        password: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Serve) {
        Commands::GenVapid => {
            let (priv_key, pub_key) = generate_vapid_keypair();
            println!("[web_push]");
            println!("vapid_private_key = \"{priv_key}\"");
            println!("vapid_public_key = \"{pub_key}\"");
            println!("contact_email = \"mailto:admin@example.com\"");
            Ok(())
        }
        Commands::HashPassword { password } => {
            let pwd = match password {
                Some(p) => p,
                None => {
                    eprint!("Enter web admin password: ");
                    io::stderr().flush()?;
                    let mut buf = String::new();
                    io::stdin().read_line(&mut buf)?;
                    buf.trim_end_matches(['\r', '\n']).to_string()
                }
            };
            let hashed = hash_password(&pwd)?;
            println!("web_admin_password_hash = \"{hashed}\"");
            Ok(())
        }
        Commands::Serve => run_server(cli.config_dir).await,
    }
}

async fn run_server(config_dir: PathBuf) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("bastion_mcp=info,tower_http=info")),
        )
        .init();

    let cfg = AppConfig::load_from_dir(&config_dir)?;
    let listen_addr = cfg.bastion.server.listen.clone();
    let host_count = cfg.hosts.len();

    let (hub, router) = build_default_app(cfg).await?;
    let reaper = hub.spawn_background_reaper();

    let listener = TcpListener::bind(&listen_addr).await?;
    info!(
        listen = %listen_addr,
        hosts = host_count,
        web_push = hub.web_push().is_enabled(),
        "BastionMCP server listening"
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    reaper.abort();
    info!("BastionMCP server stopped gracefully");
    Ok(())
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
    info!("shutdown signal received, draining connections...");
}
