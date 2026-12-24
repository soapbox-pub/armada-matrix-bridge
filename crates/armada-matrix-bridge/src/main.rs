mod bridge;
mod config;
mod db;
mod keys;
mod matrix;
mod net;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nostr::nips::nip19::ToBech32;
use tokio::sync::{mpsc, oneshot};

use config::{Config, Registration};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the bridge (the default).
    Run,
    /// Write the appservice registration for the homeserver.
    GenerateRegistration {
        /// Overwrite an existing registration (new tokens).
        #[arg(long)]
        force: bool,
    },
    /// Print the bridge's Armada identity.
    Whoami,
    /// List every community the running bridge knows.
    List,
    /// Show one community's state.
    Status {
        /// The start of its id, or its name.
        community: String,
    },
    /// Invite a Matrix user into a community's space.
    Invite { community: String, mxid: String },
    /// Stop bridging a community and leave it.
    Unbridge { community: String },
}

fn bot_keys(config: &Config, keys: &keys::KeyRing) -> Result<nostr::prelude::Keys> {
    match &config.bridge.nostr_key {
        Some(k) => keys::parse_secret(k),
        None => Ok(keys.default_bot()),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| config.logging.filter.clone().into())).init();
    let keyring = keys::KeyRing::new(config.master_secret());

    match cli.command.unwrap_or(Cmd::Run) {
        Cmd::GenerateRegistration { force } => {
            let path = &config.appservice.registration;
            if path.exists() && !force {
                anyhow::bail!("{} exists; pass --force to replace it (the homeserver must then be given the new file)", path.display());
            }
            std::fs::write(path, Registration::generate(&config))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            }
            println!("Wrote {}. Add it to your homeserver's app_service_config_files and restart it.", path.display());
            Ok(())
        }
        Cmd::Whoami => {
            println!("{}", bot_keys(&config, &keyring)?.public_key().to_bech32()?);
            Ok(())
        }
        Cmd::List => control(&config, "list").await,
        Cmd::Status { community } => control(&config, &format!("status {community}")).await,
        Cmd::Invite { community, mxid } => control(&config, &format!("invite {community} {mxid}")).await,
        Cmd::Unbridge { community } => control(&config, &format!("unbridge {community}")).await,
        Cmd::Run => run(config, keyring).await,
    }
}

/// Send one command to the running bridge over its control socket.
async fn control(config: &Config, line: &str) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = &config.bridge.control_socket;
    let mut stream = tokio::net::UnixStream::connect(path).await.with_context(|| format!("connecting to {} (is the bridge running?)", path.display()))?;
    stream.write_all(format!("{line}\n").as_bytes()).await?;
    stream.shutdown().await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;
    println!("{}", reply.trim_end());
    Ok(())
}

async fn serve_control(b: std::sync::Arc<bridge::Bridge>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let path = b.config.bridge.control_socket.clone();
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let b = b.clone();
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(read.take(4096)).read_line(&mut line).await.is_ok() {
                let reply = bridge::commands::operator(b, &line).await;
                let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
            }
        });
    }
}

/// How long a bridge that is told to stop takes to send on what it has from Matrix, which
/// the homeserver won't send again.
const STOP_WITHIN: Duration = Duration::from_secs(20);

/// Told to stop, by Ctrl-C or a service manager.
async fn told_to_stop() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        interrupted = tokio::signal::ctrl_c() => interrupted?,
        _ = term.recv() => {}
    }
    Ok(())
}

async fn run(config: Config, keyring: keys::KeyRing) -> Result<()> {
    let registration = Registration::load(&config.appservice.registration)?;
    let bot = bot_keys(&config, &keyring)?;
    let db = db::Db::connect(&config.database.url, config.database.max_connections, keyring.clone()).await.context("connecting to Postgres")?;
    let mx = matrix::Client::new(&config.homeserver.url, &registration.as_token);
    let configured = config.bridge.relays.iter().filter_map(|r| relay_pool::normalize_relay_url(r)).collect();
    let (pool, pool_rx) = relay_pool::Pool::guarded(bot.clone(), net::relay_guard(configured));
    let bind = config.appservice.bind.clone();
    let b = bridge::Bridge::new(config, keyring, bot, db, mx, pool);
    tracing::info!(npub = %b.bot_npub(), mxid = %b.bot_mxid, "starting");

    let (txn_tx, txn_rx) = mpsc::channel(64);
    let ns = b.clone();
    let app = matrix::appservice::router(&registration.hs_token, txn_tx, move |mxid| ns.in_namespace(mxid));
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "appservice listening");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!(error = %e, "appservice server stopped");
        }
    });

    if let Err(e) = b.mx.ping(&registration.id).await {
        tracing::warn!(error = %e, "the homeserver couldn't reach the appservice (check `url` in the registration)");
    }
    let opened = b.start().await?;
    let control = b.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_control(control).await {
            tracing::error!(error = %format!("{e:#}"), "control socket stopped");
        }
    });
    tokio::spawn(b.clone().run_nostr(pool_rx));
    tokio::spawn(b.clone().run_ticks());
    tokio::spawn(b.clone().run_expiry());
    let (stop, stopped) = oneshot::channel();
    let mut matrix = tokio::spawn(b.clone().run_matrix(txn_rx, stopped));
    bridge::Bridge::load(opened);
    tokio::select! {
        ended = &mut matrix => {
            ended.context("taking events from the homeserver")?;
            anyhow::bail!("the appservice server stopped");
        }
        told = told_to_stop() => told?,
    }
    tracing::info!("shutting down");
    let _ = stop.send(());
    let done = async {
        let _ = matrix.await;
        b.stop().await;
    };
    if tokio::time::timeout(STOP_WITHIN, done).await.is_err() {
        tracing::warn!("stopped with messages left that had come from Matrix");
    }
    Ok(())
}
