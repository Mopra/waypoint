//! Starts the engine and serves IPC. Also the client side of the lifecycle:
//! connecting to the daemon, and starting a detached one when none runs.

use std::time::{Duration, Instant};

use waypoint_core::app::commands::{self, Command};
use waypoint_core::app::{self, Origin};
use waypoint_core::engine::{self, Engine, EngineConfig};

use crate::config::{self, Paths};
use crate::ipc::{self, Client, IpcError};

/// How long a client waits for an auto started daemon.
const START_WAIT: Duration = Duration::from_secs(10);
/// The log is cut back to empty when it grows past this at daemon start.
const LOG_MAX: u64 = 1024 * 1024;

/// Runs the daemon in the foreground until `wp stop` or Ctrl+C. Logs to stderr.
pub async fn run(paths: &Paths) -> Result<(), String> {
    let settings = config::load_settings(paths)?;
    let endpoint = paths.endpoint();
    // Claim the endpoint first: a second daemon must not overwrite the token.
    let listener = ipc::bind(&endpoint).await.map_err(|e| e.to_string())?;
    let token = engine::new_ipc_token().map_err(|e| format!("random token: {e}"))?;
    ipc::write_token(&paths.token_file(), &token)
        .map_err(|e| format!("{}: {e}", paths.token_file().display()))?;
    let engine = Engine::start(EngineConfig {
        settings,
        data_dir: paths.data_dir.clone(),
        config_file: Some(paths.config_file()),
    })
    .await
    .map_err(|e| format!("starting the engine: {e}"))?;
    eprintln!("waypoint: daemon listening on {endpoint}");

    let for_handler = engine.clone();
    let handler = move |req| {
        let engine = for_handler.clone();
        async move { app::handle(&engine, req).await }
    };
    let for_shutdown = engine.clone();
    let shutdown = async move {
        tokio::select! {
            () = for_shutdown.stopped() => {}
            () = ctrl_c() => {
                eprintln!("waypoint: Ctrl+C, shutting down");
                if let Err(e) = commands::execute(&for_shutdown, Origin::Cli, Command::Shutdown).await {
                    eprintln!("waypoint: shutdown: {e}");
                }
                for_shutdown.stopped().await;
            }
        }
    };
    ipc::serve(listener, token, handler, shutdown).await;
    let _ = std::fs::remove_file(paths.token_file());
    eprintln!("waypoint: daemon stopped");
    Ok(())
}

async fn ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Connects to the running daemon.
pub async fn try_connect(paths: &Paths) -> Result<Client, IpcError> {
    let stream = ipc::connect_stream(&paths.endpoint()).await?;
    // Read after connecting: a stale token file alone does not mean a daemon.
    let token = ipc::read_token(&paths.token_file())?;
    Client::handshake(stream, &token).await
}

/// Connects to the daemon, starting a detached one first when none runs and
/// `auto_start` allows it. Shared by the CLI and `wp mcp`.
pub async fn connect(paths: &Paths, auto_start: bool) -> Result<Client, String> {
    match try_connect(paths).await {
        Ok(c) => return Ok(c),
        Err(IpcError::NotRunning) if auto_start => {}
        Err(IpcError::NotRunning) => {
            return Err(format!(
                "{}; start it with `wp daemon` (auto_start is off)",
                IpcError::NotRunning
            ));
        }
        Err(e) => return Err(e.to_string()),
    }
    spawn_detached(paths).map_err(|e| format!("starting the daemon: {e}"))?;
    let deadline = Instant::now() + START_WAIT;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match try_connect(paths).await {
            Ok(c) => return Ok(c),
            // A version mismatch will not fix itself.
            Err(e @ IpcError::VersionMismatch { .. }) => return Err(e.to_string()),
            Err(e) if Instant::now() >= deadline => {
                return Err(format!(
                    "the daemon did not start ({e}); see {}",
                    paths.log_file().display()
                ));
            }
            Err(_) => {}
        }
    }
}

/// Starts `wp daemon` detached from this terminal, logging to `waypoint.log`.
fn spawn_detached(paths: &Paths) -> std::io::Result<()> {
    std::fs::create_dir_all(&paths.data_dir)?;
    let log_path = paths.log_file();
    let too_big = std::fs::metadata(&log_path).is_ok_and(|m| m.len() > LOG_MAX);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(!too_big)
        .write(true)
        .truncate(too_big)
        .open(&log_path)?;
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn().map(drop)
}
