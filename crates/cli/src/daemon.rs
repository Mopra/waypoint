//! Starts the engine and serves IPC. Also the client side of the lifecycle:
//! connecting to the daemon, and starting a detached one when none runs.

use std::sync::Arc;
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
    // One daemon per data directory: the lock is held until this returns, and
    // nothing touches the token or the endpoint before it is ours.
    let _lock = lock(paths)?;
    // Token before endpoint: a client can only connect once the new token is
    // in place, so it never reads a stale one.
    let token = engine::new_ipc_token().map_err(|e| format!("random token: {e}"))?;
    ipc::write_token(&paths.token_file(), &token)
        .map_err(|e| format!("{}: {e}", paths.token_file().display()))?;
    let listener = ipc::bind(&endpoint).await.map_err(|e| e.to_string())?;
    let engine = Engine::start(EngineConfig {
        settings,
        data_dir: paths.data_dir.clone(),
        config_file: Some(paths.config_file()),
    })
    .await
    .map_err(|e| format!("starting the engine: {e}"))?;
    eprintln!("waypoint: daemon listening on {endpoint}");

    let for_handler = engine.clone();
    let protected = Arc::new(vec![paths.config_dir.clone(), paths.data_dir.clone()]);
    let handler = move |req| {
        let engine = for_handler.clone();
        let protected = protected.clone();
        async move { app::handle(&engine, req, &protected).await }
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

/// Takes the exclusive daemon lock on `daemon.lock`. The OS releases it when
/// the file is closed or the process dies, so a crash leaves no stale lock.
pub fn lock(paths: &Paths) -> Result<std::fs::File, String> {
    std::fs::create_dir_all(&paths.data_dir)
        .map_err(|e| format!("{}: {e}", paths.data_dir.display()))?;
    let path = paths.lock_file();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(IpcError::AlreadyRunning.to_string()),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

async fn ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// A daemon that is starting may still be replacing its token: a refused
/// token is retried once after this pause.
const TOKEN_RETRY: Duration = Duration::from_millis(250);

/// Connects to the running daemon.
pub async fn try_connect(paths: &Paths) -> Result<Client, IpcError> {
    match connect_once(paths).await {
        Err(IpcError::BadToken) => {
            tokio::time::sleep(TOKEN_RETRY).await;
            connect_once(paths).await
        }
        other => other,
    }
}

async fn connect_once(paths: &Paths) -> Result<Client, IpcError> {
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
    start_detached(paths)
        .await
        .map_err(|e| format!("starting the daemon: {e}"))?;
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

/// Starts a detached daemon.
///
/// On Windows a process spawned by std inherits every inheritable handle of
/// wp, including the pipe a caller reads wp's stdout from (`wp list | findstr`,
/// or an AI client running `wp mcp`). A daemon holding that pipe keeps the
/// reader waiting until the daemon exits. So wp asks PowerShell's
/// `Start-Process`, which starts programs through the shell and passes no
/// handles, to run `wp spawn-daemon`. That clean process then starts the
/// daemon with its log file (see [`spawn_detached`]) and exits.
#[cfg(windows)]
async fn start_detached(paths: &Paths) -> std::io::Result<()> {
    use std::process::Stdio;
    std::fs::create_dir_all(&paths.data_dir)?;
    let exe = std::env::current_exe()?;
    let powershell = std::env::var_os("SystemRoot")
        .map(|root| {
            std::path::PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| "powershell.exe".into());
    // The exe path travels in an environment variable, so no path is ever
    // quoted inside the PowerShell command.
    let status = tokio::process::Command::new(powershell)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Start-Process -FilePath $env:WAYPOINT_SPAWN_EXE -ArgumentList spawn-daemon -WindowStyle Hidden",
        ])
        .env(SPAWN_EXE_ENV, exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .await?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "powershell Start-Process failed ({status})"
        )))
    }
}

/// Starts a detached daemon. Unix has no handle inheritance problem: the
/// child gets null stdio and its own process group.
#[cfg(not(windows))]
async fn start_detached(paths: &Paths) -> std::io::Result<()> {
    spawn_detached(paths)
}

/// Names the wp executable for the PowerShell `Start-Process` command.
#[cfg(windows)]
const SPAWN_EXE_ENV: &str = "WAYPOINT_SPAWN_EXE";
/// No console window for the child.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Starts `wp daemon` detached from this terminal, logging to `waypoint.log`.
/// `wp spawn-daemon` runs this on Windows, from a process with no inherited
/// handles; on Unix the client calls it directly.
pub fn spawn_detached(paths: &Paths) -> std::io::Result<()> {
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
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn().map(drop)
}
