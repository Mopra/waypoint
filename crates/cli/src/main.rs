//! wp: the waypoint command line client. Turns arguments into an
//! `app::Request`, sends it to the daemon over IPC, and prints the reply.
//! No rules live here: they are all in `waypoint_core::app`.
#![forbid(unsafe_code)]

mod config;
mod daemon;
mod ipc;
mod mcp;
mod render;

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use waypoint_core::app::commands::{Command, Target};
use waypoint_core::app::model::TorrentSource;
use waypoint_core::app::queries::{self, Query, QueryReply};
use waypoint_core::app::{AppError, Origin, ReplyBody, Request};

use crate::config::Paths;

#[derive(Parser)]
#[command(name = "wp", version, about = "waypoint, a BitTorrent client")]
struct Cli {
    /// Print the reply as JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Add a .torrent file or magnet link. Prints its id.
    Add {
        /// Path to a .torrent file, or a magnet link.
        source: String,
        /// Subdirectory under the download root.
        #[arg(long = "dir", value_name = "SUB")]
        dir: Option<String>,
        /// Add without starting.
        #[arg(long)]
        paused: bool,
    },
    /// Pause a torrent, or all.
    Pause {
        /// Id (or unique prefix), or `all`.
        target: String,
    },
    /// Resume a torrent, or all.
    Resume {
        /// Id (or unique prefix), or `all`.
        target: String,
    },
    /// Remove a torrent.
    Remove {
        /// Id or unique prefix.
        id: String,
        /// Also delete the downloaded files.
        #[arg(long)]
        delete_data: bool,
        /// Do not ask before deleting data.
        #[arg(long, short)]
        yes: bool,
    },
    /// Set rate limits in KiB/s; 0 is unlimited.
    Limit {
        /// Download limit.
        #[arg(long, value_name = "KIB")]
        down: Option<u32>,
        /// Upload limit.
        #[arg(long, value_name = "KIB")]
        up: Option<u32>,
    },
    /// Hash a torrent's data again.
    Recheck {
        /// Id or unique prefix.
        id: String,
    },
    /// Show or change settings.
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// List torrents and their progress.
    List,
    /// Detail for one torrent, or session totals without an id.
    Status {
        /// Id or unique prefix.
        id: Option<String>,
    },
    /// Peers of a torrent.
    Peers {
        /// Id or unique prefix.
        id: String,
    },
    /// Files of a torrent.
    Files {
        /// Id or unique prefix.
        id: String,
    },
    /// Trackers of a torrent.
    Trackers {
        /// Id or unique prefix.
        id: String,
    },
    /// Show what a .torrent file or magnet link contains. Needs no daemon.
    Inspect {
        /// Path to a .torrent file, or a magnet link.
        source: String,
    },
    /// Run the daemon in the foreground, logging to stderr.
    Daemon,
    /// Ask the daemon to save state and exit.
    Stop,
    /// Run the MCP server on stdio.
    Mcp {
        /// Register the read only (query) tools only.
        #[arg(long)]
        read_only: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show all settings, or one.
    Get {
        /// Setting key.
        key: Option<String>,
    },
    /// Change a setting.
    Set {
        /// Setting key.
        key: String,
        /// New value.
        value: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("wp: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// What to do with the reply once it arrives.
enum Show {
    /// Print it.
    Reply,
    /// Print one setting from a `GetConfig` reply.
    Setting(String),
}

async fn run(cli: Cli) -> Result<(), String> {
    let json = cli.json;
    let (body, show) = match cli.command {
        Cmd::Daemon => return daemon::run(&Paths::from_env()?).await,
        Cmd::Mcp { read_only } => return mcp_placeholder(read_only),
        Cmd::Stop => return stop(json).await,
        Cmd::Inspect { source } => {
            let report = queries::inspect_source(&source_arg(&source)?).await;
            return print(
                json,
                report.map(|r| ReplyBody::Query(QueryReply::Inspect(Box::new(r)))),
            );
        }
        Cmd::Add {
            source,
            dir,
            paused,
        } => (
            Command::AddTorrent {
                source: source_arg(&source)?,
                subdir: dir,
                paused,
            }
            .into(),
            Show::Reply,
        ),
        Cmd::Pause { target } => (
            Command::Pause(Target::from_arg(&target)).into(),
            Show::Reply,
        ),
        Cmd::Resume { target } => (
            Command::Resume(Target::from_arg(&target)).into(),
            Show::Reply,
        ),
        Cmd::Remove {
            id,
            delete_data,
            yes,
        } => {
            if delete_data && !yes && !confirm_delete(&id)? {
                return Err("not removed".into());
            }
            (Command::Remove { id, delete_data }.into(), Show::Reply)
        }
        Cmd::Limit { down, up } => (
            Command::SetLimits {
                down_kib: down,
                up_kib: up,
            }
            .into(),
            Show::Reply,
        ),
        Cmd::Recheck { id } => (Command::Recheck(id).into(), Show::Reply),
        Cmd::Config {
            action: ConfigCmd::Set { key, value },
        } => (Command::SetConfig { key, value }.into(), Show::Reply),
        Cmd::Config {
            action: ConfigCmd::Get { key },
        } => (
            Query::GetConfig.into(),
            key.map_or(Show::Reply, Show::Setting),
        ),
        Cmd::List => (Query::ListTorrents.into(), Show::Reply),
        Cmd::Status { id: Some(id) } => (Query::TorrentStatus(id).into(), Show::Reply),
        Cmd::Status { id: None } => (Query::Stats.into(), Show::Reply),
        Cmd::Peers { id } => (Query::Peers(id).into(), Show::Reply),
        Cmd::Files { id } => (Query::Files(id).into(), Show::Reply),
        Cmd::Trackers { id } => (Query::Trackers(id).into(), Show::Reply),
    };
    let paths = Paths::from_env()?;
    let auto_start = config::load_settings(&paths)?.auto_start;
    let mut client = daemon::connect(&paths, auto_start).await?;
    let reply = client
        .call(&Request {
            origin: Origin::Cli,
            body,
        })
        .await
        .map_err(|e| e.to_string())?;
    match (show, reply) {
        (Show::Setting(key), Ok(ReplyBody::Query(QueryReply::Config(s)))) => {
            let value = s
                .get(&key)
                .ok_or_else(|| format!("unknown setting {key:?}"))?;
            if json {
                println!("{}", render::json(&serde_json::json!({ key: value })));
            } else {
                println!("{value}");
            }
            Ok(())
        }
        (_, reply) => print(json, reply),
    }
}

/// Placeholder until `mcp::run` exists (the MCP worker replaces this arm with
/// `mcp::run(read_only).await`).
fn mcp_placeholder(read_only: bool) -> Result<(), String> {
    let _ = read_only;
    Err("the MCP server is not built yet".into())
}

async fn stop(json: bool) -> Result<(), String> {
    let paths = Paths::from_env()?;
    let mut client = match daemon::try_connect(&paths).await {
        Ok(c) => c,
        Err(ipc::IpcError::NotRunning) => {
            if !json {
                println!("the daemon is not running");
            }
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
    };
    let reply = client
        .call(&Request::command(Origin::Cli, Command::Shutdown))
        .await
        .map_err(|e| e.to_string())?;
    print(json, reply)
}

/// Prints a reply; an error goes to stderr as text, or to stdout as JSON,
/// and fails the process either way.
fn print(json: bool, reply: Result<ReplyBody, AppError>) -> Result<(), String> {
    match reply {
        Ok(body) if json => println!("{}", render::body_json(&body)),
        Ok(body) => println!("{}", render::text(&body)),
        Err(e) if json => {
            println!("{}", render::error_json(&e));
            return Err(e.to_string());
        }
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}

/// A source argument; file paths are made absolute for the daemon.
fn source_arg(arg: &str) -> Result<TorrentSource, String> {
    match TorrentSource::from_arg(arg) {
        TorrentSource::File(p) => std::path::absolute(&p)
            .map(TorrentSource::File)
            .map_err(|e| format!("{}: {e}", p.display())),
        magnet => Ok(magnet),
    }
}

fn confirm_delete(id: &str) -> Result<bool, String> {
    if !std::io::stdin().is_terminal() {
        return Err("deleting data needs confirmation: add --yes".into());
    }
    print!("Delete the downloaded data of {id} too? [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use waypoint_core::app::RequestBody;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_every_subcommand() {
        let ok = |args: &[&str]| {
            let mut full = vec!["wp"];
            full.extend_from_slice(args);
            Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{args:?}: {e}"))
        };
        ok(&["add", "x.torrent", "--dir", "movies", "--paused"]);
        ok(&["--json", "list"]);
        ok(&["list", "--json"]);
        ok(&["pause", "all"]);
        ok(&["resume", "abc"]);
        ok(&["remove", "abc", "--delete-data", "--yes"]);
        ok(&["limit", "--down", "100", "--up", "0"]);
        ok(&["recheck", "abc"]);
        ok(&["config", "get"]);
        ok(&["config", "get", "listen_port"]);
        ok(&["config", "set", "listen_port", "7000"]);
        ok(&["status"]);
        ok(&["status", "abc"]);
        ok(&["peers", "abc"]);
        ok(&["files", "abc"]);
        ok(&["trackers", "abc"]);
        ok(&["inspect", "magnet:?xt=urn:btih:abc"]);
        ok(&["daemon"]);
        ok(&["stop"]);
        let cli = ok(&["mcp", "--read-only"]);
        assert!(matches!(cli.command, Cmd::Mcp { read_only: true }));
        assert!(Cli::try_parse_from(["wp", "limit", "--down", "-5"]).is_err());
    }

    #[test]
    fn source_paths_become_absolute() {
        let TorrentSource::File(p) = source_arg("rel.torrent").unwrap() else {
            panic!()
        };
        assert!(p.is_absolute());
        assert!(matches!(
            source_arg("magnet:?xt=1").unwrap(),
            TorrentSource::Magnet(_)
        ));
    }

    #[test]
    fn requests_are_built_from_the_body() {
        let body: RequestBody = Command::Pause(Target::from_arg("all")).into();
        assert_eq!(body, RequestBody::Command(Command::Pause(Target::All)));
    }
}
