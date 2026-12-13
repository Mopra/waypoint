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
use waypoint_core::app::model::{SETTING_KEYS, TorrentSource, clean_text};
use waypoint_core::app::queries::{self, Query, QueryReply};
use waypoint_core::app::{self, AppError, Origin, Reply, ReplyBody, Request, RequestBody};
use waypoint_core::storage::FilePriority;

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
    /// Set the download priority of files, by the index `wp files` shows.
    #[command(group(clap::ArgGroup::new("priority").required(true).args(["skip", "normal", "high"])))]
    Select {
        /// Id or unique prefix.
        id: String,
        /// File indexes with ranges, for example `0,3,5-9`, or `all`.
        files: String,
        /// Do not download these files (bytes already on disk stay).
        #[arg(long)]
        skip: bool,
        /// Download these files.
        #[arg(long)]
        normal: bool,
        /// Download these files before the others.
        #[arg(long)]
        high: bool,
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
    /// Start a detached daemon and exit (used by auto start on Windows).
    #[command(hide = true)]
    SpawnDaemon,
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
    /// Change a setting. Keys: download_root, listen_port, encryption
    /// (require or prefer), privacy (standard or strict), dht, down_limit_kib,
    /// up_limit_kib, seed_ratio, auto_start, mcp_allow_delete_data,
    /// bind_address, dht_bootstrap, proxy (socks5://user:pass@host:port or
    /// none; the password is never shown), transport (both or tcp).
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
    /// Print the rate limits from a `GetConfig` reply.
    Limits,
    /// Print the reply, then a note when the setting needs a daemon restart.
    SettingChanged(String),
    /// Say that a recheck started and how to follow it.
    RecheckStarted(String),
}

/// What `wp recheck` prints once the daemon accepted it.
fn recheck_started(id: &str) -> String {
    format!("recheck of {id} started; follow it with `wp status {id}`")
}

/// Settings the daemon reads only at start.
const RESTART_KEYS: [&str; 5] = [
    "listen_port",
    "bind_address",
    "bind_device",
    "proxy",
    "transport",
];

/// The note printed after changing a setting from [`RESTART_KEYS`].
fn restart_note(key: &str) -> Option<String> {
    RESTART_KEYS.contains(&key).then(|| {
        format!("note: {key} takes effect after a daemon restart (`wp stop`, then any wp command)")
    })
}

/// The canonical name of a setting key, including the dotted alias.
fn canonical_key(key: &str) -> Option<&'static str> {
    let key = if key == "mcp.allow_delete_data" {
        "mcp_allow_delete_data"
    } else {
        key
    };
    SETTING_KEYS.iter().copied().find(|k| *k == key)
}

/// The same error the daemon gives for an unknown key.
fn unknown_setting(key: &str) -> AppError {
    AppError::Invalid(format!(
        "unknown setting {:?}, known: {}",
        clean_text(key),
        SETTING_KEYS.join(", ")
    ))
}

/// What a subcommand turns into. Only parsing: no rules.
enum Plan {
    /// `wp daemon`.
    Daemon,
    /// `wp mcp`.
    Mcp { read_only: bool },
    /// `wp spawn-daemon`.
    SpawnDaemon,
    /// `wp stop`: shut down a running daemon, never start one.
    Stop,
    /// `wp inspect`: answered here, no daemon needed.
    Inspect(TorrentSource),
    /// `wp select`: `all` needs the file count first.
    Select {
        id: String,
        indexes: Indexes,
        priority: FilePriority,
    },
    /// Send one request and show its reply.
    Send(RequestBody, Show),
}

/// Turns a parsed subcommand into a plan.
fn plan(cmd: Cmd) -> Result<Plan, String> {
    let send = |body: RequestBody| Ok(Plan::Send(body, Show::Reply));
    match cmd {
        Cmd::Daemon => Ok(Plan::Daemon),
        Cmd::Mcp { read_only } => Ok(Plan::Mcp { read_only }),
        Cmd::SpawnDaemon => Ok(Plan::SpawnDaemon),
        Cmd::Stop => Ok(Plan::Stop),
        Cmd::Inspect { source } => Ok(Plan::Inspect(source_arg(&source)?)),
        Cmd::Add {
            source,
            dir,
            paused,
        } => send(
            Command::AddTorrent {
                source: source_arg(&source)?,
                subdir: dir,
                paused,
            }
            .into(),
        ),
        Cmd::Pause { target } => send(Command::Pause(Target::from_arg(&target)).into()),
        Cmd::Resume { target } => send(Command::Resume(Target::from_arg(&target)).into()),
        Cmd::Remove {
            id, delete_data, ..
        } => send(Command::Remove { id, delete_data }.into()),
        Cmd::Limit {
            down: None,
            up: None,
        } => Ok(Plan::Send(Query::GetConfig.into(), Show::Limits)),
        Cmd::Limit { down, up } => send(
            Command::SetLimits {
                down_kib: down,
                up_kib: up,
            }
            .into(),
        ),
        Cmd::Recheck { id } => Ok(Plan::Send(
            Command::Recheck(id.clone()).into(),
            Show::RecheckStarted(id),
        )),
        Cmd::Select {
            id,
            files,
            skip,
            high,
            ..
        } => Ok(Plan::Select {
            id,
            indexes: parse_indexes(&files)?,
            priority: if skip {
                FilePriority::Skip
            } else if high {
                FilePriority::High
            } else {
                FilePriority::Normal
            },
        }),
        Cmd::Config {
            action: ConfigCmd::Set { key, value },
        } => Ok(Plan::Send(
            Command::SetConfig {
                key: key.clone(),
                value,
            }
            .into(),
            Show::SettingChanged(key),
        )),
        Cmd::Config {
            action: ConfigCmd::Get { key },
        } => Ok(Plan::Send(
            Query::GetConfig.into(),
            key.map_or(Show::Reply, Show::Setting),
        )),
        Cmd::List => send(Query::ListTorrents.into()),
        Cmd::Status { id: Some(id) } => send(Query::TorrentStatus(id).into()),
        Cmd::Status { id: None } => send(Query::Stats.into()),
        Cmd::Peers { id } => send(Query::Peers(id).into()),
        Cmd::Files { id } => send(Query::Files(id).into()),
        Cmd::Trackers { id } => send(Query::Trackers(id).into()),
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let json = cli.json;
    if let Cmd::Remove {
        id,
        delete_data: true,
        yes: false,
    } = &cli.command
        && !confirm_delete(id)?
    {
        return Err("not removed".into());
    }
    let (body, show) = match plan(cli.command)? {
        Plan::Daemon => return daemon::run(&Paths::from_env()?).await,
        Plan::Mcp { read_only } => return mcp::run(read_only).await,
        Plan::SpawnDaemon => {
            return daemon::spawn_detached(&Paths::from_env()?)
                .map_err(|e| format!("starting the daemon: {e}"));
        }
        Plan::Stop => return stop(json).await,
        Plan::Inspect(source) => {
            let report = queries::inspect_source(&source).await;
            return print(
                json,
                report.map(|r| ReplyBody::Query(QueryReply::Inspect(Box::new(r)))),
            );
        }
        Plan::Select {
            id,
            indexes,
            priority,
        } => return select(json, id, indexes, priority).await,
        Plan::Send(body, show) => (body, show),
    };
    let mut client = connect().await?;
    let reply = call(&mut client, body).await?;
    match (show, reply) {
        (Show::Setting(key), Ok(ReplyBody::Query(QueryReply::Config(s)))) => {
            let Some(canon) = canonical_key(&key) else {
                return print(json, Err(unknown_setting(&key)));
            };
            if json {
                // The value with its JSON type: numbers, booleans, null.
                let all = serde_json::to_value(&s).map_err(|e| e.to_string())?;
                let value = all.get(canon).cloned().unwrap_or_default();
                println!("{}", render::json(&serde_json::json!({ canon: value })));
            } else {
                println!("{}", render::setting_value(&s, canon));
            }
            Ok(())
        }
        (Show::Limits, Ok(ReplyBody::Query(QueryReply::Config(s)))) => {
            if json {
                let limits = serde_json::json!({
                    "down_limit_kib": s.down_limit_kib,
                    "up_limit_kib": s.up_limit_kib,
                });
                println!("{}", render::json(&limits));
            } else {
                println!("{}", render::limits(&s));
            }
            Ok(())
        }
        (Show::RecheckStarted(id), Ok(_)) if !json => {
            println!("{}", recheck_started(&id));
            Ok(())
        }
        (Show::SettingChanged(key), reply @ Ok(_)) => {
            print(json, reply)?;
            if let Some(note) = canonical_key(&key).and_then(restart_note) {
                if json {
                    eprintln!("{note}");
                } else {
                    println!("{note}");
                }
            }
            Ok(())
        }
        (_, reply) => print(json, reply),
    }
}

async fn connect() -> Result<ipc::Client, String> {
    let paths = Paths::from_env()?;
    let auto_start = config::load_settings(&paths)?.auto_start;
    daemon::connect(&paths, auto_start).await
}

async fn call(client: &mut ipc::Client, body: RequestBody) -> Result<Reply, String> {
    client
        .call(&Request {
            origin: Origin::Cli,
            body,
        })
        .await
        .map_err(|e| e.to_string())
}

/// Most file indexes one `wp select` accepts (the IPC frame caps the size).
const SELECT_MAX: usize = 100_000;

/// The files argument of `wp select`.
#[derive(Debug, PartialEq, Eq)]
enum Indexes {
    /// Every file of the torrent.
    All,
    /// These indexes, as given.
    List(Vec<usize>),
}

/// Parses `0,3,5-9` or `all`. Only syntax: the daemon checks the indexes.
fn parse_indexes(arg: &str) -> Result<Indexes, String> {
    if arg.trim().eq_ignore_ascii_case("all") {
        return Ok(Indexes::All);
    }
    let bad = |part: &str| format!("bad file index {part:?}: use a list like 0,3,5-9, or all");
    let mut out = Vec::new();
    for part in arg.split(',').map(str::trim) {
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let lo: usize = lo.parse().map_err(|_| bad(part))?;
        let hi: usize = hi.parse().map_err(|_| bad(part))?;
        if lo > hi {
            return Err(bad(part));
        }
        if hi - lo >= SELECT_MAX || out.len() + (hi - lo) >= SELECT_MAX {
            return Err(format!("at most {SELECT_MAX} file indexes at once"));
        }
        out.extend(lo..=hi);
    }
    Ok(Indexes::List(out))
}

/// `wp select`: `all` needs the file count first, so it asks for the files.
async fn select(
    json: bool,
    id: String,
    indexes: Indexes,
    priority: FilePriority,
) -> Result<(), String> {
    let mut client = connect().await?;
    let files = match indexes {
        Indexes::List(list) => list,
        Indexes::All => match call(&mut client, Query::Files(id.clone()).into()).await? {
            Ok(ReplyBody::Query(QueryReply::Files(files))) => (0..files.len()).collect(),
            Ok(_) => return Err("unexpected reply from the daemon".into()),
            Err(e) => return print(json, Err(e)),
        },
    };
    let cmd = Command::SetFilePriority {
        id,
        files,
        priority,
    };
    let reply = call(&mut client, cmd.into()).await?;
    print(json, reply)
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
        // Checked raw: made absolute, a network path would look local.
        TorrentSource::File(_) if let Err(e) = app::refuse_network_path(arg) => Err(e.to_string()),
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
        ok(&["select", "abc", "0,2,5-7", "--skip"]);
        ok(&["select", "abc", "all", "--high"]);
        ok(&["select", "abc", "1", "--normal"]);
        assert!(Cli::try_parse_from(["wp", "select", "abc", "1"]).is_err());
        assert!(Cli::try_parse_from(["wp", "select", "abc", "1", "--skip", "--high"]).is_err());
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
    fn restart_notes_and_keys() {
        for key in RESTART_KEYS {
            assert!(restart_note(key).unwrap().contains("restart"), "{key}");
        }
        assert!(restart_note("seed_ratio").is_none());
        assert_eq!(
            canonical_key("mcp.allow_delete_data"),
            Some("mcp_allow_delete_data")
        );
        assert_eq!(canonical_key("listen_port"), Some("listen_port"));
        assert_eq!(canonical_key("nope"), None);
        for key in RESTART_KEYS {
            assert!(SETTING_KEYS.contains(&key), "{key}");
        }
        assert!(
            unknown_setting("nope")
                .to_string()
                .starts_with("invalid: unknown setting \"nope\"")
        );
    }

    #[test]
    fn recheck_says_how_to_follow() {
        let cli = Cli::try_parse_from(["wp", "recheck", "ab12"]).unwrap();
        let Plan::Send(body, Show::RecheckStarted(id)) = plan(cli.command).unwrap() else {
            panic!("wrong plan")
        };
        assert_eq!(body, RequestBody::Command(Command::Recheck("ab12".into())));
        assert!(recheck_started(&id).contains("wp status ab12"));
    }

    #[test]
    fn limit_without_flags_reads_the_settings() {
        let cli = Cli::try_parse_from(["wp", "limit"]).unwrap();
        assert!(matches!(
            plan(cli.command).unwrap(),
            Plan::Send(RequestBody::Query(Query::GetConfig), Show::Limits)
        ));
    }

    #[test]
    fn index_lists_and_ranges() {
        assert_eq!(parse_indexes("all").unwrap(), Indexes::All);
        assert_eq!(parse_indexes(" ALL ").unwrap(), Indexes::All);
        assert_eq!(
            parse_indexes("0,2,5-7").unwrap(),
            Indexes::List(vec![0, 2, 5, 6, 7])
        );
        assert_eq!(parse_indexes("3 - 3").unwrap(), Indexes::List(vec![3]));
        for bad in [
            "",
            "a",
            "1,",
            "-1",
            "5-2",
            "1-x",
            "1--2",
            "0-18446744073709551615",
        ] {
            assert!(parse_indexes(bad).is_err(), "{bad:?}");
        }
        assert!(parse_indexes(&format!("0-{}", SELECT_MAX - 1)).is_ok());
        assert!(parse_indexes(&format!("0-{SELECT_MAX}")).is_err());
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
