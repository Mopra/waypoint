//! wp: the waypoint command line client. It will talk to the daemon.
#![forbid(unsafe_code)]

mod config;
mod daemon;
mod ipc;
mod mcp;
mod render;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "wp", version, about = "waypoint, a BitTorrent client")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Add a .torrent file or magnet link.
    Add { source: String },
    /// List torrents and their progress.
    List,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Add { source } => println!("not yet: add {source}"),
        Command::List => println!("not yet: list"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
