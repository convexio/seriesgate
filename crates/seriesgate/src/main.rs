use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use seriesgate_core::Config;

#[derive(Debug, Parser)]
#[command(name = "seriesgate", version, about = "Thanos query router, LDAP/OIDC LBAC proxy, and Grafana alert backfeed bridge")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a Seriesgate TOML configuration file and exit.
    CheckConfig {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run the Seriesgate HTTP proxy (implementation begins in Phase 1).
    Serve {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => match load_config(&config) {
            Ok(cfg) => {
                println!("ok: {} pool(s) configured (listen={})", cfg.pools.len(), cfg.listen);
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::FAILURE
            }
        },
        Command::Serve { config } => match load_config(&config) {
            Ok(_) => {
                eprintln!("seriesgate serve is scheduled for Phase 1; see docs/roadmap.md");
                ExitCode::FAILURE
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::FAILURE
            }
        },
    }
}

fn load_config(path: &PathBuf) -> Result<Config, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Config::from_toml_str(&raw).map_err(|err| err.to_string())
}
