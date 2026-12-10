use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use seriesgate_core::Config;

#[derive(Debug, Parser)]
#[command(name = "seriesgate", version, about = "Thanos query router, LDAP/OIDC LBAC proxy, and Grafana alert backfeed bridge")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a Seriesgate TOML configuration file and exit.
    CheckConfig {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Run the Seriesgate HTTP proxy (wired in PR 4).
    Serve {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
    },
}

#[derive(Serialize)]
struct CheckSummary {
    status: &'static str,
    listen: String,
    metrics_listen: String,
    pools: usize,
    routes: usize,
    policies: usize,
    ldap_enabled: bool,
    backfeed_enabled: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config, format } => match load_config(&config) {
            Ok(cfg) => {
                let summary = CheckSummary {
                    status: "ok",
                    listen: cfg.listen,
                    metrics_listen: cfg.metrics_listen,
                    pools: cfg.pools.len(),
                    routes: cfg.routes.len(),
                    policies: cfg.policies.len(),
                    ldap_enabled: cfg.ldap.is_some(),
                    backfeed_enabled: cfg.backfeed.enabled,
                };
                match format {
                    OutputFormat::Text => println!(
                        "ok: {} pool(s), {} route(s), {} policy(ies) (listen={}, ldap={}, backfeed={})",
                        summary.pools, summary.routes, summary.policies, summary.listen, summary.ldap_enabled, summary.backfeed_enabled
                    ),
                    OutputFormat::Json => match serde_json::to_string_pretty(&summary) {
                        Ok(json) => println!("{json}"),
                        Err(err) => {
                            eprintln!("error: failed to serialize summary: {err}");
                            return ExitCode::FAILURE;
                        }
                    },
                }
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::FAILURE
            }
        },
        Command::Serve { config } => match load_config(&config) {
            Ok(_) => {
                eprintln!("seriesgate serve HTTP runtime will be wired in PR 4; see docs/roadmap.md");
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
