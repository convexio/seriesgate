use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use arc_swap::ArcSwap;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use seriesgate::api::proxy_router;
use seriesgate::explain::{ExplainRequest, explain_query, format_explain_text};
use seriesgate::metrics::metrics_router;
use seriesgate::state::{AppState, RuntimeState, ServingMode, load_config_file};
use seriesgate::tls_server::serve_tls_with_reload;
use seriesgate_core::{CallerClass, EndpointKind, RemoteConfig, ServerTlsConfig, StoreFilterConfig};
use seriesgate_identity::tls::{TlsReloadCallback, ensure_default_crypto_provider};
use seriesgate_remote::{PollOutcome, RemoteClient};
use seriesgate_storeapi::serve_store_filter_with_reload;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "seriesgate", version, about = "Thanos query router, LDAP/OIDC LBAC proxy, and Grafana alert backfeed bridge")]
struct Cli {
    /// Global output format (`table` or `json`).
    #[arg(short = 'o', long = "output", global = true, value_enum, default_value_t = CliOutput::Table)]
    output: CliOutput,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum CliOutput {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

fn effective_output_format(global: CliOutput, format: OutputFormat) -> OutputFormat {
    match (global, format) {
        (CliOutput::Json, _) | (_, OutputFormat::Json) => OutputFormat::Json,
        (CliOutput::Table, OutputFormat::Text) => OutputFormat::Text,
    }
}

fn write_completions(shell: clap_complete::Shell, out: &mut impl Write) {
    let mut cmd = Cli::command();
    clap_complete::generate(shell, &mut cmd, "seriesgate", out);
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCaller {
    Interactive,
    Alerting,
}

impl From<CliCaller> for CallerClass {
    fn from(value: CliCaller) -> Self {
        match value {
            CliCaller::Interactive => Self::Interactive,
            CliCaller::Alerting => Self::Alerting,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliEndpoint {
    Query,
    QueryRange,
    QueryExemplars,
}

impl From<CliEndpoint> for EndpointKind {
    fn from(value: CliEndpoint) -> Self {
        match value {
            CliEndpoint::Query => Self::Query,
            CliEndpoint::QueryRange => Self::QueryRange,
            CliEndpoint::QueryExemplars => Self::QueryExemplars,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ServeMode {
    /// Run the Prometheus HTTP/HTTPS proxy (and StoreAPI filter if `[store_filter].enabled = true`).
    Proxy,
    /// Run only the Thanos StoreAPI gRPC LBAC filter (`[store_filter]`) plus self-metrics.
    StoreFilter,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a Seriesgate TOML configuration file and exit.
    CheckConfig {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
        /// Also resolve `file://...` and `${ENV_VAR}` secret references.
        #[arg(long)]
        resolve_secrets: bool,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Dry-run policy resolution, PromQL rewriting, AST window analysis, and pool routing.
    Explain {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
        /// Caller class (`interactive` or `alerting`).
        #[arg(long, value_enum, default_value_t = CliCaller::Interactive)]
        caller: CliCaller,
        /// Group membership(s) for interactive explain (repeat `--group` for multiple groups / LDAP DNs).
        #[arg(long = "group", alias = "groups")]
        groups: Vec<String>,
        /// Grafana alerting folder (`X-Rule-Folder`) for alerting explain.
        #[arg(long)]
        folder: Option<String>,
        /// Prometheus endpoint type.
        #[arg(long, value_enum, default_value_t = CliEndpoint::QueryRange)]
        endpoint: CliEndpoint,
        /// PromQL expression to evaluate.
        #[arg(short, long)]
        query: String,
        /// Query start timestamp (Unix seconds or RFC 3339).
        #[arg(long)]
        start: Option<String>,
        /// Query end timestamp (Unix seconds or RFC 3339).
        #[arg(long)]
        end: Option<String>,
        /// Query step (seconds or Prometheus duration).
        #[arg(long)]
        step: Option<String>,
        /// Lookback delta override (default `5m`).
        #[arg(long)]
        lookback_delta: Option<String>,
        /// Reference wall-clock timestamp for deterministic age calculations.
        #[arg(long)]
        now: Option<String>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Run the Seriesgate HTTP proxy and/or Thanos StoreAPI gRPC LBAC filter and self-metrics servers.
    Serve {
        /// Path to the TOML configuration file.
        #[arg(short, long)]
        config: PathBuf,
        /// Execution mode (`proxy` or `store-filter`).
        #[arg(long, value_enum, default_value_t = ServeMode::Proxy)]
        mode: ServeMode,
    },
    /// Generate shell completions.
    Completions {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
        shell: clap_complete::Shell,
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
        Command::CheckConfig { config, resolve_secrets, format } => run_check_config(&config, resolve_secrets, effective_output_format(cli.output, format)),
        Command::Explain { config, caller, groups, folder, endpoint, query, start, end, step, lookback_delta, now, format } => {
            let req = ExplainRequest { caller: caller.into(), groups, folder, endpoint: endpoint.into(), query, start, end, step, lookback_delta, now };
            run_explain(&config, &req, effective_output_format(cli.output, format))
        }
        Command::Serve { config, mode } => run_serve(config, mode),
        Command::Completions { shell } => {
            write_completions(shell, &mut std::io::stdout());
            ExitCode::SUCCESS
        }
    }
}

fn run_check_config(path: &Path, resolve_secrets: bool, format: OutputFormat) -> ExitCode {
    match load_config_file(path) {
        Ok(mut cfg) => {
            if resolve_secrets && let Err(err) = cfg.resolve_secrets() {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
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
    }
}

fn run_explain(path: &Path, req: &ExplainRequest, format: OutputFormat) -> ExitCode {
    let cfg = match load_config_file(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match explain_query(&cfg, req) {
        Ok(report) => {
            match format {
                OutputFormat::Text => print!("{}", format_explain_text(&report)),
                OutputFormat::Json => match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("error: failed to serialize explain report: {err}");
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
    }
}

const fn serving_mode_for(mode: ServeMode, store_filter_enabled: bool) -> ServingMode {
    match (mode, store_filter_enabled) {
        (ServeMode::Proxy, false) => ServingMode::Proxy,
        (ServeMode::Proxy, true) => ServingMode::ProxyAndStoreFilter,
        (ServeMode::StoreFilter, _) => ServingMode::StoreFilter,
    }
}

fn run_serve(config_path: PathBuf, mode: ServeMode) -> ExitCode {
    ensure_default_crypto_provider();
    tracing_subscriber::fmt().with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))).json().init();

    let cfg = match load_config_file(&config_path) {
        Ok(c) => c,
        Err(msg) => {
            error!(error = %msg, path = %config_path.display(), "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };
    let listen_addr = cfg.listen.clone();
    let metrics_addr = cfg.metrics_listen.clone();
    let remote_cfg = cfg.remote.clone();
    let tls_cfg = cfg.tls.clone();
    let store_filter_cfg = cfg.store_filter.clone().filter(|s| s.enabled);

    if mode == ServeMode::StoreFilter && store_filter_cfg.is_none() {
        error!("--mode store-filter requires [store_filter] with enabled = true");
        return ExitCode::FAILURE;
    }

    let runtime = match RuntimeState::from_config(cfg) {
        Ok(r) => r,
        Err(msg) => {
            error!(error = %msg, "failed to initialize seriesgate runtime");
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to build tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    let state = Arc::new(AppState::new(runtime, Some(config_path)).with_serving_mode(serving_mode_for(mode, store_filter_cfg.is_some())));
    match rt.block_on(serve_async(state, mode, listen_addr, metrics_addr, remote_cfg, tls_cfg, store_filter_cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "seriesgate server exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn serve_async(
    state: Arc<AppState>,
    mode: ServeMode,
    listen_addr: String,
    metrics_addr: String,
    remote_cfg: Option<RemoteConfig>,
    tls_cfg: Option<ServerTlsConfig>,
    store_filter_cfg: Option<StoreFilterConfig>,
) -> Result<(), String> {
    let proxy_listener = if mode == ServeMode::Proxy {
        Some(TcpListener::bind(&listen_addr).await.map_err(|err| format!("failed to bind {listen_addr}: {err}"))?)
    } else {
        None
    };
    let metrics_listener = TcpListener::bind(&metrics_addr).await.map_err(|err| format!("failed to bind {metrics_addr}: {err}"))?;
    let store_listener = if let Some(sf) = &store_filter_cfg {
        Some(TcpListener::bind(&sf.listen).await.map_err(|err| format!("failed to bind store_filter {}: {err}", sf.listen))?)
    } else {
        None
    };
    state.set_store_filter_ready(store_listener.is_some());

    info!(
        mode = ?mode,
        listen = %listen_addr,
        metrics_listen = %metrics_addr,
        tls = tls_cfg.is_some(),
        store_filter = store_filter_cfg.is_some(),
        "seriesgate listening"
    );

    // Optional Phase 2 open HTTP remote-config pull & heartbeat loops.
    if let Some(rcfg) = remote_cfg {
        let client = Arc::new(RemoteClient::new(rcfg.clone(), env!("CARGO_PKG_VERSION")).map_err(|err| err.to_string())?);
        if let Some((sha, cached_cfg)) = client.load_cached_startup().await {
            match RuntimeState::from_config(cached_cfg) {
                Ok(rt) => {
                    state.swap_runtime(rt);
                    info!(sha256 = %sha, "bootstrapped seriesgate from cached remote configuration");
                }
                Err(err) => warn!(error = %err, "ignoring cached remote configuration that failed runtime init"),
            }
        }

        // Initial best-effort pull before entering steady-state loop.
        run_remote_poll(&client, &state).await;

        let poll_client = Arc::clone(&client);
        let poll_state = Arc::clone(&state);
        let poll_every = std::time::Duration::from_millis(rcfg.poll_interval.as_millis().max(1_000));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_every);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                run_remote_poll(&poll_client, &poll_state).await;
            }
        });

        if client.heartbeat_url().is_some() {
            let hb_client = Arc::clone(&client);
            let hb_state = Arc::clone(&state);
            let hb_every = std::time::Duration::from_millis(rcfg.heartbeat_interval.as_millis().max(1_000));
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(hb_every);
                loop {
                    ticker.tick().await;
                    let (pools, policies) = {
                        let rt = hb_state.runtime();
                        (rt.config.pools.len(), rt.config.policies.len())
                    };
                    let counters = hb_state.metrics.snapshot_counters();
                    match hb_client.send_heartbeat(pools, policies, counters).await {
                        Ok(()) => hb_state.metrics.inc_remote_heartbeat("ok"),
                        Err(err) => {
                            hb_state.metrics.inc_remote_heartbeat("error");
                            warn!(error = %err, "remote heartbeat delivery failed");
                        }
                    }
                }
            });
        }

        // Adaptive Metrics usage & supply delta flush loop (periodic + immediate on quarantine hit / firing alert).
        if client.usage_url().is_some() {
            let usage_client = Arc::clone(&client);
            let usage_state = Arc::clone(&state);
            let urgent = usage_state.usage.urgent_notifier();
            tokio::spawn(async move {
                loop {
                    let flush_ms = {
                        let rt = usage_state.runtime();
                        if rt.config.usage.enabled || rt.config.aggregator.enabled { rt.config.usage.flush_interval.as_millis().max(1_000) } else { 2_000 }
                    };
                    tokio::select! {
                        () = tokio::time::sleep(std::time::Duration::from_millis(flush_ms)) => {}
                        () = urgent.notified() => {
                            // Brief coalesce window to batch closely spaced quarantine hits.
                            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                        }
                    }
                    let enabled = {
                        let rt = usage_state.runtime();
                        rt.config.usage.enabled || rt.config.aggregator.enabled
                    };
                    if !enabled {
                        continue;
                    }
                    let supply = usage_state.aggregator().map(|eng| eng.drain_supply_deltas("default")).unwrap_or_default();
                    let payload = usage_state.usage.drain_payload(usage_state.instance_id(), env!("CARGO_PKG_VERSION"), supply);
                    if payload.demand.is_empty() && payload.supply.is_empty() && payload.regexes.is_empty() && payload.alert_triggers.is_empty() {
                        continue;
                    }
                    match usage_client.send_usage(payload).await {
                        Ok(()) => usage_state.metrics.inc_remote_usage_flush("ok"),
                        Err(err) => {
                            usage_state.metrics.inc_remote_usage_flush("error");
                            warn!(error = %err, "remote adaptive usage delta flush failed");
                        }
                    }
                }
            });
        }
    }

    // Background periodic flush loop for the lightweight Rust adaptive aggregator (`[aggregator]`).
    {
        let agg_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let flush_ms = {
                    let rt = agg_state.runtime();
                    if rt.config.aggregator.enabled { rt.config.aggregator.flush_interval.as_millis().max(1_000) } else { 2_000 }
                };
                tokio::time::sleep(std::time::Duration::from_millis(flush_ms)).await;
                if let Some(engine) = agg_state.aggregator() {
                    match engine.flush_once().await {
                        Ok(outcome) => agg_state.metrics.inc_aggregator_flushed(outcome.series_emitted),
                        Err(err) => warn!(error = %err, "adaptive aggregator flush failed"),
                    }
                }
            }
        });
    }

    let (tls_reload_tx, _) = broadcast::channel::<()>(16);

    // Spawn SIGHUP hot-reload watcher on Unix (reloads both config and live TLS certificates).
    #[cfg(unix)]
    {
        let reload_state = Arc::clone(&state);
        let sighup_tls_tx = tls_reload_tx.clone();
        tokio::spawn(async move {
            let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else {
                return;
            };
            while sighup.recv().await.is_some() {
                match reload_state.reload_from_disk() {
                    Ok(()) => info!("reloaded seriesgate configuration via SIGHUP"),
                    Err(err) => error!(error = %err, "SIGHUP reload failed; retaining last-known-good configuration"),
                }
                let _ = sighup_tls_tx.send(());
            }
        });
    }

    let proxy_app = proxy_router(Arc::clone(&state));
    let store_cfg_swap = Arc::new(ArcSwap::from_pointee(state.runtime().config.clone()));
    let proxy_metrics = Arc::clone(&state.metrics);
    let store_metrics = Arc::clone(&state.metrics);
    let shutdown_state = Arc::clone(&state);
    let store_state = Arc::clone(&state);
    let metrics_app = metrics_router(state);

    let proxy_tls_rx = tls_reload_tx.subscribe();
    let store_tls_rx = tls_reload_tx.subscribe();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_state.set_store_filter_ready(false);
        let _ = shutdown_tx.send(true);
    });

    let metrics_shutdown = wait_for_shutdown(shutdown_rx.clone());
    let proxy_shutdown = wait_for_shutdown(shutdown_rx.clone());
    let store_shutdown = wait_for_shutdown(shutdown_rx);

    let metrics_srv = async { axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(metrics_shutdown).await.map_err(|err| err.to_string()) };
    let proxy_srv = async {
        match proxy_listener {
            Some(listener) => {
                if let Some(tls) = &tls_cfg {
                    serve_tls_with_reload(listener, proxy_app, tls, Some(proxy_tls_rx), Some(proxy_metrics), proxy_shutdown).await
                } else {
                    axum::serve(listener, proxy_app).with_graceful_shutdown(proxy_shutdown).await.map_err(|err| err.to_string())
                }
            }
            None => Ok(()),
        }
    };
    let store_srv = async {
        match (store_listener, store_filter_cfg) {
            (Some(listener), Some(sf)) => {
                let on_tls_reload: TlsReloadCallback = Arc::new(move |ok: bool| {
                    store_metrics.inc_tls_reload(if ok { "ok" } else { "error" });
                });
                let result = serve_store_filter_with_reload(listener, store_cfg_swap, sf, Some(store_tls_rx), Some(on_tls_reload), store_shutdown)
                    .await
                    .map_err(|err| err.to_string());
                store_state.set_store_filter_ready(false);
                result
            }
            _ => Ok(()),
        }
    };

    let result = tokio::try_join!(proxy_srv, metrics_srv, store_srv);
    signal_task.abort();
    result?;
    info!("seriesgate shut down cleanly");
    Ok(())
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn run_remote_poll(client: &RemoteClient, state: &AppState) {
    let outcome = client
        .poll_once(|next_cfg| {
            let next_rt = RuntimeState::from_config(next_cfg)?;
            state.swap_runtime(next_rt);
            Ok(())
        })
        .await;

    match outcome {
        PollOutcome::Applied { .. } => state.metrics.inc_remote_poll("applied"),
        PollOutcome::NotModified => state.metrics.inc_remote_poll("not_modified"),
        PollOutcome::ValidationFailed { sha256, error } => {
            state.metrics.inc_remote_poll("invalid");
            error!(sha256 = %sha256, error = %error, "remote configuration rejected; retaining last-known-good configuration");
        }
        PollOutcome::FetchFailed { error } => {
            state.metrics.inc_remote_poll("error");
            warn!(error = %error, "remote configuration poll failed; retaining last-known-good configuration");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_fish_contains_seriesgate_command() {
        let cli = Cli::try_parse_from(["seriesgate", "completions", "fish"]).expect("parse completions fish");
        let Command::Completions { shell } = cli.command else {
            panic!("expected completions subcommand");
        };
        assert_eq!(shell, clap_complete::Shell::Fish);

        let mut buf = Vec::new();
        write_completions(shell, &mut buf);
        let script = String::from_utf8(buf).expect("valid utf-8 completion script");
        assert!(script.contains("complete -c seriesgate"), "expected fish completion script for seriesgate, got:\n{script}");
    }

    #[test]
    fn global_output_json_applies_to_check_config() {
        for args in [
            vec!["seriesgate", "-o", "json", "check-config", "-c", "seriesgate.toml"],
            vec!["seriesgate", "check-config", "-c", "seriesgate.toml", "-o", "json"],
            vec!["seriesgate", "check-config", "-c", "seriesgate.toml", "--output", "json"],
        ] {
            let cli = Cli::try_parse_from(args).expect("parse check-config with -o json");
            assert_eq!(cli.output, CliOutput::Json);
            let Command::CheckConfig { format, .. } = cli.command else {
                panic!("expected check-config subcommand");
            };
            assert_eq!(effective_output_format(cli.output, format), OutputFormat::Json);
        }

        let cli = Cli::try_parse_from(["seriesgate", "check-config", "-c", "seriesgate.toml", "--format", "json"]).expect("parse check-config --format json");
        assert_eq!(cli.output, CliOutput::Table);
        let Command::CheckConfig { format, .. } = cli.command else {
            panic!("expected check-config subcommand");
        };
        assert_eq!(effective_output_format(cli.output, format), OutputFormat::Json);

        let cli = Cli::try_parse_from(["seriesgate", "check-config", "-c", "seriesgate.toml"]).expect("parse check-config default");
        let Command::CheckConfig { format, .. } = cli.command else {
            panic!("expected check-config subcommand");
        };
        assert_eq!(effective_output_format(cli.output, format), OutputFormat::Text);
    }

    #[test]
    fn global_output_json_applies_to_explain() {
        for args in [
            vec!["seriesgate", "-o", "json", "explain", "-c", "seriesgate.toml", "-q", "up"],
            vec!["seriesgate", "explain", "-c", "seriesgate.toml", "-q", "up", "-o", "json"],
            vec!["seriesgate", "explain", "-c", "seriesgate.toml", "-q", "up", "--output", "json"],
        ] {
            let cli = Cli::try_parse_from(args).expect("parse explain with -o json");
            assert_eq!(cli.output, CliOutput::Json);
            let Command::Explain { format, .. } = cli.command else {
                panic!("expected explain subcommand");
            };
            assert_eq!(effective_output_format(cli.output, format), OutputFormat::Json);
        }

        let cli = Cli::try_parse_from(["seriesgate", "explain", "-c", "seriesgate.toml", "-q", "up", "--format", "json"]).expect("parse explain --format json");
        assert_eq!(cli.output, CliOutput::Table);
        let Command::Explain { format, .. } = cli.command else {
            panic!("expected explain subcommand");
        };
        assert_eq!(effective_output_format(cli.output, format), OutputFormat::Json);
    }

    #[test]
    fn serving_mode_mapping_covers_all_startup_topologies() {
        assert_eq!(serving_mode_for(ServeMode::Proxy, false), ServingMode::Proxy);
        assert_eq!(serving_mode_for(ServeMode::Proxy, true), ServingMode::ProxyAndStoreFilter);
        assert_eq!(serving_mode_for(ServeMode::StoreFilter, true), ServingMode::StoreFilter);
    }

    #[tokio::test]
    async fn shared_shutdown_watch_notifies_all_listeners() {
        let (tx, rx) = watch::channel(false);
        let a = tokio::spawn(wait_for_shutdown(rx.clone()));
        let b = tokio::spawn(wait_for_shutdown(rx.clone()));
        let c = tokio::spawn(wait_for_shutdown(rx));

        let _ = tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            a.await.unwrap();
            b.await.unwrap();
            c.await.unwrap();
        })
        .await
        .expect("all listener shutdown receivers should resolve together");
    }
}
