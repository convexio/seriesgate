//! Integration tests for the `seriesgate` CLI exit-code contract and `NO_COLOR`/stream hygiene.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_seriesgate");

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempConfig {
    path: PathBuf,
}

impl TempConfig {
    fn new(name: &str, content: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("seriesgate-cli-test-{}-{}-{seq}.toml", std::process::id(), name));
        fs::write(&path, content).expect("write temporary seriesgate config");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn minimal_valid_config() -> &'static str {
    r#"
listen = "127.0.0.1:0"
metrics_listen = "127.0.0.1:0"

[pools.ops]
url = "http://127.0.0.1:19090"

[[routes]]
name = "default"
pool = "ops"

[[policies]]
name = "team-a"
groups = ["cn=team-a,ou=groups,dc=example,dc=org"]
allow = [{ env = "prod", app = "billing" }]
"#
}

fn assert_no_ansi(label: &str, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    assert!(!text.contains("\x1b["), "{label} must not contain ANSI escape sequences, got:\n{text:?}");
}

#[test]
fn check_config_and_explain_succeed_with_exit_0_and_data_only_stdout() {
    let cfg = TempConfig::new("valid", minimal_valid_config());

    let out = Command::new(BIN).env("NO_COLOR", "1").args(["-o", "json", "check-config", "-c"]).arg(cfg.path()).output().expect("run check-config");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty(), "check-config should not emit stderr on success");
    assert_no_ansi("check-config stdout", &out.stdout);
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON on stdout");
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["pools"], 1);

    let out = Command::new(BIN)
        .env("NO_COLOR", "1")
        .args(["-o", "json", "explain", "-c"])
        .arg(cfg.path())
        .args(["--endpoint", "query", "--group", "cn=team-a,ou=groups,dc=example,dc=org", "-q", "up", "--now", "1700003600"])
        .output()
        .expect("run explain");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty(), "explain should not emit stderr on success");
    assert_no_ansi("explain stdout", &out.stdout);
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON on stdout");
    assert_eq!(parsed["chosen_pool"], "ops");
}

#[test]
fn cli_usage_errors_exit_2_without_ansi_or_stdout() {
    for args in [vec!["--unknown-flag"], vec!["check-config"], vec!["serve", "-c", "seriesgate.toml", "--mode", "bogus"]] {
        let out = Command::new(BIN).env("NO_COLOR", "1").args(&args).output().expect("run invalid cli args");
        assert_eq!(out.status.code(), Some(2), "args={args:?}, stderr={}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty(), "usage errors must not pollute stdout (args={args:?})");
        assert!(!out.stderr.is_empty(), "usage errors must print diagnostics to stderr (args={args:?})");
        assert_no_ansi("usage stderr", &out.stderr);
    }

    // Non-TTY without NO_COLOR must also emit zero ANSI escapes.
    let out = Command::new(BIN).env_remove("NO_COLOR").args(["--unknown-flag"]).output().expect("run without NO_COLOR");
    assert_eq!(out.status.code(), Some(2));
    assert_no_ansi("non-TTY usage stderr", &out.stderr);
}

#[test]
fn domain_and_config_validation_errors_exit_3() {
    // 1. Invalid TOML syntax
    let bad_toml = TempConfig::new("bad-toml", "listen = [unterminated");
    let out = Command::new(BIN).env("NO_COLOR", "1").args(["check-config", "-c"]).arg(bad_toml.path()).output().expect("run bad toml");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("bad toml stderr", &out.stderr);

    // 2. Semantic config validation error (route referencing unknown pool)
    let bad_schema = TempConfig::new(
        "bad-schema",
        r#"
[pools.ops]
url = "http://127.0.0.1:19090"

[[routes]]
name = "broken"
pool = "missing-pool"
"#,
    );
    let out = Command::new(BIN).env("NO_COLOR", "1").args(["check-config", "-c"]).arg(bad_schema.path()).output().expect("run bad schema");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("bad schema stderr", &out.stderr);

    // 3. Unresolved secret when --resolve-secrets is requested
    let missing_secret = TempConfig::new(
        "missing-secret",
        r#"
[auth.trusted_header]
bearer_tokens = ["${SERIESGATE_CLI_TEST_DEFINITELY_UNSET_SECRET}"]

[pools.ops]
url = "http://127.0.0.1:19090"

[[routes]]
name = "default"
pool = "ops"
"#,
    );
    let out = Command::new(BIN)
        .env("NO_COLOR", "1")
        .env_remove("SERIESGATE_CLI_TEST_DEFINITELY_UNSET_SECRET")
        .args(["check-config", "--resolve-secrets", "-c"])
        .arg(missing_secret.path())
        .output()
        .expect("run unresolved secret");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("unresolved secret stderr", &out.stderr);

    // 4. `serve --mode store-filter` without `[store_filter].enabled = true`
    let valid = TempConfig::new("no-store-filter", minimal_valid_config());
    let out =
        Command::new(BIN).env("NO_COLOR", "1").args(["serve", "--mode", "store-filter", "-c"]).arg(valid.path()).output().expect("run serve store-filter");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "serve logs must stay off stdout");
    assert_no_ansi("serve store-filter stderr", &out.stderr);

    // 5. Invalid PromQL in `explain`
    let out = Command::new(BIN)
        .env("NO_COLOR", "1")
        .args(["explain", "-c"])
        .arg(valid.path())
        .args(["--endpoint", "query", "-q", "rate(http_requests_total["])
        .output()
        .expect("run invalid promql explain");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("invalid promql stderr", &out.stderr);

    // 6. Missing range parameters in `explain`
    let out = Command::new(BIN)
        .env("NO_COLOR", "1")
        .args(["explain", "-c"])
        .arg(valid.path())
        .args(["--endpoint", "query-range", "-q", "up"])
        .output()
        .expect("run missing range params explain");
    assert_eq!(out.status.code(), Some(3), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("missing range params stderr", &out.stderr);
}

#[test]
fn runtime_io_and_bind_errors_exit_1() {
    let missing_path = std::env::temp_dir().join(format!("seriesgate-nonexistent-{}.toml", std::process::id()));
    let _ = fs::remove_file(&missing_path);

    let out = Command::new(BIN).env("NO_COLOR", "1").args(["check-config", "-c"]).arg(&missing_path).output().expect("run missing config");
    assert_eq!(out.status.code(), Some(1), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_no_ansi("missing config stderr", &out.stderr);

    // Bind conflict in `serve` (hold a local TCP listener, then ask seriesgate to bind the same port).
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let busy_addr = occupied.local_addr().unwrap();
    let cfg = TempConfig::new(
        "bind-conflict",
        &format!(
            r#"
listen = "{busy_addr}"
metrics_listen = "127.0.0.1:0"

[pools.ops]
url = "http://127.0.0.1:19090"

[[routes]]
name = "default"
pool = "ops"
"#
        ),
    );
    let out = Command::new(BIN).env("NO_COLOR", "1").args(["serve", "-c"]).arg(cfg.path()).output().expect("run bind conflict serve");
    assert_eq!(out.status.code(), Some(1), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "serve logs must stay off stdout");
    assert_no_ansi("bind conflict stderr", &out.stderr);
    drop(occupied);
}

#[cfg(unix)]
fn run_serve_until_listening_and_signal(signal_flag: &str) -> (Option<i32>, Vec<u8>, String) {
    let cfg = TempConfig::new("signal", minimal_valid_config());
    let mut child = Command::new(BIN)
        .env("NO_COLOR", "1")
        .args(["serve", "-c"])
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn seriesgate serve");

    let stderr = child.stderr.take().expect("capture stderr");
    let mut reader = BufReader::new(stderr);
    let mut collected_stderr = String::new();
    let mut listening = false;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read stderr line") > 0 {
        collected_stderr.push_str(&line);
        if line.contains("seriesgate listening") {
            listening = true;
            break;
        }
        line.clear();
    }
    assert!(listening, "seriesgate never logged 'seriesgate listening'; stderr:\n{collected_stderr}");

    let kill_status = Command::new("kill").arg(signal_flag).arg(child.id().to_string()).status().expect("send signal via kill");
    assert!(kill_status.success(), "kill {signal_flag} failed");

    // Drain remaining stderr until child exits cleanly.
    line.clear();
    while reader.read_line(&mut line).expect("read remaining stderr") > 0 {
        collected_stderr.push_str(&line);
        line.clear();
    }

    let output = child.wait_with_output().expect("wait for seriesgate exit");
    (output.status.code(), output.stdout, collected_stderr)
}

#[cfg(unix)]
#[test]
fn serve_exits_130_on_sigint_and_0_on_sigterm_with_clean_streams() {
    let (sigint_code, sigint_stdout, sigint_stderr) = run_serve_until_listening_and_signal("-INT");
    assert_eq!(sigint_code, Some(130), "SIGINT must exit 130; stderr:\n{sigint_stderr}");
    assert!(sigint_stdout.is_empty(), "serve must not log to stdout");
    assert_no_ansi("SIGINT serve stderr", sigint_stderr.as_bytes());

    let (sigterm_code, sigterm_stdout, sigterm_stderr) = run_serve_until_listening_and_signal("-TERM");
    assert_eq!(sigterm_code, Some(0), "SIGTERM must exit 0; stderr:\n{sigterm_stderr}");
    assert!(sigterm_stdout.is_empty(), "serve must not log to stdout");
    assert_no_ansi("SIGTERM serve stderr", sigterm_stderr.as_bytes());
}
