# CLI reference

Run `seriesgate [OPTIONS] <COMMAND>`. Use `-h` or `--help` on the command you
want to inspect. For example, `seriesgate help explain` lists the options for
`explain`. Run `seriesgate --version` (`-V`) to print the version.

## Output

The global `-o` or `--output` option accepts `table` (default) or `json` before
or after the subcommand. Both `check-config` and `explain` also accept
`--format text` (default) or `--format json`. **Either JSON option wins**,
even with `-o json --format text`. With both defaults you get human-readable
text. The global option has no effect on server logs or completion scripts.

## check-config

Validate a TOML file offline and print the proxy address, pool, route and
policy counts, and LDAP and backfeed status. JSON also includes the metrics
listener address.

```sh
seriesgate -o json check-config -c examples/seriesgate.toml
```

| Option | Meaning |
| --- | --- |
| `-c`, `--config PATH` | Required TOML file. |
| `--resolve-secrets` | Also resolve `file://` and `${ENV_VAR}` references. Off by default. |
| `--format` | [Output format](#output) for the summary. |

## explain

Preview the caller's policies, PromQL rewrite, effective time window and
routing decision without sending a query upstream.

```sh
seriesgate -o json explain -c examples/seriesgate.toml \
  --caller alerting --folder Billing --endpoint query \
  -q 'rate(http_requests_total[5m])' --now 1700003600
```

| Option | Meaning |
| --- | --- |
| `-c`, `--config PATH` | Required TOML file. |
| `-q`, `--query EXPR` | Required PromQL expression. |
| `--caller` | `interactive` (default) or `alerting`. |
| `--group NAME` | Interactive group or LDAP DN. Repeat as needed. Alias `--groups`. |
| `--folder NAME` | Grafana rule folder for alerting. Required unless `auth.alerting.allow_unscoped` is true. |
| `--endpoint` | `query-range` (default), `query` or `query-exemplars`. |
| `--start TIME` | Start of the range or exemplar window. |
| `--end TIME` | End of the window or instant query evaluation time. |
| `--step DURATION` | Interval between range query evaluations. |
| `--lookback-delta DURATION` | Override the lookback used in window analysis (default `5m`). |
| `--now TIME` | Fix the clock for reproducible age calculations. Defaults to the current time. |
| `--format` | [Output format](#output) for the report. |

Use Unix seconds or RFC 3339 for times and seconds or Prometheus durations
(such as `30s`) for intervals.

- `query-range` requires `--start`, `--end` and a positive `--step`. The end must be at or after the start.
- `query` evaluates at `--end`, which defaults to the reference clock.
- `query-exemplars` uses the same end default. If you omit `--start`, Seriesgate subtracts `guardrails.default_metadata_lookback` (default `24h`) from the end.

For automated checks, inspect the JSON report even when the command succeeds.
Check `deny_all`, `short_circuit_empty`, `rbac_error` and `route_error` before
relying on `chosen_pool` or a cross-tier `split_plan`.

## serve

```sh
seriesgate serve --config seriesgate.toml
```

| Option | Meaning |
| --- | --- |
| `-c`, `--config PATH` | Required TOML file. |
| `--mode proxy` | Default. Run the HTTP or HTTPS proxy and co-host the StoreAPI filter if enabled. |
| `--mode store-filter` | Run the StoreAPI gRPC filter alone. Requires `enabled = true` in `[store_filter]`. |

Both modes expose self-metrics on `metrics_listen`. On Unix, send `SIGHUP`
to reload the configuration and TLS files. Ctrl+C or Unix `SIGTERM` requests
a graceful shutdown.

## completions

`seriesgate completions <SHELL>` writes a script to standard output. Create
any missing directories first. After installation, open a new shell.
Regenerate saved scripts after upgrading Seriesgate.

| Shell | Installation |
| --- | --- |
| Bash | Run `seriesgate completions bash > ~/.seriesgate.bash` and add `source ~/.seriesgate.bash` to `~/.bashrc`. |
| Zsh | Run `seriesgate completions zsh > ~/.zfunc/_seriesgate`. In `~/.zshrc`, add `fpath=(~/.zfunc $fpath)` before initializing completions with `autoload -Uz compinit && compinit`. |
| Fish | Run `seriesgate completions fish > ~/.config/fish/completions/seriesgate.fish`. Fish loads it on demand. |
| PowerShell | Run `seriesgate completions powershell > "$HOME/seriesgate.ps1"` and add `. "$HOME/seriesgate.ps1"` to your `$PROFILE`. |
| Elvish | Append the output of `seriesgate completions elvish` to `~/.config/elvish/rc.elv`. Replace that block when upgrading. |

## Output hygiene and `NO_COLOR`

- Standard output carries data only (summaries, explain reports, JSON output, shell completions, `--help`, and `--version`).
- Errors and structured server logs are written exclusively to standard error (`stderr`).
- ANSI color is automatically disabled whenever `NO_COLOR` is set to any non-empty value (per [no-color.org](https://no-color.org/)) or when the target stream is not a terminal.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success, including help, version, completion generation, a completed explanation, or graceful `SIGTERM` server shutdown. |
| `1` | Runtime, I/O, transport, or unexpected internal error (for example, unreadable configuration file, listener bind failure, serialization failure, or server error). |
| `2` | CLI usage or argument parsing error (for example, missing required option, unknown flag, or unsupported mode). |
| `3` | Configuration, domain validation, precondition, or query error (invalid TOML or schema, unresolved secret, `--mode store-filter` without `[store_filter].enabled = true`, missing range parameters, or invalid PromQL). |
| `7` | Operation timed out. |
| `130` | Interrupted by `SIGINT` (Ctrl-C). |
