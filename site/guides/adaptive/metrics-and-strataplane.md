---
id: metrics-and-strataplane
title: Adaptive Metrics & Strataplane Integration
description: Meter PromQL query demand, apply hot-reloadable ingest aggregation and quarantine rules, and connect Seriesgate to remote control planes such as Strataplane.
---

# Adaptive Metrics & Strataplane Integration

Seriesgate pairs read-path **PromQL demand metering** (`[usage]`) with a
lightweight, hot-reloadable **ingest aggregation engine** (`[aggregator]`) and
an open HTTP remote-configuration protocol (`[remote]`). You can operate every
feature standalone from local TOML or connect Seriesgate to a control plane such
as [Strataplane](https://strataplane.com/) for fleet-wide policy rollouts and
closed-loop cardinality optimization.

## 1. Read-Path Demand Metering (`[usage]`)

Enable `[usage]` to extract bounded metric and label-key demand from every
PromQL query passing through the proxy without storing PII:

```toml
[usage]
enabled = true
flush_interval = "5m"
max_metrics = 50000
max_regexes = 1000
max_labels_per_metric = 64
capture_dashboard_uids = true
quarantine_pool = "quarantine"
quarantine_metrics = ["unused_debug_bucket_total"]
```

- Records which exact metric names, `__name__` regex patterns, and label keys
  are actually queried by dashboards (`X-Dashboard-UID`, `X-Panel-Id`) and alert
  rules (`X-Rule-Uid`).
- When a caller queries a metric listed in `quarantine_metrics`, Seriesgate can
  read from `quarantine_pool` and immediately flush a usage delta so a control
  plane can trigger an automatic break-glass boost.

## 2. Ingest Adaptive Aggregator (`[aggregator]`)

The built-in Rust adaptive aggregator accepts Snappy or zstd Prometheus Remote
Write batches on `POST /api/v1/aggregate/write` (or a dedicated `[aggregator].listen`
socket), applies ordered first-match rules, and flushes to Thanos Receive:

```toml
[aggregator]
enabled = true
default_receive_url = "http://thanos-receive.monitoring.svc:19291/api/v1/receive"
default_tenant = "prod-metrics"
tenant_header = "X-Scope-OrgID"
quarantine_receive_url = "http://thanos-receive-quarantine.monitoring.svc:19291/api/v1/receive"
quarantine_tenant = "quarantine"
replica_label = "sg_agg_replica"
flush_interval = "15s"
staleness_window = "5m"
max_source_series = 500000
default_action = "keep"
boosted_metrics = []

[[aggregator.rules]]
name = "rollup-high-cardinality-http"
metric = "http_request_duration_seconds_bucket"
action = "aggregate"
metric_type = "histogram"
keep_labels = ["service", "status_code", "env"]
aggregations = ["sum"]

[[aggregator.rules]]
name = "quarantine-unused-debug"
metric = "debug_internal_.*"
action = "quarantine"

[[aggregator.rules]]
name = "drop-noisy-probe"
metric = "legacy_synthetic_probe_total"
action = "drop"
```

### Rule Dispositions

| Action | Behavior |
| :--- | :--- |
| `keep` | Zero-copy raw wire passthrough straight to `default_receive_url`. |
| `drop` | Discards matching series immediately at ingest. |
| `quarantine` | Diverts matching series to `quarantine_receive_url` / `quarantine_tenant`, stamped with `sp_disposition="quarantine"`. |
| `aggregate` | Stateful Prometheus-native rollup (monotonic counter/histogram delta accumulation or gauge `sum`/`min`/`max`/`count`/`avg`) retaining `keep_labels` (plus `__name__` and histogram `le`) and stamping `replica_label` for HA deduplication. |

Any metric listed in `boosted_metrics` bypasses `drop`, `quarantine`, and
`aggregate` immediately on hot reload so operators or automated incident
workflows can restore full raw cardinality in seconds.

## 3. Open Remote-Config, Heartbeat & Usage Protocol (`[remote]`)

Seriesgate has no hard dependency on any control plane, but implements an open
HTTP protocol for fleets managed by GitOps servers or Strataplane:

```toml
[remote]
url = "https://control-plane.example.internal/agent/v1/seriesgate/config"
bearer_token_file = "/etc/seriesgate/secrets/remote-token"
instance_id = "seriesgate-eu-01"
poll_interval = "30s"
heartbeat_interval = "30s"
cache_dir = "/var/cache/seriesgate"
ca_file = "/etc/seriesgate/ca/control-plane-ca.pem"
client_cert_file = "/etc/seriesgate/mtls/client.pem"
client_key_file = "/etc/seriesgate/mtls/client.key"
```

When `url` ends with `/config`, Seriesgate automatically derives three endpoints
unless explicitly overridden or disabled (`disable_heartbeat`, `disable_usage`):

1. **`GET .../config`** — Conditional pull using `If-None-Match` and lowercase
   SHA-256 digest comparison. Every fetched TOML document is validated in memory
   by `seriesgate-core` before swapping atomically via `ArcSwap` and writing
   `last-good.toml` + `last-good.sha256` to `cache_dir`. Invalid configs never
   disrupt live traffic and preserve the last-known-good runtime state.
2. **`POST .../heartbeat`** — Reports `applied_hash`, `desired_hash`, health
   status (`healthy`, `reload_failed`, `degraded`), `last_error` diagnostics
   (with byte offsets and zero credential leakage), and bounded traffic counters
   for rollout guardrails.
3. **`POST .../usage`** — Flushes bounded `UsagePayload` batches combining
   read-path `demand`, ingest-path `supply` cardinality deltas, `__name__`
   regex hits, and firing `alert_triggers` from backfeed for automated
   Strataplane Adaptive Metrics recommendations and Auto-Boost.

See the [Open Remote-Config Protocol Reference](/reference/remote-config) for
full header, payload, and static GitOps server specifications.
