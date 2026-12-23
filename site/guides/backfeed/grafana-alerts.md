---
id: grafana-alerts
title: Grafana Alert & Recording-Rule Backfeed
description: Persist Grafana Unified Alerting state history, synthetic ALERTS_FOR_STATE, and Grafana recording rules directly into Thanos Receive through Seriesgate.
---

# Grafana Alert & Recording-Rule Backfeed

Grafana Unified Alerting writes alert state history (`GRAFANA_ALERTS`) and
Grafana-managed recording rules via Prometheus Remote Write
(`POST /api/v1/write` or `POST /api/v1/push`). Thanos Query Frontend does not
accept remote-write payloads, which traditionally forced teams to maintain extra
Prometheus instances just to forward alert state into Thanos Receive.

Seriesgate bridges Remote Write directly on the same datasource URL Grafana
already queries.

## 1. Security Boundary & Tenant Routing

Backfeed endpoints are strictly isolated from interactive read credentials:

- Require dedicated `[backfeed].bearer_tokens` or an mTLS client certificate.
  Interactive read tokens can never authorize writes.
- Enforce an anchored regex allowlist (`allowed_metrics`) plus body-size and
  label hygiene limits (`max_body_bytes`, `max_labels_per_series`,
  `max_label_value_len`).
- Partition incoming `TimeSeries` by label matchers (`[[backfeed.routes]]`) into
  target Thanos Receive rings with the configured tenant header
  (`X-Scope-OrgID` or `THANOS-TENANT`).
- Preserve bit-exact Prometheus `StaleNaN` (`0x7ff0000000000002`) markers across
  Snappy and zstd payloads so resolved alerts close cleanly in Thanos.

```toml
[backfeed]
enabled = true
endpoints = ["/api/v1/write", "/api/v1/push"]
bearer_tokens = ["file:///etc/seriesgate/secrets/backfeed-token"]

allowed_metrics = [
  "GRAFANA_ALERTS",
  "ALERTS",
  "ALERTS_FOR_STATE",
  "rec:.*",
]

max_body_bytes = 16777216
max_labels_per_series = 64
max_label_value_len = 1024

dedup_mode = "replica_stamp"
replica_label = "rule_replica"
coalesce_window = "15s"

synthesize_alerts_for_state = true
alerts_for_state_ttl = "24h"

tenant_header = "X-Scope-OrgID"
default_tenant = "grafana-alerts"

[[backfeed.routes]]
match = { env = "prod" }
receive_url = "http://thanos-receive-prod.monitoring.svc:19291/api/v1/receive"
tenant = "prod-alerts"

[[backfeed.routes]]
match = {}
receive_url = "http://thanos-receive-default.monitoring.svc:19291/api/v1/receive"
tenant = "grafana-alerts"
```

## 2. HA Grafana Deduplication

When multiple Grafana replicas evaluate alerts concurrently, choose one of two
[deduplication modes](/reference/architecture#4-grafana-alert--recording-rule-backfeeding).

| Mode | How it works | When to use |
| :--- | :--- | :--- |
| `replica_stamp` *(Recommended)* | Stamps `replica_label` (for example `rule_replica`) derived from `X-Seriesgate-Replica` or caller identity so Thanos Query deduplicates natively with `--query.replica-label=rule_replica`. | Stateless multi-pod Seriesgate deployments; avoids Thanos Receive `409 Conflict` storms. |
| `coalesce` | Deduplicates `(series_fingerprint, quantized_ts, is_stale_nan)` in a bounded cache over `coalesce_window` and treats upstream `409 Conflict` as idempotent success. | Environments that cannot add a replica label to stored TSDB series. |

In `coalesce` mode, `is_stale_nan` is part of the deduplication key so an alert
resolution arriving inside the same window as a firing sample is never dropped.

## 3. Synthetic `ALERTS_FOR_STATE` Derivation

Grafana emits `GRAFANA_ALERTS` / `ALERTS` samples and `StaleNaN` resolutions,
but does not emit Prometheus's companion `ALERTS_FOR_STATE` metric tracking when
an alert first became active.

When `synthesize_alerts_for_state = true`:

1. Seriesgate tracks each normalized alert fingerprint (all labels except
   `__name__`, `alertstate`, and `grafana_alertstate`) for
   `alerts_for_state_ttl` (default `24h`).
2. On the first active (`pending` / `firing`) sample, it records the Unix epoch
   timestamp in seconds and emits a companion `ALERTS_FOR_STATE` series in the
   same Thanos Receive tenant batch.
3. Subsequent ticks keep the original timestamp monotonically until a `StaleNaN`
   sample clears the cached entry and emits a matching `StaleNaN` for
   `ALERTS_FOR_STATE`.

## 4. Configuring Grafana

Point Grafana's `[unified_alerting.state_history]` at Seriesgate:

```ini
[unified_alerting.state_history]
enabled = true
backend = prometheus
prometheus_url = https://seriesgate.monitoring.svc:9090/api/v1/write
prometheus_remote_write_headers = Authorization:Bearer ${SERIESGATE_BACKFEED_TOKEN},X-Seriesgate-Replica:${HOSTNAME}
```

Track backfeed volume and deduplication rates via
`seriesgate_backfeed_requests_total`, `seriesgate_backfeed_series_total`, and
`seriesgate_backfeed_duplicates_suppressed_total`. See the
[Backfeed Reference Guide](/reference/backfeed-guide) for additional details.
