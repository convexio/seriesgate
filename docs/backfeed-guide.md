# Grafana Remote Write Backfeed Guide

Seriesgate's built-in backfeed bridge accepts **Prometheus Remote Write** (`POST /api/v1/write` and `POST /api/v1/push`) on the same endpoint Grafana already queries, eliminating standalone Prometheus instances previously required just to persist Grafana alert state history and recording rules into Thanos.

---

## 1. How Backfeeding Works

1. **Grafana Unified Alerting** writes alert state transitions (`GRAFANA_ALERTS` / `ALERTS`) and Grafana-managed recording rules to Seriesgate via Snappy or zstd Remote Write (`prompb.WriteRequest`).
2. Seriesgate enforces **separate write authentication** (`[backfeed].bearer_tokens` or mTLS client certificate), strict **metric-name allowlists** (`allowed_metrics`), and label hygiene / cardinality limits (`max_body_bytes`, `max_labels_per_series`, `max_label_value_len`).
3. Series are partitioned by label routing rules (`[[backfeed.routes]]`) into target **Thanos Receive** rings with the required tenant header (`X-Scope-OrgID` or `THANOS-TENANT`).
4. Bit-exact Prometheus `StaleNaN` (`0x7ff0000000000002`) markers are preserved verbatim across Snappy and zstd codecs so alert resolutions close cleanly in Thanos.

---

## 2. Configuration Reference

```toml
[backfeed]
enabled = true
endpoints = ["/api/v1/write", "/api/v1/push"]
bearer_tokens = ["file:///etc/seriesgate/secrets/backfeed-token"]

# Fail-closed regex allowlist (anchored automatically)
allowed_metrics = [
  "GRAFANA_ALERTS",
  "ALERTS",
  "ALERTS_FOR_STATE",
  "rec:.*",
]

max_body_bytes = 16777216       # 16 MiB
max_labels_per_series = 64
max_label_value_len = 1024

# HA Grafana deduplication mode: "replica_stamp" (recommended) or "coalesce"
dedup_mode = "replica_stamp"
replica_label = "rule_replica"
coalesce_window = "15s"

# Optional synthetic ALERTS_FOR_STATE derivation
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

---

## 3. HA Grafana Deduplication: `replica_stamp` vs. `coalesce`

When running Grafana in HA mode (2+ replicas evaluating alerts concurrently), both replicas push identical series to Remote Write. Seriesgate supports two strategies:

| Mode | Mechanism | Pros | Trade-offs |
|---|---|---|---|
| `replica_stamp` *(Recommended)* | Stamps `replica_label` (e.g. `rule_replica=<replica_hint>`) on each series so Thanos Query deduplicates natively using `--query.replica-label=rule_replica`. | **100% stateless**, zero cross-pod coordination, immune to out-of-order `409 Conflict` storms, scales horizontally across any number of Seriesgate pods. | Requires `rule_replica` to be configured in Thanos Query's `--query.replica-label` list. |
| `coalesce` | Suppresses duplicate `(series_fingerprint, quantized_ts, is_stale_nan)` samples within `coalesce_window` in a bounded `moka` cache and treats upstream `409 Conflict` from Thanos Receive as idempotent success. | Avoids adding an extra replica label to stored TSDB series. | Per-pod cache (works best with sticky routing or single-writer locality); duplicate writes routed to different Seriesgate pods rely on idempotent `409` handling. |

**Important:** In `coalesce` mode, `StaleNaN` samples include the `is_stale_nan` flag in the deduplication key, ensuring an alert resolution inside the same window as a firing tick is **never** suppressed.

---

## 4. Synthetic `ALERTS_FOR_STATE` Derivation

Grafana Unified Alerting emits `GRAFANA_ALERTS` (or `ALERTS`) state samples when rules enter `pending` / `firing` and emits `StaleNaN` when alerts resolve, but does not emit Prometheus's companion `ALERTS_FOR_STATE` metric (which records the Unix epoch timestamp in seconds when an alert first became active).

Enabling `synthesize_alerts_for_state = true`:

1. Tracks each normalized alert fingerprint (all labels except `__name__`, `alertstate`, and `grafana_alertstate`) in a bounded in-memory `moka` cache (`alerts_for_state_ttl`, default `24h`).
2. On the first non-Normal firing/pending sample for an alert, records `first_seen_sec = (sample.timestamp / 1000) as f64` and emits a companion `ALERTS_FOR_STATE` time series (identical labels minus `alertstate`/`grafana_alertstate`, routed to the exact same Thanos Receive tenant batch).
3. On subsequent ticks (including `pending` → `firing` transitions), monotonically preserves the original `first_seen_sec` value.
4. When a `StaleNaN` sample arrives, invalidates the cached state and emits a bit-exact `StaleNaN` sample for `ALERTS_FOR_STATE` so Thanos cleanly marks it stale, and any later re-fire records a fresh timestamp.

---

## 5. Configuring Grafana `state_history` & Recording Rules

Configure Grafana's `grafana.ini` to push alert state history and recording rules to Seriesgate:

```ini
[unified_alerting.state_history]
enabled = true
backend = prometheus
prometheus_url = https://seriesgate.monitoring.svc:9090/api/v1/write
prometheus_remote_write_headers = Authorization:Bearer ${SERIESGATE_BACKFEED_TOKEN},X-Seriesgate-Replica:${HOSTNAME}
```

For Grafana-managed recording rules, point the target Remote Write datasource to `https://seriesgate.monitoring.svc:9090/api/v1/write` with the same write bearer token (or client certificate when mTLS is enabled).

Monitor backfeed health via `seriesgate_backfeed_requests_total`, `seriesgate_backfeed_series_total`, and `seriesgate_backfeed_duplicates_suppressed_total` in `dashboards/seriesgate-overview.json`.
