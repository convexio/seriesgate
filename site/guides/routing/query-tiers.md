---
id: query-tiers
title: Query-Tier Routing & Range Splitting
description: Route Prometheus and Thanos queries across operational, alerting, and analytical pools using PromQL AST time windows and cross-tier range splitting.
---

# Query-Tier Routing & Range Splitting

Mixing short-range operational dashboards, SLO-critical alert evaluations, and
30-day analytical queries on a single Thanos Query Frontend pool causes heavy
object-storage scans to starve live troubleshooting and alerting. Seriesgate
parses each PromQL expression before forwarding and dispatches it to a dedicated
pool with enforced query parameters.

## 1. AST-Derived Effective Time Windows

HTTP `start` and `end` query parameters alone do not reveal how far back a query
reads. A 1-hour dashboard panel containing `rate(http_requests_total[30d])`,
`metric offset 14d`, or `metric @ 1700000000` still scans historical Store
Gateway blocks.

Seriesgate parses every query into a PromQL AST and inspects:

- `MatrixSelector` ranges (for example `[30d]`)
- `SubqueryExpr` ranges and offsets (for example `[1h:1m] offset 2h`)
- `VectorSelector` `offset` and `@` timestamp modifiers
- `lookback_delta` (default `5m`)

From those bounds, Seriesgate computes `effective_min_time`,
`effective_max_time`, and `effective_span`, then evaluates `[[routes]]` in order
so the first matching rule wins.

## 2. Configuring Dedicated Thanos Pools

Define distinct pools for alerting, recent operational traffic, and long-range
analytical queries. Seriesgate enforces pool parameters server-side so clients
cannot disable deduplication or force raw resolution on analytical queries:

```toml
[pools.alerting]
url = "http://thanos-qfe-alerting.monitoring.svc:9090"
timeout = "10s"
max_source_resolution = "0s"
partial_response = false
enforce_dedup = true

[pools.operational]
url = "http://thanos-qfe-operational.monitoring.svc:9090"
timeout = "15s"
max_source_resolution = "0s"
partial_response = false
enforce_dedup = true

[pools.analytical]
url = "http://thanos-qfe-analytical.monitoring.svc:9090"
timeout = "2m"
max_source_resolution = "auto"
partial_response = true
engine = "thanos"
enforce_dedup = true

[[routes]]
name = "grafana-alerting"
when = { caller = "alerting" }
pool = "alerting"

[[routes]]
name = "recent-operational"
when = { max_age = "24h", max_span = "24h" }
pool = "operational"

[[routes]]
name = "longterm-analytical"
when = {}
pool = "analytical"
```

Route predicates support `caller` (`interactive` or `alerting`), `endpoint`,
`max_age`, `min_age`, `max_span`, `min_span`, and `tenants` (matched against
tenant hints derived from `tenant` / `tenant_id` selectors).

:::tip Preserving Thanos Query Frontend Cache Hits
Seriesgate routes to separate Thanos Query Frontend / Query pools instead of
injecting `storeMatch[]` parameters, because Thanos Query Frontend disables
Memcached result caching whenever `storeMatch[]` is non-empty.
:::

## 3. Cross-Tier Range-Query Splitting (`[split]`)

When your `operational` Thanos pool connects exclusively to Receive ingesters
(for example the last 24 hours of raw samples) and your `analytical` pool
connects exclusively to Store Gateways serving object-storage blocks, a
`/api/v1/query_range` spanning `now - boundary_age` would normally have to drop
down to the analytical pool or return incomplete recent data.

Enable `[split]` to fan out cross-boundary range queries concurrently:

```toml
[split]
enabled = true
boundary_age = "24h"
hot_pool = "operational"
cold_pool = "analytical"
min_split_span = "1h"
```

When an eligible interactive `/api/v1/query_range` crosses `now - boundary_age`:

1. Seriesgate aligns the split boundary to the requested `step` grid so the cold
   window `[start, cold_end]` and hot window `[hot_start, end]` do not create
   grid drift.
2. Both sub-queries execute concurrently against `cold_pool` and `hot_pool`, each
   with its pool's enforced `max_source_resolution` and timeout.
3. Seriesgate stitches both Prometheus `matrix` responses into one ordered
   matrix, preferring hot samples if any timestamp overlaps on the boundary, and
   records outcomes in `seriesgate_split_queries_total`.

## 4. Query Guardrails

Configure `[guardrails]` to reject abusive or unbounded queries before they
reach Thanos:

```toml
[guardrails]
max_query_points = 11000
default_metadata_lookback = "24h"
max_metadata_lookback = "30d"
reject_unbounded_metric_regex = true
max_dnf_match_fanout = 64
allow_or_rewrite = false
max_or_clauses = 8
```

- Requests exceeding `floor(span / step) + 1 > max_query_points` or containing
  unbounded `__name__=~".*"` selectors fail early with HTTP `422`.
- Metadata calls (`/api/v1/labels`, `/api/v1/label/:name/values`,
  `/api/v1/series`) receive `default_metadata_lookback` when Grafana omits
  `start`/`end` and are capped at `max_metadata_lookback`.

## 5. Verifying Route Decisions Offline

Run `seriesgate explain` with `--now` to test exact AST windows, route rule
matching, and split plans deterministically in CI:

```sh
seriesgate explain \
  --config examples/seriesgate.toml \
  --group "cn=billing-ops,ou=groups,dc=example,dc=org" \
  --query 'rate(http_requests_total[30d])' \
  --start 1700000000 --end 1700003600 --step 60s --now 1700003600
```

See the [Architecture Reference](/reference/architecture) and
[Benchmarks](/reference/benchmarks) for hot-path latency measurements.
