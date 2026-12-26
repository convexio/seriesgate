---
id: observability
title: Observability
description: Scrape Seriesgate self-metrics, read the Grafana overview dashboard and investigate Prometheus alerts.
---

# Observability

Use the **Seriesgate Overview** dashboard to trace a change in request latency
to a pool, a directory lookup or a change in routing.

## Connect Prometheus and Grafana

1. Scrape `/metrics` on the self-metrics listener (port `9091` by default).
   With Prometheus Operator, set [`serviceMonitor.enabled`](/reference/chart#monitoring)
   to `true` and make sure Prometheus selects the ServiceMonitor.
   The same listener serves `/healthz` for liveness and `/readyz` for readiness.
   Readiness checks the active serving mode (configured HTTP pools in proxy mode, an initialized StoreAPI listener in `--mode store-filter`, or both when co-hosted), so check upstream errors separately.
2. Import [`dashboards/seriesgate-overview.json`](https://github.com/convexio/seriesgate/blob/v0.5.2/dashboards/seriesgate-overview.json)
   into Grafana. Set **Datasource** to the Prometheus instance scraping Seriesgate.
3. Select **Namespace** and **Pod**. If the lists are empty, run a query through
   the proxy and check `seriesgate_requests_total` in Prometheus. The dashboard
   expects the scrape to add the `namespace` and `pod` labels.

## Overview

The first row summarizes the selected pods. Rates use Grafana's
`$__rate_interval`. Latency panels use histogram buckets in seconds.

| Panel | What to look for |
| --- | --- |
| Request Rate | Requests per second from `seriesgate_requests_total`. |
| Request Latency (p95) | 95th percentile of end-to-end latency from `seriesgate_request_duration_seconds_bucket`. |
| RBAC Deny Ratio | Share of `seriesgate_rbac_decisions_total` with outcome `deny` or `ambiguous`. |
| Upstream Error Rate | Transport and response read errors per second from `seriesgate_upstream_errors_total`. |
| LDAP Cache Hit Ratio | Rate of `seriesgate_ldap_cache_hits_total` divided by the rate of all `seriesgate_ldap_lookups_total`. |
| Backfeed Accepted Series | Time series accepted per second from `seriesgate_backfeed_series_total`. |

## HTTP Proxy Traffic, Latency & Routing

| Panel | What to look for |
| --- | --- |
| Request Rate by Endpoint, Pool & Status | Break down `seriesgate_requests_total` by endpoint, pool and HTTP status to isolate failing requests. |
| Request Latency Percentiles (p50 / p95 / p99) | Compare the median and tail of `seriesgate_request_duration_seconds_bucket` across the selected pods. |
| Pool Dispatch Distribution | Follow `seriesgate_pool_dispatches_total` by route and pool to see where queries go. |
| Cross-Tier Split Queries | Compare `ok` and `error` rates in `seriesgate_split_queries_total` for split and stitch operations. |

## RBAC & Directory (LDAP) Health

| Panel | What to look for |
| --- | --- |
| RBAC Decisions by Outcome | Use `seriesgate_rbac_decisions_total` to distinguish policy denials from `unauthenticated` or `ldap_error` outcomes. |
| LDAP Lookup Outcomes & Cache Hits | Compare `seriesgate_ldap_lookups_total` by result with `seriesgate_ldap_cache_hits_total`. The lookup total includes cache hits. |
| LDAP Lookup Latency (p50 / p95 / p99) | `seriesgate_ldap_lookup_duration_seconds_bucket` measures lookups that missed the cache. |
| Upstream Errors by Pool & Kind | Group `seriesgate_upstream_errors_total` by pool to distinguish `timeout`, `connect` and `read_body` failures. |

## Remote Write Backfeed

| Panel | What to look for |
| --- | --- |
| Backfeed Request Rate by Endpoint & Status | Check `seriesgate_backfeed_requests_total` for non-success statuses on each write endpoint. |
| Backfeed Accepted Series & HA Duplicates Suppressed | Compare accepted series (`seriesgate_backfeed_series_total`) with suppressed duplicates (`seriesgate_backfeed_duplicates_suppressed_total`) per second. |

## Configuration, TLS & Remote Control Plane

This row shows event counts over each rate interval, grouped by result.

| Panel | What to look for |
| --- | --- |
| Config & TLS Reload Outcomes | Check `seriesgate_config_reloads_total` after `SIGHUP` and `seriesgate_tls_reloads_total` after certificate rotation for `ok` or `error`. |
| Remote Control-Plane Polls & Heartbeats | Compare `seriesgate_remote_polls_total` (`applied`, `not_modified`, `invalid`, `error`) with `seriesgate_remote_heartbeats_total` (`ok`, `error`). |

## Prometheus alerts

Set [`prometheusRule.enabled`](/reference/chart#monitoring) to `true` and ensure
Prometheus selects the rule. Grafana filters do not limit alert evaluation.
Each condition must hold continuously for the duration in **For**.

| Alert | Severity | Condition | For |
| --- | --- | --- | --- |
| SeriesgateLdapLookupErrors | Warning | The five-minute rate of LDAP lookups with `result="error"` is above zero. | 5m |
| SeriesgateHighRbacDenyRate | Warning | The five-minute rate of `deny` and `ambiguous` decisions divided by the total decision rate exceeds 25%. The denominator has a floor of one decision per second. | 10m |
| SeriesgateConfigReloadFailed | Critical | Configuration reload errors increased in the last 15 minutes. Check the TOML and secret references. | 1m |
| SeriesgateTlsReloadFailed | Critical | TLS reload errors increased in the last 15 minutes. Check the mounted certificate, key and CA files. | 1m |
| SeriesgateUpstreamErrors | Warning | A pool averages more than 0.1 upstream errors per second over five minutes. | 5m |
