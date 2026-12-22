---
id: index
slug: /
title: Overview
description: Workload-aware Thanos query router, LDAP/OIDC LBAC proxy, Grafana alert backfeed bridge, and Adaptive Metrics engine.
---

# Seriesgate Documentation

Seriesgate is an Apache-2.0 open-source proxy for **Thanos** and
Prometheus-compatible time-series backends used behind **Grafana**. It exposes
one Prometheus-compatible HTTP endpoint (and an optional Thanos StoreAPI gRPC
filter) to isolate query workloads, enforce fail-closed label-based access
control, bridge Grafana alert and recording-rule writes into Thanos Receive, and
meter or aggregate metrics on the ingest and query paths.

```mermaid
flowchart LR
  Grafana["Grafana (Interactive & Unified Alerting)"] --> SG["Seriesgate Proxy"]
  SG -->|"Recent / Raw"| Ops["Operational Thanos QFE + Query"]
  SG -->|"FromAlert=true"| Alert["Alerting Thanos QFE + Query"]
  SG -->|"Long-range / S3"| Ana["Analytical Thanos QFE + Query"]
  SG -->|"POST /api/v1/write or /push"| Recv["Thanos Receive"]
  IdP["LDAP / OIDC"] -. "Groups" .-> SG
  CP["Remote Config Server (optional)"] -. "Pull Config + Heartbeat + Usage" .-> SG
```

## Core capabilities

- **Workload-aware query dispatching and cross-tier range splitting:** Parses
  every PromQL AST to compute true effective time windows (including range
  vectors, subqueries, `offset`, and `@` modifiers), routes requests across
  dedicated operational, alerting, and analytical Thanos Query Frontend pools,
  and optionally splits cross-boundary `/api/v1/query_range` requests across hot
  and cold pools before stitching the result matrix.
- **Fail-closed Label-Based Access Control (LBAC / RBAC):** Verifies OIDC/JWT
  (`oauthPassThru`), signed `X-Grafana-Id`, transport-authenticated
  `X-Grafana-User`, and non-escalating `FromAlert` callers; resolves group
  memberships from OIDC claims or LDAPS (NetIQ eDirectory, Active Directory,
  OpenLDAP); enforces exact Disjunctive Normal Form (DNF) policies without
  over-granting; isolates shared Thanos Query Frontend caches via canonical
  `THANOS-TENANT: lbac-<16hex>` hashes; and optionally filters streaming Thanos
  StoreAPI HTTP/2 gRPC responses (`--mode store-filter`).
- **Grafana alert and recording-rule backfeeding:** Accepts Prometheus Remote
  Write (`POST /api/v1/write` and `POST /api/v1/push`, Snappy and zstd) on the
  same datasource URL Grafana queries, enforces dedicated write credentials and
  metric allowlists, preserves bit-exact `StaleNaN` markers, deduplicates HA
  Grafana replicas (`replica_stamp` or `coalesce`), optionally synthesizes
  `ALERTS_FOR_STATE`, and routes batches to Thanos Receive with the target
  tenant header.
- **Adaptive Metrics and open remote management:** Meters PromQL read demand
  (`[usage]`), applies hot-reloadable ingest rules (`keep`, `drop`,
  `quarantine`, `aggregate`, plus instant `boosted_metrics` bypass) via
  `[aggregator]`, and runs either 100% standalone from local TOML with `SIGHUP`
  hot-reload or managed over an open HTTP pull, heartbeat, and usage protocol
  (`[remote]`) compatible with control planes such as
  [Strataplane](https://strataplane.com/).

## Where to start

- [Quickstart](/get-started/quickstart) — Install via Helm OCI or standalone
  binary, validate configs offline, simulate policies with `seriesgate explain`,
  and connect Grafana.
- [Query-Tier Routing & Range Splitting](/routing/query-tiers) — AST effective
  time windows, pool classification rules, `[split]` hot/cold stitching, and
  query guardrails.
- [LDAP/OIDC LBAC & StoreAPI gRPC Filter](/security/lbac-and-storeapi) —
  Identity verification, directory recipes, exact DNF algebra, QFE cache
  isolation, and `--mode store-filter`.
- [Grafana Alert & Recording-Rule Backfeed](/backfeed/grafana-alerts) — Route
  `GRAFANA_ALERTS`, synthetic `ALERTS_FOR_STATE`, and recording rules directly
  to Thanos Receive.
- [Adaptive Metrics & Strataplane Integration](/adaptive/metrics-and-strataplane)
  — PromQL demand metering, ingest aggregation/quarantine rules, and the open
  remote-configuration protocol.
- [Helm & Post-Quantum TLS Deployment](/deployment/helm-and-tls) — Choosing a
  topology, `X25519MLKEM768` hybrid TLS 1.3, zero-downtime `cert-manager` live
  reload, and hardened Kubernetes Helm values.

For complete specifications and benchmark measurements, browse the
[Reference documentation](/reference/architecture).
