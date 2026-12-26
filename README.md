# Seriesgate

An independent, Apache-2.0 open-source proxy for **Thanos** (and Prometheus-compatible time-series backends) used behind **Grafana**.

Seriesgate sits between Grafana (or API clients) and your Thanos Query / Receive tiers, providing one Prometheus-compatible HTTP endpoint with three core capabilities:

1. **Workload-aware query dispatching:** Parses the PromQL AST to compute true effective time ranges (including range vectors, subqueries, `offset`, and `@` modifiers) and routes traffic to dedicated operational (receive-only, raw, low-latency), alerting (SLO-isolated), and analytical (Store Gateway, split/sharded, downsampled) Thanos Query Frontend pools.
2. **Fine-grained Label-Based Access Control (LBAC / RBAC):** Verifies interactive and alerting caller identities (OIDC/JWT `oauthPassThru`, signed Grafana ID tokens, or transport-authenticated `X-Grafana-User`), resolves group memberships from **LDAP** (NetIQ eDirectory, Active Directory, OpenLDAP) or OIDC claims, simplifies policies in Disjunctive Normal Form (DNF) without over-granting, enforces matchers across PromQL ASTs and metadata endpoints, and isolates Thanos Query Frontend caches by canonical policy hash.
3. **Grafana alert & recording-rule backfeeding:** Accepts Prometheus Remote Write (`POST /api/v1/write` and `POST /api/v1/push`) on the same datasource URL Grafana queries, enforces write authentication and metric allowlists, stamps/deduplicates HA Grafana replicas, and routes series to the target **Thanos Receive** ring with the required tenant header (`X-Scope-OrgID` / `THANOS-TENANT`) — eliminating extra Prometheus instances.

Seriesgate runs **100% standalone** from local TOML configuration with SIGHUP reload, and also supports an open HTTP remote-configuration pull and heartbeat protocol so control planes such as [Strataplane](https://strataplane.com) can manage layered RBAC/routing specs, secrets by reference, reviewed change sets, and guarded rollouts.

```mermaid
flowchart LR
  Grafana["Grafana (Users & Unified Alerting)"] --> SG["Seriesgate Proxy"]
  SG -->|"Recent / Raw"| Ops["Operational Thanos QFE + Query"]
  SG -->|"FromAlert=true"| Alert["Alerting Thanos QFE + Query"]
  SG -->|"Long-range / S3"| Ana["Analytical Thanos QFE + Query"]
  SG -->|"POST /api/v1/write or /push"| Recv["Thanos Receive"]
  IdP["LDAP / OIDC"] -. "Groups" .-> SG
  CP["Remote Config Server (optional)"] -. "Pull Config + Heartbeat" .-> SG

  class SG product
  class Grafana,Ops,Alert,Ana,Recv,IdP,CP external
```

## Status

**Standalone `v0.5.2` feature-complete (pre-`v1.0.0` field validation):**

- `seriesgate-core` — TOML configuration schema, `PromDuration`, `file://` & `${ENV}` secret resolution, exact DNF LBAC algebra, and route classifier
- `seriesgate-promql` — PromQL AST effective time-range analyzer, DNF selector rewriter, and `match[]` enforcer
- `seriesgate-identity` — OIDC/JWKS, `X-Grafana-Id`, inbound & outbound `X25519MLKEM768` hybrid PQC TLS/mTLS (`PeerIdentity` CN extraction) with live certificate/CA hot-reload, transport-authenticated `X-Grafana-User`, non-escalating `FromAlert`, and LDAPS resolver (NetIQ eDirectory, Active Directory, OpenLDAP)
- `seriesgate-backfeed` — Snappy/zstd Grafana Remote Write bridge to Thanos Receive with bit-exact `StaleNaN` preservation, HA deduplication, and optional synthetic `ALERTS_FOR_STATE` derivation
- `seriesgate-remote` — Open HTTP remote-config pull (`If-None-Match` / SHA-256), atomic disk cache, rollback-safe `ArcSwap` reload, and periodic JSON heartbeat
- `seriesgate-storeapi` — Optional Thanos StoreAPI HTTP/2 gRPC LBAC filter (`--mode store-filter` / `[store_filter]`) with inbound/upstream TLS/mTLS enforcing arbitrary multi-dimensional DNF policies directly on `Series`, `LabelNames`, and `LabelValues` streams
- `seriesgate` — Default-deny Axum HTTP/HTTPS (mTLS) proxy, cross-tier `query_range` splitting & matrix stitching (`[split]`), W3C `traceparent` propagation, self-metrics (`/metrics`, `/healthz`, `/readyz`), SIGHUP hot-reload, `check-config`, `explain`, and `completions` CLI commands
- Packaging & Releases — Non-root distroless `Dockerfile`, Helm chart (`charts/seriesgate/` with TLS, StoreAPI, `remoteConfig`, `NetworkPolicy`, `PrometheusRule`), Grafana overview dashboard ([dashboards/seriesgate-overview.json](dashboards/seriesgate-overview.json)), Docker Compose E2E harness (`tests/e2e/`), and multi-arch OCI + Cosign + SPDX SBOM release pipeline

### Documentation

- [Getting Started](docs/getting-started.md) — Helm OCI install, binary setup, Cosign verification, and Grafana/Thanos quickstart
- [RBAC & LBAC Cookbook](docs/rbac-cookbook.md) — OIDC, NetIQ eDirectory, Active Directory, OpenLDAP, DNF rules, and `seriesgate explain`
- [Grafana Alert & Recording-Rule Backfeed Guide](docs/backfeed-guide.md) — `state_history`, HA dedup, and `ALERTS_FOR_STATE`
- [Deployment Topologies](docs/deployment-topologies.md) — HTTP-only, cross-tier split, StoreAPI gRPC filter, and PQC mTLS + `cert-manager` live reload
- [Architecture Specification](docs/architecture.md) · [Open Remote-Config Protocol](docs/remote-config.md) · [Hot-Path Benchmarks](docs/benchmarks.md) · [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Quickstart

### Install via Helm OCI

```sh
helm install seriesgate oci://ghcr.io/convexio/charts/seriesgate \
  --version 0.5.2 \
  --namespace monitoring --create-namespace
```

### Run Locally / CLI Simulation

```sh
# Validate configuration offline
seriesgate check-config --config examples/seriesgate.toml

# Dry-run LBAC policy rewriting, AST time-window analysis, and pool routing
seriesgate explain \
  --config examples/seriesgate.toml \
  --group "cn=billing-ops,ou=groups,dc=example,dc=org" \
  --query 'rate(http_requests_total[30d])' \
  --start 1700000000 --end 1700003600 --step 60s --now 1700003600

# Run the HTTP proxy and self-metrics server (SIGHUP reloads configuration atomically)
# Set the endpoints, credentials, and CA file paths for your deployment first.
seriesgate serve --config examples/seriesgate.toml
```

### Kubernetes (Helm) & E2E Compose

```sh
# Validate the Helm chart offline (helm lint, helm-unittest, kubeconform)
scripts/chart-check --strict

# Run the full Grafana + Thanos + OpenLDAP + Seriesgate E2E stack locally
docker compose -f tests/e2e/compose.yaml up --build -d
tests/e2e/verify.sh
```

## Local Development

```sh
mise run check   # public hygiene, docs site, rustfmt, clippy, cargo-deny, and nextest
mise run chart   # offline Helm chart lint, unit tests, and schema validation
mise run test    # cargo nextest run --workspace --locked
mise run build   # release binary
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
