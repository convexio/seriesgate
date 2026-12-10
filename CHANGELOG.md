# Changelog

All notable changes to Seriesgate are documented in this file.

## Unreleased (`v0.4.0` → `v1.0.0-rc.1`)

### Added
- **Cross-tier range-query splitting & matrix stitching (`[split]`):** Step-aligned non-overlapping cold/hot fan-out across Receive-only operational and Store Gateway analytical Thanos pools with hot-wins overlap deduplication, `seriesgate_split_queries_total` metrics, and `split_plan` in `seriesgate explain`.
- **Optional Thanos StoreAPI gRPC LBAC filter (`seriesgate-storeapi`):** Zero-`protoc` HTTP/2 gRPC proxy (`seriesgate serve --mode store-filter` or co-hosted `[store_filter]`) enforcing arbitrary multi-dimensional DNF policies directly on Thanos `Series` (single & batched, opaque chunks preserved), `LabelNames`, and `LabelValues` streams.
- **Public release engineering:** Multi-arch (`linux/amd64`, `linux/arm64`) GitHub Actions CI & tag release workflows (stripped binaries, multi-arch distroless OCI images with Cosign keyless signing, Helm OCI charts, SPDX SBOM, SHA-256 checksums), `SECURITY.md`, `CONTRIBUTING.md`, and `scripts/check-public-hygiene.sh`.

## `v0.3.0` — Production Hardening

### Added
- Native inbound `rustls`/`aws-lc-rs` TLS & mTLS termination (`[tls]`) with X.509 Subject CN (`PeerIdentity`) extraction for `trusted_header.require_mtls` and mTLS Remote Write backfeed.
- Fail-closed `file://...` and `${ENV_VAR}` secret reference resolution (`seriesgate check-config --resolve-secrets`).
- Open HTTP remote-configuration protocol specification (`docs/remote-config.md`).
- W3C `traceparent` / `tracestate` child-span propagation to Thanos QFE & Receive and `trace_id` correlation in structured JSON audit logs.
- LDAP lookup, cache-hit, and latency self-metrics (`seriesgate_ldap_lookups_total`, `seriesgate_ldap_cache_hits_total`, `seriesgate_ldap_lookup_duration_seconds`).
- Expanded upstream Prometheus & `prom-label-proxy` PromQL compatibility test matrix and reproducible hot-path microbenchmarks (`docs/benchmarks.md`).

## `v0.2.0` — Open Remote-Configuration Pull & Heartbeat

### Added
- `seriesgate-remote`: Conditional HTTP pull (`If-None-Match` / SHA-256), atomic disk cache, rollback-safe `ArcSwap` hot reload, and periodic JSON heartbeat telemetry.
- Deterministic `crane` non-root (`65532:65532`) distroless OCI build & publish workflow.
- Live 8-container Docker Compose E2E verification against Grafana, Thanos Query/QFE/Receive, and OpenLDAP.

## `v0.1.0` — Standalone Proxy MVP

### Added
- `seriesgate-core`: Declarative TOML configuration schema, `PromDuration`, exact DNF LBAC algebra with `proptest` zero-over-grant proofs, and pure workload route classifier.
- `seriesgate-promql`: PromQL AST effective time-window analyzer, DNF selector rewriter, and `match[]` cross-product enforcer.
- `seriesgate-identity`: OIDC/JWKS (`aws-lc-rs`), `X-Grafana-Id`, transport-authenticated `X-Grafana-User`, non-escalating `FromAlert`, and LDAPS group resolver (NetIQ eDirectory, Active Directory, OpenLDAP).
- `seriesgate-backfeed`: Snappy/zstd Grafana Remote Write bridge to Thanos Receive with bit-exact `StaleNaN` preservation, allowlist enforcement, tenant fan-out, and HA deduplication.
- `seriesgate`: Default-deny Axum HTTP proxy, `THANOS-TENANT: lbac-<16hex>` cache isolation, SIGHUP hot-reload, `/metrics`/`/healthz`/`/readyz`, `check-config` & `explain` CLI, distroless `Dockerfile`, and Helm chart (`charts/seriesgate/`).
