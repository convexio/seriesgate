# Changelog

All notable changes to Seriesgate are documented in this file.

## `v0.7.0` — 2026-12-26

### Added
- **Explicit hot-reload vs. restart-required remote-config boundary:** Seriesgate classifies listener and transport bindings (`listen`, `metrics_listen`, inbound `[tls]` configuration, and `[store_filter]` listener/TLS settings) separately from hot-reloadable routing, pool, auth, and policy settings. Remote revisions or `SIGHUP` reloads that alter bound listener settings fail closed without overwriting the active configuration or disk cache, and heartbeats report `restart_required` and `pending_restart_fields` alongside `status = "reload_failed"`. Live TLS certificate, key, and client-CA file content rotation remains zero-downtime, and StoreAPI LBAC policies now hot-reload in place on both remote pulls and `SIGHUP`.
- **Graceful connection draining on HTTPS and StoreAPI listeners:** Inbound HTTPS (`[tls]`) and StoreAPI HTTP/2 gRPC listeners now share a single shutdown signal with the plain HTTP and metrics servers, stop accepting new connections immediately, issue graceful shutdown (`GOAWAY` / HTTP keep-alive close), and wait for in-flight requests and streams to complete within a bounded drain deadline.
- **Standardized CLI exit codes and `NO_COLOR` hygiene:** `seriesgate` now maps CLI usage errors to exit code `2`, configuration/validation/PromQL/secret errors to `3`, timeouts to `7`, and `SIGINT` to `130` (keeping `SIGTERM` at `0`), honors `NO_COLOR` and non-TTY detection for ANSI output, and writes `serve` logs strictly to `stderr`.

### Fixed
- **Remote-config cached startup recovery:** `apply_cached_startup` now commits `applied_hash` and the conditional `If-None-Match` ETag only after runtime initialization and atomic swap succeed. If a cached dependency (such as a pool CA file mount) is temporarily missing at startup, Seriesgate preserves the disk cache for offline continuity, reports `reload_failed`, and retries activation on the next poll once the dependency appears.
- **StoreAPI-only `/readyz` readiness:** Dedicated `--mode store-filter` deployments now evaluate readiness against the active StoreAPI listener instead of requiring HTTP query pools, preventing Kubernetes readiness probes from holding zero-pool StoreAPI replicas out of service.
- **Non-consuming `/admin/v1/usage` snapshots:** Reading `GET /admin/v1/usage` now peeks at pending adaptive aggregator supply deltas instead of draining and pruning them, leaving counters intact for the periodic control-plane flush.
- **Unicode preservation in LDAP search filters:** `escape_ldap_filter` now preserves valid UTF-8 characters (such as accented or non-Latin principals and DNs) while still escaping all five RFC 4515 reserved characters (`\`, `*`, `(`, `)`, `\0`).

### Upgrade notes
- Heartbeat payloads include two additive backwards-compatible JSON fields: `restart_required` (boolean, defaults to `false`) and `pending_restart_fields` (omitted when empty).
- Scripts checking `seriesgate check-config`, `seriesgate explain`, or `seriesgate serve` exit codes now receive `3` for configuration or validation failures instead of generic `1`.

## `v0.6.0` — 2026-12-23

### Added
- The [Seriesgate documentation site](https://docs.seriesgate.dev/) includes a quickstart, accessible routing diagrams, CLI and Helm references, and instructions for importing the Grafana dashboard.
- With OCI publishing enabled, you can pin the `seriesgate-docs` image to the same version as your proxy, such as `0.6.0`.

## `v0.5.2` — 2026-12-22

### Added
- **Shell completions** for Bash, Zsh, Fish, PowerShell, and Elvish via `seriesgate completions <shell>`.
- **Global JSON output** via `-o json` or `--output json` for `seriesgate check-config` and `seriesgate explain`.

## `v0.5.1` — 2026-12-19

### Added
- **PromQL demand metering and adaptive aggregation** track queried metrics and labels with `[usage]` and aggregate Remote Write samples with `[aggregator]` at `POST /api/v1/aggregate/write`.
- **CLI distribution** now includes Linux and macOS binaries for amd64 and arm64, SHA-256 checksums, and Homebrew tap updates.

### Changed
- **Shared query planning** keeps `seriesgate explain` and the HTTP proxy consistent when rewriting PromQL, selecting pools, and splitting range queries.

### Fixed
- **Remote configuration recovery** now clears stale reload errors when the server confirms the active revision after a rollback. TOML errors report the byte offset without quoting secrets.

## `v0.5.0` — 2026-12-10

### Added
- **Post-quantum hybrid TLS (`X25519MLKEM768`):** Enabled `rustls` `prefer-post-quantum` with `aws-lc-rs` across inbound HTTPS/mTLS, StoreAPI HTTP/2 TLS/mTLS, and outbound Thanos/LDAP clients (RFC 10024).
- **Live TLS certificate, key, and client-CA hot-reload:** `ReloadableTlsAcceptor` (`ArcSwap`) reloads cert/key/CA bundles on periodic SHA-256 content-fingerprint polling (`[tls].reload_interval`, default `30s`, `cert-manager` symlink-safe) and `SIGHUP`, preserving the last valid acceptor on error with `seriesgate_tls_reloads_total{result="ok|error"}`.
- **StoreAPI gRPC inbound & upstream TLS/mTLS:** Optional `[store_filter.tls]` and `[store_filter.upstream_tls]` over HTTP/2 (`h2` ALPN, `X25519MLKEM768`).
- **Helm chart `v0.5.0` production parity & Grafana dashboard:** Added `mode`, `tls`, `storeFilter`, `remoteConfig` (token secret + writable `emptyDir` cache under `readOnlyRootFilesystem: true`), `networkPolicy`, and `prometheusRule` templates to `charts/seriesgate/`, plus a Grafana overview dashboard with 18 panels and 5 row headers (`dashboards/seriesgate-overview.json`).
- **Synthetic `ALERTS_FOR_STATE` derivation:** Optional `backfeed.synthesize_alerts_for_state` + `alerts_for_state_ttl` tracks first-seen firing timestamps per alert fingerprint and emits companion `ALERTS_FOR_STATE` series (including `StaleNaN` transitions) to Thanos Receive.
- **Adversarial robustness & operator guides:** Expanded adversarial PromQL property tests and StoreAPI protobuf framing tests (hardening truncated trailing upstream frames), refreshed `docs/roadmap.md`, and added `docs/getting-started.md`, `docs/rbac-cookbook.md`, `docs/backfeed-guide.md`, and `docs/deployment-topologies.md`.

## `v0.4.0` — 2026-12-10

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
