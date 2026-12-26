# Seriesgate Roadmap & Release History

## 1. Crate Architecture

Seriesgate is organized as a focused Rust workspace with clear separation between pure policy/config logic and async network I/O so control planes and CLI tooling can reuse offline validation directly:

| Crate | Responsibility |
|---|---|
| `seriesgate-core` | Declarative TOML config schema, validation, `file://`/`${ENV}` secret resolution, label matcher & DNF policy algebra (compression, deny intersection, canonical policy hash), routing classifier. Pure library, zero network I/O. |
| `seriesgate-promql` | Shared HTTP and CLI request planner, grid-aligned range splitting, PromQL AST parsing (`promql-parser`), effective time-range analyzer (`MatrixSelector`, `SubqueryExpr`, `offset`, `@`, `lookback_delta`), AST-level DNF matcher injector, `match[]` cross-product distributor, upstream Prometheus/prom-label-proxy compatibility matrix, adversarial zero-over-grant property suite. |
| `seriesgate-identity` | Caller identity verifiers (OIDC/JWKS JWT, signed `X-Grafana-Id`, mTLS/token-gated `X-Grafana-User`, non-escalating `FromAlert` / `X-Rule-Folder`), LDAPS group resolver (NetIQ eDirectory, Active Directory, OpenLDAP) with Unicode-preserving RFC 4515 filter escaping, bounded TTL positive/negative cache, PQC `X25519MLKEM768` `rustls` TLS/mTLS builders & live hot-reload acceptor. |
| `seriesgate-backfeed` | Snappy/zstd `prompb.WriteRequest` decoder/encoder (`prost` + `snap`), write authz & metric allowlist, label hygiene, tenant batch partitioning, HA Grafana `replica_stamp` & `coalesce` dedup, bit-exact `StaleNaN` preservation, optional synthetic `ALERTS_FOR_STATE` derivation, Thanos Receive forwarder. |
| `seriesgate-remote` | Open HTTP pull config client (`If-None-Match` / SHA-256), atomic validation & rollback-safe `ArcSwap` hot reload, startup-bound listener boundary enforcement (`restart_required` / `pending_restart_fields`), apply-before-commit startup disk-cache recovery for offline continuity, verified rollback by conditional pull, periodic JSON heartbeat reporter. |
| `seriesgate` | Main binary (`serve`, `check-config`, `explain`, `completions`), default-deny `axum`/`hyper` HTTP/HTTPS proxy with bounded graceful connection draining and coordinated multi-listener shutdown, live StoreAPI LBAC policy hot-reload, split request execution and matrix stitching (`[split]`), W3C `traceparent` propagation, self-metrics (`/metrics`), non-consuming usage snapshots (`/admin/v1/usage`), `/healthz` & mode-aware `/readyz` (HTTP proxy, co-hosted, and StoreAPI-only), SIGHUP hot-reload. |

---

## 2. Shipped Milestones

### `v0.1.0` — Standalone Proxy MVP *(Shipped)*
- [x] `seriesgate-core` TOML config schema, `PromDuration`, exact DNF LBAC algebra with property-tested zero-over-grant proofs, and pure workload route classifier.
- [x] `seriesgate-promql` AST effective time-window analyzer, DNF selector rewriter, and `match[]` cross-product enforcer.
- [x] `seriesgate-identity` OIDC/JWKS, `X-Grafana-Id`, transport-authenticated `X-Grafana-User`, non-escalating `FromAlert`, and LDAPS resolver (NetIQ eDirectory, Active Directory, OpenLDAP).
- [x] `seriesgate-backfeed` Snappy/zstd Grafana Remote Write bridge to Thanos Receive with bit-exact `StaleNaN` preservation and HA deduplication.
- [x] `seriesgate` default-deny HTTP proxy, `THANOS-TENANT: lbac-<16hex>` QFE cache isolation, SIGHUP hot-reload, `/metrics`/`/healthz`/`/readyz`, `check-config` & `explain` CLI, distroless `Dockerfile`, and Helm chart.

### `v0.2.0` — Remote Config Protocol & E2E Stack *(Shipped)*
- [x] `seriesgate-remote` conditional HTTP pull (`If-None-Match` / SHA-256), atomic disk cache, rollback-safe `ArcSwap` hot reload, and periodic heartbeat reporting.
- [x] Deterministic non-root (`65532:65532`) distroless OCI image builds.
- [x] Live multi-container Docker Compose E2E suite verifying Grafana, Thanos Query/QFE/Receive, OpenLDAP, routing, LBAC isolation, and Remote Write backfeed.

### `v0.3.0` — Production Hardening *(Shipped)*
- [x] Native inbound `rustls`/`aws-lc-rs` TLS & mTLS termination (`[tls]`) with X.509 Subject CN (`PeerIdentity`) extraction.
- [x] Fail-closed `file://...` and `${ENV_VAR}` secret reference resolution (`seriesgate check-config --resolve-secrets`).
- [x] Open HTTP remote-configuration specification ([remote-config.md](remote-config.md)).
- [x] W3C `traceparent`/`tracestate` propagation and `trace_id` structured JSON audit log correlation.
- [x] LDAP lookup, cache-hit, and latency self-metrics + reproducible hot-path benchmarks ([benchmarks.md](benchmarks.md)).

### `v0.4.0` — Cross-Tier Splitting, StoreAPI gRPC Filter & Public Release Pipeline *(Shipped)*
- [x] Cross-tier `query_range` splitting & matrix stitching (`[split]`) across Receive-only operational and Store Gateway analytical Thanos pools.
- [x] Optional Thanos StoreAPI HTTP/2 gRPC LBAC filter (`seriesgate-storeapi`, `--mode store-filter` / `[store_filter]`) for arbitrary multi-dimensional DNF policies.
- [x] Multi-arch (`linux/amd64`, `linux/arm64`) GitHub release pipeline with Cosign keyless OCI signing, Helm OCI charts, SPDX SBOMs, and SHA-256 checksums.

### `v0.5.0` — PQC TLS, Helm Parity, Synthetic `ALERTS_FOR_STATE` & Operator Guides *(Shipped)*
- [x] Post-quantum hybrid TLS 1.3 key exchange (`X25519MLKEM768` preferred via `rustls` + `aws-lc-rs`), zero-downtime live TLS certificate/key/client-CA hot-reload (`reload_interval` + SIGHUP), and end-to-end StoreAPI inbound/upstream TLS & mTLS.
- [x] Helm chart v0.5.0 parity (`mode`, `tls`, `storeFilter`, `remoteConfig` writable `emptyDir` cache, `NetworkPolicy`, `PrometheusRule`) and bundled Grafana overview dashboard (`dashboards/seriesgate-overview.json`).
- [x] Synthetic `ALERTS_FOR_STATE` derivation in `seriesgate-backfeed` (`synthesize_alerts_for_state`, monotonic first-seen timestamp tracking with `StaleNaN` reset).
- [x] Expanded adversarial PromQL property tests and StoreAPI gRPC framing/malformed-protobuf robustness tests.
- [x] Comprehensive public operator guides ([getting-started.md](getting-started.md), [rbac-cookbook.md](rbac-cookbook.md), [backfeed-guide.md](backfeed-guide.md), [deployment-topologies.md](deployment-topologies.md)).

### `v0.5.1`–`v0.6.0` — Adaptive Aggregation, CLI Ergonomics & Docs Site *(Shipped)*
- [x] PromQL demand metering (`[usage]`), adaptive Remote Write aggregation (`[aggregator]` at `POST /api/v1/aggregate/write`), and unified query planning across HTTP proxy and `seriesgate explain`.
- [x] Cross-platform Linux/macOS CLI binaries with SHA-256 checksums, Homebrew tap updates, shell completions (`seriesgate completions`), and global `-o json` output.
- [x] Public Docusaurus 3 documentation site (`https://docs.seriesgate.dev/`) with accessible routing diagrams, CLI/Helm references, Grafana dashboard import guides, and SemVer OCI release automation.

### `v0.7.0` — Operational Hardening & Remote-Config Lifecycle Boundary *(Shipped)*
- [x] Atomic apply-before-commit remote-config startup cursor, explicit hot-reloadable vs. restart-required listener boundary (`restart_required` / `pending_restart_fields` heartbeats), and live StoreAPI LBAC policy hot-reload.
- [x] Coordinated multi-listener shutdown with bounded graceful connection draining on HTTPS and StoreAPI HTTP/2 listeners, plus mode-aware `/readyz` for dedicated StoreAPI replicas.
- [x] Non-consuming `GET /admin/v1/usage` demand/supply snapshots, Unicode-preserving RFC 4515 LDAP filter escaping, and standardized CLI exit codes (`0/1/2/3/7/130`) with `NO_COLOR`/non-TTY hygiene.

---

## 3. Upcoming Releases

### `v1.0.0` — General Availability (GA)
- [ ] Frozen `v1` configuration schema and stable open remote-config HTTP contract with backwards-compatibility guarantees.
- [ ] Production soak validation across multi-pool Thanos clusters, HA Grafana alerting, and cert-manager live certificate rotation.
- [ ] Long-term support policy and documented upgrade playbooks.

---

## 4. Non-Negotiable Security & Quality Invariants

1. **Fail-closed everywhere:** Unknown endpoints, malformed PromQL, unverified identities, ambiguous unprunable multi-dimensional DNF queries, and unreachable LDAP directories (for uncached users) always fail closed — never degrade to unfiltered access.
2. **Zero over-granting:** Property and adversarial tests continuously verify that no rewritten selector ever matches a label set outside the exact DNF union of the caller's authorized clauses.
3. **Cache safety:** Every shared Thanos Query Frontend request carries a deterministic canonical policy-set hash in `THANOS-TENANT` (`lbac-<16hex>`) so distinct RBAC groups can never poison each other's query or metadata cache entries.
4. **Read/write separation:** Interactive user credentials can never authorize `/api/v1/write` or `/api/v1/push`; write credentials can never elevate interactive query permissions.
5. **Zero environment coupling:** Every directory schema, label name, tenant format, and routing predicate is declarative configuration — never hardcoded.
