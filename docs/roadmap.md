# Seriesgate Roadmap & Implementation Plan

## 1. Crate Architecture

Seriesgate is organized as a focused Rust workspace with clear separation between pure policy/config logic and async network I/O so control planes can reuse validation directly:

| Crate | Responsibility |
|---|---|
| `seriesgate-core` | TOML/YAML config schema, validation, label matcher & DNF policy algebra (compression, intersection, canonical policy hash), routing rule types, audit event types. Pure library, zero network I/O. |
| `seriesgate-promql` *(Phase 1)* | PromQL AST parsing (`promql-parser`), effective time-range analyzer (`MatrixSelector`, `SubqueryExpr`, `offset`, `@`, `lookback_delta`), AST-level DNF matcher injector, `match[]` parser/distributor, upstream Prometheus compliance test suite. |
| `seriesgate-identity` *(Phase 1)* | Caller identity verifiers (OIDC/JWKS JWT, signed `X-Grafana-Id`, mTLS/token-gated `X-Grafana-User`, `FromAlert` / `X-Rule-*` isolation), LDAP group resolver (NetIQ eDirectory `groupMembership`, AD `memberOf` / nested chain, OpenLDAP), bounded TTL positive/negative cache. |
| `seriesgate-backfeed` *(Phase 1)* | Snappy/zstd `prompb.WriteRequest` decoder/encoder (`prost` + `snap`), write authz & metric allowlist, label hygiene, tenant batch partitioning, HA Grafana replica stamping & optional coalescing dedup, Thanos Receive forwarder. |
| `seriesgate-remote` *(Phase 2)* | Open HTTP pull config client (`ETag`/hash, atomic validation & rollback-safe swap, local disk cache for offline continuity) and periodic heartbeat reporter. |
| `seriesgate` | Main binary (`serve`, `check-config`, `explain` policy simulator), `axum`/`hyper` HTTP server, upstream connection pooling, self-metrics (`/metrics`), health/readiness probes, graceful shutdown. |
| `seriesgate-storeapi` *(Phase 3, optional)* | Optional `tonic` gRPC Thanos StoreAPI filter (`--mode store-filter`) for full arbitrary multi-dimensional DNF enforcement at the storage stream layer. |

---

## 2. Phased Delivery Plan

### Phase 0 — Architecture, Scaffolding & Governance *(Current)*
- [x] Repository provisioning, CI gates (`rustfmt`, `clippy`, `cargo-deny`, `nextest`, `gitleaks`), Apache-2.0 license, CODEOWNERS, and merge queue.
- [x] `seriesgate-core` config schema skeleton + `seriesgate check-config` CLI.
- [x] Architecture specification ([architecture.md](architecture.md)) and phased implementation plan (this document).

**Exit Criteria:** CI green on `main`, design frozen for Phase 1 kickoff.

---

### Phase 1 — Standalone Proxy MVP (`v0.1.0`, ~4–6 weeks)

Delivers a complete, production-testable standalone binary and Helm chart covering all three core pillars.

#### Milestone 1.1 — PromQL Engine & DNF Policy Core (`seriesgate-core`, `seriesgate-promql`)
- Implement full matcher model (`=`, `!=`, `=~`, `!~`) and DNF policy representation with:
  - exact single-dimension regex compression,
  - explicit deny-rule intersection,
  - deterministic canonical policy SHA-256 hashing for Thanos QFE cache isolation (`THANOS-TENANT: lbac-<hash>`).
- Implement PromQL AST walker for:
  - effective `[min_time, max_time]` computation across range vectors, subqueries, `offset`, `@`, and `lookback_delta`,
  - static query-intersection pruning and safe AST matcher injection (never overwriting user matchers; handling `absent()`, `absent_over_time()`, scalar/vector literals, binary ops, and aggregations),
  - `match[]` cross-product rewriting for `/api/v1/series`, `/api/v1/labels`, and `/api/v1/label/:name/values`.
- Build Day-1 compliance harness running upstream Prometheus PromQL parser & `prom-label-proxy` edge-case vectors + property-based tests proving zero over-granting on multi-dimensional DNF rules.

#### Milestone 1.2 — Identity Verification & LDAP/OIDC Group Resolution (`seriesgate-identity`)
- Implement `CallerVerifier` for:
  - OIDC JWT (`Authorization: Bearer` / `X-ID-Token`) with background JWKS refresh,
  - `X-Grafana-Id` JWT verification,
  - mTLS / shared-secret gated `X-Grafana-User`,
  - `FromAlert` / `X-Rule-Folder` identity isolation (guaranteed non-escalation when combined with interactive user headers).
- Implement `LdapGroupResolver` over LDAPS (`ldap3` + rustls custom CA) supporting:
  - NetIQ eDirectory (`groupMembership` on user entry),
  - Active Directory (`memberOf` + optional nested chain),
  - OpenLDAP (`groupOfNames` / `memberUid`),
  - RFC 4515 filter escaping, connection pooling, TTL + negative cache, fail-closed on outage.

#### Milestone 1.3 — Query Dispatcher, API Matrix & Self-Observability (`seriesgate`)
- Implement `axum` / `hyper` reverse proxy covering the full Prometheus/Thanos Query API surface with default-deny routing:
  - `/api/v1/query`, `/api/v1/query_range`, `/api/v1/query_exemplars`,
  - `/api/v1/series`, `/api/v1/labels`, `/api/v1/label/:name/values`,
  - `/api/v1/metadata` (filtered by allowed `__name__`), `/api/v1/rules`, `/api/v1/alerts`,
  - admin-only gating for `/api/v1/stores`, `/api/v1/targets`, `/api/v1/status/tsdb`, `/api/v1/query*_explain`.
- Implement ordered pool routing (`alerting` / `operational` / `analytical` / custom pools), per-pool parameter enforcement (`max_source_resolution`, `partial_response`, `engine`, `dedup=true`), and query cost guardrails (max points, regex/cardinality guards).
- Expose Prometheus self-metrics (`seriesgate_requests_total`, `seriesgate_request_duration_seconds`, `seriesgate_rbac_decisions_total`, `seriesgate_ldap_cache_hits_total`, `seriesgate_upstream_errors_total`), structured audit logs, and `/healthz` / `/readyz`.
- Add `seriesgate explain` CLI command to simulate effective DNF policy, rewritten PromQL, and chosen pool for any `(principal/groups, query, time_range)`.

#### Milestone 1.4 — Grafana Remote Write Backfeed Bridge (`seriesgate-backfeed`)
- Implement `POST /api/v1/write` and `POST /api/v1/push` handlers decoding Snappy-compressed `prompb.WriteRequest` (with PRW 2.0 `zstd` negotiation ready).
- Enforce separate write authentication, metric-name allowlists (`GRAFANA_ALERTS`, `ALERTS`, `ALERTS_FOR_STATE`, configured recording-rule prefixes), and label hygiene/cardinality caps.
- Partition batches by label routing rules into target Thanos Receive rings and `X-Scope-OrgID` / `THANOS-TENANT` headers.
- Implement HA Grafana replica stamping (`replica` / `rule_replica`) and optional sliding-window deduplication + idempotent `409 Conflict` handling.

#### Milestone 1.5 — Integration Harness & Packaging
- End-to-end Docker Compose test suite spinning up **Grafana + Thanos Receive + Operational & Analytical Thanos QFE/Query + OpenLDAP**, asserting:
  - operational vs. analytical pool routing (including `offset` / range-vector AST windows),
  - LDAP group LBAC isolation (including zero cross-group Memcached cache poisoning),
  - `FromAlert` non-escalation and folder-scoped alert evaluation,
  - Grafana `GRAFANA_ALERTS` & recording-rule backfeeding into Thanos Receive without extra Prometheus instances,
  - HA duplicate Grafana writes handled cleanly with zero `409` floods.
- Non-root distroless OCI image + Helm chart (`helm lint`, `helm-unittest`, `kubeconform`).

---

### Phase 2 — Remote Config Protocol & Control-Plane Integration (`v0.2.0`, ~4–6 weeks)

- Implement `seriesgate-remote`:
  - Open HTTP config pull (`If-None-Match` / SHA-256), atomic in-memory validation via `seriesgate-core` and lock-free `ArcSwap` hot-reload, rollback-safe retention of last known good config on invalid payloads, local disk cache for offline continuity.
  - Periodic heartbeat reporting (`applied_hash`, reload state, pool health, IdP cache health, routed/denied/backfeed metrics).
- Publish open remote-config schema (`docs/remote-config.md`) usable by GitOps HTTP servers or control planes.
- Integrate Seriesgate as a managed component in Strataplane (`sp-seriesgate` module):
  - Layered routing & RBAC policy specs with reviewed change sets and approval by impact,
  - Automatic `Destination` ring/tenant synchronization with Observability Fabric,
  - Audited Secrets by reference for LDAP bind credentials, OIDC secrets, and Thanos write tokens,
  - Rollout guardrails (halt rollout on elevated 5xx or RBAC deny spikes) and UI Policy Simulator.
- Validate in enterprise Non-Prod pilot (multi-ring Thanos, HA Grafana, enterprise LDAP/OIDC).

---

### Phase 3 — Public GitHub Launch (`v1.0.0`) & Advanced Capabilities

- Public GitHub mirror (`Apache-2.0`), public documentation site, Helm chart release, and reproducible latency/throughput benchmarks.
- Optional `seriesgate-storeapi` gRPC filter mode (`--mode store-filter`) for enterprises requiring arbitrary cross-scope multi-dimensional DNF enforcement inside complex range aggregations without narrowing.
- Optional cross-tier range-query splitting (stitching operational + analytical windows when analytical pools are physically isolated from Receive ingesters).
- Optional synthetic `ALERTS_FOR_STATE` / continuous SLA metric derivation for alerting backends that only emit state transitions.

---

## 3. Non-Negotiable Security & Quality Invariants

1. **Fail-closed everywhere:** Unknown endpoints, malformed PromQL, unverified identities, ambiguous unprunable multi-dimensional DNF queries, and unreachable LDAP directories (for uncached users) must fail closed — never degrade to unfiltered access.
2. **Zero over-granting:** Property tests must assert that no rewritten selector ever matches a label set outside the exact DNF union of the caller's authorized clauses.
3. **Cache safety:** Every shared Thanos Query Frontend request must carry a deterministic policy-set hash in `THANOS-TENANT` so distinct RBAC groups cannot share cached query or metadata responses.
4. **Read/write separation:** Interactive user credentials can never authorize `/api/v1/write` or `/api/v1/push`; write credentials can never elevate interactive query permissions.
5. **Zero customer coupling:** Every directory schema, label name, tenant format, and routing predicate is declarative configuration — never hardcoded.
