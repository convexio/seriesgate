# Seriesgate Architecture Specification

## 1. Purpose and Scope

Seriesgate is a stateless, horizontally scalable Rust proxy that sits between **Grafana** (or API clients) and **Thanos** (or Prometheus-compatible query and remote-write backends). It presents a single Prometheus-compatible HTTP API that solves three enterprise observability gaps without requiring a fork of Thanos:

1. **Workload-aware query dispatching:** Routes operational queries, alerting evaluations, and long-range analytical queries to separate Thanos Query Frontend / Query pools using AST-derived effective time windows and caller classes.
2. **Fine-grained Label-Based Access Control (LBAC / RBAC):** Enforces per-group access rules over Thanos tenants, metric names, and arbitrary label tuples backed by LDAP directories or OIDC JWT claims, while isolating Thanos Query Frontend caches against cross-group poisoning.
3. **Grafana alert & recording-rule backfeeding:** Accepts Prometheus Remote Write (`POST /api/v1/write` and `POST /api/v1/push`) on the same datasource URL Grafana queries, enforces write authentication and metric allowlists, handles HA Grafana replica deduplication, and forwards series to **Thanos Receive** (`/api/v1/receive`) with tenant routing.

Seriesgate runs standalone from local TOML configuration and also implements an open HTTP remote-configuration pull and heartbeat protocol so external control planes (such as Strataplane) can manage policies, secrets, and guarded rollouts.

```mermaid
flowchart LR
  subgraph Grafana["Grafana (HA Replicas)"]
    GUI["Interactive Users<br/>(OIDC / LDAP)"]
    GAlert["Unified Alerting<br/>Eval & Recording Rules"]
    GHist["State History<br/>(GRAFANA_ALERTS)"]
  end

  subgraph SG["Seriesgate (Stateless HA, Rust)"]
    AuthN["Identity Verifier<br/>(mTLS / JWT / OAuth / Header)"]
    IdP["Group Resolver + Cache<br/>(LDAPS / OIDC Claims)"]
    Policy["LBAC Policy Engine<br/>(DNF Optimizer + AST Rewriter)"]
    Router["Query Classifier & Dispatcher<br/>(AST Window / Caller / Cost)"]
    RW["Remote-Write Backfeed Bridge<br/>(AuthZ + Tenant Router + HA Dedup)"]
  end

  subgraph Thanos["Thanos Tiers"]
    QFEOps["Operational QFE + Query<br/>(Receive-only, Raw, Low Latency)"]
    QFEAlert["Alerting QFE + Query<br/>(Isolated SLO Pool)"]
    QFEAna["Analytical QFE + Query<br/>(StoreGW + Receive, Sharded,<br/>Split + Downsampled)"]
    Recv["Thanos Receive Distributors<br/>(:19291 /api/v1/receive)"]
  end

  CP["Remote Config Server<br/>(Optional, e.g. Strataplane)"]

  GUI --> AuthN
  GAlert --> AuthN
  GHist -->|"POST /api/v1/write or /push"| RW
  GAlert -->|"Recording Rules RW"| RW

  AuthN --> IdP
  IdP --> Policy
  Policy --> Router

  Router -->|"Recent / Raw"| QFEOps
  Router -->|"FromAlert=true"| QFEAlert
  Router -->|"Long-range / S3"| QFEAna
  RW -->|"Snappy PRW + X-Scope-OrgID"| Recv

  CP -. "Pull Config + Secrets + Heartbeat" .-> SG

  class AuthN,IdP,Policy,Router,RW product
  class GUI,GAlert,GHist,QFEOps,QFEAlert,QFEAna,Recv,CP external
```

---

## 2. Query Path Dispatching and Sharding

### 2.1 AST-Derived Effective Time Window

Dispatching solely on HTTP `start` and `end` parameters is insufficient: a 1-hour dashboard range containing `rate(http_requests_total[30d])`, `metric offset 14d`, or `metric @ 1700000000` still reads historical object-storage blocks.

Seriesgate parses every PromQL expression with `promql-parser` and walks the AST to compute the true fetch bounds:
- Inspect every `MatrixSelector` (`range`), `SubqueryExpr` (`range`, `offset`), and `VectorSelector` (`offset`, `@` modifier), plus `lookback_delta` (default `5m`).
- Compute `effective_min_time`, `effective_max_time`, and `effective_span`.

### 2.2 Pool Classification Rules

The HTTP proxy and `seriesgate explain` call `seriesgate_promql::plan_query` after
access resolution. Range requests require start, end and a positive step. A
missing alert folder requires explicit `allow_unscoped`. A denied or locally
empty result has no upstream. An eligible interactive range split takes
precedence over ordinary routes and has two grid-aligned targets.

Otherwise the first matching rule wins. Predicates cover caller, endpoint,
effective age and span, and tenant hints. A tenant filter requires at least
one hint and every hint must match a pattern. Hints derive from equality
values and pipe-separated regex fragments on `tenant` or `tenant_id`.
Selector enforcement uses the full policy independently. The core exposes
the first failed predicate for each rule and the enforced pool parameters.
Metadata and filtered response handlers retain their endpoint-specific logic.

| Class | Predicate Example | Target Pool & Parameters |
|---|---|---|
| **Alerting** | Verified `FromAlert: true` / alerting credential | Dedicated `alerting` QFE pool; `max_source_resolution=0s`, `partial_response=false`, strict SLO timeout |
| **Operational** | `effective_min_time >= now - 9d` and `effective_span <= 24h` | `operational` QFE/Query connected only to Thanos Receive ingesters; `max_source_resolution=0s`, short timeout (`15s`), zero Store Gateway / S3 blast radius |
| **Analytical** | `effective_min_time < now - 9d` or `effective_span > 24h` | `analytical` QFE pool with interval splitting, PromQL vertical sharding, downsampling (`max_source_resolution=auto`), larger cache, longer timeout |
| **Metadata** | `/api/v1/labels`, `/api/v1/label/*/values`, `/api/v1/series` | Operational pool with bounded default lookback (e.g. `24h` when Grafana omits `start`/`end`) |
| **Guardrail Reject** | Unbounded `__name__=~".*"` or `floor(span / step) + 1 > max_points` | Early `422` before touching Thanos |

### 2.3 Interplay with Thanos Query Frontend Caching & Sharding

- Seriesgate delegates interval splitting, vertical PromQL sharding, downsampling retries, and Memcached result caching to purpose-tuned Thanos Query Frontend pools rather than reimplementing QFE in v1.
- Seriesgate avoids injecting `storeMatch[]` on cached pools because Thanos QFE disables result caching whenever `storeMatch[]` is non-empty. Instead, separate Thanos Query pools are wired to distinct StoreAPI endpoint sets so Memcached hit rates remain high.
- Per-route parameter overrides (`max_source_resolution`, `partial_response`, `engine`, `dedup=true`) are enforced server-side, preventing clients from disabling deduplication or overriding `replicaLabels[]`.

---

## 3. Fine-Grained Access Control (LBAC / RBAC)

### 3.1 Caller Identity Verification

Seriesgate supports four Grafana-compatible identity modes with strict fail-closed semantics:

1. **OAuth Identity Forwarding (`oauthPassThru: true`, recommended):** Validates `Authorization: Bearer <jwt>` (and optional `X-ID-Token`) against configured OIDC JWKS endpoints; extracts principal subject and optional JWT group claims.
2. **Grafana Signed ID Token (`X-Grafana-Id`):** Verifies Grafana-issued signed JWTs when enabled.
3. **Transport-Authenticated `X-Grafana-User`:** Accepted **only** when the caller authenticates via mTLS client certificate or a configured proxy shared secret; untrusted `X-Grafana-User` headers are stripped/rejected.
4. **Alerting Evaluation Identity:** Background Grafana Unified Alerting evaluations send `FromAlert: true` and `X-Rule-{Uid,Name,Folder,Source}` without an interactive browser session.
   - If a request carries *both* an interactive user identity and `FromAlert: true`, it is strictly treated as the interactive user (never elevated).
   - Alert evaluations authenticate via a dedicated alerting datasource credential or are scoped to policies mapped from `X-Rule-Folder` so team alert rules cannot read other teams' series.

### 3.2 Group Resolution (OIDC & LDAPS)

A pluggable `IdentityResolver` resolves principal -> group sets from:
- **OIDC / JWT claims** (zero-hop fast path when the IdP embeds groups/roles).
- **LDAPS directory queries** supporting:
  - **NetIQ eDirectory:** user search `(cn=%s)` reading multi-valued `groupMembership` DNs directly on the user object.
  - **Active Directory:** `(sAMAccountName=%s)` / `(userPrincipalName=%s)` reading `memberOf` and optional `LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`).
  - **OpenLDAP / POSIX:** `memberOf` overlay or reverse `(&(objectClass=groupOfNames)(member=<userDN>))` / `memberUid`.
- Hardening: Unicode-preserving RFC 4515 filter escaping (preserving UTF-8 characters across principal and reverse-membership DN lookups while escaping `\`, `*`, `(`, `)`, and NUL), custom CA bundle TLS verification, bounded connection pool, short-TTL positive and negative caches, and **fail-closed** behavior when the directory is unreachable for uncached principals.

### 3.3 DNF Policy Algebra & Safe PromQL Rewriting

Users belonging to multiple groups receive a **Disjunctive Normal Form (DNF)** union of conjunctive label-matcher clauses (covering `tenant_id`, `__name__`, or any business/ownership labels):

$$\text{Allowed} = (M_{1,1} \land M_{1,2}) \;\lor\; (M_{2,1} \land M_{2,2}) \;\lor\; \dots$$

Naively collapsing multi-dimensional clauses such as `(env="prod" ∧ app="billing") ∨ (env="dev" ∧ app="payments")` into `{env=~"prod|dev", app=~"billing|payments"}` would silently over-grant `(prod, payments)` and `(dev, billing)`.

Seriesgate enforces policies without over-granting in two layers:

1. **v1 HTTP Proxy Layer (Zero Thanos Changes):**
   - **Algebraic DNF compression:** Exact merging of clauses differing on only a single label (`(a="x") ∨ (a="y") → a=~"x|y"`, `(env="prod" ∧ app="a") ∨ (env="prod" ∧ app="b") → env="prod", app=~"a|b"`). Explicit deny matchers intersect every clause.
   - **Static query-intersection pruning (`/api/v1/query`, `/api/v1/query_range`, `/api/v1/query_exemplars`):** For each `VectorSelector` in the PromQL AST, intersect the query's own matchers against each DNF clause to eliminate unreachable clauses (e.g., a dashboard panel filtering `env="prod"` prunes all `env="dev"` clauses).
     - `0` clauses remaining → empty result (or `403` per policy) without hitting Thanos.
     - `1` clause remaining → inject matchers directly into the AST selector (always intersecting, never overwriting user matchers).
     - `>1` incompatible clauses remaining → safely rewrite where PromQL-distributive, or **fail closed** with an actionable `403` instructing the caller to narrow by the distinguishing label.
   - **Exact multi-clause metadata (`/api/v1/series`, `/api/v1/labels`, `/api/v1/label/:name/values`):** Distribute user `match[]` across every DNF clause via repeated `match[]` parameters (which Prometheus/Thanos evaluate with native OR semantics), falling back to bounded fan-out + deduplicated union when clause counts are large.
2. **Optional Phase 3 Mode — Thanos StoreAPI gRPC Filter (`seriesgate serve --mode store-filter --config <path>`):**
   - Set `enabled = true` in `[store_filter]` before starting the filter.
   - Sits between Thanos Query and Receive/Store Gateway implementing `thanos.Store` gRPC `Series`, `LabelNames`, and `LabelValues`.
   - Uses stock Thanos Query's native `THANOS-TENANT` HTTP-to-gRPC metadata propagation to pass a signed/hashed policy reference, enabling arbitrary multi-dimensional DNF enforcement inside complex `rate()` / `histogram_quantile()` expressions with zero Thanos fork.

### 3.4 Cache Isolation & Endpoint Security Matrix

- **Cache isolation:** Seriesgate computes a canonical SHA-256 hash of the caller's normalized DNF policy set and sends `THANOS-TENANT: lbac-<hash>` to shared Thanos Query Frontend pools. Because Thanos QFE keys Memcached entries on `userID` + query/matchers, users in different group sets can never poison each other's cache while users with identical effective policies share cache hits.
- **Default-deny API surface:** Any unlisted path returns `403`/`404`:

| Endpoint | Policy Enforcement |
|---|---|
| `GET/POST /api/v1/query`, `/api/v1/query_range` | AST parse, DNF pruning/injection, effective time-range dispatch |
| `GET/POST /api/v1/series`, `/api/v1/labels`, `/api/v1/label/:name/values` | Cross-product `match[]` with DNF clauses; bounded default window |
| `GET/POST /api/v1/query_exemplars` | AST parse + DNF injection |
| `GET /api/v1/metadata` | Filter returned metric names against allowed `__name__` policy |
| `GET /api/v1/rules`, `/api/v1/alerts` | Filter by rule/alert labels against DNF policy, or admin-only |
| `GET /api/v1/stores`, `/api/v1/targets`, `/api/v1/status/tsdb`, `/api/v1/query*_explain` | Admin-only / disabled for interactive Grafana users |
| `POST /api/v1/write`, `POST /api/v1/push` | Dedicated write credentials only (never accessible with read tokens) |

---

## 4. Grafana Alert & Recording-Rule Backfeeding

Grafana Unified Alerting writes alert state history (`[unified_alerting.state_history]` `backend = prometheus` or `multiple` → `GRAFANA_ALERTS` + `StaleNaN`) and Grafana-managed recording rules through `DatasourceWriter`, which posts Snappy-compressed Prometheus Remote Write (`prompb.WriteRequest`) to `<ds.URL>/api/v1/write` (when `prometheusType = "Prometheus"`) or `<ds.URL>/api/v1/push` otherwise.

Thanos Query Frontend does not serve remote-write endpoints; writes belong to Thanos Receive (`/api/v1/receive`) with a tenant header.

Seriesgate bridges this directly on the same datasource URL:

1. **Endpoint compatibility:** Exposes both `POST /api/v1/write` and `POST /api/v1/push` (Snappy PRW 1.0, plus PRW 2.0 `zstd` readiness).
2. **Strict write boundary:** Requires dedicated write credentials (mTLS client cert or write bearer token), enforces a metric-name allowlist (e.g., `GRAFANA_ALERTS`, `ALERTS`, `ALERTS_FOR_STATE`, approved recording-rule prefixes), and applies label hygiene (drops empty labels, enforces label/value count limits).
3. **Tenant partitioning & fan-out:** Inspects each `TimeSeries`'s labels, partitions batches by configured routing rules into target Thanos Receive rings and `X-Scope-OrgID` / `THANOS-TENANT` headers, and forwards upstream.
4. **HA Grafana deduplication:**
   - **Mode A (Stateless, default):** Stamps a `replica` / `rule_replica` label derived from client identity or configured header so Thanos Query's native deduplication eliminates duplicates across HA Grafana replicas without triggering Thanos Receive `409 Conflict`.
   - **Mode B (Active coalescing, optional):** Bounded sliding-window deduplication on `(series_fingerprint, quantized_ts)` plus idempotent `409` handling for duplicate timestamps.

---

## 5. Standalone Operation vs. Remote Management Protocol

Seriesgate has zero hard dependency on any external control plane:

- **Standalone mode** uses a local TOML file. Validate it offline with `seriesgate check-config --config <path>`. On Unix, send `SIGHUP` to reload the file atomically. If validation fails, Seriesgate keeps the last valid configuration.
  - Seriesgate exposes Prometheus metrics at `/metrics`, non-consuming adaptive demand/supply usage snapshots at `/admin/v1/usage` (leaving pending counters intact for periodic control-plane flushes), and writes structured JSON audit logs.
  - Liveness (`/healthz`) always reports process liveness, while readiness (`/readyz`) reflects the active startup serving mode: HTTP proxy mode requires at least one configured upstream pool, dedicated StoreAPI mode (`--mode store-filter`) requires an initialized StoreAPI gRPC listener and permits zero HTTP pools, and co-hosted mode requires both.
  - It propagates W3C Trace Context (`traceparent` and optional `tracestate`) to upstream services and includes the trace ID in audit logs.
  - On `SIGINT` / `SIGTERM`, a single coordinated shutdown signal fans out simultaneously to the HTTP/HTTPS proxy, self-metrics, and StoreAPI gRPC listeners. Plain HTTP listeners drain via Axum graceful shutdown; custom HTTPS (`serve_tls*`) and StoreAPI HTTP/2 gRPC (`serve_store_filter*`, both TLS and plaintext) listeners stop accepting new connections, propagate Hyper graceful shutdown (HTTP/1.1 keep-alive drain and HTTP/2 `GOAWAY`) to all tracked connections, and enforce a bounded drain deadline (`15s` default) before aborting stalled connections and stopping certificate-reload tasks.
- **Remote-managed mode (open pull + heartbeat protocol):**
  - `GET <control_plane>/config` (`If-None-Match` / artifact SHA-256) polled every `15s–30s` with bearer token and/or mTLS authentication.
  - Fetched configuration is parsed and validated in memory by `seriesgate-core`; only valid configurations whose startup-bound listener settings (`listen`, `metrics_listen`, `[tls]`, and `[store_filter]` listener/transport config) match the bound bootstrap process swap atomically into the live `Arc<RuntimeState>` and StoreAPI `Arc<ArcSwap<Config>>`.
  - Any remote or `SIGHUP` revision attempting to alter startup-bound listener or transport settings is rejected fail-closed (never falsely acknowledged as applied); heartbeats report `status = "reload_failed"`, `restart_required = true`, and `pending_restart_fields` until the control plane rolls back or the process restarts with updated bootstrap configuration. Contents of already-configured TLS PEM files remain zero-downtime hot-reloaded via `reload_interval` and `SIGHUP`.
  - A conditional 304 or an identical body confirms the applied revision.
    When the server rolls back to that revision, the next heartbeat reports
    matching desired and applied hashes and clears `restart_required` and the reload error. TOML
    diagnostics report a byte offset without quoting credentials.
  - Startup disk-cache recovery (`<cache_dir>/last-good.toml`) uses atomic apply-before-commit semantics: `applied_hash` and `ETag` are committed only after listener compatibility checks and `RuntimeState` initialization succeed. If cached startup initialization fails (e.g. a temporarily missing pool CA mount or mismatched bootstrap listener settings), the disk-cache files are preserved, `applied_hash` and `ETag` stay unset, heartbeats report `reload_failed` (with `restart_required = true` for listener mismatches), and subsequent polls retry the same revision without `If-None-Match` until the dependency recovers or the process restarts with matching bootstrap listeners.
  - Invalid configs keep the last known good configuration active and report `reload_failed` with diagnostics; control-plane outages preserve cached configuration indefinitely.
  - `POST <control_plane>/heartbeat` reports `applied_hash`, `desired_hash`, reload status, `restart_required` / `pending_restart_fields`, upstream pool health, directory/IdP cache health, and bounded routed/denied/backfeed counters for rollout guardrails.
  - Secrets (LDAP bind passwords, OIDC client secrets, upstream credentials) are resolved by reference at delivery time rather than committed to Git or ConfigMaps.
