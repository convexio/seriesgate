# Seriesgate

An independent, Apache-2.0 open-source proxy for **Thanos** (and Prometheus-compatible time-series backends) used behind **Grafana**.

Seriesgate sits between Grafana (or API clients) and your Thanos Query / Receive tiers, providing one Prometheus-compatible HTTP endpoint with three core capabilities:

1. **Workload-aware query dispatching:** Parses the PromQL AST to compute true effective time ranges (including range vectors, subqueries, `offset`, and `@` modifiers) and routes traffic to dedicated operational (receive-only, raw, low-latency), alerting (SLO-isolated), and analytical (Store Gateway, split/sharded, downsampled) Thanos Query Frontend pools.
2. **Fine-grained Label-Based Access Control (LBAC / RBAC):** Verifies interactive and alerting caller identities (OIDC/JWT `oauthPassThru`, signed Grafana ID tokens, or transport-authenticated `X-Grafana-User`), resolves group memberships from **LDAP** (NetIQ eDirectory, Active Directory, OpenLDAP) or OIDC claims, simplifies policies in Disjunctive Normal Form (DNF) without over-granting, enforces matchers across PromQL ASTs and metadata endpoints, and isolates Thanos Query Frontend caches by canonical policy hash.
3. **Grafana alert & recording-rule backfeeding:** Accepts Prometheus Remote Write (`POST /api/v1/write` and `POST /api/v1/push`) on the same datasource URL Grafana queries, enforces write authentication and metric allowlists, stamps/deduplicates HA Grafana replicas, and routes series to the target **Thanos Receive** ring with the required tenant header (`X-Scope-OrgID` / `THANOS-TENANT`) — eliminating extra Prometheus instances.

Seriesgate runs **100% standalone** from local TOML/YAML configuration with hot reload, and also supports an open HTTP remote-configuration pull and heartbeat protocol so control planes such as [Strataplane](https://strataplane.com) can manage layered RBAC/routing specs, secrets by reference, reviewed change sets, and guarded rollouts.

```mermaid
flowchart LR
  Grafana["Grafana (Users & Unified Alerting)"] --> SG["Seriesgate Proxy"]
  SG -->|"Recent / Raw"| Ops["Operational Thanos QFE + Query"]
  SG -->|"FromAlert=true"| Alert["Alerting Thanos QFE + Query"]
  SG -->|"Long-range / S3"| Ana["Analytical Thanos QFE + Query"]
  SG -->|"POST /api/v1/write or /push"| Recv["Thanos Receive"]
  IdP["LDAP / OIDC"] -. "Groups" .-> SG
  CP["Remote Config Server (optional)"] -. "Pull Config + Heartbeat" .-> SG
```

## Status

**Pre-implementation (Phase 0 — Architecture & Planning).** The initial repository scaffolding, architecture specification, and phased implementation plan are in place:

- [Architecture Specification](docs/architecture.md)
- [Implementation Roadmap & Plan](docs/roadmap.md)

## Local Development

```sh
mise run check   # rustfmt, clippy, cargo-deny, and nextest
mise run test    # cargo nextest run --workspace --locked
mise run build   # release binary
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
