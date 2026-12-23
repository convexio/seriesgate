---
id: lbac-and-storeapi
title: LDAP/OIDC LBAC & StoreAPI gRPC Filter
description: Enforce fail-closed label-based access control using OIDC or LDAPS groups, exact DNF algebra, QFE cache isolation, and the Thanos StoreAPI gRPC filter.
---

# LDAP/OIDC LBAC & StoreAPI gRPC Filter

Seriesgate enforces **fail-closed Label-Based Access Control (LBAC)** across
PromQL queries, metadata endpoints, rules/alerts endpoints, and optional Thanos
StoreAPI gRPC streams without ever widening permissions across group boundaries.

## 1. Caller Identity Verification

Choose the authentication mode matching how Grafana authenticates users:

| Mode | Header / Mechanism | Typical Use |
| :--- | :--- | :--- |
| `oidc` *(Recommended)* | `Authorization: Bearer <jwt>` (and optional `X-ID-Token`) verified via JWKS | Grafana with `oauthPassThru: true` |
| `trusted_header` | `X-Grafana-User` gated by verified mTLS client cert (`require_mtls = true`) and/or `bearer_tokens` | Local Grafana auth, SAML, or reverse-proxy SSO |
| `oidc_or_trusted_header` | Accepts verified OIDC JWT first, then falls back to transport-authenticated `X-Grafana-User` | Gradual migration to OIDC |
| Signed Grafana ID | `X-Grafana-Id` JWT verification | Grafana-signed identity assertions |

Untrusted `X-Grafana-User` headers without mTLS or a valid proxy bearer token
are rejected.

### Alerting Non-Escalation

Grafana Unified Alerting sends `FromAlert: true` and `X-Rule-Folder` without an
interactive user session. Seriesgate requires dedicated `[auth.alerting]`
credentials and scopes alerting queries to policies matching `X-Rule-Folder`
(`allow_unscoped = false` by default). If a request includes both an interactive
user identity and `FromAlert: true`, it is treated strictly as the interactive
user and never elevated.

## 2. Group Resolution (OIDC & LDAPS)

When `[auth.oidc].groups_claim` is set, Seriesgate extracts groups directly from
the verified JWT. When groups live in an enterprise directory, configure
`[ldap]`:

- **NetIQ eDirectory (`schema = "edirectory"`):** Reads multi-valued
  `groupMembership` DNs directly on the user entry (`(cn={username})`).
- **Active Directory (`schema = "active_directory"`):** Reads `memberOf` on
  `(sAMAccountName={username})` with optional `nested_groups = true`
  (`LDAP_MATCHING_RULE_IN_CHAIN`, `1.2.840.113556.1.4.1941`).
- **OpenLDAP (`schema = "openldap"`):** Reverse `groupOfNames` / `memberUid`
  lookups against `group_base_dn`.

All LDAP queries apply RFC 4515 escaping, cache positive and negative results in
memory (`cache_ttl`, `negative_cache_ttl`), and fail closed (`fail_closed = true`)
if the directory is unreachable for an uncached user.

## 3. Exact DNF Policy Algebra (Zero Over-Granting)

When a user belongs to multiple groups, Seriesgate combines their matched
`[[policies]]` as a **Disjunctive Normal Form (DNF)** union of conjunctive label
clauses, intersecting `[global_deny]` and per-policy `deny` matchers into every
non-admin clause:

```toml
[global_deny]
__name__ = "!~internal_.*"

[[policies]]
name = "billing-prod"
groups = ["cn=billing-ops,ou=groups,dc=example,dc=org"]
folders = ["Billing"]
allow = [{ env = "prod", app = "billing" }]

[[policies]]
name = "payments-dev"
groups = ["cn=payments-dev,ou=groups,dc=example,dc=org"]
folders = ["Payments"]
allow = [{ env = "dev", app = "payments" }]
```

Naive label merging (`env=~"prod|dev", app=~"billing|payments"`) would illegally
grant `(env="prod", app="payments")` and `(env="dev", app="billing")`.
Seriesgate prevents over-granting at every step:

1. **Single-dimension compression:** Clauses differing on only one label merge
   exact regexes (for example `(env="prod", app="a") OR (env="prod", app="b")`
   becomes `{env="prod", app=~"a|b"}`).
2. **Static query-intersection pruning:** For every `VectorSelector` in the
   PromQL AST, Seriesgate intersects the user's own matchers against each DNF
   clause. A dashboard panel filtering `env="prod"` prunes the `dev` clause and
   injects `{env="prod", app="billing"}`.
3. **Fail-closed on ambiguous cross-scope queries:** If multiple orthogonal
   clauses remain active, Seriesgate returns HTTP `403` explaining which label
   to narrow by (unless `guardrails.allow_or_rewrite = true` for bounded instant
   selectors, or the StoreAPI gRPC filter is deployed).
4. **Metadata cross-product:** `/api/v1/series`, `/api/v1/labels`, and
   `/api/v1/label/:name/values` distribute user `match[]` selectors across every
   DNF clause using native repeated `match[]` OR semantics.

## 4. Query Frontend Cache Isolation & Default-Deny Surface

Seriesgate hashes the caller's normalized DNF policy set with SHA-256 and sets
`THANOS-TENANT: lbac-<16hex>` on outbound requests to shared Thanos Query
Frontend pools. Users with different effective permissions never share
Memcached entries, while users with identical policies retain full cache hit
rates.

All unlisted HTTP routes are denied by default. Administrative paths
(`/api/v1/stores`, `/api/v1/targets`, `/api/v1/status/tsdb`) require
`admin_endpoints = true`.

## 5. Thanos StoreAPI HTTP/2 gRPC Filter (`--mode store-filter`)

If users hold arbitrary orthogonal multi-dimensional policies and need to run
cross-scope range aggregations (such as `sum(rate(http_requests_total[5m]))`)
without narrowing selectors, deploy Seriesgate's zero-`protoc` HTTP/2 gRPC
StoreAPI filter between Thanos Query and Receive / Store Gateway:

```mermaid
flowchart LR
  TQ["Thanos Query"] -->|"HTTP/2 gRPC (PQC mTLS)"| SF["Seriesgate (--mode store-filter)"]
  SF -->|"HTTP/2 gRPC (PQC mTLS)"| TS["Thanos Store Gateway / Receive"]

  class SF product
  class TQ,TS external
```

```toml
[store_filter]
enabled = true
listen = "0.0.0.0:10901"
upstream_url = "https://thanos-store.monitoring.svc:10901"
groups_header = "x-seriesgate-groups"
folder_header = "x-seriesgate-folder"

[store_filter.tls]
cert_file = "/etc/seriesgate/store-tls/tls.crt"
key_file = "/etc/seriesgate/store-tls/tls.key"
client_ca_file = "/etc/seriesgate/store-tls/ca.crt"
require_client_cert = true
reload_interval = "30s"

[store_filter.upstream_tls]
ca_file = "/etc/seriesgate/store-upstream-tls/ca.crt"
client_cert_file = "/etc/seriesgate/store-upstream-tls/tls.crt"
client_key_file = "/etc/seriesgate/store-upstream-tls/tls.key"
server_name = "thanos-store.monitoring.svc"
```

The StoreAPI filter evaluates arbitrary DNF policies directly on streaming
`thanos.Store/Series` frames (preserving opaque chunk bytes verbatim) and merges
exact unions for `LabelNames` and `LabelValues`. It can run co-hosted inside
`--mode proxy` or as a dedicated `--mode store-filter` Deployment.

For complete directory examples and troubleshooting, see the
[RBAC & Directory Cookbook](/reference/rbac-cookbook).
