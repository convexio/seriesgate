# RBAC & Directory Cookbook

Seriesgate enforces **Label-Based Access Control (LBAC)** fail-closed across PromQL queries, metadata endpoints (`/series`, `/labels`, `/label/:name/values`, `/metadata`), `/rules`, `/alerts`, and optional Thanos StoreAPI gRPC streams.

---

## 1. Authentication Modes

### OIDC / JWT (`oauthPassThru`)

Verify user JWTs forwarded by Grafana (`Authorization: Bearer <token>` or `X-ID-Token`) against your Identity Provider's JWKS endpoint:

```toml
[auth]
mode = "oidc"

[auth.oidc]
jwks_url = "https://idp.example.internal/.well-known/jwks.json"
issuer = "https://idp.example.internal"
audience = "grafana"
username_claim = "preferred_username"
groups_claim = "groups" # Optional: omit to resolve groups from [ldap] instead
ca_file = "/etc/seriesgate/ca/enterprise-ca.pem"
```

When `groups_claim` is set, Seriesgate extracts group memberships directly from the verified JWT. When `groups_claim` is omitted (or empty) and `[ldap]` is configured, Seriesgate resolves the authenticated `username_claim` against LDAPS.

### Transport-Authenticated `X-Grafana-User` (mTLS or Shared Secret)

When Grafana authenticates users locally or via SAML/reverse-proxy and cannot pass an OIDC JWT:

```toml
[auth]
mode = "trusted_header"

[auth.trusted_header]
user_header = "X-Grafana-User"
require_mtls = true # Require verified client certificate from [tls].client_ca_file
bearer_tokens = ["file:///etc/seriesgate/secrets/proxy-token"]
```

Use `mode = "oidc_or_trusted_header"` during migrations to accept verified OIDC tokens first and fall back to transport-authenticated `X-Grafana-User`.

### Grafana Unified Alerting (`FromAlert: true`)

Alert evaluations never inherit interactive user permissions (even if both headers are sent — non-escalation invariant):

```toml
[auth.alerting]
bearer_tokens = ["file:///etc/seriesgate/secrets/alerting-token"]
folder_header = "X-Rule-Folder"
allow_unscoped = false
```

---

## 2. LDAP Group Resolution Recipes

All LDAP queries use RFC 4515 filter escaping, bounded positive/negative caching, and fail closed (`fail_closed = true`) on directory outages for uncached users.

### NetIQ eDirectory (`groupMembership`)

Reads `groupMembership` DNs directly from the user entry in a single search:

```toml
[ldap]
url = "ldaps://directory.example.internal:636"
ca_file = "/etc/seriesgate/ca/enterprise-ca.pem"
bind_dn = "cn=svc-seriesgate,ou=services,dc=example,dc=org"
bind_password = "file:///etc/seriesgate/secrets/ldap-bind-password"
schema = "edirectory"
user_base_dn = "ou=users,dc=example,dc=org"
user_filter = "(cn={username})"
group_attr = "groupMembership"
cache_ttl = "2m"
negative_cache_ttl = "30s"
fail_closed = true
```

### Microsoft Active Directory (`memberOf` & Optional Nested Groups)

```toml
[ldap]
url = "ldaps://ad.example.internal:636"
ca_file = "/etc/seriesgate/ca/enterprise-ca.pem"
bind_dn = "cn=svc-seriesgate,ou=ServiceAccounts,dc=corp,dc=example,dc=org"
bind_password = "${LDAP_BIND_PASSWORD}"
schema = "active_directory"
user_base_dn = "ou=Users,dc=corp,dc=example,dc=org"
user_filter = "(sAMAccountName={username})"
group_base_dn = "ou=Groups,dc=corp,dc=example,dc=org"
group_attr = "memberOf"
nested_groups = true # Uses LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)
cache_ttl = "5m"
negative_cache_ttl = "30s"
fail_closed = true
```

### OpenLDAP (`groupOfNames` Reverse Lookup)

```toml
[ldap]
url = "ldaps://openldap.example.internal:636"
ca_file = "/etc/seriesgate/ca/enterprise-ca.pem"
bind_dn = "cn=readonly,dc=example,dc=org"
bind_password = "file:///etc/seriesgate/secrets/ldap-bind-password"
schema = "openldap"
user_base_dn = "ou=users,dc=example,dc=org"
user_filter = "(uid={username})"
group_base_dn = "ou=groups,dc=example,dc=org"
group_filter = "(&(objectClass=groupOfNames)(member={user_dn}))"
group_attr = "cn"
cache_ttl = "2m"
negative_cache_ttl = "30s"
fail_closed = true
```

---

## 3. Multi-Dimensional DNF & Deny Rules

Seriesgate represents every caller's effective access as a **Disjunctive Normal Form (DNF)** union of conjunctive label-matcher clauses:

```toml
# Intersected into every non-admin policy automatically
[global_deny]
__name__ = "!~internal_.*"
confidential = "!=true"

[[policies]]
name = "billing-prod"
groups = ["cn=billing-ops,ou=groups,dc=example,dc=org"]
folders = ["Billing"]
allow = [{ env = "prod", app = "billing" }]
deny = { instance = "!~secret-.*" }

[[policies]]
name = "payments-dev"
groups = ["cn=payments-dev,ou=groups,dc=example,dc=org"]
folders = ["Payments"]
allow = [{ env = "dev", app = "payments" }]

[[policies]]
name = "platform-admin"
groups = ["cn=platform-admins,ou=groups,dc=example,dc=org"]
allow = [{}]
admin_endpoints = true
```

### How Seriesgate Prevents Over-Granting

Suppose a user belongs to **both** `billing-prod` (`env="prod", app="billing"`) and `payments-dev` (`env="dev", app="payments"`):

- Naive label-merging (`env=~"prod|dev", app=~"billing|payments"`) would illegally grant `(env="prod", app="payments")` and `(env="dev", app="billing")`!
- Seriesgate **never** cross-merges independent dimensions:
  1. **Single-dimension compression:** If clauses differ on only one label (e.g. `env="prod", app="billing"` OR `env="prod", app="payments"`), Seriesgate compresses them exactly into `{env="prod", app=~"billing|payments"}`.
  2. **Query-intersection pruning:** If the user queries `http_requests_total{env="prod"}`, Seriesgate statically prunes the `dev` clause and injects `{env="prod", app="billing"}`.
  3. **Ambiguous unprunable query:** If the user queries bare `http_requests_total` spanning both orthogonal scopes:
     - By default (`guardrails.allow_or_rewrite = false`), Seriesgate fails closed with `403 Forbidden` and instructs the user to narrow the selector (`env` or `app`).
     - With `guardrails.allow_or_rewrite = true`, bare instant-vector selectors can expand into bounded `(sel{c1} or sel{c2})`.
     - For arbitrary complex range aggregations across multi-dimensional scopes without narrowing, deploy [StoreAPI gRPC `--mode store-filter`](deployment-topologies.md#3-storeapi-grpc-lbac-filter---mode-store-filter).

### Cache Isolation (`THANOS-TENANT`)

Every outbound request to Thanos Query Frontend carries a deterministic header `THANOS-TENANT: lbac-<16hex>` computed from the canonical SHA-256 hash of the caller's simplified DNF policy, preventing Memcached/Redis cache poisoning across RBAC groups.

---

## 4. Dry-Run Policy Debugging with `seriesgate explain`

Simulate policy resolution, AST rewriting, effective time-window computation, pool routing, and split planning offline before rolling out changes:

```sh
# Interactive user with multiple LDAP groups
seriesgate explain \
  --config examples/seriesgate.toml \
  --caller interactive \
  --group "cn=billing-ops,ou=groups,dc=example,dc=org" \
  --group "cn=payments-dev,ou=groups,dc=example,dc=org" \
  --endpoint query-range \
  --query 'sum by (status) (rate(http_requests_total{env="prod"}[5m]))' \
  --start 1700000000 --end 1700003600 --step 60s --now 1700003600

# Grafana alerting rule in the "Billing" folder (JSON output for CI gates)
seriesgate explain \
  --config examples/seriesgate.toml \
  --caller alerting \
  --folder "Billing" \
  --endpoint query \
  --query 'rate(http_requests_total[5m])' \
  --format json
```

The global `seriesgate -o json explain …` form produces the same report as
`explain --format json`. Either option selects JSON. See the [CLI reference](cli.md#explain)
for the fields to check before accepting a routing decision.
