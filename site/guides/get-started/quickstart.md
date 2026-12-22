---
id: quickstart
title: Quickstart
description: Install Seriesgate via Helm OCI or standalone binary, validate configuration offline, simulate policies, and connect Grafana.
---

# Quickstart

Deploy Seriesgate in front of your Thanos Query Frontend and Thanos Receive
pools and connect Grafana in a few minutes.

## 1. Install via Helm OCI (Kubernetes)

Every tagged release publishes multi-arch (`linux/amd64`, `linux/arm64`)
non-root distroless OCI images and Helm OCI charts to GitHub Container Registry,
signed with Sigstore Cosign keyless signatures.

Verify the Helm chart signature before installing:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/convexio/seriesgate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/convexio/charts/seriesgate:0.5.2
```

Create a minimal `values.yaml` with operational and analytical Thanos pools:

```yaml
replicaCount: 2

config: |
  listen = "0.0.0.0:9090"
  metrics_listen = "0.0.0.0:9091"

  [auth]
  mode = "trusted_header"

  [auth.trusted_header]
  user_header = "X-Grafana-User"
  bearer_tokens = ["${SERIESGATE_PROXY_TOKEN}"]

  [pools.operational]
  url = "http://thanos-qfe-operational.monitoring.svc:9090"
  timeout = "15s"
  max_source_resolution = "0s"
  partial_response = false

  [pools.analytical]
  url = "http://thanos-qfe-analytical.monitoring.svc:9090"
  timeout = "2m"
  max_source_resolution = "auto"
  partial_response = true

  [[routes]]
  name = "recent-operational"
  when = { max_age = "24h", max_span = "24h" }
  pool = "operational"

  [[routes]]
  name = "longterm-analytical"
  when = {}
  pool = "analytical"

  [[policies]]
  name = "platform-admin"
  groups = ["admins"]
  allow = [{}]
  admin_endpoints = true

serviceMonitor:
  enabled: true

prometheusRule:
  enabled: true
```

Install the chart into your `monitoring` namespace:

```sh
helm upgrade --install seriesgate oci://ghcr.io/convexio/charts/seriesgate \
  --namespace monitoring --create-namespace \
  -f values.yaml
```

Verify readiness and self-metrics on port `9091`:

```sh
kubectl -n monitoring port-forward svc/seriesgate 9091:9091 &
curl -sf http://127.0.0.1:9091/readyz
curl -sf http://127.0.0.1:9091/metrics | grep '^seriesgate_' | head -n 20
```

## 2. Run the Standalone Binary

Download a release archive from
[GitHub Releases](https://github.com/convexio/seriesgate/releases) or build from
source (`cargo build --locked --release -p seriesgate`):

```sh
# 1. Validate TOML syntax, routes, regexes, and secret references offline
seriesgate check-config --config examples/seriesgate.toml --resolve-secrets

# 2. Simulate LBAC policy rewriting, AST time-window analysis, and pool routing
seriesgate explain \
  --config examples/seriesgate.toml \
  --group "cn=billing-ops,ou=groups,dc=example,dc=org" \
  --query 'rate(http_requests_total[30d])' \
  --start 1700000000 --end 1700003600 --step 60s --now 1700003600

# 3. Emit machine-readable JSON for CI policy gates
seriesgate -o json explain \
  --config examples/seriesgate.toml \
  --caller alerting \
  --folder "Billing" \
  --endpoint query \
  --query 'rate(http_requests_total[5m])'

# 4. Generate shell completions (bash, zsh, fish, powershell, elvish)
seriesgate completions zsh > _seriesgate

# 5. Start the proxy and self-metrics server
seriesgate serve --config examples/seriesgate.toml
```

Reload configuration atomically without dropping active requests by sending
`SIGHUP`:

```sh
kill -HUP "$(pidof seriesgate)"
```

## 3. Connect Grafana

Provision a Prometheus datasource pointing at Seriesgate instead of Thanos
directly:

```yaml
apiVersion: 1
datasources:
  - name: Thanos (via Seriesgate)
    type: prometheus
    access: proxy
    url: http://seriesgate.monitoring.svc:9090
    jsonData:
      httpMethod: POST
      prometheusType: Thanos
      oauthPassThru: true # Forward user OIDC JWT when auth.mode = "oidc"
      httpHeaderName1: Authorization
    secureJsonData:
      httpHeaderValue1: Bearer ${SERIESGATE_PROXY_TOKEN} # Used with trusted_header mode
```

Import `dashboards/seriesgate-overview.json` from the repository into Grafana to
track request throughput, latency percentiles, pool dispatching, split queries,
LBAC decisions, LDAP cache hits, Remote Write backfeed, and configuration/TLS
reload status.

## Next steps

- Configure [Query-Tier Routing & Range Splitting](/routing/query-tiers) to
  isolate operational dashboards from long-range S3 queries.
- Review the [LDAP/OIDC LBAC & StoreAPI Guide](/security/lbac-and-storeapi) for
  multi-team access control.
- See the [Reference Getting Started Guide](/reference/getting-started) for
  full Cosign commands and Docker Compose E2E verification.
