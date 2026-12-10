# Getting Started with Seriesgate

Deploy Seriesgate in front of Thanos Query / Receive and connect Grafana in under 5 minutes.

## 1. Verify Signed Release Artifacts (Optional, Recommended)

Every tagged release publishes multi-arch (`linux/amd64`, `linux/arm64`) non-root distroless OCI images, Helm charts, and static binaries to GitHub Container Registry and GitHub Releases, signed with Sigstore Cosign keyless signatures.

### Verify the OCI Container Image

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/convexio/seriesgate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/convexio/seriesgate:v0.4.0
```

### Verify the Helm OCI Chart

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/convexio/seriesgate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/convexio/charts/seriesgate:0.4.0
```

---

## 2. Quickstart on Kubernetes (Helm OCI)

Create a minimal `values.yaml` pointing to your Thanos Query / Query Frontend pools:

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

Install the chart from GHCR OCI:

```sh
helm upgrade --install seriesgate oci://ghcr.io/convexio/charts/seriesgate \
  --namespace monitoring --create-namespace \
  -f values.yaml
```

Verify readiness and self-metrics:

```sh
kubectl -n monitoring port-forward svc/seriesgate 9091:9091 &
curl -sf http://127.0.0.1:9091/readyz
curl -sf http://127.0.0.1:9091/metrics | grep '^seriesgate_' | head -n 20
```

Import `dashboards/seriesgate-overview.json` into Grafana to monitor request rates, latency percentiles, pool dispatching, RBAC decisions, LDAP cache hits, Remote Write backfeed, and reload health.

---

## 3. Quickstart with the Standalone Binary

Download the release tarball for your architecture (or build from source with `cargo build --release -p seriesgate`):

```sh
# 1. Validate configuration and secret references offline
seriesgate check-config --config examples/seriesgate.toml

# 2. Dry-run LBAC policy evaluation, AST time-window analysis, and pool routing
seriesgate explain \
  --config examples/seriesgate.toml \
  --group "cn=billing-ops,ou=groups,dc=example,dc=org" \
  --query 'rate(http_requests_total[30d])' \
  --start 1700000000 --end 1700003600 --step 60s --now 1700003600

# 3. Start the proxy and metrics server
seriesgate serve --config examples/seriesgate.toml
```

Send `SIGHUP` to reload TOML configuration atomically without dropping in-flight requests:

```sh
kill -HUP "$(pidof seriesgate)"
```

---

## 4. Connect Grafana to Seriesgate

In Grafana, create (or provision) a **Prometheus** datasource pointing at Seriesgate instead of Thanos directly:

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
      oauthPassThru: true          # Forward user OIDC JWT when auth.mode = "oidc"
      httpHeaderName1: Authorization
    secureJsonData:
      httpHeaderValue1: Bearer ${SERIESGATE_PROXY_TOKEN} # When using trusted_header mode
```

For Grafana Unified Alerting (`FromAlert: true`), configure a dedicated Prometheus datasource or alerting credentials using `[auth.alerting]` so alert evaluations route to your isolated alerting pool and remain strictly scoped to the rule's folder (`X-Rule-Folder`).

---

## 5. Next Steps

- [RBAC & Directory Cookbook](rbac-cookbook.md) — OIDC JWT, NetIQ eDirectory, Active Directory, OpenLDAP, multi-dimensional DNF, and `seriesgate explain`.
- [Grafana Backfeed Guide](backfeed-guide.md) — Route `GRAFANA_ALERTS`, synthetic `ALERTS_FOR_STATE`, and recording rules directly to Thanos Receive.
- [Deployment Topologies](deployment-topologies.md) — Choose between HTTP-only, cross-tier split/stitch, and StoreAPI gRPC `--mode store-filter` with PQC mTLS.
- [Open Remote-Config Protocol](remote-config.md) — Pull signed/hashed configs over HTTP with rollback-safe disk caching.
