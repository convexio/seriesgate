# Getting Started with Seriesgate

Deploy Seriesgate in front of Thanos Query / Receive and connect Grafana in under 5 minutes.

## 1. Check Release Artifacts

GitHub Container Registry hosts the Helm chart and the non-root distroless image for `linux/amd64` and `linux/arm64`. The release workflow signs the image with Cosign.

### Verify the OCI Container Image

The Git tag `v0.5.2` corresponds to the image tag `0.5.2`.

```sh
workflow='https://github.com/convexio/seriesgate/.github/workflows/release.yml'
cosign verify \
  --certificate-identity "$workflow@refs/tags/v0.5.2" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/convexio/seriesgate:0.5.2
```

### Inspect the Helm OCI Chart

Check the chart and application versions for `ghcr.io/convexio/charts/seriesgate:0.5.2` before installing. The release workflow does not sign the chart.

```sh
helm show chart oci://ghcr.io/convexio/charts/seriesgate --version 0.5.2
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
  --version 0.5.2 \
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

Download the release tarball for your architecture or build from source with `cargo build --locked --release -p seriesgate`. Run these examples from the repository root with `seriesgate` on your `PATH`.

Use the global `-o json` (or `--output json`) option for machine-readable output from `check-config` and `explain`. The `completions <shell>` command writes a completion script to standard output.

```sh
# 1. Validate TOML and resolve file:// and ${ENV_VAR} secret references
seriesgate check-config --config examples/seriesgate.toml --resolve-secrets

# 2. Dry-run LBAC policy evaluation, AST time-window analysis, and pool routing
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
# Set the endpoints, credentials, and CA file paths for your deployment first.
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
