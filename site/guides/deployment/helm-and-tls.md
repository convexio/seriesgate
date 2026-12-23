---
id: helm-and-tls
title: Helm & Post-Quantum TLS Deployment
description: Deploy Seriesgate on Kubernetes with hardened Helm values, post-quantum hybrid TLS 1.3 (X25519MLKEM768), and zero-downtime cert-manager certificate reload.
---

# Helm & Post-Quantum TLS Deployment

Deploy the non-root distroless image (`65532:65532`) with the
[Seriesgate Helm chart](https://github.com/convexio/seriesgate/tree/main/charts/seriesgate).
TLS 1.3 uses hybrid post-quantum key exchange by default. To authenticate
callers with client certificates, see [caller identity verification](/reference/architecture#31-caller-identity-verification).

## 1. Choosing a Deployment Topology

| Topology | Mode | Best Fit |
| :--- | :--- | :--- |
| **HTTP Proxy** | `mode: "proxy"` | Workload routing across operational/alerting/analytical Thanos QFE pools, single-scope or compressible DNF LBAC, and Grafana alert backfeed. |
| **Proxy + Cross-Tier Split** | `mode: "proxy"` with `[split]` | Receive-only operational pool plus Store Gateway-only analytical pool with step-aligned range splitting and matrix stitching. |
| **StoreAPI gRPC Filter** | `mode: "store-filter"` (or co-hosted `[store_filter]`) | Arbitrary multi-dimensional orthogonal DNF policies across complex PromQL aggregations without narrowing selectors. |

See [Deployment Topologies Reference](/reference/deployment-topologies) for
topology diagrams and configuration snippets.

## 2. Post-Quantum Hybrid TLS (`X25519MLKEM768`)

Seriesgate negotiates **`X25519MLKEM768`** with peers that support it and
automatically falls back to `X25519` or `secp256r1` on these connections.

- Inbound HTTP/HTTPS proxy (`[tls]`)
- Inbound StoreAPI HTTP/2 gRPC listener (`[store_filter.tls]`, ALPN `h2`)
- Outbound Thanos Query/Receive pools, LDAPS, OIDC JWKS, remote-config client,
  and StoreAPI upstream (`[store_filter.upstream_tls]`)

```toml
[tls]
cert_file = "/etc/seriesgate/tls/tls.crt"
key_file = "/etc/seriesgate/tls/tls.key"
client_ca_file = "/etc/seriesgate/client-ca/ca.crt"
require_client_cert = true
reload_interval = "30s"
```

### Zero-Downtime `cert-manager` Rotation

Seriesgate polls the SHA-256 content fingerprints of mounted PEM files every
`reload_interval` (default `30s`, `cert-manager` symlink-safe) and also reloads
immediately on `SIGHUP`:

- New connections immediately negotiate with the rotated server certificate,
  private key, and client CA bundle.
- In-flight connections drain cleanly without resets.
- If a PEM file is incomplete or invalid, Seriesgate keeps the last valid
  certificate, key and CA bundle and increments `seriesgate_tls_reloads_total{result="error"}`.

## 3. Production Helm Values

The Helm chart supports `readOnlyRootFilesystem: true`, `NetworkPolicy`,
`ServiceMonitor`, `PrometheusRule`, TLS/mTLS Secret mounts, StoreAPI gRPC
deployment, and a writable `emptyDir` cache volume for `[remote]`:

```yaml
replicaCount: 3
mode: "proxy" # Or "store-filter" for a dedicated StoreAPI gRPC Deployment

tls:
  existingSecret: seriesgate-server-tls   # Mounted at /etc/seriesgate/tls
  clientCaSecret: seriesgate-client-ca    # Mounted at /etc/seriesgate/client-ca

storeFilter:
  enabled: true
  port: 10901
  tls:
    existingSecret: seriesgate-store-tls
  upstreamTls:
    existingSecret: seriesgate-store-upstream-tls

remoteConfig:
  enabled: true
  existingTokenSecret: seriesgate-remote-token
  cacheDir: /var/cache/seriesgate
  cacheSizeLimit: 32Mi # Writable emptyDir while rootfs stays read-only

networkPolicy:
  enabled: true
  egress:
    - ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
        - { protocol: TCP, port: 9090 }
        - { protocol: TCP, port: 10901 }
        - { protocol: TCP, port: 636 }
        - { protocol: TCP, port: 443 }

serviceMonitor:
  enabled: true

prometheusRule:
  enabled: true
```

See the [Helm values reference](/reference/chart) for all defaults and how
to supply the TOML file from an existing Secret.

## 4. Offline Chart Validation

Run the [chart check script](https://github.com/convexio/seriesgate/blob/main/scripts/chart-check)
to validate Helm templates, run unit tests and check Kubernetes schemas offline
before rolling out changes.

```sh
scripts/chart-check --strict
```

Use the [observability guide](/deployment/observability) to check the metrics
scrape, interpret the Grafana panels and investigate chart alerts.
