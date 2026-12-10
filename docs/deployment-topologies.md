# Deployment Topologies & Post-Quantum TLS

Seriesgate supports three progressive deployment topologies depending on your Thanos architecture and LBAC policy complexity, all backed by native `rustls` / `aws-lc-rs` TLS 1.3 with post-quantum hybrid key exchange (`X25519MLKEM768`) and zero-downtime live certificate hot-reload.

---

## 1. HTTP-Only Proxy (Workload Routing + Single-Scope / Compressible DNF LBAC)

Best fit when your analytical Thanos Query Frontend already fans out to both Receive and Store Gateway, and user policies are single-scope or compressible to a single label dimension (or narrowable by dashboard variables).

```mermaid
flowchart LR
  Grafana["Grafana"] -->|"HTTPS (PQC mTLS)"| SG["Seriesgate (--mode proxy)"]
  SG -->|"Alerting"| Alert["Thanos QFE (Alerting)"]
  SG -->|"Recent / Raw"| Ops["Thanos QFE (Operational)"]
  SG -->|"Long-range / S3"| Ana["Thanos QFE (Analytical)"]
  SG -->|"Remote Write"| Recv["Thanos Receive"]
```

- Single `seriesgate serve --config /etc/seriesgate/config.toml --mode proxy` deployment.
- Sub-millisecond PromQL AST rewriting and `THANOS-TENANT: lbac-<16hex>` cache isolation.

---

## 2. HTTP Proxy + Cross-Tier Range-Query Splitting (`[split]`)

Best fit when your **operational** Thanos pool connects **only** to Receive ingesters (e.g. last 24h–9d raw data) and your **analytical** pool connects **only** to Store Gateways / Compactor blocks in object storage (older than `boundary_age`) so heavy historical queries can never impact live ingestion.

```toml
[split]
enabled = true
boundary_age = "24h"
hot_pool = "operational"
cold_pool = "analytical"
min_split_span = "1h"
```

When a `/api/v1/query_range` spans `now - boundary_age`:
1. Seriesgate computes a step-aligned non-overlapping split point.
2. Fans out the cold `[start, cold_end]` and hot `[hot_start, end]` sub-queries concurrently to `cold_pool` and `hot_pool`.
3. Stitches both Prometheus `matrix` responses back into a single ordered matrix (preferring hot samples on any boundary overlap) and tracks outcomes in `seriesgate_split_queries_total`.

---

## 3. StoreAPI gRPC LBAC Filter (`--mode store-filter`)

Best fit when users hold **arbitrary multi-dimensional orthogonal policies** (e.g. `(env="prod", app="billing") OR (env="dev", app="payments")`) and run complex cross-scope aggregations (`sum(rate(http_requests_total[5m]))`) without narrowing selectors.

```mermaid
flowchart LR
  TQ["Thanos Query"] -->|"HTTP/2 gRPC (PQC mTLS)"| SF["Seriesgate (--mode store-filter)"]
  SF -->|"HTTP/2 gRPC (PQC mTLS)"| TS["Thanos Store Gateway / Receive"]
```

- Enforces arbitrary DNF policies directly on streaming `thanos.Store/Series` (both single and batched `SeriesResponse` frames, preserving opaque chunk bytes bit-for-bit untouched) and merges exact DNF unions for `LabelNames` and `LabelValues`.
- Can run **co-hosted** inside `--mode proxy` (by setting `[store_filter].enabled = true`) or as a **dedicated Deployment** (`--mode store-filter`, with `mode: "store-filter"` and `storeFilter.enabled: true` in the Helm chart).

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

---

## 4. Post-Quantum Hybrid TLS (`X25519MLKEM768`) & cert-manager Live Reload

Seriesgate compiles `rustls` with `aws-lc-rs` and `prefer-post-quantum` enabled by default across:
- Inbound HTTP/HTTPS proxy (`[tls]`)
- Inbound StoreAPI HTTP/2 gRPC (`[store_filter.tls]`, ALPN `h2`)
- Outbound HTTP/HTTPS pools, LDAPS, OIDC JWKS, remote-config client, and StoreAPI upstream (`[store_filter.upstream_tls]`)

When peers support TLS 1.3 hybrid key exchange, connections negotiate **`X25519MLKEM768`** automatically with seamless fallback to classical `X25519` / `secp256r1` for older clients.

### Zero-Downtime cert-manager Integration on Kubernetes

cert-manager writes `tls.crt`, `tls.key`, and optional `ca.crt` into a standard `kubernetes.io/tls` Secret. Seriesgate polls the mounted PEM files every `reload_interval` (default `30s`) and also reloads immediately on `SIGHUP`:

- New connections immediately use the rotated certificate/key/client-CA bundle.
- Existing connections complete cleanly without resets.
- If a partial write or invalid PEM is encountered mid-rotation, Seriesgate retains the last valid `TlsAcceptor`, logs an error, and increments `seriesgate_tls_reloads_total{result="error"}`.

#### Helm Values Example (cert-manager + NetworkPolicy + Remote Config Cache)

```yaml
tls:
  existingSecret: seriesgate-server-tls   # Mounted at /etc/seriesgate/tls
  clientCaSecret: seriesgate-client-ca    # Optional separate CA at /etc/seriesgate/client-ca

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
  cacheSizeLimit: 32Mi                    # Writable emptyDir; readOnlyRootFilesystem stays true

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

prometheusRule:
  enabled: true
```
