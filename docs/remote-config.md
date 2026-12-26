# Seriesgate Remote Configuration Protocol

Seriesgate runs 100% standalone from a local TOML configuration file, and also implements an open, control-plane-agnostic HTTP pull and heartbeat protocol (`[remote]`) usable by any GitOps HTTP server, object-storage gateway, or fleet control plane.

## 1. Bootstrap Configuration

Configure a `[remote]` block in the proxy's local bootstrap TOML (`seriesgate serve --config /etc/seriesgate/bootstrap.toml`):

```toml
listen = "0.0.0.0:9090"
metrics_listen = "0.0.0.0:9091"

[remote]
url = "https://control-plane.example.internal/agent/v1/seriesgate/config"
heartbeat_url = "https://control-plane.example.internal/agent/v1/seriesgate/heartbeat"
bearer_token_file = "/etc/seriesgate/secrets/remote-token"
instance_id = "seriesgate-eu-01"
poll_interval = "30s"
heartbeat_interval = "30s"
cache_dir = "/var/lib/seriesgate/cache"
ca_file = "/etc/seriesgate/ca/control-plane-ca.pem"
client_cert_file = "/etc/seriesgate/mtls/client.pem"
client_key_file = "/etc/seriesgate/mtls/client.key"
```

| Field | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | Yes | — | HTTP(S) endpoint returning a complete Seriesgate TOML document. |
| `heartbeat_url` | No | Derived if `url` ends in `/config` → `/heartbeat` | HTTP(S) endpoint receiving JSON status heartbeats. |
| `disable_heartbeat` | No | `false` | Disables heartbeat POSTs even when `heartbeat_url` could be derived (e.g. static S3/nginx server). |
| `bearer_token` / `bearer_token_file` | No | — | Bearer credential sent in `Authorization: Bearer <token>`. Supports `file://` and `${ENV}` indirection on `bearer_token`. |
| `instance_id` | No | `$HOSTNAME` or `seriesgate-0` | Stable proxy identifier sent in `X-Seriesgate-Instance-Id` and heartbeats. |
| `poll_interval` | No | `30s` | Interval between conditional `GET` polls. |
| `heartbeat_interval` | No | `30s` | Interval between heartbeat `POST` reports. |
| `cache_dir` | No | — | Directory for atomic last-known-good persistence (`last-good.toml` + `last-good.sha256`). |
| `ca_file` | No | System roots | Custom PEM CA bundle for HTTPS verification. |
| `client_cert_file` + `client_key_file` | No | — | PEM client certificate and key for mTLS control-plane authentication. |

---

## 2. Configuration Pull (`GET <url>`)

### Request Headers
- `Accept: application/toml`
- `User-Agent: seriesgate/<version>`
- `X-Seriesgate-Instance-Id: <instance_id>`
- `Authorization: Bearer <token>` *(when configured)*
- `If-None-Match: "<etag>"` *(sent only after a remote or cached artifact has been successfully initialized and applied)*

### Response Semantics
- **`304 Not Modified`**: No change; active runtime state is untouched.
- **`200 OK`**:
  1. Seriesgate computes the lowercase hex SHA-256 of the response bytes (`applied_hash`).
  2. If the digest equals the currently active configuration, no reload occurs.
  3. Otherwise, the TOML document is parsed and validated in memory by `seriesgate-core` (including all regexes, pool references, policy bindings, and backfeed allowlists). If the delivered document omits `[remote]`, Seriesgate preserves its bootstrap `[remote]` block so the proxy can never orphan itself.
  4. Seriesgate checks startup-bound listener and transport settings against the bound bootstrap configuration (`ListenerSettings::diff`). If any restart-required field changed, the revision is **rejected fail-closed** before swapping runtime state or overwriting the disk cache, and heartbeats report `status = "reload_failed"`, `restart_required = true`, and `pending_restart_fields = [...]`.
  5. Otherwise, a new `RuntimeState` (HTTP pool clients, caller verifier, LDAPS resolver, backfeed bridge, aggregator, and StoreAPI LBAC policy snapshot) is initialized before swapping atomically via `ArcSwap`.
  6. On success, the artifact is persisted atomically (`temp + rename`) to `<cache_dir>/last-good.toml` and `<cache_dir>/last-good.sha256`.
  7. On any parse, validation, listener-drift, or initialization error, **the last-known-good configuration remains active** and the next heartbeat reports `status = "reload_failed"` with `last_error`.
- **Non-2xx / Network Error**: The last-known-good configuration remains active indefinitely. Control-plane outages never interrupt live Grafana queries or alert backfeeds. On process restart during an outage, Seriesgate bootstraps from `<cache_dir>/last-good.toml`.

### Hot-Reloadable vs. Restart-Required Settings

Seriesgate binds network sockets and TLS/gRPC transport listeners once at process startup from the local bootstrap configuration. Subsequent remote pulls and `SIGHUP` reloads atomically swap only runtime routing, identity, policy, and pipeline state:

| Category | Configuration Scope | Activation Path |
| :--- | :--- | :--- |
| **Hot-reloadable** | `[pools.*]`, `[[routes]]`, `[split]`, `[[policies]]`, `[global_deny]` (both HTTP proxy and StoreAPI gRPC LBAC filter), `[auth]`, `[ldap]`, `[guardrails]`, `[backfeed]`, `[usage]`, `[aggregator]` | Atomic in-place `ArcSwap` reload on remote pull or `SIGHUP` (zero downtime). |
| **Live PEM content reload** | File contents at already-configured `[tls]` / `[store_filter.tls]` `cert_file`, `key_file`, `client_ca_file` paths | Zero-downtime background polling (`reload_interval`, default `30s`) and `SIGHUP` without changing TOML paths. |
| **Restart-required** | `listen`, `metrics_listen`, enabling/disabling or altering `[tls]` (`cert_file`, `key_file`, `client_ca_file`, `require_client_cert`, `reload_interval`), enabling/disabling `[store_filter]`, or altering an enabled `[store_filter]` (`listen`, `upstream_url`, `groups_header`, `folder_header`, `static_groups`, `[store_filter.tls]`, `[store_filter.upstream_tls]`) | Rejected fail-closed on hot-reload (`status = "reload_failed"`, `restart_required = true`, `pending_restart_fields`). Update bootstrap configuration and restart the process (e.g. rolling restart in Kubernetes) to activate. |

### Startup Disk-Cache Recovery Semantics
When `cache_dir` contains a previously persisted `<cache_dir>/last-good.toml`, Seriesgate treats it as a **candidate** during startup rather than immediately committing its cursor:

1. Seriesgate parses, validates, checks startup-bound `ListenerSettings` against the current bootstrap config, and initializes a full `RuntimeState` from the cached artifact (preserving the bootstrap `[remote]` block if omitted) before atomically swapping it into the live proxy.
2. **Commit-after-apply invariant:** `applied_hash`, `desired_hash`, and the conditional-GET `ETag` are committed **only after** listener compatibility checks, runtime initialization, and swap succeed.
3. **Failure preservation & self-healing:** If reading, parsing, validating, listener-boundary checking, or initializing the cached artifact fails (for example, a referenced pool `ca_file` is temporarily absent at pod startup, or a cached artifact enables `[store_filter]` while the bootstrap config still disables it), Seriesgate retains the bootstrap runtime, **preserves the disk-cache files on disk** for offline cold-restart continuity, leaves `applied_hash` and `ETag` unset (`null`), and records `desired_hash` with `status = "reload_failed"`, `last_error`, and—for listener mismatches—`restart_required = true` with `pending_restart_fields` (or `status = "degraded"` on a disk read error).
4. Because `ETag` and `applied_hash` remain unset after a failed cached startup, subsequent polls omit `If-None-Match` and will not short-circuit on `304 Not Modified` or identical response bytes. Once the missing dependency recovers (or the process restarts with matching bootstrap listener settings, or the control plane rolls back to a compatible revision), the next poll or startup applies cleanly, commits `applied_hash` and `ETag`, clears `restart_required` / `pending_restart_fields`, and transitions heartbeats to `status = "healthy"`.

---

## 3. Heartbeat Reporting (`POST <heartbeat_url>`)

### Request Headers
- `Content-Type: application/json`
- `User-Agent: seriesgate/<version>`
- `X-Seriesgate-Instance-Id: <instance_id>`
- `X-Seriesgate-Artifact-Hash: <applied_sha256>` *(present once a remote artifact has been applied)*
- `Authorization: Bearer <token>` *(when configured)*

### JSON Payload

```json
{
  "instance_id": "seriesgate-eu-01",
  "version": "0.2.0",
  "applied_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "desired_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "status": "healthy",
  "last_error": null,
  "restart_required": false,
  "uptime_secs": 3600,
  "pools": 3,
  "policies": 12,
  "counters": {
    "requests_total": 48210,
    "rbac_denied_total": 14,
    "upstream_errors_total": 0,
    "backfeed_series_total": 920
  }
}
```

When a revision is rejected because startup-bound listener or transport settings changed, `status` is `"reload_failed"`, `restart_required` is `true`, and `pending_restart_fields` lists the exact fields requiring a restart (omitted when empty):

```json
{
  "status": "reload_failed",
  "last_error": "restart required: listener settings changed (listen, store_filter.enabled)",
  "restart_required": true,
  "pending_restart_fields": ["listen", "store_filter.enabled"]
}
```

### Status Values
- `healthy`: Last poll succeeded (`200` applied or `304 Not Modified`); `restart_required` is `false`.
- `reload_failed`: Latest delivered or cached startup artifact (`desired_hash`) failed validation, runtime initialization, or startup-bound listener compatibility checks; `applied_hash` remains on the last-known-good artifact (`null` if no remote artifact has been applied yet), `last_error` carries diagnostics, and `restart_required` / `pending_restart_fields` indicate when a process restart with updated bootstrap configuration is required.
- `degraded`: Control plane was unreachable or returned a non-2xx/304 status; `applied_hash` remains active.

---

## 4. Minimal Static GitOps Server Example

Any static HTTP server (such as nginx or an S3-compatible endpoint) can serve Seriesgate configs with `disable_heartbeat = true`:

```toml
[remote]
url = "https://configs.example.internal/seriesgate/prod.toml"
disable_heartbeat = true
poll_interval = "60s"
cache_dir = "/var/lib/seriesgate/cache"
```
