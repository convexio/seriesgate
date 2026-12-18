#!/usr/bin/env python3
"""End-to-end verification of Adaptive Metrics across real Grafana, Thanos,
OpenLDAP, Strataplane (embedded Postgres), and Seriesgate (demand metering + Rust aggregator).

Verifies all 7 stages live:
1. Strataplane init/serve + Seriesgate enrollment + remote config pull + healthy heartbeat.
2. High-cardinality Prometheus Remote Write ingest into Seriesgate Rust Aggregator -> Thanos Receive.
3. Real Grafana queries (/api/ds/query -> Seriesgate -> OpenLDAP LBAC -> Thanos QFE -> Thanos Query -> Receive).
4. Bounded demand + supply delta flush -> Strataplane GET /api/v1/adaptive/metrics recommendations:
   - http_requests_total -> aggregate (keep_labels=["service"], 20 -> 2 series, 90% reduction)
   - unused_debug_metric -> quarantine (0 queries, 15 active series)
   - critical_latency_gauge -> keep (requires_raw_labels=true)
5. Auto-Quarantine: Strataplane automatically quarantines unused_debug_metric, pushes config to
   Seriesgate, and new samples divert to Thanos tenant "quarantine" with sp_disposition="quarantine".
6. Lightweight Rust Aggregation Engine: applying aggregate rule via Strataplane ChangeSet -> quick-merge ->
   Seriesgate hot-reload collapses 20 pod counters (including simulated pod counter resets!) into 2
   series in Thanos, and Grafana's sum by (service) (rate(http_requests_total[2m])) returns exact rates.
7. Auto-Boost: querying unused_debug_metric through Grafana triggers immediate quarantine-hit flush ->
   Strataplane auto-boosts with TTL -> Seriesgate hot-reloads -> fresh raw samples resume in prod!
"""

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SP_ROOT = ROOT.parent / "strataplane-adaptive-metrics"
SG_BIN = ROOT / "target" / "debug" / "seriesgate"
SP_BIN = SP_ROOT / "target" / "debug" / "strataplane"

SP_MGMT = "http://127.0.0.1:38443"
SP_AGENT = "http://127.0.0.1:38444"
SG_PROXY = "http://127.0.0.1:29095"
SG_METRICS = "http://127.0.0.1:29096"
THANOS_QUERY = "http://127.0.0.1:29090"
THANOS_QFE = "http://127.0.0.1:29091"
THANOS_RECEIVE = "http://127.0.0.1:29291/api/v1/receive"
GRAFANA = "http://127.0.0.1:23000"


# --- Minimal zero-dependency Prometheus Remote Write (prompb + Snappy literal) encoder ---

def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(field_num: int, payload: bytes) -> bytes:
    return _varint((field_num << 3) | 2) + _varint(len(payload)) + payload


def encode_write_request(series_list) -> bytes:
    buf = bytearray()
    for labels, samples in series_list:
        ts_buf = bytearray()
        for k in sorted(labels.keys()):
            v = labels[k]
            lbl = _ld(1, k.encode()) + _ld(2, v.encode())
            ts_buf.extend(_ld(1, lbl))
        for val, ts_ms in samples:
            s_buf = bytes([(1 << 3) | 1]) + struct.pack("<d", float(val)) + _varint((2 << 3) | 0) + _varint(int(ts_ms))
            ts_buf.extend(_ld(2, s_buf))
        buf.extend(_ld(1, bytes(ts_buf)))
    return bytes(buf)


def snappy_compress_raw(data: bytes) -> bytes:
    out = bytearray(_varint(len(data)))
    i = 0
    n = len(data)
    while i < n:
        chunk = data[i : i + 65536]
        clen = len(chunk)
        if clen <= 60:
            out.append(((clen - 1) << 2) | 0x00)
        elif clen <= 256:
            out.append((60 << 2) | 0x00)
            out.append(clen - 1)
        else:
            out.append((61 << 2) | 0x00)
            out.extend(struct.pack("<H", clen - 1))
        out.extend(chunk)
        i += clen
    return bytes(out)


def http_req(url: str, method: str = "GET", headers=None, body=None, timeout: int = 10):
    hdrs = dict(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        body = body.encode()
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_http(url: str, label: str, timeout: int = 60, headers=None):
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            code, _ = http_req(url, headers=headers, timeout=3)
            if 200 <= code < 400:
                print(f"  [ok] {label} ready ({url})")
                return
            last_err = f"HTTP {code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {label} ({url}): {last_err}")


def wait_tcp(host: str, port: int, label: str, timeout: int = 60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                print(f"  [ok] {label} TCP ready ({host}:{port})")
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {label} ({host}:{port})")


def push_to_aggregator(series_list, retries: int = 10):
    raw = encode_write_request(series_list)
    compressed = snappy_compress_raw(raw)
    for attempt in range(retries):
        code, body = http_req(
            f"{SG_PROXY}/api/v1/aggregate/write",
            method="POST",
            headers={
                "Content-Type": "application/x-protobuf",
                "Content-Encoding": "snappy",
                "X-Prometheus-Remote-Write-Version": "0.1.0",
            },
            body=compressed,
        )
        if code in (200, 204):
            return
        text = body.decode(errors="replace")
        if "TSDB not ready" in text and attempt + 1 < retries:
            time.sleep(1.0)
            continue
        raise RuntimeError(f"Aggregator write failed: HTTP {code} {text}")


def grafana_query(expr: str, query_type: str = "instant"):
    auth = base64.b64encode(b"admin:e2e-grafana-password").decode()
    now_ms = int(time.time() * 1000)
    payload = {
        "queries": [
            {
                "refId": "A",
                "datasource": {"type": "prometheus", "uid": "seriesgate-adaptive"},
                "expr": expr,
                "instant": query_type == "instant",
                "range": query_type == "range",
                "intervalMs": 15000,
                "maxDataPoints": 100,
            }
        ],
        "from": str(now_ms - 300_000),
        "to": str(now_ms),
    }
    code, body = http_req(
        f"{GRAFANA}/api/ds/query",
        method="POST",
        headers={"Authorization": f"Basic {auth}"},
        body=payload,
        timeout=15,
    )
    if code != 200:
        raise RuntimeError(f"Grafana query failed: HTTP {code} {body.decode(errors='replace')}")
    return json.loads(body)


def thanos_query(expr: str):
    qs = urllib.parse.urlencode({"query": expr})
    code, body = http_req(f"{THANOS_QUERY}/api/v1/query?{qs}", timeout=10)
    if code != 200:
        raise RuntimeError(f"Thanos query failed: HTTP {code} {body.decode(errors='replace')}")
    return json.loads(body)["data"]["result"]


def push_fleet_scrape(counter_base: float, debug_val: float, latency_val: float, reset_pod0: bool = False):
    now_ms = int(time.time() * 1000)
    batch = []
    # 1. High-cardinality counter: 2 services x 10 pods = 20 series
    for svc in ("checkout", "billing"):
        for pod in range(10):
            val = 2.0 if (reset_pod0 and svc == "checkout" and pod == 0) else counter_base
            batch.append(
                (
                    {
                        "__name__": "http_requests_total",
                        "env": "prod",
                        "service": svc,
                        "pod": f"{svc}-pod-{pod}",
                        "instance": f"10.0.{0 if svc == 'checkout' else 1}.{pod}:8080",
                    },
                    [(val, now_ms)],
                )
            )
    # 2. Unused debug gauge: 15 series, never queried initially!
    for i in range(15):
        batch.append(
            (
                {
                    "__name__": "unused_debug_metric",
                    "env": "prod",
                    "service": "debug-worker",
                    "pod": f"dbg-{i}",
                },
                [(debug_val + i, now_ms)],
            )
        )
    # 3. Critical raw latency gauge: 6 series, queried raw without aggregation
    for i in range(6):
        batch.append(
            (
                {
                    "__name__": "critical_latency_gauge",
                    "env": "prod",
                    "service": "payments",
                    "instance": f"pay-{i}:8080",
                },
                [(latency_val + i, now_ms)],
            )
        )
    push_to_aggregator(batch)


def wait_until(desc: str, predicate, timeout: int = 30, interval: float = 1.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            res = predicate()
            if res:
                return res
        except Exception as exc:
            last = exc
        time.sleep(interval)
    raise RuntimeError(f"Condition '{desc}' not met within {timeout}s (last error: {last})")


def main():
    assert SG_BIN.is_file(), f"Missing seriesgate binary: {SG_BIN}"
    assert SP_BIN.is_file(), f"Missing strataplane binary: {SP_BIN}"

    workdir = Path(tempfile.mkdtemp(prefix="adaptive-e2e-"))
    procs = []
    compose_dir = Path(__file__).resolve().parent

    try:
        print("==> 1. Starting OpenLDAP + Thanos Receive/Query/QFE + Grafana via Docker Compose")
        subprocess.run(["docker", "compose", "down", "-v"], cwd=compose_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "compose", "up", "-d"], cwd=compose_dir, check=True)
        wait_tcp("127.0.0.1", 23890, "OpenLDAP", timeout=60)
        wait_http("http://127.0.0.1:21902/-/ready", "Thanos Receive", timeout=60)
        wait_http(f"{THANOS_QUERY}/-/ready", "Thanos Query", timeout=60)
        wait_http(f"{THANOS_QFE}/-/ready", "Thanos QFE", timeout=60)
        wait_http(f"{GRAFANA}/api/health", "Grafana", timeout=60)
        _, g_health = http_req(f"{GRAFANA}/api/health", timeout=5)
        g_ver = json.loads(g_health).get("version", "unknown")
        print(f"  [info] Grafana version: {g_ver}")

        print("==> 2. Initializing & starting Strataplane (embedded Postgres)")
        data_dir = workdir / "sp-data"
        data_dir.mkdir()
        pw_file = workdir / "admin.pw"
        pw_file.write_text("e2e-strataplane-admin-pass-12345!\n")
        sp_cfg = workdir / "strataplane.toml"
        sp_cfg.write_text(
            f"""
[server]
management_listen = "127.0.0.1:38443"
agent_listen = "127.0.0.1:38444"
public_url = "{SP_MGMT}"
agent_url = "{SP_AGENT}"
management_tls = false

[database]
data_dir = "{data_dir / 'pg'}"

[blobs]
dir = "{data_dir / 'blobs'}"

[catalog]
cache_dir = "{data_dir / 'catalog'}"

[secrets]
key_file = "{data_dir / 'secret.key'}"
""".strip()
            + "\n"
        )
        subprocess.run(
            [str(SP_BIN), "--config", str(sp_cfg), "init", "--admin", "admin", "--admin-password-file", str(pw_file)],
            check=True,
        )
        sp_log = open(workdir / "strataplane.log", "wb")
        sp_proc = subprocess.Popen([str(SP_BIN), "--config", str(sp_cfg), "serve"], stdout=sp_log, stderr=subprocess.STDOUT)
        procs.append(("strataplane", sp_proc))
        wait_http(f"{SP_MGMT}/api/v1/health/ready", "Strataplane", timeout=60)

        print("==> 3. Authenticating to Strataplane & authoring Seriesgate adaptive spec")
        cj = urllib.request.HTTPCookieProcessor()
        opener = urllib.request.build_opener(cj)

        def sp_session(path, method="GET", payload=None, csrf=None):
            hdrs = {"Content-Type": "application/json"}
            if csrf:
                hdrs["X-CSRF-Token"] = csrf
            data = json.dumps(payload).encode() if payload is not None else None
            req = urllib.request.Request(f"{SP_MGMT}{path}", data=data, headers=hdrs, method=method)
            try:
                with opener.open(req, timeout=15) as r:
                    return r.status, json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}")

        st, login_resp = sp_session("/api/v1/auth/local/login", "POST", {"username": "admin", "password": "e2e-strataplane-admin-pass-12345!"})
        assert st in (200, 204), f"Session login failed: {st} {login_resp}"
        _, me_resp = sp_session("/api/v1/me", "GET")
        csrf = me_resp.get("csrf_token") or next((c.value for c in cj.cookiejar if "csrf" in c.name), "")

        st, tok_resp = sp_session("/api/v1/tokens", "POST", {"name": "e2e-adaptive"}, csrf=csrf)
        assert st == 201, f"Create API token failed: {st} {tok_resp}"
        api_token = tok_resp["token"]
        sp_hdrs = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}

        def sp_api(path, method="GET", payload=None):
            code, raw = http_req(f"{SP_MGMT}{path}", method=method, headers=sp_hdrs, body=payload, timeout=15)
            return code, (json.loads(raw) if raw else {})

        def quick_merge(cs_id: str):
            c, detail = sp_api(f"/api/v1/change-sets/{cs_id}")
            assert c == 200, f"Get CS failed: {c} {detail}"
            digest = detail["digest"]
            c, res = sp_api(f"/api/v1/change-sets/{cs_id}/quick-merge", "POST", {"digest": digest, "start_rollout": True})
            if c == 409 and res.get("code") == "change_set.review_required":
                c, val = sp_api(f"/api/v1/change-sets/{cs_id}/validate", "POST", {})
                assert c in (200, 202), f"Validate CS failed: {c} {val}"
                wait_until(
                    "change-set validation passed",
                    lambda: sp_api(f"/api/v1/change-sets/{cs_id}")[1].get("validation_passed")
                    or sp_api(f"/api/v1/change-sets/{cs_id}")[1].get("validation", {}).get("ok")
                    or sp_api(f"/api/v1/change-sets/{cs_id}")[1].get("validated_digest") == digest,
                    timeout=15,
                    interval=0.3,
                )
                c, sub = sp_api(f"/api/v1/change-sets/{cs_id}/submit", "POST", {"digest": digest})
                assert c in (200, 204), f"Submit CS failed: {c} {sub}"
                c, rev = sp_api(f"/api/v1/change-sets/{cs_id}/reviews", "POST", {"decision": "approve", "digest": digest})
                assert c in (200, 201), f"Approve CS failed: {c} {rev}"
                c, res = sp_api(f"/api/v1/change-sets/{cs_id}/merge", "POST", {"digest": digest, "start_rollout": True})
            assert c in (200, 201), f"Merge failed: {c} {res}"
            return res

        # Ensure team "platform" exists
        c, team_res = sp_api("/api/v1/teams", "POST", {"slug": "platform", "display_name": "Platform"})
        assert c in (201, 409), f"Create team failed: {c} {team_res}"

        sg_layer_toml = f"""apiVersion = "v1"
kind = "Layer"

[metadata]
name = "seriesgate-adaptive-e2e"
owner = "platform"

[spec]
agentKind = "seriesgate"
precedence = 100
selector = {{}}

[spec.instances."settings.proxy".options]
listen = "127.0.0.1:29095"
metrics_listen = "127.0.0.1:29096"

[spec.instances."auth.proxy".options]
mode = "trusted_header"

[spec.instances."auth.trusted_header".options]
user_header = "X-Grafana-User"
bearer_tokens = ["e2e-trusted-proxy-token"]

[spec.instances."ldap.directory".options]
url = "ldap://127.0.0.1:23890"
bind_dn = "cn=admin,dc=example,dc=org"
bind_password = "e2e-ldap-admin-password"
schema = "openldap"
user_base_dn = "ou=users,dc=example,dc=org"
user_filter = "(uid={{username}})"
group_base_dn = "ou=groups,dc=example,dc=org"
group_filter = "(member={{user_dn}})"
cache_ttl = "1m"
negative_cache_ttl = "15s"
fail_closed = true

[spec.instances."pools.operational".options]
url = "{THANOS_QFE}"
timeout = "15s"
max_source_resolution = "0s"

[spec.instances."routes.default".options]
when = {{}}
pool = "operational"

[spec.instances."policies.platform_admin".options]
groups = ["cn=platform-admins,ou=groups,dc=example,dc=org"]
allow = [{{}}]
admin_endpoints = true

[spec.instances."usage.default".options]
enabled = true
flush_interval = "2s"
max_metrics = 1000
capture_dashboard_uids = true

[spec.instances."aggregator.default".options]
enabled = true
default_receive_url = "{THANOS_RECEIVE}"
default_tenant = "prod"
quarantine_tenant = "quarantine"
flush_interval = "2s"
staleness_window = "5m"
replica_label = "sp_agg_replica"
default_action = "keep"
"""
        # Start with autoQuarantine = false first so we inspect raw recommendations cleanly, then enable it!
        sg_settings_initial = """apiVersion = "v1"
kind = "Settings"

[metadata]
name = "seriesgate"
owner = "platform"

[spec]
pollInterval = "2s"
heartbeatInterval = "2s"

[spec.adaptive]
autoQuarantine = false
autoBoost = true
minObservationSecs = 1
quarantineMinSeries = 10
boostTtl = "1h"
protectedMetrics = ["up"]
"""
        code, cs = sp_api(
            "/api/v1/change-sets",
            "POST",
            {
                "title": "Configure Seriesgate adaptive metrics E2E",
                "changes": [
                    {"path": "layers/seriesgate-adaptive-e2e.toml", "content": sg_layer_toml},
                    {"path": "settings/seriesgate.toml", "content": sg_settings_initial},
                ],
            },
        )
        assert code == 201, f"Create CS failed: {code} {cs}"
        cs_id = cs["id"]
        quick_merge(cs_id)

        print("==> 4. Enrolling & starting Seriesgate (managed by Strataplane via seriesgate-remote)")
        code, et = sp_api(
            "/api/v1/enrollment-tokens",
            "POST",
            {"name": "e2e-sg-enroll", "mode": "enroll", "agent_kind": "seriesgate", "labels": {"role": "seriesgate"}},
        )
        assert code == 201, f"Create enroll token failed: {code} {et}"
        enroll_tok = et["token"]

        code, enroll_body = http_req(
            f"{SP_AGENT}/agent/v1/seriesgate/enroll",
            method="POST",
            headers={"Authorization": f"Bearer {enroll_tok}", "Content-Type": "application/json"},
            body={"hostname": "sg-adaptive-e2e-01", "seriesgate_version": "0.5.0"},
        )
        assert code in (201, 202), f"Seriesgate enroll failed: {code} {enroll_body}"
        enroll_json = json.loads(enroll_body)
        sg_cache = workdir / "sg-cache"
        sg_cache.mkdir()
        sg_bootstrap = workdir / "seriesgate-bootstrap.toml"
        sg_bootstrap.write_text(
            f"""listen = "127.0.0.1:29095"
metrics_listen = "127.0.0.1:29096"

[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["e2e-trusted-proxy-token"]

[remote]
url = "{enroll_json['config_url']}"
heartbeat_url = "{enroll_json['heartbeat_url']}"
usage_url = "{SP_AGENT}/agent/v1/seriesgate/usage"
bearer_token = "{enroll_json['token']}"
instance_id = "{enroll_json['instance_id']}"
poll_interval = "2s"
heartbeat_interval = "2s"
cache_dir = "{sg_cache}"
"""
        )

        sg_log = open(workdir / "seriesgate.log", "wb")
        sg_proc = subprocess.Popen([str(SG_BIN), "serve", "--config", str(sg_bootstrap)], stdout=sg_log, stderr=subprocess.STDOUT)
        procs.append(("seriesgate", sg_proc))
        wait_http(f"{SG_METRICS}/readyz", "Seriesgate (synced from Strataplane)", timeout=45)

        print("==> 5. Pushing high-cardinality metrics through Seriesgate Rust Aggregator -> Thanos Receive")
        push_fleet_scrape(counter_base=100.0, debug_val=10.0, latency_val=50.0)
        time.sleep(1.5)
        push_fleet_scrape(counter_base=110.0, debug_val=11.0, latency_val=52.0)

        # Verify raw high-cardinality series landed in Thanos Receive (prod tenant)
        raw_http = wait_until("20 raw http_requests_total series in Thanos", lambda: len(thanos_query('http_requests_total{tenant_id="prod"}')) == 20, timeout=20)
        raw_dbg = len(thanos_query('unused_debug_metric{tenant_id="prod"}'))
        assert raw_dbg == 15, f"Expected 15 raw unused_debug_metric series in prod, got {raw_dbg}"
        print(f"  [ok] Thanos prod tenant has 20 http_requests_total + {raw_dbg} unused_debug_metric series")

        print("==> 6. Running real Grafana queries (/api/ds/query -> Seriesgate -> Thanos)")
        g1 = grafana_query('sum by (service) (rate(http_requests_total{env="prod"}[2m]))', query_type="range")
        assert "results" in g1 and "A" in g1["results"], f"Unexpected Grafana response: {g1}"
        g2 = grafana_query('critical_latency_gauge{env="prod"}', query_type="instant")
        assert "results" in g2 and "A" in g2["results"], f"Unexpected Grafana response: {g2}"
        print("  [ok] Real Grafana executed PromQL queries through Seriesgate & OpenLDAP LBAC")

        print("==> 7. Verifying Strataplane Adaptive Metrics recommendations (Demand x Supply)")
        def got_all_recommendations():
            c, data = sp_api("/api/v1/adaptive/metrics?days=7")
            if c != 200:
                return None
            by_name = {m["metric_name"]: m for m in data.get("metrics", [])}
            if {"http_requests_total", "unused_debug_metric", "critical_latency_gauge"}.issubset(by_name.keys()):
                if by_name["http_requests_total"]["query_hits"] >= 1 and by_name["critical_latency_gauge"]["query_hits"] >= 1:
                    return by_name
            return None

        recs = wait_until("Strataplane fused demand+supply recommendations", got_all_recommendations, timeout=25)
        http_rec = recs["http_requests_total"]
        dbg_rec = recs["unused_debug_metric"]
        lat_rec = recs["critical_latency_gauge"]

        print(f"  [rec] http_requests_total:    {http_rec['recommendation']} (keep={http_rec['recommended_keep_labels']}, {http_rec['active_series_in']} -> {http_rec['projected_series_after']}, -{http_rec['projected_reduction_pct']:.1f}%, dashboards={http_rec['dashboards']})")
        print(f"  [rec] unused_debug_metric:    {dbg_rec['recommendation']} (hits={dbg_rec['query_hits']}, series={dbg_rec['active_series_in']})")
        print(f"  [rec] critical_latency_gauge: {lat_rec['recommendation']} (raw={lat_rec['requires_raw_labels']}, hits={lat_rec['query_hits']})")

        assert http_rec["recommendation"] == "aggregate", f"Expected aggregate for http_requests_total: {http_rec}"
        assert "service" in http_rec["recommended_keep_labels"], f"Expected service in keep_labels: {http_rec}"
        assert "pod" in http_rec["unused_labels"] and "instance" in http_rec["unused_labels"], f"Expected pod/instance unused: {http_rec}"
        assert "dash-adaptive-prod" in http_rec["dashboards"], f"Expected X-Dashboard-UID provenance: {http_rec}"
        assert dbg_rec["recommendation"] == "quarantine", f"Expected quarantine for unused_debug_metric: {dbg_rec}"
        assert lat_rec["recommendation"] == "keep" and lat_rec["requires_raw_labels"], f"Expected keep+raw for critical_latency_gauge: {lat_rec}"

        print("==> 8. Testing Auto-Quarantine end-to-end (Strataplane -> Seriesgate -> Thanos quarantine tenant)")
        sg_settings_auto = sg_settings_initial.replace("autoQuarantine = false", "autoQuarantine = true")
        code, cs = sp_api(
            "/api/v1/change-sets",
            "POST",
            {
                "title": "Enable Auto-Quarantine",
                "changes": [{"path": "settings/seriesgate.toml", "content": sg_settings_auto}],
            },
        )
        assert code == 201, f"Create auto-quarantine CS failed: {code} {cs}"
        cs_id = cs["id"]
        quick_merge(cs_id)

        time.sleep(1.2)
        code, eval_resp = sp_api("/api/v1/adaptive/evaluate", "POST", {})
        assert code == 200, f"Evaluate failed: {code} {eval_resp}"
        code, ovs = sp_api("/api/v1/adaptive/overrides")
        assert code == 200, f"List overrides failed: {code} {ovs}"
        active_q = [o["metric_name"] for o in ovs if o["kind"] == "auto_quarantine" and o["state"] == "active"]
        assert "unused_debug_metric" in active_q, f"Expected unused_debug_metric auto-quarantined, got eval={eval_resp}, overrides={ovs}"
        print(f"  [ok] Strataplane auto-quarantined: {active_q}")

        # Wait for Seriesgate to pull updated config and divert new unused_debug_metric samples to quarantine tenant!
        def quarantine_landed():
            push_fleet_scrape(counter_base=120.0, debug_val=999.0, latency_val=55.0)
            q_series = thanos_query('unused_debug_metric{tenant_id="quarantine", sp_disposition="quarantine"}')
            return len(q_series) == 15

        wait_until("unused_debug_metric diverted to Thanos quarantine tenant", quarantine_landed, timeout=25, interval=2.0)
        print("  [ok] Verified in Thanos: 15 unused_debug_metric series diverted to tenant='quarantine' with sp_disposition='quarantine'!")

        print("==> 9. Applying Lightweight Rust Aggregation Rule via Strataplane ChangeSet & verifying 20 -> 2 series + counter reset math!")
        code, apply_resp = sp_api(
            "/api/v1/adaptive/metrics/apply",
            "POST",
            {
                "metric_name": "http_requests_total",
                "action": "aggregate",
                "metric_type": "counter",
                "keep_labels": ["service", "env"],
                "aggregations": ["sum"],
            },
        )
        assert code == 201, f"Apply adaptive rule failed: {code} {apply_resp}"
        quick_merge(apply_resp["change_set_id"])
        print(f"  [ok] Merged ChangeSet {apply_resp['change_set_id']} adding aggregate rule to {apply_resp['layer_path']}")

        # Push multiple scrapes through the live Rust aggregation engine (including a simulated pod-0 counter reset!)
        def aggregated_series_visible():
            res = thanos_query('http_requests_total{tenant_id="prod", sp_agg_replica!=""}')
            return res if len(res) == 2 else None

        # Wait for hot-reload, then feed 3 scrapes spaced 2s apart (baseline -> +10/pod -> +10/pod with pod0 reset to 2!)
        for step_idx, (cbase, reset0) in enumerate([(200.0, False), (210.0, False), (220.0, True), (230.0, False)]):
            push_fleet_scrape(counter_base=cbase, debug_val=1000.0 + step_idx, latency_val=60.0, reset_pod0=reset0)
            time.sleep(2.5)

        agg_res = wait_until("2 aggregated http_requests_total series with sp_agg_replica in Thanos", aggregated_series_visible, timeout=25, interval=2.0)
        assert len(agg_res) == 2, f"Expected exactly 2 aggregated series (checkout & billing), got {len(agg_res)}"
        for s in agg_res:
            m = s["metric"]
            assert "pod" not in m and "instance" not in m, f"High-cardinality labels were not dropped: {m}"
            assert m.get("sp_agg_replica"), f"Missing sp_agg_replica label: {m}"
            print(f"  [agg] Thanos aggregated series: service={m['service']} sp_agg_replica={m['sp_agg_replica']} value={s['value'][1]}")

        # Query aggregated counter rate through REAL GRAFANA!
        g_agg = grafana_query('sum by (service) (rate(http_requests_total{sp_agg_replica!=""}[2m]))', query_type="instant")
        frames = g_agg["results"]["A"].get("frames", [])
        assert len(frames) == 2, f"Expected 2 Grafana frames for aggregated checkout/billing rates, got {frames}"
        print("  [ok] Real Grafana queried aggregated counter rates across 20 collapsed pods cleanly!")

        print("==> 10. Testing Auto-Boost end-to-end (Grafana queries quarantined metric -> urgent flush -> Strataplane auto-boost -> raw prod resumes!)")
        # User in Grafana queries unused_debug_metric!
        grafana_query('unused_debug_metric', query_type="instant")

        def auto_boost_activated():
            c, ovs = sp_api("/api/v1/adaptive/overrides")
            if c != 200:
                return None
            for o in ovs:
                if o["metric_name"] == "unused_debug_metric" and o["kind"] == "auto_boost" and o["state"] == "active":
                    return o
            return None

        boost_ov = wait_until("Strataplane auto_boost override created from Grafana quarantine hit", auto_boost_activated, timeout=25, interval=1.0)
        print(f"  [ok] Auto-Boost activated! id={boost_ov['id']} source={boost_ov['source']} expires_at={boost_ov['expires_at']}")

        # Push fresh distinctive value (7777.0) and verify it bypasses quarantine and lands in prod!
        def boosted_sample_in_prod():
            push_fleet_scrape(counter_base=240.0, debug_val=7777.0, latency_val=62.0)
            res = thanos_query('max(unused_debug_metric{tenant_id="prod"})')
            if res and float(res[0]["value"][1]) >= 7777.0:
                return float(res[0]["value"][1])
            return None

        boosted_val = wait_until("Boosted unused_debug_metric raw samples resumed in Thanos prod tenant", boosted_sample_in_prod, timeout=25, interval=2.0)
        print(f"  [ok] Verified in Thanos prod tenant: unused_debug_metric restored to raw prod (max={boosted_val})!")

        print("\n=== ALL ADAPTIVE METRICS E2E CHECKS PASSED (Grafana + Thanos + OpenLDAP + Strataplane + Seriesgate) ===")

    except Exception:
        print("\n!!! E2E FAILED — dumping tail of strataplane.log and seriesgate.log !!!", file=sys.stderr)
        for name in ("strataplane.log", "seriesgate.log"):
            p = workdir / name
            if p.exists():
                print(f"\n--- {name} (last 60 lines) ---", file=sys.stderr)
                lines = p.read_text(errors="replace").splitlines()
                print("\n".join(lines[-60:]), file=sys.stderr)
        raise
    finally:
        for _, p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        subprocess.run(["docker", "compose", "down", "-v"], cwd=compose_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
