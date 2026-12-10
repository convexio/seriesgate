#!/usr/bin/env sh
# End-to-end verification against a running tests/e2e/compose.yaml stack:
#   - Health / readiness / metrics endpoints
#   - Unauthenticated rejection (401) & admin endpoint gating (403 vs 200)
#   - Live Grafana Remote Write backfeed -> Thanos Receive (Snappy prompb.WriteRequest)
#   - Live OpenLDAP group resolution + DNF LBAC isolation (alice vs bob vs carol)
#   - Live AST 30d range routing to the analytical Thanos pool
set -eu

PROXY_URL="${SERIESGATE_PROXY_URL:-http://127.0.0.1:19090}"
METRICS_URL="${SERIESGATE_METRICS_URL:-http://127.0.0.1:19091}"
READ_TOKEN="${SERIESGATE_READ_TOKEN:-e2e-proxy-read-token}"
WRITE_TOKEN="${SERIESGATE_WRITE_TOKEN:-e2e-backfeed-write-token}"

echo "==> Checking /healthz and /readyz"
curl -fsS "${METRICS_URL}/healthz" | grep -q '"ok"'
curl -fsS "${METRICS_URL}/readyz" | grep -q '"ready"'

echo "==> Verifying unauthenticated request is rejected (401)"
code="$(curl -s -o /dev/null -w '%{http_code}' "${PROXY_URL}/api/v1/query?query=up")"
test "$code" = "401"

echo "==> Verifying non-admin alice is denied /api/v1/stores (403)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${READ_TOKEN}" -H "X-Grafana-User: alice" "${PROXY_URL}/api/v1/stores")"
test "$code" = "403"

echo "==> Verifying admin carol can query /api/v1/stores (200)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${READ_TOKEN}" -H "X-Grafana-User: carol" "${PROXY_URL}/api/v1/stores")"
test "$code" = "200"

echo "==> Verifying Remote Write backfeed -> Thanos Receive -> OpenLDAP LBAC query-back"
PROXY_URL="$PROXY_URL" METRICS_URL="$METRICS_URL" READ_TOKEN="$READ_TOKEN" WRITE_TOKEN="$WRITE_TOKEN" python3 - <<'PY'
import json, os, struct, time, urllib.error, urllib.parse, urllib.request

proxy = os.environ["PROXY_URL"]
metrics_url = os.environ["METRICS_URL"]
read_tok = os.environ["READ_TOKEN"]
write_tok = os.environ["WRITE_TOKEN"]

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def pb_bytes(field, data):
    return varint((field << 3) | 2) + varint(len(data)) + data

def pb_label(k, v):
    return pb_bytes(1, k.encode()) + pb_bytes(2, v.encode())

def pb_sample(val, ts_ms):
    return varint((1 << 3) | 1) + struct.pack("<d", val) + varint((2 << 3) | 0) + varint(ts_ms)

def pb_ts(labels, samples):
    body = b"".join(pb_bytes(1, pb_label(k, v)) for k, v in labels)
    body += b"".join(pb_bytes(2, pb_sample(val, ts)) for val, ts in samples)
    return pb_bytes(1, body)

def snappy_literals(data):
    out = bytearray(varint(len(data)))
    i = 0
    while i < len(data):
        chunk = data[i : i + 60]
        out.append((len(chunk) - 1) << 2)
        out.extend(chunk)
        i += len(chunk)
    return bytes(out)

now_ms = int(time.time() * 1000)
payload = (
    pb_ts([("__name__", "GRAFANA_ALERTS"), ("env", "prod"), ("app", "billing"), ("alertname", "BillingAlert")], [(1.0, now_ms)])
    + pb_ts([("__name__", "GRAFANA_ALERTS"), ("env", "dev"), ("app", "payments"), ("alertname", "PaymentsAlert")], [(1.0, now_ms)])
)

req = urllib.request.Request(
    f"{proxy}/api/v1/write",
    data=snappy_literals(payload),
    method="POST",
    headers={
        "Authorization": f"Bearer {write_tok}",
        "X-Grafana-Replica": "grafana-e2e-0",
        "Content-Encoding": "snappy",
        "Content-Type": "application/x-protobuf",
    },
)
for attempt in range(10):
    try:
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 204, f"expected 204, got {resp.status}"
            break
    except urllib.error.HTTPError as e:
        if e.code in (502, 503) and attempt < 9:
            time.sleep(0.5)
            continue
        raise

def query(user, expr):
    url = f"{proxy}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    r = urllib.request.Request(url, headers={"Authorization": f"Bearer {read_tok}", "X-Grafana-User": user})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

# 1. alice (billing group in OpenLDAP) sees ONLY BillingAlert (wait for Thanos Query store metadata refresh)
names = []
res = None
for _ in range(20):
    st, res = query("alice", "GRAFANA_ALERTS")
    names = [x["metric"].get("alertname") for x in res["data"]["result"]]
    if st == 200 and names:
        break
    time.sleep(0.5)
assert st == 200 and names == ["BillingAlert"], f"alice got {st} {names}"
assert res["data"]["result"][0]["metric"].get("tenant_id") == "e2e-prod"

# 2. bob (billing + payments-dev) gets 403 fail-closed when unnarrowed, and PaymentsAlert when narrowed
st_ambig, _ = query("bob", "GRAFANA_ALERTS")
assert st_ambig == 403, f"expected 403 for ambiguous bob query, got {st_ambig}"

st_dev, res_dev = query("bob", 'GRAFANA_ALERTS{env="dev"}')
names_dev = [x["metric"].get("alertname") for x in res_dev["data"]["result"]]
assert st_dev == 200 and names_dev == ["PaymentsAlert"], f"bob dev got {st_dev} {names_dev}"
assert res_dev["data"]["result"][0]["metric"].get("tenant_id") == "e2e-default"

# 3. carol (platform-admins) sees both alerts
st_c, res_c = query("carol", "GRAFANA_ALERTS")
names_c = sorted(x["metric"].get("alertname") for x in res_c["data"]["result"])
assert st_c == 200 and names_c == ["BillingAlert", "PaymentsAlert"], f"carol got {st_c} {names_c}"

# 4. 30d AST range query dispatches to analytical pool
st_ana, _ = query("alice", "rate(GRAFANA_ALERTS[30d])")
assert st_ana == 200

metrics = urllib.request.urlopen(f"{metrics_url}/metrics").read().decode()
assert 'pool="analytical"' in metrics, "missing analytical pool dispatch metric"
assert "seriesgate_backfeed_series_total" in metrics, "missing backfeed series counter"
PY

echo "E2E verification passed."
