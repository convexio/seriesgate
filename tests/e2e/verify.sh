#!/usr/bin/env sh
# Smoke verification against a running tests/e2e/compose.yaml stack.
set -eu

PROXY_URL="${SERIESGATE_PROXY_URL:-http://127.0.0.1:19090}"
METRICS_URL="${SERIESGATE_METRICS_URL:-http://127.0.0.1:19091}"
READ_TOKEN="${SERIESGATE_READ_TOKEN:-e2e-proxy-read-token}"

echo "==> Checking /healthz and /readyz"
curl -fsS "${METRICS_URL}/healthz" | grep -q '"ok"'
curl -fsS "${METRICS_URL}/readyz" | grep -q '"ready"'

echo "==> Verifying unauthenticated request is rejected (401)"
code="$(curl -s -o /dev/null -w '%{http_code}' "${PROXY_URL}/api/v1/query?query=up")"
test "$code" = "401"

echo "==> Verifying alice (billing) query succeeds through OpenLDAP + Thanos"
curl -fsS -H "Authorization: Bearer ${READ_TOKEN}" -H "X-Grafana-User: alice" \
  "${PROXY_URL}/api/v1/query?query=up" | grep -q '"success"'

echo "==> Verifying non-admin alice is denied /api/v1/stores (403)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${READ_TOKEN}" -H "X-Grafana-User: alice" "${PROXY_URL}/api/v1/stores")"
test "$code" = "403"

echo "==> Verifying admin carol can query /api/v1/stores (200)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${READ_TOKEN}" -H "X-Grafana-User: carol" "${PROXY_URL}/api/v1/stores")"
test "$code" = "200"

echo "==> Verifying /metrics exposes Seriesgate counters"
curl -fsS "${METRICS_URL}/metrics" | grep -q 'seriesgate_requests_total'

echo "E2E smoke checks passed."
