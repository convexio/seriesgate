#!/bin/sh
# Smoke-tests the convexio/seriesgate-docs layer (https://docs.seriesgate.dev/)
# inside the pinned nginx-unprivileged image.
set -eu
layer="$1"
port="${SMOKE_PORT:-8080}"
docs=/usr/share/nginx/docs
conf=/etc/nginx/conf.d/default.conf
root="$(mktemp -d)"
log="$(mktemp)"
cleanup() {
	status=$?
	if [ -s /tmp/nginx.pid ]; then nginx -s quit 2>/dev/null || true; fi
	if [ "$status" -ne 0 ] && [ -s "$log" ]; then tail -n 50 "$log" >&2; fi
	rm -rf "$root" "$log"
}
trap cleanup EXIT

unexpected="$(tar -tf "$layer" | grep -Ev "^(etc/?|etc/nginx/?|etc/nginx/conf\.d/?|etc/nginx/conf\.d/default\.conf|usr/?|usr/share/?|usr/share/nginx/?|usr/share/nginx/docs(/.*)?)$" || true)"
if [ -n "$unexpected" ]; then
	printf 'Unexpected paths in the layer:\n%s\n' "$unexpected" >&2
	exit 1
fi

tar -xf "$layer" -C "$root"
sed -e "s#$docs#$root$docs#g" -e "s/8080/$port/g" "$root$conf" > "$conf"
nginx -t
nginx >"$log" 2>&1

base="http://127.0.0.1:$port"
status() { wget -S -q -O /dev/null "$base$1" 2>&1 | awk '/^  HTTP\//{c=$2} END{print c}'; }
expect() {
	got="$(status "$1")"
	if [ "$got" != "$2" ]; then
		printf '%s: HTTP %s, expected %s\n' "$1" "$got" "$2" >&2
		exit 1
	fi
}

expect /_health 200
expect / 200
expect /get-started/quickstart 200
expect /routing/query-tiers 200
expect /security/lbac-and-storeapi 200
expect /backfeed/grafana-alerts 200
expect /adaptive/metrics-and-strataplane 200
expect /deployment/helm-and-tls 200
expect /reference/architecture 200
expect /reference/rbac-cookbook 200
expect /reference/remote-config 200
expect /does-not-exist 404

headers="$(wget -S -q -O /dev/null "$base/" 2>&1)"
echo "$headers" | grep -qi 'X-Content-Type-Options: nosniff'
echo "$headers" | grep -qi 'Referrer-Policy: strict-origin-when-cross-origin'

asset="$(grep -o '/assets/js/main\.[0-9a-f]*\.js' "$root$docs/index.html" | head -n 1)"
test -n "$asset"
expect "$asset" 200
wget -S -q -O /dev/null "$base$asset" 2>&1 | grep -q 'Cache-Control: public, max-age=31536000, immutable'
echo "Seriesgate documentation layer verified."
