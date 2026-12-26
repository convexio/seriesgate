#!/usr/bin/env bash
# Thin wrapper around ops/ci-kit/scripts/check-public-hygiene.sh for Seriesgate,
# preserving the narrow @ops/docs-kit allowlist and a minimal standalone fallback
# for GitHub Actions and external contributors without ops/ci-kit.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

grep -q 'license = "Apache-2.0"' Cargo.toml || { echo 'error: Cargo.toml must declare license = "Apache-2.0"' >&2; exit 1; }
if grep -nEv '^[[:space:]]*(#.*)?$|^ignore-scripts=true$|^@ops:registry=https://pkg\.[a-z0-9.-]+/ops/npm/$' site/.npmrc; then echo "error: unexpected entry in site/.npmrc" >&2; exit 1; fi
ops_reg="$(sed -n 's/^@ops:registry=//p' site/.npmrc | head -n 1)"

tmp_dir="$(mktemp -d)"; mkdir -p "$tmp_dir/lock"; trap 'rm -rf "$tmp_dir"' EXIT
tarball_re="^[[:space:]]*\"resolved\": \"${ops_reg//./\\.}%40ops%2Fdocs-kit/-/[0-9]+(\\.[0-9]+){2}/docs-kit-[0-9]+(\\.[0-9]+){2}\\.tgz\",$"
if [ -n "$ops_reg" ]; then grep -Ev "$tarball_re" site/package-lock.json > "$tmp_dir/lock/package-lock.json"; else cp site/package-lock.json "$tmp_dir/lock/package-lock.json"; fi

common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
ci_kit_script=""
for dir in "${CI_KIT_DIR:-}" "$repo_root/../../ops/ci-kit" "${common_dir:+${common_dir%/.git}/../../ops/ci-kit}" /tmp/obsigio-ci-kit; do
  [ -n "$dir" ] && [ -f "$dir/scripts/check-public-hygiene.sh" ] && { ci_kit_script="$dir/scripts/check-public-hygiene.sh"; break; }
done
if [ -z "$ci_kit_script" ] && [ -n "${CI_KIT_RAW_URL:-}" ]; then
  ci_kit_script="$tmp_dir/check-public-hygiene.sh"
  curl_args=(-fsSL); [ -n "${REPO_TOKEN:-}" ] && curl_args+=(-H "Authorization: token ${REPO_TOKEN}")
  curl "${curl_args[@]}" "${CI_KIT_RAW_URL%/}/scripts/check-public-hygiene.sh" -o "$ci_kit_script"
fi

extra='customer[-_](id|name|ref(erence)?)\b'
if [ -n "$ci_kit_script" ]; then
  bash "$ci_kit_script" --root "$repo_root" --license "Apache License" --extra-pattern "$extra" \
    --exclude '^\.forgejo/' --exclude '^hk\.pkl$' --exclude '^site/\.npmrc$' --exclude '^site/package-lock\.json$' "$@"
  bash "$ci_kit_script" --root "$tmp_dir/lock" --extra-pattern "$extra"
else
  if ! [ -f LICENSE ] || ! grep -q "Apache License" LICENSE; then echo "error: Apache-2.0 LICENSE missing" >&2; exit 1; fi
  bad='(\.svc\.cluster\.local|https?://(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)[0-9]|'"$extra"')'
  hits="$(git ls-files -z | grep -zvE '^(\.forgejo/|hk\.pkl$|site/\.npmrc$|site/package-lock\.json$)' | xargs -0 grep -nIE "$bad" | grep -v 'public-hygiene: allow' || true)"
  lock_hits="$(grep -nIE "$bad" "$tmp_dir/lock/package-lock.json" || true)$(grep -nE '"resolved":' "$tmp_dir/lock/package-lock.json" | grep -v 'https://registry\.npmjs\.org/' || true)"
  [ -z "$hits$lock_hits" ] || { printf '%s\n' "$hits" "$lock_hits" >&2; echo "error: public hygiene violation detected" >&2; exit 1; }
  echo "ok: Seriesgate standalone public repository hygiene checks passed"
fi
