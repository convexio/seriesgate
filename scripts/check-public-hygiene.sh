#!/usr/bin/env bash
# Public repository & mirror hygiene check for Seriesgate.
# Checks Apache-2.0 licensing, private hostnames and customer references.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

if [ ! -f LICENSE ] || ! grep -q "Apache License" LICENSE; then
  echo "error: Apache-2.0 LICENSE file missing or modified" >&2
  exit 1
fi

# Follow Cadastrum's explicit list. This keeps scripts/ (including these
# patterns) and build tooling such as Dockerfile outside the content scan.
public_paths=(
  crates/ docs/ charts/ examples/ tests/ .github/ README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md
  site/guides/ site/src/ site/static/ site/image/ site/docusaurus.config.ts
  site/sidebars.ts site/sidebars.reference.ts branding/ dashboards/
  site/.npmrc site/package-lock.json
)

# Accept an empty result (status 1) but propagate read and regex errors.
grep_matches() {
  grep "$@" || [[ $? == 1 ]]
}

# Seriesgate is the first public mirror to adopt @ops/docs-kit. Its setup
# standard requires this anonymous public distribution endpoint. The repo
# contains no registry credentials. Allow only the registry and kit tarball
# lines until ops/ci-kit publishes a public alternative (Seriesgate #45,
# upstream request key seriesgate-docs-kit-public-registry).
registry='https://pkg\.hf40\.de/ops/npm/'
version='[0-9]+(\.[0-9]+){2}'
tarball="${registry}%40ops%2Fdocs-kit/-/$version/docs-kit-$version\.tgz"

# Skip binary assets and match exceptions against the entire file:line:text.
violations=$(
  grep_matches -rInHiE \
    -e '\.hf40\.de|edirectory\.local|ci-cache\.forgejo-ci' \
    -e 'customer[-_](id|name|ref(erence)?)\b' \
    "${public_paths[@]}" |
    grep_matches -Ev \
      -e "^site/\.npmrc:[0-9]+:@ops:registry=${registry}$" \
      -e "^site/package-lock\.json:[0-9]+:[[:space:]]*\"resolved\": \"${tarball}\",$"
)
if [[ -n "$violations" ]]; then
  printf '%s\n' "$violations" >&2
  echo "error: private hostname or customer reference detected in public-mirror paths" >&2
  exit 1
fi

# Ensure Cargo.toml license metadata stays Apache-2.0.
if ! grep -q 'license = "Apache-2.0"' Cargo.toml; then
  echo "error: workspace Cargo.toml must declare license = \"Apache-2.0\"" >&2
  exit 1
fi

echo "ok: Seriesgate public repository hygiene checks passed"
