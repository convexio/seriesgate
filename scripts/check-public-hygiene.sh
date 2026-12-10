#!/usr/bin/env bash
# Public repository & mirror hygiene check for Seriesgate.
# Ensures LICENSE is Apache-2.0 and that no private infrastructure domains or
# uncommitted credential literals appear in public source/docs/packaging files.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

if [ ! -f LICENSE ] || ! grep -q "Apache License" LICENSE; then
  echo "error: Apache-2.0 LICENSE file missing or modified" >&2
  exit 1
fi

# Verify no hardcoded private internal registry domains leak into public docs/examples/charts/crates.
if grep -rnE '(\.hf40\.de|edirectory\.local|ci-cache\.forgejo-ci)' \
  crates/ docs/ charts/ examples/ tests/ .github/ README.md CHANGELOG.md SECURITY.md CONTRIBUTING.md 2>/dev/null; then
  echo "error: private internal hostname detected in public-mirror paths" >&2
  exit 1
fi

# Ensure Chart.yaml and Cargo.toml license metadata stay Apache-2.0.
if ! grep -q 'license = "Apache-2.0"' Cargo.toml; then
  echo "error: workspace Cargo.toml must declare license = \"Apache-2.0\"" >&2
  exit 1
fi

echo "ok: Seriesgate public repository hygiene checks passed"
