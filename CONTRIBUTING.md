# Contributing to Seriesgate

Contributions to Seriesgate are welcome under the [Apache License, Version 2.0](LICENSE).

## Local Development

Seriesgate uses standard Cargo tooling (or `mise` for convenience):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo nextest run --workspace --locked
```

### Helm Chart & E2E Stack

```sh
# Offline Helm lint, unit tests, and Kubernetes schema validation (or `mise run chart`)
scripts/chart-check --strict

# Public mirror hygiene verification (also run by `mise run check`)
scripts/check-public-hygiene.sh

# Full local Grafana + Thanos + OpenLDAP + Seriesgate stack
docker compose -f tests/e2e/compose.yaml up --build -d
tests/e2e/verify.sh
```

### Hot-Path Benchmarks

```sh
cargo bench -p seriesgate-promql --bench hot_path
```

## Pull Request Guidelines

1. Keep Seriesgate **100% standalone**: remote control-plane features must use open HTTP protocols (`docs/remote-config.md`) and remain strictly optional.
2. Any change to DNF algebra, PromQL AST rewriting, or StoreAPI filtering must include property or regression tests proving zero over-granting.
3. Avoid adding dependencies with incompatible licenses (verified by `cargo deny check`) or requiring OpenSSL/C toolchains.
