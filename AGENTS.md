# AGENTS.md — Seriesgate

If `AGENTS.local.md` exists at the repository root, read it too.

Seriesgate is an independent, Apache-2.0 open-source Rust proxy for Thanos / Prometheus-compatible backends used behind Grafana (query-tier dispatching, LDAP/OIDC LBAC/RBAC, and Grafana Remote Write backfeeding into Thanos Receive).

## Public Mirror Hygiene

This repository is intended to be mirrored publicly to GitHub under the Apache-2.0 license.

- Keep all code, tests, examples, and documentation **100% generic and public-safe**.
- Never commit customer-specific names, internal hostnames, LDAP DNs, pricing figures, credentials, or proprietary schemas. Use generic synthetic examples (`example.internal`, `ou=users,dc=example,dc=org`, `env="prod"`, `app="billing"`).

## Workspace Layout

- `crates/seriesgate-core` — pure configuration schema, validation, DNF RBAC policy algebra, and routing types (embeddable by control planes for offline config validation).
- `crates/seriesgate` — runtime proxy binary (`serve`, `check-config`).
- `docs/architecture.md` — technical design specification.
- `docs/roadmap.md` — phased implementation plan and milestone acceptance criteria.

## Development & Landing Rules

- Work on a feature branch from `origin/main`, open a pull request, and comment `/merge` to enqueue via `forgejo-merge-queue` (`mq/main`). Direct pushes to `main` are blocked (`apply_to_admins = true`).
- Local hooks (`hk.pkl`) enforce `gitleaks`, `forgejo-workflow-lint`, `rustfmt`, and `cargo-deny`.
- Run `mise run check` before pushing (`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo deny check`, `cargo nextest run --workspace --locked`).
- Keep `[workspace.package] publish = false` and inherit `publish.workspace = true` in every workspace member crate so `cargo-deny` (`wildcards = "deny"`) remains green until crates.io publication is explicitly enabled.
- Update `docs/architecture.md` and `docs/roadmap.md` in the same change when behavior, protocol, or milestones change.
