# Security Policy

## Supported Versions

Security fixes are backported to the latest minor release line of Seriesgate.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities (especially LBAC bypasses, authentication/mTLS issues, LDAP filter injection, or tenant cache-isolation bugs).

Instead, report vulnerabilities privately to **security@convexio.de** with:

- Affected Seriesgate version and deployment configuration (with secrets redacted)
- Steps to reproduce or a minimal failing PromQL / HTTP / gRPC test case
- Expected vs. actual authorization or isolation behavior

We acknowledge reports within 48 hours and aim to release coordinated fixes promptly.

## Security Design Principles

- **Default-deny API surface:** Unlisted HTTP endpoints return `404`; unauthenticated requests fail closed (`401`); callers matching no policy receive `lbac-denyall`.
- **No LBAC over-granting:** Multi-dimensional DNF policies are never collapsed via Cartesian product; unprunable range-vector queries fail closed unless routed through the optional Thanos StoreAPI gRPC LBAC filter (`seriesgate-storeapi`).
- **Cache isolation:** Every upstream Thanos Query Frontend request carries `THANOS-TENANT: lbac-<16hex>` derived from the canonical DNF policy hash, and client-supplied `storeMatch[]` overrides are stripped.
- **Credential separation:** Interactive read tokens, Grafana alerting tokens (`FromAlert`), and Remote Write backfeed credentials are verified independently and never escalate privileges.
- **Memory-safe & zero OpenSSL:** Built in Rust using `rustls` + `aws-lc-rs`, running in non-root (`65532:65532`) distroless containers.
