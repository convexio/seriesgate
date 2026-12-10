# Seriesgate Hot-Path Benchmarks

Seriesgate is designed to add negligible latency in front of Thanos Query Frontend and Thanos Receive. The CPU hot paths on every interactive and alerting query are:

1. **DNF policy simplification** (`seriesgate-core`): combining matched group/folder clauses across multiple label dimensions without over-granting.
2. **PromQL AST effective window analysis** (`seriesgate-promql`): walking the parsed PromQL AST (range vectors, nested subqueries, `offset`, and `@` modifiers) to compute true earliest/latest sample timestamps for workload routing.
3. **PromQL AST LBAC enforcement** (`seriesgate-promql`): intersecting user selectors with the caller's DNF policy and emitting re-parseable PromQL.
4. **`match[]` cross-product rewriting** (`seriesgate-promql`): expanding metadata endpoint selectors (`/api/v1/series`, `/api/v1/labels`, `/api/v1/label/*/values`) across DNF clauses.

## Reproducing

Run the release microbenchmark harness locally:

```sh
cargo bench -p seriesgate-promql --bench hot_path
```

## Reference Measurements

Measured single-threaded on Linux x86_64 (`cargo bench --release`, warmup 200 iterations, 5,000–10,000 measured iterations per workload):

| Benchmark | Workload | Throughput (1 core) | p50 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `dnf_simplify_12_clauses_3_dims` | 12 policies across 3 label dimensions (`env`, `app`, `region`) | ~19,500 ops/s | 47 µs | 68 µs | 71 µs |
| `promql_ast_effective_window_complex` | `histogram_quantile` + `group_left` + nested `[1h:1m] offset 2h` subquery | ~114,600 ops/s | 8 µs | 12 µs | 12 µs |
| `promql_lbac_enforce_complex` | Full parse + AST selector intersection + regex deny + emit on complex query | ~4,800 ops/s | 192 µs | 266 µs | 353 µs |
| `match_params_dnf_cross_product` | Two user `match[]` selectors intersected with 12-clause 3-dim DNF policy | ~8,400 ops/s | 109 µs | 156 µs | 239 µs |

> [!NOTE]
> LDAP group resolution is cached in-memory via `moka` (`[ldap].cache_ttl` / `negative_cache_ttl`), and Thanos QFE query results are cached per canonical DNF hash (`THANOS-TENANT: lbac-<16hex>`), keeping steady-state proxy overhead well under **1 ms p99** on a single CPU core.
