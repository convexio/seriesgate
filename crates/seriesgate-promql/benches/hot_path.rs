//! Reproducible microbenchmarks for Seriesgate's CPU hot paths:
//! 1. DNF policy simplification
//! 2. PromQL AST effective window analysis
//! 3. PromQL AST LBAC rewriting
//! 4. `match[]` DNF cross-product rewriting
//!
//! Run with: `cargo bench -p seriesgate-promql --bench hot_path`

use std::hint::black_box;
use std::time::Instant;

use seriesgate_core::{ConjunctiveClause, DnfPolicy, LabelMatcher};
use seriesgate_promql::{EnforceOptions, analyze_promql, enforce_match_params, enforce_promql};

fn run_bench<F: FnMut()>(name: &str, iterations: usize, mut f: F) {
    // Warmup
    for _ in 0..200 {
        f();
    }

    let mut samples_ns = Vec::with_capacity(iterations);
    let total_start = Instant::now();
    for _ in 0..iterations {
        let t0 = Instant::now();
        f();
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_elapsed = total_start.elapsed();

    samples_ns.sort_unstable();
    let p50 = samples_ns[iterations / 2] as f64 / 1_000.0;
    let p95 = samples_ns[(iterations * 95) / 100] as f64 / 1_000.0;
    let p99 = samples_ns[(iterations * 99) / 100] as f64 / 1_000.0;
    let ops_sec = iterations as f64 / total_elapsed.as_secs_f64();

    println!("{name:<46} | {ops_sec:>10.0} ops/s | p50={p50:>7.2}us | p95={p95:>7.2}us | p99={p99:>7.2}us");
}

fn main() {
    let raw_clauses: Vec<ConjunctiveClause> = (0..12)
        .map(|i| {
            let env = if i < 6 { "prod" } else { "staging" };
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", env), LabelMatcher::eq("app", format!("svc-{i}")), LabelMatcher::eq("region", "eu-central")])
                .unwrap()
        })
        .collect();

    let single_clause_dnf = DnfPolicy::from_clauses(vec![
        ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing"), LabelMatcher::nre("__name__", "internal_secret_.*")])
            .unwrap(),
    ])
    .unwrap();

    let multi_scope_dnf = DnfPolicy::from_clauses(raw_clauses.clone()).unwrap();

    let complex_query = concat!(
        r#"histogram_quantile(0.99, sum by (le, route) (rate(http_request_duration_seconds_bucket{job="gateway"}[5m])))"#,
        r#" / on(route) group_left(team) max_over_time(service_slo_target{tier="gold"}[1h:1m] offset 2h)"#,
    );

    let match_params = vec![r#"{env="prod", job="gateway"}"#.to_owned(), r#"{env="staging", job="worker"}"#.to_owned()];

    println!("{:<46} | {:>16} | {:>11} | {:>11} | {:>11}", "benchmark", "throughput", "p50", "p95", "p99");
    println!("{}", "-".repeat(106));

    run_bench("dnf_simplify_12_clauses_3_dims", 5_000, || {
        let dnf = DnfPolicy::from_clauses(black_box(raw_clauses.clone())).unwrap();
        black_box(dnf);
    });

    run_bench("promql_ast_effective_window_complex", 10_000, || {
        let win = analyze_promql(black_box(complex_query), 1_700_000_000_000, 1_700_003_600_000, 300_000).unwrap();
        black_box(win);
    });

    run_bench("promql_lbac_enforce_complex", 10_000, || {
        let out = enforce_promql(black_box(complex_query), black_box(&single_clause_dnf), EnforceOptions::default()).unwrap();
        black_box(out);
    });

    run_bench("match_params_dnf_cross_product", 10_000, || {
        let out = enforce_match_params(black_box(&match_params), black_box(&multi_scope_dnf), 64).unwrap();
        black_box(out);
    });
}
