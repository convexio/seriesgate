//! Upstream Prometheus & `prom-label-proxy` edge-case compatibility matrix for
//! PromQL AST LBAC rewriting and effective time-window analysis.

use seriesgate_core::{ConjunctiveClause, DnfPolicy, LabelMatcher};
use seriesgate_promql::{DENIED_SENTINEL_LABEL, EnforceOptions, analyze_promql, enforce_promql};

fn billing_prod_dnf() -> DnfPolicy {
    DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap()]).unwrap()
}

fn assert_enforced_and_valid(query: &str, dnf: &DnfPolicy, expected_selectors: usize) -> String {
    let res = enforce_promql(query, dnf, EnforceOptions::default()).unwrap_or_else(|e| panic!("failed to enforce `{query}`: {e}"));
    assert!(!res.short_circuit_empty, "unexpected short-circuit on `{query}`");
    assert_eq!(res.selectors_rewritten, expected_selectors, "selector count mismatch on `{query}` -> `{}`", res.query);
    promql_parser::parser::parse(&res.query).unwrap_or_else(|e| panic!("rewritten query failed to re-parse: `{}`: {e}", res.query));
    assert!(res.query.contains(r#"app="billing""#), "missing app matcher in `{}`", res.query);
    assert!(res.query.contains(r#"env="prod""#), "missing env matcher in `{}`", res.query);
    res.query
}

#[test]
fn handles_group_left_and_group_right_vector_matching() {
    let dnf = billing_prod_dnf();
    let q1 = r#"http_requests_total * on(instance, job) group_left(role, version) node_meta{region="eu"}"#;
    let out1 = assert_enforced_and_valid(q1, &dnf, 2);
    assert!(out1.contains("group_left"));
    assert!(out1.contains(r#"region="eu""#));

    let q2 = r#"kube_pod_info / ignoring(pod) group_right(node) kube_pod_status_phase{phase="Running"}"#;
    let out2 = assert_enforced_and_valid(q2, &dnf, 2);
    assert!(out2.contains("group_right"));
}

#[test]
fn handles_at_start_at_end_and_unix_timestamp_modifiers() {
    let dnf = billing_prod_dnf();
    let start_ms = 1_700_000_000_000i64;
    let end_ms = 1_700_003_600_000i64;
    let lookback_ms = 300_000i64;

    let q_start = "rate(http_requests_total[10m] @ start())";
    assert_enforced_and_valid(q_start, &dnf, 1);
    let w_start = analyze_promql(q_start, start_ms, end_ms, lookback_ms).unwrap();
    assert_eq!(w_start.min_time_ms, start_ms - 600_000);

    let q_end = "sum_over_time(http_requests_total[1h] @ end())";
    assert_enforced_and_valid(q_end, &dnf, 1);
    let w_end = analyze_promql(q_end, start_ms, end_ms, lookback_ms).unwrap();
    assert_eq!(w_end.min_time_ms, end_ms - 3_600_000);

    let q_abs = "http_requests_total @ 1600000000";
    assert_enforced_and_valid(q_abs, &dnf, 1);
    let w_abs = analyze_promql(q_abs, start_ms, end_ms, lookback_ms).unwrap();
    assert_eq!(w_abs.min_time_ms, 1_600_000_000_000 - lookback_ms);
}

#[test]
fn handles_aggregations_topk_bottomk_count_values_and_histogram_quantile() {
    let dnf = billing_prod_dnf();

    assert_enforced_and_valid(r#"count_values("version", build_info)"#, &dnf, 1);
    assert_enforced_and_valid(r#"topk(5, sum by (service) (rate(http_requests_total[5m])))"#, &dnf, 1);
    assert_enforced_and_valid(r#"bottomk(3, avg without (instance) (node_memory_MemAvailable_bytes))"#, &dnf, 1);
    assert_enforced_and_valid(r#"histogram_quantile(0.99, sum by (le, route) (rate(http_request_duration_seconds_bucket[5m])))"#, &dnf, 1);
}

#[test]
fn handles_label_replace_label_join_and_unary_expressions() {
    let dnf = billing_prod_dnf();

    let q_lr = r#"label_replace(up, "short_host", "$1", "instance", "(.*):.*")"#;
    assert_enforced_and_valid(q_lr, &dnf, 1);

    let q_lj = r#"label_join(up, "key", "-", "job", "instance")"#;
    assert_enforced_and_valid(q_lj, &dnf, 1);

    let q_unary = r#"-(rate(http_requests_total[5m]) + 2 * changes(process_start_time_seconds[1h]))"#;
    assert_enforced_and_valid(q_unary, &dnf, 2);
}

#[test]
fn handles_nested_subqueries_with_offset_and_set_operators() {
    let dnf = billing_prod_dnf();
    let start_ms = 1_700_000_000_000i64;
    let end_ms = 1_700_003_600_000i64;
    let lookback_ms = 300_000i64;

    let q_sub = "max_over_time(rate(http_requests_total[5m])[1h:1m] offset 2h)";
    assert_enforced_and_valid(q_sub, &dnf, 1);
    let win = analyze_promql(q_sub, start_ms, end_ms, lookback_ms).unwrap();
    // start - 2h offset - 1h subquery - 5m inner range
    assert_eq!(win.min_time_ms, start_ms - (2 * 3600 + 3600 + 300) * 1000);

    let q_set = r#"(up{job="api"} unless on(instance) maintenance_mode == bool 1) or (up{job="worker"} and on(instance) active_workers > 0)"#;
    assert_enforced_and_valid(q_set, &dnf, 4);
}

#[test]
fn absent_over_time_on_denied_selector_rewrites_with_sentinel_and_does_not_short_circuit() {
    let dnf = billing_prod_dnf();
    let res = enforce_promql(r#"absent_over_time(up{app="payments"}[10m])"#, &dnf, EnforceOptions::default()).unwrap();
    assert!(!res.short_circuit_empty, "absent_over_time must never short-circuit empty");
    assert!(res.query.contains(DENIED_SENTINEL_LABEL));
    promql_parser::parser::parse(&res.query).unwrap();
}

#[test]
fn prevents_regex_negation_and_wildcard_policy_bypasses() {
    let dnf = billing_prod_dnf();

    // Trying to exclude allowed env via != or !~ must short-circuit empty (contradiction)
    let c1 = enforce_promql(r#"up{env!="prod"}"#, &dnf, EnforceOptions::default()).unwrap();
    assert!(c1.short_circuit_empty);

    let c2 = enforce_promql(r#"up{env!~"prod|staging"}"#, &dnf, EnforceOptions::default()).unwrap();
    assert!(c2.short_circuit_empty);

    // Wildcard matcher `{app=~".*"}` must still carry exact `app="billing"` policy injection
    let w = assert_enforced_and_valid(r#"up{app=~".*"}"#, &dnf, 1);
    assert!(w.contains(r#"app="billing""#));
}

#[test]
fn preserves_escaped_characters_in_user_label_matchers() {
    let dnf = billing_prod_dnf();
    let q = r#"http_requests_total{path=~"/api/v1/items\\?id=\"42\""}"#;
    let out = assert_enforced_and_valid(q, &dnf, 1);
    assert!(out.contains("path=~"));
}

#[test]
fn supports_utf8_quoted_metric_names_when_supported_by_parser() {
    let dnf = billing_prod_dnf();
    let q = r#"{"http.requests.total", job="api"}"#;
    if promql_parser::parser::parse(q).is_ok() {
        let out = assert_enforced_and_valid(q, &dnf, 1);
        assert!(out.contains("http.requests.total"));
    }
}
