//! PromQL AST effective time-range analysis and DNF LBAC enforcement.

pub mod matchers;
mod plan;
pub use plan::{Dispatch, PlanError, QueryInput, QueryPlan, SplitPlan, plan_query, plan_range_split};
pub mod rewrite;
pub mod usage;
pub mod window;

use seriesgate_core::MatcherError;
use thiserror::Error;

pub use matchers::{MatchRewrite, enforce_match_params};
pub use rewrite::{DENIED_SENTINEL_LABEL, EnforceOptions, EnforceResult, enforce_promql};
pub use usage::{
    AGG_AVG, AGG_COUNT, AGG_HISTOGRAM_QUANTILE, AGG_MAX, AGG_MIN, AGG_RATE, AGG_RAW, AGG_SUM, MetricSelectorDemand, QueryDemand, extract_expr_demand,
    extract_match_demand, extract_query_demand,
};
pub use window::{EffectiveWindow, analyze_expr};

/// Error returned while parsing, analyzing, or rewriting PromQL / `match[]` inputs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PromqlError {
    #[error("failed to parse PromQL expression: {0}")]
    Parse(String),

    #[error("matcher error: {0}")]
    Matcher(#[from] MatcherError),

    #[error("invalid match[] selector '{0}': expected a PromQL vector selector")]
    InvalidMatchSelector(String),

    #[error("unsupported PromQL syntax: {0}")]
    UnsupportedSyntax(String),

    #[error("ambiguous multi-scope query spans incompatible access policies; narrow by label(s): {}", distinguishing_labels.join(", "))]
    AmbiguousMultiScope { distinguishing_labels: Vec<String> },

    #[error("expanded match[] fan-out ({expanded}) exceeds configured limit ({max})")]
    MatchFanoutExceeded { expanded: usize, max: usize },
}

/// Parse `query` and compute its [`EffectiveWindow`] over `[query_start_ms, query_end_ms]`.
pub fn analyze_promql(query: &str, query_start_ms: i64, query_end_ms: i64, lookback_delta_ms: i64) -> Result<EffectiveWindow, PromqlError> {
    let expr = promql_parser::parser::parse(query).map_err(PromqlError::Parse)?;
    Ok(analyze_expr(&expr, query_start_ms, query_end_ms, lookback_delta_ms))
}

#[cfg(test)]
mod tests {
    use seriesgate_core::{ConjunctiveClause, DnfPolicy, LabelMatcher};

    use super::*;

    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 24 * HOUR_MS;
    const FIVE_MIN_MS: i64 = 300_000;

    fn multi_scope_dnf() -> DnfPolicy {
        let c1 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap();
        let c2 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "dev"), LabelMatcher::eq("app", "payments")]).unwrap();
        DnfPolicy::from_clauses(vec![c1, c2]).unwrap()
    }

    #[test]
    fn analyzes_range_vectors_offsets_subqueries_and_at_modifiers() {
        let now = 1_700_000_000_000i64;
        let start = now - HOUR_MS;

        // 1h dashboard window, but rate(...[30d]) reaches 30d + 1h back!
        let w = analyze_promql("rate(http_requests_total[30d])", start, now, FIVE_MIN_MS).unwrap();
        assert_eq!(w.min_time_ms, start - 30 * DAY_MS);
        assert_eq!(w.max_time_ms, now);
        assert_eq!(w.max_range_ms, (30 * DAY_MS) as u64);

        // Positive offset 14d
        let w_off = analyze_promql("up offset 14d", start, now, FIVE_MIN_MS).unwrap();
        assert_eq!(w_off.min_time_ms, start - 14 * DAY_MS - FIVE_MIN_MS);
        assert_eq!(w_off.max_time_ms, now - 14 * DAY_MS);

        // Negative offset -1h (shifts forward)
        let w_neg = analyze_promql("up offset -1h", start, now, FIVE_MIN_MS).unwrap();
        assert_eq!(w_neg.max_time_ms, now + HOUR_MS);

        // Subquery with nested rate and offset
        let w_sq = analyze_promql("max_over_time(rate(http_requests_total[5m])[7d:1m] offset 2d)", start, now, FIVE_MIN_MS).unwrap();
        assert_eq!(w_sq.min_time_ms, start - 2 * DAY_MS - 7 * DAY_MS - FIVE_MIN_MS);
        assert_eq!(w_sq.max_time_ms, now - 2 * DAY_MS);

        // @ timestamp modifier pins absolute timestamp
        let w_at = analyze_promql("up @ 1600000000", start, now, FIVE_MIN_MS).unwrap();
        assert_eq!(w_at.min_time_ms, 1_600_000_000_000 - FIVE_MIN_MS);
        assert_eq!(w_at.max_time_ms, 1_600_000_000_000);
    }

    #[test]
    fn flags_unbounded_metric_regex() {
        let now = 1_700_000_000_000i64;
        // `{__name__=~".*"}` is rejected outright by Prometheus syntax (matches empty string).
        assert!(analyze_promql(r#"{__name__=~".*"}"#, now - HOUR_MS, now, FIVE_MIN_MS).is_err());

        // `{__name__=~".+"}` is syntactically valid PromQL but scans every metric name.
        let bad = analyze_promql(r#"{__name__=~".+"}"#, now - HOUR_MS, now, FIVE_MIN_MS).unwrap();
        assert!(bad.has_unbounded_metric_regex);

        let bounded = analyze_promql(r#"{__name__=~".+", app="billing"}"#, now - HOUR_MS, now, FIVE_MIN_MS).unwrap();
        assert!(!bounded.has_unbounded_metric_regex);
    }

    #[test]
    fn enforces_single_scope_on_complex_promql_and_reparses_cleanly() {
        let dnf = DnfPolicy::from_clauses(vec![
            ConjunctiveClause::new(vec![LabelMatcher::eq("tenant_id", "vm_30d_crit_high"), LabelMatcher::nre("__name__", "internal_.*")]).unwrap(),
        ])
        .unwrap();

        let queries = [
            "up",
            r#"http_requests_total{app!="secret"}"#,
            r#"histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket[5m])))"#,
            r#"absent(up{job="api"})"#,
            r#"absent_over_time(up{job="api"}[1h])"#,
            r#"sum(rate(a[5m])) / on(instance) group_left sum(rate(b[5m]))"#,
            r#"max_over_time(rate(cpu_seconds_total[5m])[1d:1m] offset 1h)"#,
            r#"{job="node"}"#,
        ];

        for q in queries {
            let res = enforce_promql(q, &dnf, EnforceOptions::default()).unwrap();
            assert!(!res.short_circuit_empty, "query should remain reachable: {q}");
            assert!(res.query.contains(r#"tenant_id="vm_30d_crit_high""#), "missing tenant_id in {}", res.query);
            // Re-parse rewritten PromQL to guarantee syntactic validity!
            promql_parser::parser::parse(&res.query).expect("rewritten PromQL must be valid syntax");
        }
    }

    #[test]
    fn metric_name_deny_policy_blocks_literal_and_rewrites_nameless_selector() {
        let dnf = DnfPolicy::from_clauses(vec![
            ConjunctiveClause::new(vec![LabelMatcher::eq("tenant_id", "prod"), LabelMatcher::nre("__name__", "internal_.*")]).unwrap(),
        ])
        .unwrap();

        let blocked = enforce_promql("internal_secret_gauge", &dnf, EnforceOptions::default()).unwrap();
        assert!(blocked.short_circuit_empty);

        let nameless = enforce_promql(r#"{job="api"}"#, &dnf, EnforceOptions::default()).unwrap();
        assert!(!nameless.short_circuit_empty);
        assert!(nameless.query.contains(r#"__name__!~"internal_.*""#));
        promql_parser::parser::parse(&nameless.query).unwrap();
    }

    #[test]
    fn negative_user_matcher_cannot_bypass_policy() {
        let dnf = DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("app", "billing")]).unwrap()]).unwrap();
        let res = enforce_promql(r#"http_requests_total{app!="billing"}"#, &dnf, EnforceOptions::default()).unwrap();
        assert!(res.short_circuit_empty);
        assert!(res.query.contains(DENIED_SENTINEL_LABEL));
    }

    #[test]
    fn multi_scope_prunes_when_narrowed_and_fails_closed_otherwise() {
        let dnf = multi_scope_dnf();

        // Dashboard panel narrows to env="prod" -> exact single clause injected!
        let narrowed = enforce_promql(r#"rate(http_requests_total{env="prod"}[5m])"#, &dnf, EnforceOptions::default()).unwrap();
        assert!(!narrowed.short_circuit_empty);
        assert!(narrowed.query.contains(r#"app="billing""#));
        assert!(!narrowed.query.contains("payments"));
        promql_parser::parser::parse(&narrowed.query).unwrap();

        // Unnarrowed rate() must fail closed even if allow_or_rewrite = true!
        let err = enforce_promql("rate(http_requests_total[5m])", &dnf, EnforceOptions { allow_or_rewrite: true, max_or_clauses: 8 })
            .expect_err("rate() over incompatible multi-dimensional DNF must fail closed");
        assert!(matches!(err, PromqlError::AmbiguousMultiScope { .. }));

        // Bare instant vector with opt-in allow_or_rewrite = true rewrites cleanly to `(sel1 or sel2)`
        let or_ok = enforce_promql("up", &dnf, EnforceOptions { allow_or_rewrite: true, max_or_clauses: 8 }).unwrap();
        assert!(or_ok.query.contains(" or "));
        promql_parser::parser::parse(&or_ok.query).unwrap();

        // Default allow_or_rewrite = false fails closed even on bare instant vector
        let strict_err = enforce_promql("up", &dnf, EnforceOptions::default()).expect_err("strict default must fail closed");
        assert!(matches!(strict_err, PromqlError::AmbiguousMultiScope { .. }));
    }

    #[test]
    fn absent_on_denied_selector_does_not_short_circuit_empty() {
        let dnf = DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("app", "billing")]).unwrap()]).unwrap();
        let res = enforce_promql(r#"absent(up{app="payments"})"#, &dnf, EnforceOptions::default()).unwrap();
        assert!(!res.short_circuit_empty);
        assert!(res.query.contains(DENIED_SENTINEL_LABEL));
        promql_parser::parser::parse(&res.query).unwrap();
    }

    #[test]
    fn literal_scalar_query_passes_through_without_selectors() {
        let dnf = DnfPolicy::deny_all();
        let res = enforce_promql("vector(1) + 2", &dnf, EnforceOptions::default()).unwrap();
        assert!(!res.short_circuit_empty);
        assert_eq!(res.selectors_rewritten, 0);
    }

    #[test]
    fn rewrites_match_params_as_exact_dnf_cross_product() {
        let dnf = multi_scope_dnf();

        // Empty match[] expands to one selector per DNF clause
        let all = enforce_match_params(&[], &dnf, 64).unwrap();
        assert!(!all.short_circuit_empty);
        assert_eq!(all.matchers.len(), 2);

        // User match[] narrows to prod -> only billing clause survives
        let prod = enforce_match_params(&[r#"{env="prod"}"#.to_owned()], &dnf, 64).unwrap();
        assert_eq!(prod.matchers.len(), 1);
        assert!(prod.matchers[0].contains(r#"app="billing""#));

        // Contradictory match[] -> short-circuit empty
        let none = enforce_match_params(&[r#"{env="prod", app="payments"}"#.to_owned()], &dnf, 64).unwrap();
        assert!(none.short_circuit_empty);
        assert!(none.matchers.is_empty());
    }
}
