//! PromQL AST demand extraction for Adaptive Metrics.
//!
//! Walks a parsed PromQL AST (or `match[]` selectors) without touching raw label
//! values to determine which metrics, metric regex patterns, label keys, and
//! aggregation operators a query actually requires.

use std::collections::BTreeSet;

use promql_parser::label::MatchOp as ParserMatchOp;
use promql_parser::parser::token::{T_AVG, T_BOTTOMK, T_COUNT, T_COUNT_VALUES, T_GROUP, T_MAX, T_MIN, T_QUANTILE, T_STDDEV, T_STDVAR, T_SUM, T_TOPK};
use promql_parser::parser::{Expr, LabelModifier, VectorMatchCardinality, VectorSelector};

use crate::PromqlError;

/// Bitmask flags describing which PromQL aggregation / wrapper operations consumed a selector.
pub const AGG_RAW: u32 = 1 << 0;
pub const AGG_SUM: u32 = 1 << 1;
pub const AGG_AVG: u32 = 1 << 2;
pub const AGG_MIN: u32 = 1 << 3;
pub const AGG_MAX: u32 = 1 << 4;
pub const AGG_COUNT: u32 = 1 << 5;
pub const AGG_RATE: u32 = 1 << 6;
pub const AGG_HISTOGRAM_QUANTILE: u32 = 1 << 7;

/// Demand extracted for a single exact metric selector inside a PromQL query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSelectorDemand {
    /// Exact Prometheus metric name (`__name__`).
    pub name: String,
    /// Label keys referenced by matchers, `by(...)`, binary vector matching, or label functions.
    pub labels: BTreeSet<String>,
    /// True when the query returns or depends on raw/unbounded label sets (e.g., bare selector,
    /// `without (...)`, `topk`, `quantile`, or `histogram_quantile` without `by (le, ...)`).
    pub requires_raw_labels: bool,
    /// Bitmask of `AGG_*` flags observed on this selector.
    pub aggregations: u32,
}

/// Complete demand profile extracted from one PromQL query or metadata `match[]` request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryDemand {
    /// Exact metric names referenced, with per-selector label and aggregation requirements.
    pub metrics: Vec<MetricSelectorDemand>,
    /// Anchored/unanchored `__name__=~"..."` regex patterns observed (protects matching metrics).
    pub metric_regexes: Vec<String>,
    /// Number of selectors without an exact or regex `__name__` constraint (e.g. `{job="api"}`).
    pub unbounded_metric_selectors: u64,
}

/// Parse `query` and extract its [`QueryDemand`].
pub fn extract_query_demand(query: &str) -> Result<QueryDemand, PromqlError> {
    let expr = promql_parser::parser::parse(query).map_err(PromqlError::Parse)?;
    Ok(extract_expr_demand(&expr))
}

/// Extract [`QueryDemand`] from an already-parsed PromQL AST.
pub fn extract_expr_demand(expr: &Expr) -> QueryDemand {
    let mut out = QueryDemand::default();
    let ctx = WalkCtx::default();
    visit(expr, &ctx, &mut out);
    out
}

/// Extract [`QueryDemand`] from Prometheus metadata `match[]` selectors (`/series`, `/labels`, `/label/:name/values`).
pub fn extract_match_demand(matchers: &[String], queried_label: Option<&str>) -> QueryDemand {
    let mut out = QueryDemand::default();
    for raw in matchers {
        if let Ok(Expr::VectorSelector(vs)) = promql_parser::parser::parse(raw) {
            let mut ctx = WalkCtx::default();
            if let Some(lbl) = queried_label
                && !lbl.is_empty()
                && lbl != "__name__"
            {
                ctx.referenced_labels.insert(lbl.to_owned());
            }
            // Metadata queries inspect label sets directly, never dropping labels implicitly.
            ctx.reduced_by_aggregate = false;
            record_selector(&vs, &ctx, &mut out);
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct WalkCtx {
    /// Label keys required by enclosing aggregations, binary matchers, or functions.
    referenced_labels: BTreeSet<String>,
    /// True once an enclosing `sum/avg/min/max/count/group by (...)` strictly bounds output labels.
    reduced_by_aggregate: bool,
    /// True if any enclosing construct forces raw/unbounded label retention (`without`, `topk`, `quantile`, etc.).
    forced_raw: bool,
    /// Enclosing `AGG_*` operator bitmask.
    agg_mask: u32,
}

fn visit(expr: &Expr, ctx: &WalkCtx, out: &mut QueryDemand) {
    match expr {
        Expr::VectorSelector(vs) => record_selector(vs, ctx, out),
        Expr::MatrixSelector(ms) => record_selector(&ms.vs, ctx, out),
        Expr::Subquery(sq) => visit(&sq.expr, ctx, out),
        Expr::Paren(p) => visit(&p.expr, ctx, out),
        Expr::Unary(u) => visit(&u.expr, ctx, out),
        Expr::Aggregate(agg) => {
            let mut next = ctx.clone();
            let op_id = agg.op.id();
            let op_flag = match op_id {
                T_SUM => AGG_SUM,
                T_AVG => AGG_AVG,
                T_MIN => AGG_MIN,
                T_MAX => AGG_MAX,
                T_COUNT => AGG_COUNT,
                _ => 0,
            };
            next.agg_mask |= op_flag;

            let is_reducible_op = matches!(op_id, T_SUM | T_AVG | T_MIN | T_MAX | T_COUNT | T_GROUP);
            let is_raw_preserving_op = matches!(op_id, T_TOPK | T_BOTTOMK | T_QUANTILE | T_STDDEV | T_STDVAR | T_COUNT_VALUES);

            if is_raw_preserving_op {
                next.forced_raw = true;
            }

            match &agg.modifier {
                Some(LabelModifier::Include(labels)) => {
                    next.referenced_labels.extend(labels.labels.iter().cloned());
                    if is_reducible_op {
                        next.reduced_by_aggregate = true;
                    }
                }
                Some(LabelModifier::Exclude(_)) => {
                    // `without (...)` retains every unspecified label, so we cannot safely drop unmentioned labels.
                    next.forced_raw = true;
                }
                None => {
                    // Bare `sum(metric)` / `avg(metric)` collapses all labels into a single scalar-like series.
                    if is_reducible_op {
                        next.reduced_by_aggregate = true;
                    }
                }
            }

            if let Some(param) = &agg.param {
                visit(param, ctx, out);
            }
            visit(&agg.expr, &next, out);
        }
        Expr::Binary(b) => {
            let mut lhs_ctx = ctx.clone();
            let mut rhs_ctx = ctx.clone();
            if let Some(modifier) = &b.modifier {
                if let Some(matching) = &modifier.matching {
                    match matching {
                        LabelModifier::Include(labels) => {
                            lhs_ctx.referenced_labels.extend(labels.labels.iter().cloned());
                            rhs_ctx.referenced_labels.extend(labels.labels.iter().cloned());
                        }
                        LabelModifier::Exclude(_) => {
                            // `ignoring(...)` joins on all remaining labels.
                            lhs_ctx.forced_raw = true;
                            rhs_ctx.forced_raw = true;
                        }
                    }
                }
                match &modifier.card {
                    VectorMatchCardinality::ManyToOne(inc) => {
                        rhs_ctx.referenced_labels.extend(inc.labels.iter().cloned());
                    }
                    VectorMatchCardinality::OneToMany(inc) => {
                        lhs_ctx.referenced_labels.extend(inc.labels.iter().cloned());
                    }
                    VectorMatchCardinality::OneToOne | VectorMatchCardinality::ManyToMany => {}
                }
            }
            visit(&b.lhs, &lhs_ctx, out);
            visit(&b.rhs, &rhs_ctx, out);
        }
        Expr::Call(c) => {
            let mut next = ctx.clone();
            match c.func.name {
                "rate" | "irate" | "increase" | "delta" | "idelta" => {
                    next.agg_mask |= AGG_RATE;
                }
                "histogram_quantile" => {
                    next.agg_mask |= AGG_HISTOGRAM_QUANTILE;
                    next.referenced_labels.insert("le".to_owned());
                }
                "label_replace" => {
                    // label_replace(v, dst_label, replacement, src_label, regex)
                    if let Some(Expr::StringLiteral(src)) = c.args.args.get(3).map(AsRef::as_ref)
                        && !src.val.is_empty()
                    {
                        next.referenced_labels.insert(src.val.clone());
                    }
                }
                "label_join" => {
                    // label_join(v, dst_label, separator, src_label_1, ...)
                    for arg in c.args.args.iter().skip(3) {
                        if let Expr::StringLiteral(src) = arg.as_ref()
                            && !src.val.is_empty()
                        {
                            next.referenced_labels.insert(src.val.clone());
                        }
                    }
                }
                _ => {}
            }
            for arg in &c.args.args {
                visit(arg, &next, out);
            }
        }
        Expr::NumberLiteral(_) | Expr::StringLiteral(_) => {}
        Expr::Extension(ext) => {
            for child in ext.expr.children() {
                visit(child, ctx, out);
            }
        }
    }
}

fn record_selector(vs: &VectorSelector, ctx: &WalkCtx, out: &mut QueryDemand) {
    let mut labels = ctx.referenced_labels.clone();
    let mut exact_name = vs.name.clone();
    let mut regex_names = Vec::new();

    for m in &vs.matchers.matchers {
        if m.name == "__name__" {
            match m.op {
                ParserMatchOp::Equal => {
                    if exact_name.is_none() && !m.value.is_empty() {
                        exact_name = Some(m.value.clone());
                    }
                }
                ParserMatchOp::Re(_) => {
                    regex_names.push(m.value.clone());
                }
                ParserMatchOp::NotEqual | ParserMatchOp::NotRe(_) => {}
            }
        } else {
            labels.insert(m.name.clone());
        }
    }

    if let Some(name) = exact_name {
        let requires_raw_labels = ctx.forced_raw || !ctx.reduced_by_aggregate;
        let mut aggregations = ctx.agg_mask;
        if requires_raw_labels {
            aggregations |= AGG_RAW;
        }
        out.metrics.push(MetricSelectorDemand { name, labels, requires_raw_labels, aggregations });
    } else if !regex_names.is_empty() {
        out.metric_regexes.extend(regex_names);
    } else {
        out.unbounded_metric_selectors += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_aggregated_metric_and_required_labels() {
        let d = extract_query_demand(r#"sum by (service) (rate(http_requests_total{env="prod", status=~"5.."}[5m]))"#).unwrap();
        assert_eq!(d.metrics.len(), 1);
        let m = &d.metrics[0];
        assert_eq!(m.name, "http_requests_total");
        assert!(!m.requires_raw_labels);
        assert_eq!(m.labels, BTreeSet::from(["env".to_owned(), "service".to_owned(), "status".to_owned()]));
        assert_ne!(m.aggregations & AGG_SUM, 0);
        assert_ne!(m.aggregations & AGG_RATE, 0);
        assert_eq!(m.aggregations & AGG_RAW, 0);
    }

    #[test]
    fn marks_bare_and_without_selectors_as_requiring_raw_labels() {
        let bare = extract_query_demand(r#"rate(http_requests_total{env="prod"}[5m])"#).unwrap();
        assert!(bare.metrics[0].requires_raw_labels);
        assert_ne!(bare.metrics[0].aggregations & AGG_RAW, 0);

        let without = extract_query_demand(r#"sum without (pod) (rate(http_requests_total[5m]))"#).unwrap();
        assert!(without.metrics[0].requires_raw_labels);

        let topk = extract_query_demand(r#"topk(5, http_requests_total)"#).unwrap();
        assert!(topk.metrics[0].requires_raw_labels);
    }

    #[test]
    fn extracts_histogram_quantile_and_regex_and_unbounded() {
        let h = extract_query_demand(r#"histogram_quantile(0.95, sum by (le, service) (rate(http_duration_bucket[5m])))"#).unwrap();
        assert!(!h.metrics[0].requires_raw_labels);
        assert!(h.metrics[0].labels.contains("le"));
        assert!(h.metrics[0].labels.contains("service"));
        assert_ne!(h.metrics[0].aggregations & AGG_HISTOGRAM_QUANTILE, 0);

        let r = extract_query_demand(r#"sum by (instance) ({__name__=~"node_cpu_.*"})"#).unwrap();
        assert!(r.metrics.is_empty());
        assert_eq!(r.metric_regexes, vec!["node_cpu_.*"]);

        let u = extract_query_demand(r#"count({job="api"})"#).unwrap();
        assert_eq!(u.unbounded_metric_selectors, 1);
    }

    #[test]
    fn extracts_binary_vector_matching_and_label_replace() {
        let b = extract_query_demand(r#"sum by (service) (req_total) / on (service) group_left (team) sum by (service, team) (svc_info)"#).unwrap();
        assert_eq!(b.metrics.len(), 2);
        assert!(b.metrics[0].labels.contains("service"));
        assert!(!b.metrics[0].requires_raw_labels);
        assert!(b.metrics[1].labels.contains("team"));

        let lr = extract_query_demand(r#"sum by (svc) (label_replace(req_total, "svc", "$1", "app", "(.*)"))"#).unwrap();
        assert!(lr.metrics[0].labels.contains("app"));
        assert!(lr.metrics[0].labels.contains("svc"));
    }
}
