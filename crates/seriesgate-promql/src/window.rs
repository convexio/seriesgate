//! PromQL AST effective time-range and guardrail analysis.
//!
//! Computes the true `[min_time_ms, max_time_ms]` sample window required by a PromQL
//! expression, accounting for `MatrixSelector` ranges, nested `SubqueryExpr` ranges/offsets,
//! `VectorSelector` positive and negative `offset` modifiers, `@` modifiers (`@ start()`,
//! `@ end()`, `@ <timestamp>`), and `lookback_delta`.

use std::time::{Duration, SystemTime};

use promql_parser::label::MatchOp as ParserMatchOp;
use promql_parser::parser::{AtModifier, Expr, Offset, VectorSelector};

/// Effective fetch bounds and guardrail signals extracted from a PromQL AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveWindow {
    /// Earliest Unix timestamp (ms) that Thanos may need to scan.
    pub min_time_ms: i64,
    /// Latest Unix timestamp (ms) that Thanos may need to scan.
    pub max_time_ms: i64,
    /// Largest individual range/subquery duration encountered (ms).
    pub max_range_ms: u64,
    /// Total number of `VectorSelector` nodes in the AST.
    pub selector_count: usize,
    /// True if any selector uses an unbounded regex on `__name__` (e.g. `.*` or `.+`)
    /// with no other selective matcher.
    pub has_unbounded_metric_regex: bool,
}

impl EffectiveWindow {
    /// Total effective span in milliseconds (clamped at 0).
    pub fn span_ms(&self) -> u64 {
        self.max_time_ms.saturating_sub(self.min_time_ms).max(0) as u64
    }
}

/// Analyze a parsed PromQL AST over `[query_start_ms, query_end_ms]` with `lookback_delta_ms`.
pub fn analyze_expr(expr: &Expr, query_start_ms: i64, query_end_ms: i64, lookback_delta_ms: i64) -> EffectiveWindow {
    let mut state = AnalysisState {
        root_start_ms: query_start_ms,
        root_end_ms: query_end_ms,
        lookback_delta_ms: lookback_delta_ms.max(0),
        min_time_ms: None,
        max_time_ms: None,
        max_range_ms: 0,
        selector_count: 0,
        has_unbounded_metric_regex: false,
    };

    state.visit(expr, query_start_ms, query_end_ms);

    let min_time_ms = state.min_time_ms.unwrap_or_else(|| query_start_ms.saturating_sub(state.lookback_delta_ms));
    let max_time_ms = state.max_time_ms.unwrap_or(query_end_ms);

    EffectiveWindow {
        min_time_ms,
        max_time_ms,
        max_range_ms: state.max_range_ms,
        selector_count: state.selector_count,
        has_unbounded_metric_regex: state.has_unbounded_metric_regex,
    }
}

struct AnalysisState {
    root_start_ms: i64,
    root_end_ms: i64,
    lookback_delta_ms: i64,
    min_time_ms: Option<i64>,
    max_time_ms: Option<i64>,
    max_range_ms: u64,
    selector_count: usize,
    has_unbounded_metric_regex: bool,
}

impl AnalysisState {
    fn record_bounds(&mut self, min_ms: i64, max_ms: i64) {
        self.min_time_ms = Some(self.min_time_ms.map_or(min_ms, |cur| cur.min(min_ms)));
        self.max_time_ms = Some(self.max_time_ms.map_or(max_ms, |cur| cur.max(max_ms)));
    }

    fn apply_modifiers(&self, start_ms: i64, end_ms: i64, at: &Option<AtModifier>, offset: &Option<Offset>) -> (i64, i64) {
        let (mut s, mut e) = match at {
            Some(AtModifier::Start) => (self.root_start_ms, self.root_start_ms),
            Some(AtModifier::End) => (self.root_end_ms, self.root_end_ms),
            Some(AtModifier::At(ts)) => {
                let t = system_time_to_ms(*ts);
                (t, t)
            }
            None => (start_ms, end_ms),
        };

        if let Some(off) = offset {
            match off {
                Offset::Pos(dur) => {
                    let d = duration_to_ms_i64(*dur);
                    s = s.saturating_sub(d);
                    e = e.saturating_sub(d);
                }
                Offset::Neg(dur) => {
                    let d = duration_to_ms_i64(*dur);
                    s = s.saturating_add(d);
                    e = e.saturating_add(d);
                }
            }
        }
        (s, e)
    }

    fn inspect_selector(&mut self, vs: &VectorSelector, start_ms: i64, end_ms: i64, extra_range_ms: i64) {
        self.selector_count += 1;
        if is_unbounded_metric_selector(vs) {
            self.has_unbounded_metric_regex = true;
        }
        let (s, e) = self.apply_modifiers(start_ms, end_ms, &vs.at, &vs.offset);
        let effective_min = s.saturating_sub(extra_range_ms);
        self.record_bounds(effective_min, e);
    }

    fn visit(&mut self, expr: &Expr, start_ms: i64, end_ms: i64) {
        match expr {
            Expr::VectorSelector(vs) => {
                self.inspect_selector(vs, start_ms, end_ms, self.lookback_delta_ms);
            }
            Expr::MatrixSelector(ms) => {
                let range_u64 = duration_to_ms_u64(ms.range);
                self.max_range_ms = self.max_range_ms.max(range_u64);
                let range_i64 = duration_to_ms_i64(ms.range);
                self.inspect_selector(&ms.vs, start_ms, end_ms, range_i64);
            }
            Expr::Subquery(sq) => {
                let range_u64 = duration_to_ms_u64(sq.range);
                self.max_range_ms = self.max_range_ms.max(range_u64);
                let (s, e) = self.apply_modifiers(start_ms, end_ms, &sq.at, &sq.offset);
                let inner_start = s.saturating_sub(duration_to_ms_i64(sq.range));
                self.visit(&sq.expr, inner_start, e);
            }
            Expr::Aggregate(agg) => {
                if let Some(param) = &agg.param {
                    self.visit(param, start_ms, end_ms);
                }
                self.visit(&agg.expr, start_ms, end_ms);
            }
            Expr::Unary(u) => self.visit(&u.expr, start_ms, end_ms),
            Expr::Binary(b) => {
                self.visit(&b.lhs, start_ms, end_ms);
                self.visit(&b.rhs, start_ms, end_ms);
            }
            Expr::Paren(p) => self.visit(&p.expr, start_ms, end_ms),
            Expr::Call(c) => {
                for arg in &c.args.args {
                    self.visit(arg, start_ms, end_ms);
                }
            }
            Expr::NumberLiteral(_) | Expr::StringLiteral(_) => {}
            Expr::Extension(ext) => {
                for child in ext.expr.children() {
                    self.visit(child, start_ms, end_ms);
                }
            }
        }
    }
}

fn is_unbounded_metric_selector(vs: &VectorSelector) -> bool {
    if vs.name.is_some() {
        return false;
    }
    let mut has_broad_name_re = false;
    let mut has_other_selective = false;
    for m in &vs.matchers.matchers {
        if m.name == "__name__" {
            if matches!(m.op, ParserMatchOp::Re(_)) && matches!(m.value.as_str(), ".*" | ".+") {
                has_broad_name_re = true;
            }
        } else if !m.is_match("") {
            has_other_selective = true;
        }
    }
    has_broad_name_re && !has_other_selective
}

fn duration_to_ms_u64(dur: Duration) -> u64 {
    dur.as_millis().min(u64::MAX as u128) as u64
}

fn duration_to_ms_i64(dur: Duration) -> i64 {
    dur.as_millis().min(i64::MAX as u128) as i64
}

fn system_time_to_ms(ts: SystemTime) -> i64 {
    match ts.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => duration_to_ms_i64(d),
        Err(err) => -(duration_to_ms_i64(err.duration())),
    }
}
