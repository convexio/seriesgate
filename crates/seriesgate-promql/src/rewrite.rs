//! AST-level PromQL LBAC matcher enforcement with zero over-granting.

use promql_parser::label::{MatchOp as ParserMatchOp, Matcher as ParserMatcher, Matchers as ParserMatchers};
use promql_parser::parser::token::{T_EQL, T_EQL_REGEX, T_LOR, T_NEQ, T_NEQ_REGEX, TokenType};
use promql_parser::parser::{BinaryExpr, Expr, ParenExpr, VectorSelector};
use seriesgate_core::{ConjunctiveClause, DnfPolicy, LabelMatcher, MatchOp, PruneOutcome};

use crate::PromqlError;

/// Sentinel label injected when a selector is proven unreachable inside a compound expression
/// (e.g. `absent(metric)` or one branch of a binary operation).
pub const DENIED_SENTINEL_LABEL: &str = "__seriesgate_denied__";

/// Controls AST enforcement behavior on multi-dimensional disjunctive policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnforceOptions {
    /// When `true`, bare instant-vector selectors outside range/subquery/non-distributive calls
    /// may be rewritten as `(sel{c1} or sel{c2})` up to `max_or_clauses`.
    /// Defaults to `false` (strict fail-closed).
    pub allow_or_rewrite: bool,
    /// Maximum disjunctive clauses allowed when `allow_or_rewrite` is enabled.
    pub max_or_clauses: usize,
}

impl Default for EnforceOptions {
    fn default() -> Self {
        Self { allow_or_rewrite: false, max_or_clauses: 8 }
    }
}

/// Outcome of rewriting a PromQL expression under a [`DnfPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforceResult {
    /// Rewritten PromQL expression string ready to forward upstream.
    pub query: String,
    /// True when the entire expression has zero reachable series and no `absent*` semantics,
    /// allowing the proxy to short-circuit with an empty result without hitting Thanos.
    pub short_circuit_empty: bool,
    /// Number of `VectorSelector` nodes rewritten.
    pub selectors_rewritten: usize,
}

/// Parse and enforce `dnf` onto every `VectorSelector` inside `query`.
pub fn enforce_promql(query: &str, dnf: &DnfPolicy, opts: EnforceOptions) -> Result<EnforceResult, PromqlError> {
    let mut expr = promql_parser::parser::parse(query).map_err(PromqlError::Parse)?;
    let mut ctx = RewriteCtx { dnf, opts, selectors_rewritten: 0, any_reachable: false, has_absent_like: false, has_literal_value: false };

    ctx.rewrite_expr(&mut expr, true)?;

    let short_circuit_empty = ctx.selectors_rewritten > 0 && !ctx.any_reachable && !ctx.has_absent_like && !ctx.has_literal_value;

    Ok(EnforceResult { query: expr.to_string(), short_circuit_empty, selectors_rewritten: ctx.selectors_rewritten })
}

struct RewriteCtx<'a> {
    dnf: &'a DnfPolicy,
    opts: EnforceOptions,
    selectors_rewritten: usize,
    any_reachable: bool,
    has_absent_like: bool,
    has_literal_value: bool,
}

impl RewriteCtx<'_> {
    /// `allow_or_here` is `true` only when replacing a `VectorSelector` with `(vs1 or vs2)`
    /// preserves exact PromQL semantics (never inside `MatrixSelector`, `SubqueryExpr`, or `absent*`).
    fn rewrite_expr(&mut self, expr: &mut Expr, allow_or_here: bool) -> Result<(), PromqlError> {
        match expr {
            Expr::VectorSelector(vs) => {
                if let Some(replacement) = self.rewrite_vector_selector(vs, allow_or_here)? {
                    *expr = replacement;
                }
                Ok(())
            }
            Expr::MatrixSelector(ms) => {
                // PromQL forbids `or` inside a matrix selector `rate((a or b)[5m])`.
                self.rewrite_vector_selector(&mut ms.vs, false)?;
                Ok(())
            }
            Expr::Subquery(sq) => self.rewrite_expr(&mut sq.expr, false),
            Expr::Aggregate(agg) => {
                if let Some(param) = &mut agg.param {
                    self.rewrite_expr(param, false)?;
                }
                self.rewrite_expr(&mut agg.expr, false)
            }
            Expr::Unary(u) => self.rewrite_expr(&mut u.expr, false),
            Expr::Binary(b) => {
                self.rewrite_expr(&mut b.lhs, false)?;
                self.rewrite_expr(&mut b.rhs, false)
            }
            Expr::Paren(p) => self.rewrite_expr(&mut p.expr, allow_or_here),
            Expr::Call(c) => {
                if matches!(c.func.name, "absent" | "absent_over_time" | "vector" | "scalar" | "time" | "pi") {
                    self.has_absent_like = true;
                }
                for arg in &mut c.args.args {
                    self.rewrite_expr(arg, false)?;
                }
                Ok(())
            }
            Expr::NumberLiteral(_) | Expr::StringLiteral(_) => {
                self.has_literal_value = true;
                Ok(())
            }
            Expr::Extension(_) => Err(PromqlError::UnsupportedSyntax("custom PromQL AST extension nodes are not supported".to_owned())),
        }
    }

    /// Rewrites `vs` in place for `Unrestricted` / `Empty` / `Single`, or returns `Some(Expr)`
    /// when opt-in `or` expansion is permitted and applied.
    fn rewrite_vector_selector(&mut self, vs: &mut VectorSelector, allow_or_here: bool) -> Result<Option<Expr>, PromqlError> {
        if !vs.matchers.or_matchers.is_empty() {
            return Err(PromqlError::UnsupportedSyntax("non-standard inline 'or' label matchers inside {} are not permitted".to_owned()));
        }

        self.selectors_rewritten += 1;
        let user_matchers = extract_user_matchers(vs)?;

        match self.dnf.prune_for_selector(&user_matchers)? {
            PruneOutcome::Unrestricted => {
                self.any_reachable = true;
                Ok(None)
            }
            PruneOutcome::Empty => {
                inject_denied_sentinel(vs);
                Ok(None)
            }
            PruneOutcome::Single(clause) => {
                self.any_reachable = true;
                inject_clause(vs, &clause)?;
                Ok(None)
            }
            PruneOutcome::Disjunctive { clauses, distinguishing_labels } => {
                if self.opts.allow_or_rewrite && allow_or_here && clauses.len() <= self.opts.max_or_clauses {
                    self.any_reachable = true;
                    let expanded = build_or_chain(vs, &clauses)?;
                    Ok(Some(expanded))
                } else {
                    Err(PromqlError::AmbiguousMultiScope { distinguishing_labels })
                }
            }
        }
    }
}

pub(crate) fn extract_user_matchers(vs: &VectorSelector) -> Result<Vec<LabelMatcher>, PromqlError> {
    let mut out = Vec::with_capacity(vs.matchers.matchers.len() + usize::from(vs.name.is_some()));
    let mut has_exact_name = false;

    for m in &vs.matchers.matchers {
        let converted = from_parser_matcher(m)?;
        if converted.name == "__name__" && converted.op == MatchOp::Eq && vs.name.as_deref() == Some(converted.value.as_str()) {
            has_exact_name = true;
        }
        out.push(converted);
    }

    if let Some(name) = &vs.name
        && !has_exact_name
    {
        out.push(LabelMatcher::eq("__name__", name));
    }

    Ok(out)
}

pub(crate) fn from_parser_matcher(m: &ParserMatcher) -> Result<LabelMatcher, PromqlError> {
    let op = match m.op {
        ParserMatchOp::Equal => MatchOp::Eq,
        ParserMatchOp::NotEqual => MatchOp::Neq,
        ParserMatchOp::Re(_) => MatchOp::Re,
        ParserMatchOp::NotRe(_) => MatchOp::Nre,
    };
    Ok(LabelMatcher::new(m.name.clone(), op, m.value.clone())?)
}

pub(crate) fn to_parser_matcher(m: &LabelMatcher) -> Result<ParserMatcher, PromqlError> {
    let token = match m.op {
        MatchOp::Eq => T_EQL,
        MatchOp::Neq => T_NEQ,
        MatchOp::Re => T_EQL_REGEX,
        MatchOp::Nre => T_NEQ_REGEX,
    };
    ParserMatcher::new_matcher(token, m.name.clone(), m.value.clone()).map_err(PromqlError::Parse)
}

fn inject_clause(vs: &mut VectorSelector, clause: &ConjunctiveClause) -> Result<(), PromqlError> {
    for policy_m in clause.matchers() {
        // When `vs.name` pins a literal metric name (e.g. `up{...}`), `prune_for_selector`
        // has already verified that `vs.name` satisfies every `__name__` matcher in `clause`.
        // PromQL forbids specifying both a leading metric name and a `__name__` matcher inside `{}`.
        if policy_m.name == "__name__" && vs.name.is_some() {
            continue;
        }
        let pm = to_parser_matcher(policy_m)?;
        if !vs.matchers.matchers.contains(&pm) {
            vs.matchers.matchers.push(pm);
        }
    }
    Ok(())
}

fn inject_denied_sentinel(vs: &mut VectorSelector) {
    let sentinel = ParserMatcher::new(ParserMatchOp::Equal, DENIED_SENTINEL_LABEL, "1");
    if !vs.matchers.matchers.contains(&sentinel) {
        vs.matchers.matchers.push(sentinel);
    }
}

fn build_or_chain(base: &VectorSelector, clauses: &[ConjunctiveClause]) -> Result<Expr, PromqlError> {
    let mut iter = clauses.iter();
    let first = iter.next().expect("disjunctive always has >= 2 clauses");
    let mut first_vs = base.clone();
    inject_clause(&mut first_vs, first)?;
    let mut acc = Expr::VectorSelector(first_vs);

    for clause in iter {
        let mut next_vs = base.clone();
        inject_clause(&mut next_vs, clause)?;
        acc = Expr::Binary(BinaryExpr { op: TokenType::new(T_LOR), lhs: Box::new(acc), rhs: Box::new(Expr::VectorSelector(next_vs)), modifier: None });
    }

    Ok(Expr::Paren(ParenExpr { expr: Box::new(acc) }))
}

/// Format a list of `LabelMatcher`s as a Prometheus `match[]` selector string.
pub(crate) fn format_matchers_selector(matchers: &[LabelMatcher]) -> Result<String, PromqlError> {
    let mut parsed = Vec::with_capacity(matchers.len());
    for m in matchers {
        parsed.push(to_parser_matcher(m)?);
    }
    let vs = VectorSelector { name: None, matchers: ParserMatchers::new(parsed), offset: None, at: None };
    Ok(vs.to_string())
}
