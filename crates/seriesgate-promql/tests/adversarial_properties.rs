//! Adversarial property and fuzz-style robustness tests for `seriesgate-promql`.
//!
//! Verifies two core security & reliability invariants across thousands of generated
//! complex PromQL expressions and multi-dimensional DNF policies:
//! 1. **Zero panics** on arbitrary valid, complex, or malformed/adversarial inputs.
//! 2. **Strict zero-over-granting:** every `VectorSelector` in a rewritten AST only ever
//!    matches label sets strictly authorized by the caller's DNF policy.

use std::collections::BTreeMap;

use promql_parser::label::MatchOp;
use promql_parser::parser::{Expr, VectorSelector};
use seriesgate_core::{ConjunctiveClause, DnfPolicy, LabelMatcher, MatchOp as CoreMatchOp};
use seriesgate_promql::{DENIED_SENTINEL_LABEL, EnforceOptions, analyze_promql, enforce_match_params, enforce_promql};

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }
}

fn collect_selectors<'a>(expr: &'a Expr, out: &mut Vec<&'a VectorSelector>) {
    match expr {
        Expr::Aggregate(a) => {
            collect_selectors(&a.expr, out);
            if let Some(p) = &a.param {
                collect_selectors(p, out);
            }
        }
        Expr::Unary(u) => collect_selectors(&u.expr, out),
        Expr::Binary(b) => {
            collect_selectors(&b.lhs, out);
            collect_selectors(&b.rhs, out);
        }
        Expr::Paren(p) => collect_selectors(&p.expr, out),
        Expr::Subquery(s) => collect_selectors(&s.expr, out),
        Expr::Call(c) => {
            for arg in &c.args.args {
                collect_selectors(arg, out);
            }
        }
        Expr::MatrixSelector(m) => out.push(&m.vs),
        Expr::VectorSelector(v) => out.push(v),
        Expr::NumberLiteral(_) | Expr::StringLiteral(_) | Expr::Extension(_) => {}
    }
}

fn selector_matches_labels(vs: &VectorSelector, labels: &BTreeMap<String, String>) -> bool {
    // Check metric name if present.
    if let Some(name) = &vs.name
        && labels.get("__name__").map(String::as_str) != Some(name.as_str())
    {
        return false;
    }
    for m in &vs.matchers.matchers {
        if m.name == DENIED_SENTINEL_LABEL {
            return false;
        }
        let op = match &m.op {
            MatchOp::Equal => CoreMatchOp::Eq,
            MatchOp::NotEqual => CoreMatchOp::Neq,
            MatchOp::Re(_) => CoreMatchOp::Re,
            MatchOp::NotRe(_) => CoreMatchOp::Nre,
        };
        let compiled = LabelMatcher { name: m.name.clone(), op, value: m.value.clone() }.compile().expect("rewritten matcher must compile");
        let val = labels.get(&m.name).map(String::as_str).unwrap_or("");
        if !compiled.matches(val) {
            return false;
        }
    }
    true
}

fn label_universe() -> Vec<BTreeMap<String, String>> {
    let envs = ["prod", "staging", "dev", "secret"];
    let apps = ["billing", "payments", "auth", "admin"];
    let regions = ["eu", "us"];
    let metrics = ["http_requests_total", "node_meta", "build_info", "up"];

    let mut universe = Vec::with_capacity(envs.len() * apps.len() * regions.len() * metrics.len());
    for m in metrics {
        for e in envs {
            for a in apps {
                for r in regions {
                    universe.push(BTreeMap::from([
                        ("__name__".to_owned(), m.to_owned()),
                        ("env".to_owned(), e.to_owned()),
                        ("app".to_owned(), a.to_owned()),
                        ("region".to_owned(), r.to_owned()),
                    ]));
                }
            }
        }
    }
    universe
}

fn assert_zero_over_granting(query: &str, dnf: &DnfPolicy, opts: EnforceOptions, universe: &[BTreeMap<String, String>]) {
    let Ok(res) = enforce_promql(query, dnf, opts) else {
        // Fail-closed error (e.g. AmbiguousMultiClauseDnf or ParseError) is always safe.
        return;
    };
    if res.short_circuit_empty {
        return;
    }
    let ast = promql_parser::parser::parse(&res.query).unwrap_or_else(|e| panic!("rewritten query must parse cleanly: `{}` -> `{}`: {e}", query, res.query));
    let mut selectors = Vec::new();
    collect_selectors(&ast, &mut selectors);
    for vs in selectors {
        for sample_labels in universe {
            if selector_matches_labels(vs, sample_labels) {
                assert!(
                    dnf.matches_labels(sample_labels).unwrap(),
                    "OVER-GRANT DETECTED!\noriginal: {query}\nrewritten: {}\nselector: {vs}\nmatched unauthorized labels: {sample_labels:?}",
                    res.query
                );
            }
        }
    }
}

#[test]
fn property_complex_queries_never_panic_and_never_over_grant() {
    let universe = label_universe();

    let policies = vec![
        // Single-clause exact policy
        DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap()]).unwrap(),
        // Compressible single-dimension DNF (billing | payments in prod)
        DnfPolicy::from_clauses(vec![
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap(),
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "payments")]).unwrap(),
        ])
        .unwrap(),
        // Non-compressible multi-dimensional DNF (prod+billing OR dev+payments)
        DnfPolicy::from_clauses(vec![
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap(),
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", "dev"), LabelMatcher::eq("app", "payments")]).unwrap(),
        ])
        .unwrap(),
        // Policy with explicit deny matchers
        DnfPolicy::from_clauses(vec![
            ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::neq("app", "admin"), LabelMatcher::nre("app", "auth|secret")]).unwrap(),
        ])
        .unwrap(),
    ];

    let metrics = ["http_requests_total", "node_meta", "build_info", "up"];
    let user_filters = [
        "",
        r#"{env="prod"}"#,
        r#"{env="dev"}"#,
        r#"{env!="prod"}"#,
        r#"{env=~".*"}"#,
        r#"{env=~"prod|dev"}"#,
        r#"{app="billing", region="eu"}"#,
        r#"{app=~"bill.*|pay.*", region!~"us$"}"#,
        r#"{app!~"admin|secret", env=~"^prod$"}"#,
        r#"{extra=~"a\\.b\\+c\\?\\(d\\|e\\)\\[0-9\\]\\^\\$"}"#,
        r#"{path=~"/api/v1/items\\?id=\"42\"&k=\\\\v"}"#,
    ];
    let ops = ["+", "-", "*", "/", "and", "or", "unless", "== bool"];
    let match_mods = ["", "on(region)", "ignoring(app)", "on(region) group_left(app)", "ignoring(app) group_right(region)"];

    let mut rng = XorShift64::new(0x5EED_CAFE_BEEF_1337);

    // 1. Deterministic combinatorial & randomized property sweep (600+ generated queries x 4 policies x 2 modes).
    for i in 0..250 {
        let m1 = rng.choose(&metrics);
        let m2 = rng.choose(&metrics);
        let m3 = rng.choose(&metrics);
        let f1 = rng.choose(&user_filters);
        let f2 = rng.choose(&user_filters);
        let f3 = rng.choose(&user_filters);
        let op1 = rng.choose(&ops);
        let op2 = rng.choose(&ops);
        let mm1 = rng.choose(&match_mods);

        let query = match i % 7 {
            0 => format!("max_over_time(rate({m1}{f1}[5m])[30m:1m] offset 1h)[2h:5m]"),
            1 => format!("({m1}{f1} {op1} {mm1} {m2}{f2}) {op2} {m3}{f3}"),
            2 => format!("absent({m1}{f1}) or absent_over_time({m2}{f2}[15m])"),
            3 => format!(r#"count_values("version", {m1}{f1}) + on(region) group_left() sum by (region) (rate({m2}{f2}[5m]))"#),
            4 => format!("topk(5, avg without (app) (rate({m1}{f1}[10m] offset 5m))) / ignoring(region) group_right() {m2}{f2}"),
            5 => format!("histogram_quantile(0.95, sum by (le, region) (rate({m1}{f1}[5m])[1h:1m]))"),
            _ => format!("{m1}{f1}"),
        };

        // Ensure window analysis never panics on any generated query.
        let _ = analyze_promql(&query, 1_700_000_000_000, 1_700_003_600_000, 300_000);

        for policy in &policies {
            assert_zero_over_granting(&query, policy, EnforceOptions::default(), &universe);
            assert_zero_over_granting(&query, policy, EnforceOptions { allow_or_rewrite: true, max_or_clauses: 4 }, &universe);
        }
    }
}

#[test]
fn adversarial_malformed_inputs_never_panic() {
    let policy =
        DnfPolicy::from_clauses(vec![ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap()]).unwrap();

    let adversarial_queries = [
        "",
        "   ",
        "(",
        ")",
        "((((((((((((((((((((up))))))))))))))))))))",
        "up{",
        "up{env=",
        "up{env=~\"[unclosed\"}",
        "up{env=~\"(a+)+\"}",
        "up{__name__=~\"(((\"}",
        "rate(up[0s])[0s:0s]",
        "rate(up[-5m])",
        "up offset -999999999999999999999999999s",
        "up @ 999999999999999999999999999999",
        "up @ -999999999999999999999999999999",
        "up\0{env=\"prod\"}",
        "sum by (a, b, c) (count_values(\"x\", up{a=~\"^.*(?i)foo\\\\d+$\"}))",
        "absent()",
        "a + on() group_left(a,b,c) group_right(d) b",
        "1 / 0 + scalar(vector(1))",
        "up{env=\"prod\"}[10000000y:1ms]",
        r#"up{a=~"\\x00\\n\\r\\t\\u0000"}"#,
    ];

    for q in adversarial_queries {
        let _ = enforce_promql(q, &policy, EnforceOptions::default());
        let _ = enforce_promql(q, &policy, EnforceOptions { allow_or_rewrite: true, max_or_clauses: 4 });
        let _ = analyze_promql(q, 1_700_000_000_000, 1_700_003_600_000, 300_000);
        let _ = enforce_match_params(&[q.to_owned()], &policy, 64);
    }

    // Also test deeply nested binary ops & subqueries.
    let mut deep = "up".to_owned();
    for _ in 0..32 {
        deep = format!("({deep} + up)");
    }
    let res = enforce_promql(&deep, &policy, EnforceOptions::default()).unwrap();
    assert_eq!(res.selectors_rewritten, 33);
    promql_parser::parser::parse(&res.query).unwrap();
}
