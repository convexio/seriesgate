use seriesgate_core::{CallerClass, Config, EndpointKind, route_mismatch};
use seriesgate_promql::{Dispatch, PlanError, QueryInput, plan_query};

fn config() -> Config {
    Config::from_toml_str(
        r#"
[pools.ops]
url = "http://ops:9090"
[pools.clients]
url = "http://clients:9090"
[[routes]]
name = "tenant"
when = { tenant_regexes = ["client-.*"] }
pool = "clients"
[[routes]]
name = "fallback"
pool = "ops"
when = {}
[[policies]]
name = "workstations"
groups = ["client"]
allow = [{tenant_id = "client-a"}]
[[policies]]
name = "hosts"
groups = ["vm"]
allow = [{tenant_id = "vm"}]
[global_deny]
__name__ = "!~internal_.*"
[guardrails]
max_query_points = 3
reject_unbounded_metric_regex = true
"#,
    )
    .unwrap()
}

fn input() -> QueryInput {
    QueryInput {
        caller: CallerClass::Interactive,
        endpoint: EndpointKind::QueryRange,
        now_ms: 600_000,
        start_ms: Some(480_000),
        end_ms: Some(600_000),
        step_ms: Some(60_000),
        lookback_ms: None,
    }
}

#[test]
fn route_requires_every_tenant_and_a_nonempty_hint() {
    let cfg = config();
    for (groups, expected) in [(vec!["client"], "clients"), (vec!["vm"], "ops"), (vec!["client", "vm"], "ops")] {
        let groups: Vec<_> = groups.into_iter().map(String::from).collect();
        let access = cfg.resolve_access_for_groups(&groups).unwrap();
        let plan = plan_query(&cfg, &access, "up", input()).unwrap();
        assert_eq!(route_mismatch(&cfg.routes[0], &plan.context), (expected == "ops").then_some("tenant_regexes"));
        let Dispatch::Single(route) = plan.dispatch else { panic!("{plan:?}") };
        assert_eq!(route.pool, expected);
        let reversed = cfg.resolve_access_for_groups(&groups.into_iter().rev().collect::<Vec<_>>()).unwrap();
        assert_eq!(access.dnf.canonical_hash(), reversed.dnf.canonical_hash());
        assert!(matches!(plan_query(&cfg, &access, "internal_key", input()).unwrap().dispatch, Dispatch::Empty));
    }
    let access = cfg.resolve_access_for_groups(&[]).unwrap();
    let plan = plan_query(&cfg, &access, "up", input()).unwrap();
    assert_eq!(route_mismatch(&cfg.routes[0], &plan.context), Some("tenant_regexes"));
    assert!(matches!(plan.dispatch, Dispatch::Empty));
    assert!(matches!(plan_query(&cfg, &access, "absent(up)", input()).unwrap().dispatch, Dispatch::Single(_)));
}

#[test]
fn point_limit_includes_both_ends_and_missing_fields_are_invalid() {
    let mut cfg = config();
    let access = cfg.resolve_access_for_groups(&["vm".to_owned()]).unwrap();
    let plan = |request| plan_query(&cfg, &access, "up", request);
    assert!(plan(input()).is_ok());
    assert!(matches!(plan(QueryInput { start_ms: Some(420_000), ..input() }), Err(PlanError::Limit(_))));
    for step_ms in [Some(0), None] {
        assert!(matches!(plan(QueryInput { step_ms, ..input() }), Err(PlanError::BadData(_))));
    }
    assert!(matches!(plan(QueryInput { end_ms: Some(0), ..input() }), Err(PlanError::BadData(_))));
    assert!(matches!(plan_query(&cfg, &access, r#"{__name__=~".+"}"#, input()), Err(PlanError::Limit(_))));
    cfg.routes.pop();
    assert!(matches!(plan_query(&cfg, &access, "up", input()).unwrap().dispatch, Dispatch::NoRoute(_)));
    assert!(cfg.resolve_alert_access(None).unwrap().is_none());
    cfg.auth.alerting.allow_unscoped = true;
    assert!(cfg.resolve_alert_access(None).unwrap().unwrap().dnf.is_unrestricted());
    assert!(cfg.resolve_alert_access(Some("unknown")).unwrap().unwrap().dnf.is_deny_all());
}

#[test]
fn incompatible_regex_grants_are_rejected_before_routing() {
    let mut cfg = config();
    cfg.policies[0].allow[0].insert("tenant_id".into(), "=~client-a|client-b".into());
    let access = cfg.resolve_access_for_groups(&["client".into(), "vm".into()]).unwrap();
    let plan = plan_query(&cfg, &access, "up", input()).unwrap();
    assert_eq!(plan.context.tenants, ["client-a", "client-b", "vm"]);
    assert!(matches!(plan.dispatch, Dispatch::Rejected(_)));
    assert!(plan.rewritten_query.is_none());
}
