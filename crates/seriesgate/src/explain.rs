//! Dry-run `seriesgate explain` evaluator for policy debugging and routing verification.

use serde::Serialize;
use seriesgate_core::{CallerClass, Config, EndpointKind};
use seriesgate_promql::{Dispatch, QueryInput, plan_query};

use crate::params::{now_unix_ms, parse_prom_duration_ms, parse_prom_timestamp_ms};
use crate::split::SplitPlan;

/// Inputs to `seriesgate explain`.
#[derive(Debug, Clone)]
pub struct ExplainRequest {
    pub caller: CallerClass,
    pub groups: Vec<String>,
    pub folder: Option<String>,
    pub endpoint: EndpointKind,
    pub query: String,
    pub start: Option<String>,
    pub end: Option<String>,
    pub step: Option<String>,
    pub lookback_delta: Option<String>,
    pub now: Option<String>,
}

/// Structured dry-run explanation output.
#[derive(Debug, Clone, Serialize)]
pub struct ExplainReport {
    pub caller: CallerClass,
    pub matched_policies: Vec<String>,
    pub admin_endpoints: bool,
    pub unrestricted: bool,
    pub deny_all: bool,
    pub dnf_clauses: Vec<String>,
    pub thanos_tenant_hash: String,
    pub rewritten_query: Option<String>,
    pub short_circuit_empty: bool,
    pub rbac_error: Option<String>,
    pub effective_min_ms: i64,
    pub effective_max_ms: i64,
    pub effective_age_ms: u64,
    pub effective_span_ms: u64,
    pub has_unbounded_metric_regex: bool,
    pub matched_route: Option<String>,
    pub chosen_pool: Option<String>,
    pub chosen_pool_url: Option<String>,
    pub split_plan: Option<SplitPlan>,
    pub route_error: Option<String>,
}

/// Evaluate LBAC rewriting, AST effective time window, and pool routing without executing upstream queries.
pub fn explain_query(cfg: &Config, req: &ExplainRequest) -> Result<ExplainReport, String> {
    let now_ms = match &req.now {
        Some(raw) => parse_prom_timestamp_ms(raw)?,
        None => now_unix_ms(),
    };
    let access = match req.caller {
        CallerClass::Interactive => cfg.resolve_access_for_groups(&req.groups).map_err(|err| err.to_string())?,
        CallerClass::Alerting => {
            cfg.resolve_alert_access(req.folder.as_deref()).map_err(|err| err.to_string())?.ok_or("alerting explain requires --folder <X-Rule-Folder>")?
        }
    };
    let input = QueryInput {
        caller: req.caller,
        endpoint: req.endpoint,
        now_ms,
        start_ms: req.start.as_deref().map(parse_prom_timestamp_ms).transpose()?,
        end_ms: req.end.as_deref().map(parse_prom_timestamp_ms).transpose()?,
        step_ms: req.step.as_deref().map(parse_prom_duration_ms).transpose()?,
        lookback_ms: req.lookback_delta.as_deref().map(parse_prom_duration_ms).transpose()?.map(|v| v as i64),
    };
    let plan = plan_query(cfg, &access, &req.query, input).map_err(|err| err.to_string())?;
    let ctx = plan.context;
    let window = plan.window;
    let rewritten_query = plan.rewritten_query;
    let mut matched_route = None;
    let mut chosen_pool = None;
    let mut chosen_pool_url = None;
    let mut split_plan = None;
    let mut route_error = None;
    let mut rbac_error = None;
    let mut short_circuit_empty = false;
    match plan.dispatch {
        Dispatch::Single(rule) => {
            matched_route = Some(rule.name.clone());
            chosen_pool = Some(rule.pool.clone());
            chosen_pool_url = cfg.pools.get(&rule.pool).map(|p| p.url.clone());
        }
        Dispatch::Empty => short_circuit_empty = true,
        Dispatch::Rejected(err) => rbac_error = Some(err.to_string()),
        Dispatch::Split(plan) => split_plan = Some(plan),
        Dispatch::NoRoute(err) => route_error = Some(err.to_string()),
    }
    Ok(ExplainReport {
        caller: req.caller,
        matched_policies: access.matched_policy_names,
        admin_endpoints: access.admin_endpoints,
        unrestricted: access.dnf.is_unrestricted(),
        deny_all: access.dnf.is_deny_all(),
        dnf_clauses: access.dnf.clauses().iter().map(|c| c.to_promql_selector()).collect(),
        thanos_tenant_hash: access.dnf.canonical_hash(),
        rewritten_query,
        short_circuit_empty,
        rbac_error,
        effective_min_ms: window.min_time_ms,
        effective_max_ms: window.max_time_ms,
        effective_age_ms: ctx.effective_age_ms(),
        effective_span_ms: ctx.effective_span_ms(),
        has_unbounded_metric_regex: window.has_unbounded_metric_regex,
        matched_route,
        chosen_pool,
        chosen_pool_url,
        split_plan,
        route_error,
    })
}

/// Format an [`ExplainReport`] for human-readable terminal output.
pub fn format_explain_text(report: &ExplainReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("caller:              {:?}\n", report.caller));
    out.push_str(&format!(
        "matched_policies:    {}\n",
        if report.matched_policies.is_empty() { "<none>".to_owned() } else { report.matched_policies.join(", ") }
    ));
    out.push_str(&format!("admin_endpoints:     {}\n", report.admin_endpoints));
    let scope = if report.unrestricted {
        "<unrestricted>".to_owned()
    } else if report.deny_all {
        "<deny_all>".to_owned()
    } else {
        report.dnf_clauses.join(" OR ")
    };
    out.push_str(&format!("dnf_policy:          {scope}\n"));
    out.push_str(&format!("thanos_tenant_hash:  {}\n", report.thanos_tenant_hash));
    if let Some(q) = &report.rewritten_query {
        out.push_str(&format!("rewritten_query:     {q}\n"));
        out.push_str(&format!("short_circuit_empty: {}\n", report.short_circuit_empty));
    }
    if let Some(err) = &report.rbac_error {
        out.push_str(&format!("rbac_error:          {err}\n"));
    }
    out.push_str(&format!(
        "effective_window:    [{} .. {}] (age={}ms, span={}ms)\n",
        report.effective_min_ms, report.effective_max_ms, report.effective_age_ms, report.effective_span_ms
    ));
    if let Some(route) = &report.matched_route {
        out.push_str(&format!(
            "route -> pool:       {} -> {} ({})\n",
            route,
            report.chosen_pool.as_deref().unwrap_or(""),
            report.chosen_pool_url.as_deref().unwrap_or("")
        ));
    } else if let Some(err) = &report.route_error {
        out.push_str(&format!("route_error:         {err}\n"));
    }
    out
}
