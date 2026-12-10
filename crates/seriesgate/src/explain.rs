//! Dry-run `seriesgate explain` evaluator for policy debugging and routing verification.

use serde::Serialize;
use seriesgate_core::{CallerClass, Config, EndpointKind, QueryContext, classify_route};
use seriesgate_promql::{EnforceOptions, analyze_promql, enforce_promql};

use crate::api::extract_policy_tenants;
use crate::params::{now_unix_ms, parse_prom_duration_ms, parse_prom_timestamp_ms};
use crate::split::{SplitPlan, plan_range_split};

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
    let q_end_ms = match &req.end {
        Some(raw) => parse_prom_timestamp_ms(raw)?,
        None => now_ms,
    };
    let q_start_ms = match &req.start {
        Some(raw) => parse_prom_timestamp_ms(raw)?,
        None => q_end_ms,
    };
    let lookback_ms = match &req.lookback_delta {
        Some(raw) => parse_prom_duration_ms(raw)? as i64,
        None => 300_000,
    };

    let step_ms = if let Some(step_raw) = &req.step {
        let ms = parse_prom_duration_ms(step_raw)?;
        if ms == 0 {
            return Err("step must be greater than zero".to_owned());
        }
        ms
    } else {
        0
    };

    let access = match req.caller {
        CallerClass::Interactive => cfg.resolve_access_for_groups(&req.groups).map_err(|err| err.to_string())?,
        CallerClass::Alerting => match &req.folder {
            Some(folder) => cfg.resolve_access_for_folder(folder).map_err(|err| err.to_string())?,
            None => {
                return Err("alerting explain requires --folder <X-Rule-Folder>".to_owned());
            }
        },
    };

    let window = analyze_promql(&req.query, q_start_ms, q_end_ms, lookback_ms).map_err(|err| err.to_string())?;
    let opts = EnforceOptions { allow_or_rewrite: cfg.guardrails.allow_or_rewrite, max_or_clauses: cfg.guardrails.max_or_clauses };

    let (rewritten_query, short_circuit_empty, rbac_error) = match enforce_promql(&req.query, &access.dnf, opts) {
        Ok(res) => (Some(res.query), res.short_circuit_empty, None),
        Err(err) => (None, false, Some(err.to_string())),
    };

    let ctx = QueryContext {
        caller: req.caller,
        endpoint: req.endpoint,
        now_ms,
        effective_min_ms: window.min_time_ms,
        effective_max_ms: window.max_time_ms,
        tenants: extract_policy_tenants(&access.dnf),
    };

    let split_plan = plan_range_split(cfg, req.caller, req.endpoint, q_start_ms, q_end_ms, step_ms, now_ms, &window);

    let (matched_route, chosen_pool, chosen_pool_url, route_error) = match classify_route(cfg, &ctx) {
        Ok(rule) => {
            let url = cfg.pools.get(&rule.pool).map(|p| p.url.clone());
            (Some(rule.name.clone()), Some(rule.pool.clone()), url, None)
        }
        Err(err) => (None, None, None, Some(err.to_string())),
    };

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
