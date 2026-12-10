//! Response-filtered endpoints (`/api/v1/metadata`, `/api/v1/rules`, `/api/v1/alerts`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use seriesgate_core::{DnfPolicy, EndpointKind, QueryContext, classify_route};
use seriesgate_identity::PeerIdentity;

use crate::api::{authenticate_and_resolve, empty_object_response, endpoint_label, extract_policy_tenants, prom_error, send_to_pool, upstream_to_response};
use crate::params::{ParamMap, now_unix_ms};
use crate::state::AppState;

pub async fn handle_metadata(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    let started = Instant::now();
    let runtime = state.runtime();
    let caller = match authenticate_and_resolve(&state, &runtime, &headers, peer.as_deref()).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if caller.access.dnf.is_deny_all() {
        state.metrics.inc_rbac("short_circuit");
        state.metrics.observe_request(endpoint_label(EndpointKind::Metadata), "short_circuit", StatusCode::OK, started.elapsed().as_secs_f64());
        return empty_object_response();
    }

    let now_ms = now_unix_ms();
    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint: EndpointKind::Metadata,
        now_ms,
        effective_min_ms: now_ms,
        effective_max_ms: now_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };
    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    let params = ParamMap::from_request(&Method::GET, uri.query(), &[]);
    let upstream = match send_to_pool(&state, &runtime, &Method::GET, "/api/v1/metadata", params, EndpointKind::Metadata, route, &caller, 0, 0, started).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    if !upstream.status.is_success() || caller.access.dnf.is_unrestricted() {
        state.metrics.inc_rbac("allow");
        return upstream_to_response(upstream);
    }

    let mut payload: Value = match serde_json::from_slice(&upstream.body) {
        Ok(v) => v,
        Err(err) => return prom_error(StatusCode::BAD_GATEWAY, "internal", format!("invalid JSON from upstream /api/v1/metadata: {err}")),
    };

    if let Some(data_map) = payload.get_mut("data").and_then(Value::as_object_mut) {
        let mut filtered = serde_json::Map::new();
        for (metric, meta) in std::mem::take(data_map) {
            match caller.access.dnf.matches_metric_name(&metric) {
                Ok(true) => {
                    filtered.insert(metric, meta);
                }
                Ok(false) => {}
                Err(err) => return prom_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", err.to_string()),
            }
        }
        *data_map = filtered;
    }

    state.metrics.inc_rbac("allow");
    (upstream.status, [(header::CONTENT_TYPE, "application/json")], payload.to_string()).into_response()
}

pub async fn handle_alerts(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    let started = Instant::now();
    let runtime = state.runtime();
    let caller = match authenticate_and_resolve(&state, &runtime, &headers, peer.as_deref()).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if caller.access.dnf.is_deny_all() {
        state.metrics.inc_rbac("short_circuit");
        let body = json!({"status": "success", "data": {"alerts": []}}).to_string();
        return (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    }

    let now_ms = now_unix_ms();
    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint: EndpointKind::Alerts,
        now_ms,
        effective_min_ms: now_ms,
        effective_max_ms: now_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };
    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    let params = ParamMap::from_request(&Method::GET, uri.query(), &[]);
    let upstream = match send_to_pool(&state, &runtime, &Method::GET, "/api/v1/alerts", params, EndpointKind::Alerts, route, &caller, 0, 0, started).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    if !upstream.status.is_success() || caller.access.dnf.is_unrestricted() {
        state.metrics.inc_rbac("allow");
        return upstream_to_response(upstream);
    }

    let mut payload: Value = match serde_json::from_slice(&upstream.body) {
        Ok(v) => v,
        Err(err) => return prom_error(StatusCode::BAD_GATEWAY, "internal", format!("invalid JSON from upstream /api/v1/alerts: {err}")),
    };

    if let Some(alerts) = payload.get_mut("data").and_then(|d| d.get_mut("alerts")).and_then(Value::as_array_mut) {
        let mut kept = Vec::new();
        for alert in std::mem::take(alerts) {
            let labels = extract_json_labels(alert.get("labels"));
            if caller.access.dnf.matches_labels(&labels).unwrap_or(false) {
                kept.push(alert);
            }
        }
        *alerts = kept;
    }

    state.metrics.inc_rbac("allow");
    (upstream.status, [(header::CONTENT_TYPE, "application/json")], payload.to_string()).into_response()
}

pub async fn handle_rules(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    let started = Instant::now();
    let runtime = state.runtime();
    let caller = match authenticate_and_resolve(&state, &runtime, &headers, peer.as_deref()).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if caller.access.dnf.is_deny_all() {
        state.metrics.inc_rbac("short_circuit");
        let body = json!({"status": "success", "data": {"groups": []}}).to_string();
        return (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    }

    let now_ms = now_unix_ms();
    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint: EndpointKind::Rules,
        now_ms,
        effective_min_ms: now_ms,
        effective_max_ms: now_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };
    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    let params = ParamMap::from_request(&Method::GET, uri.query(), &[]);
    let upstream = match send_to_pool(&state, &runtime, &Method::GET, "/api/v1/rules", params, EndpointKind::Rules, route, &caller, 0, 0, started).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    if !upstream.status.is_success() || caller.access.dnf.is_unrestricted() {
        state.metrics.inc_rbac("allow");
        return upstream_to_response(upstream);
    }

    let mut payload: Value = match serde_json::from_slice(&upstream.body) {
        Ok(v) => v,
        Err(err) => return prom_error(StatusCode::BAD_GATEWAY, "internal", format!("invalid JSON from upstream /api/v1/rules: {err}")),
    };

    if let Some(groups) = payload.get_mut("data").and_then(|d| d.get_mut("groups")).and_then(Value::as_array_mut) {
        let mut kept_groups = Vec::new();
        for mut group in std::mem::take(groups) {
            if let Some(rules) = group.get_mut("rules").and_then(Value::as_array_mut) {
                let mut kept_rules = Vec::new();
                for mut rule in std::mem::take(rules) {
                    if filter_rule(&mut rule, &caller.access.dnf) {
                        kept_rules.push(rule);
                    }
                }
                if !kept_rules.is_empty() {
                    *rules = kept_rules;
                    kept_groups.push(group);
                }
            }
        }
        *groups = kept_groups;
    }

    state.metrics.inc_rbac("allow");
    (upstream.status, [(header::CONTENT_TYPE, "application/json")], payload.to_string()).into_response()
}

fn filter_rule(rule: &mut Value, dnf: &DnfPolicy) -> bool {
    let mut rule_labels = extract_json_labels(rule.get("labels"));
    if rule.get("type").and_then(Value::as_str) == Some("recording")
        && let Some(name) = rule.get("name").and_then(Value::as_str)
    {
        rule_labels.insert("__name__".to_owned(), name.to_owned());
    }

    let rule_matches = dnf.matches_labels(&rule_labels).unwrap_or(false);

    let mut kept_alert_count = 0usize;
    if let Some(alerts) = rule.get_mut("alerts").and_then(Value::as_array_mut) {
        let mut kept = Vec::new();
        for alert in std::mem::take(alerts) {
            let alert_labels = extract_json_labels(alert.get("labels"));
            if dnf.matches_labels(&alert_labels).unwrap_or(false) {
                kept.push(alert);
            }
        }
        kept_alert_count = kept.len();
        *alerts = kept;
    }

    rule_matches || kept_alert_count > 0
}

fn extract_json_labels(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(map) = val.and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}
