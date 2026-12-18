//! Bounded in-memory Adaptive Metrics read-path demand tracker.
//!
//! Accumulates per-metric PromQL demand, observed `__name__` regexes, quarantine
//! hits, and firing alert signals without retaining raw queries, usernames, or
//! arbitrary label values. Swaps and drains cleanly into a [`UsagePayload`] on
//! each remote flush (or urgent notify on quarantine hit / alert trigger).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use seriesgate_core::{CallerClass, UsageConfig};
use seriesgate_promql::QueryDemand;
use seriesgate_remote::{AlertTriggerDelta, MetricDemandDelta, MetricSupplyDelta, RegexUsageDelta, UsagePayload};
use tokio::sync::Notify;

#[derive(Debug)]
struct TrackerWindow {
    window_start_unix: i64,
    overflow_metrics: u64,
    unbounded_queries: u64,
    total_metrics: usize,
    /// `scope -> (metric_name -> delta)` so steady-state updates allocate zero `String`s.
    demand: HashMap<String, HashMap<String, MetricDemandDelta>>,
    regexes: HashMap<(String, String), u64>,
    alerts: HashMap<(String, Option<String>, Option<String>), u64>,
}

impl TrackerWindow {
    fn new() -> Self {
        Self {
            window_start_unix: now_unix_secs(),
            overflow_metrics: 0,
            unbounded_queries: 0,
            total_metrics: 0,
            demand: HashMap::new(),
            regexes: HashMap::new(),
            alerts: HashMap::new(),
        }
    }
}

/// Thread-safe, strictly bounded demand collector attached to [`crate::state::AppState`].
pub struct UsageTracker {
    window: Mutex<TrackerWindow>,
    urgent_flush: Arc<Notify>,
}

impl UsageTracker {
    pub fn new() -> Self {
        Self { window: Mutex::new(TrackerWindow::new()), urgent_flush: Arc::new(Notify::new()) }
    }

    /// Notification handle awakened immediately when a quarantine hit or firing alert occurs
    /// so Auto-Boost reacts within seconds instead of waiting for `flush_interval`.
    pub fn urgent_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.urgent_flush)
    }

    /// Record demand from a PromQL or metadata query. Never blocks or fails a request.
    ///
    /// Returns the number of quarantined metrics touched by this query.
    #[allow(clippy::too_many_arguments)]
    pub fn record_query(
        &self,
        cfg: &UsageConfig,
        scope: &str,
        caller: CallerClass,
        demand: &QueryDemand,
        age_secs: u64,
        step_secs: Option<u64>,
        empty_result: bool,
        dashboard_uid: Option<&str>,
        rule_ref: Option<&str>,
    ) -> u64 {
        if !cfg.enabled {
            return 0;
        }
        let mut quarantine_hits_total = 0u64;

        let mut win = self.window.lock().expect("usage tracker lock poisoned");
        win.unbounded_queries += demand.unbounded_metric_selectors;

        for m in &demand.metrics {
            let entry = if let Some(existing) = win.demand.get_mut(scope).and_then(|by_metric| by_metric.get_mut(m.name.as_str())) {
                existing
            } else {
                if win.total_metrics >= cfg.max_metrics {
                    win.overflow_metrics += 1;
                    continue;
                }
                win.total_metrics += 1;
                let by_metric = if let Some(map) = win.demand.get_mut(scope) { map } else { win.demand.entry(scope.to_owned()).or_default() };
                by_metric.entry(m.name.clone()).or_insert_with(|| MetricDemandDelta { metric: m.name.clone(), scope: scope.to_owned(), ..Default::default() })
            };
            entry.query_hits += 1;
            match caller {
                CallerClass::Interactive => entry.interactive_hits += 1,
                CallerClass::Alerting => entry.alerting_hits += 1,
            }
            if empty_result {
                entry.empty_hits += 1;
            }
            if !cfg.quarantine_metrics.is_empty() && cfg.quarantine_metrics.iter().any(|q| q == &m.name) {
                entry.quarantine_hits += 1;
                quarantine_hits_total += 1;
            }
            entry.requires_raw_labels |= m.requires_raw_labels;
            entry.aggregations_mask |= m.aggregations;
            for lbl in &m.labels {
                if !entry.used_labels.contains(lbl) && entry.used_labels.len() < cfg.max_labels_per_metric {
                    entry.used_labels.insert(lbl.clone());
                }
            }
            entry.max_age_secs = entry.max_age_secs.max(age_secs);
            if let Some(step) = step_secs
                && step > 0
            {
                entry.min_step_secs = Some(entry.min_step_secs.map_or(step, |cur| cur.min(step)));
            }
            if cfg.capture_dashboard_uids {
                if let Some(uid) = dashboard_uid.filter(|s| !s.is_empty() && s.len() <= 128)
                    && !entry.dashboards.contains(uid)
                    && entry.dashboards.len() < 32
                {
                    entry.dashboards.insert(uid.to_owned());
                }
                if let Some(rref) = rule_ref.filter(|s| !s.is_empty() && s.len() <= 128)
                    && !entry.rules.contains(rref)
                    && entry.rules.len() < 32
                {
                    entry.rules.insert(rref.to_owned());
                }
            }
        }

        for pat in &demand.metric_regexes {
            let key = (scope.to_owned(), pat.clone());
            if win.regexes.len() < cfg.max_regexes || win.regexes.contains_key(&key) {
                *win.regexes.entry(key).or_insert(0) += 1;
            }
        }
        drop(win);

        if quarantine_hits_total > 0 {
            self.urgent_flush.notify_one();
        }
        quarantine_hits_total
    }

    /// Record a firing alert observed on backfeed (`GRAFANA_ALERTS` / `ALERTS`) for Auto-Boost.
    pub fn record_alert_trigger(&self, alert_name: &str, service: Option<&str>, metric: Option<&str>) {
        if alert_name.is_empty() {
            return;
        }
        let mut win = self.window.lock().expect("usage tracker lock poisoned");
        let key = (alert_name.to_owned(), service.map(ToOwned::to_owned), metric.map(ToOwned::to_owned));
        if win.alerts.len() < 256 || win.alerts.contains_key(&key) {
            *win.alerts.entry(key).or_insert(0) += 1;
        }
        drop(win);
        self.urgent_flush.notify_one();
    }

    /// Snapshot current in-memory demand (without draining) for `/admin/v1/usage`.
    pub fn peek_payload(&self, instance_id: &str, version: &str, supply: Vec<MetricSupplyDelta>) -> UsagePayload {
        let win = self.window.lock().expect("usage tracker lock poisoned");
        build_payload(&win, instance_id, version, supply)
    }

    /// Atomically swap the active window and return a drained [`UsagePayload`] ready to ship.
    pub fn drain_payload(&self, instance_id: &str, version: &str, supply: Vec<MetricSupplyDelta>) -> UsagePayload {
        let prev = {
            let mut win = self.window.lock().expect("usage tracker lock poisoned");
            std::mem::replace(&mut *win, TrackerWindow::new())
        };
        build_payload(&prev, instance_id, version, supply)
    }
}

impl Default for UsageTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn build_payload(win: &TrackerWindow, instance_id: &str, version: &str, supply: Vec<MetricSupplyDelta>) -> UsagePayload {
    UsagePayload {
        instance_id: instance_id.to_owned(),
        version: version.to_owned(),
        applied_hash: None,
        window_start_unix: win.window_start_unix,
        window_end_unix: now_unix_secs(),
        overflow_metrics: win.overflow_metrics,
        unbounded_queries: win.unbounded_queries,
        demand: win.demand.values().flat_map(|by_metric| by_metric.values()).cloned().collect(),
        supply,
        regexes: win.regexes.iter().map(|((scope, pattern), &hits)| RegexUsageDelta { pattern: pattern.clone(), scope: scope.clone(), hits }).collect(),
        alert_triggers: win
            .alerts
            .iter()
            .map(|((alert_name, service, metric), &firing_count)| AlertTriggerDelta {
                alert_name: alert_name.clone(),
                service: service.clone(),
                metric: metric.clone(),
                firing_count,
            })
            .collect(),
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Cheap check whether a Prometheus JSON query response returned an empty `"result":[]`.
pub fn is_empty_prom_result(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    text.contains(r#""result":[]"#) || text.contains(r#""result": []"#)
}
