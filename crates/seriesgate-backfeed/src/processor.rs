//! Metric allowlist enforcement, label hygiene, HA deduplication, and Thanos Receive tenant partitioning.

use std::collections::BTreeMap;
use std::time::Duration;

use moka::sync::Cache;
use regex::Regex;
use seriesgate_core::matcher::compile_anchored_regex;
use seriesgate_core::{BackfeedConfig, BackfeedDedupMode, CompiledMatcher, LabelMatcher};
use sha2::{Digest, Sha256};

use crate::BackfeedError;
use crate::proto::{Label, Sample, TimeSeries, WriteRequest, is_stale_nan, stale_nan};

/// Target Thanos Receive endpoint and tenant header value for a partitioned batch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BatchTarget {
    pub receive_url: String,
    pub tenant: String,
}

/// Result of validating, deduplicating, and partitioning a decoded [`WriteRequest`].
#[derive(Debug, Clone)]
pub struct PartitionedBatches {
    pub batches: BTreeMap<BatchTarget, WriteRequest>,
    pub series_accepted: u64,
    pub samples_accepted: u64,
    pub samples_deduplicated: u64,
}

struct CompiledBackfeedRoute {
    matchers: Vec<(String, CompiledMatcher)>,
    receive_url: String,
    tenant: String,
}

/// Stateful processor validating, cleaning, deduplicating, and partitioning remote-write series.
pub struct BackfeedProcessor {
    cfg: BackfeedConfig,
    allowed_metrics: Vec<Regex>,
    routes: Vec<CompiledBackfeedRoute>,
    coalesce_cache: Option<Cache<(u64, i64, bool), ()>>,
    alerts_for_state_cache: Option<Cache<u64, f64>>,
}

impl BackfeedProcessor {
    /// Compile regex allowlists, routing matchers, and optional HA coalescing cache from [`BackfeedConfig`].
    pub fn new(cfg: BackfeedConfig) -> Result<Self, BackfeedError> {
        let mut allowed_metrics = Vec::with_capacity(cfg.allowed_metrics.len());
        for pat in &cfg.allowed_metrics {
            let re = compile_anchored_regex("backfeed.allowed_metrics", pat).map_err(|err| BackfeedError::Misconfigured(err.to_string()))?;
            allowed_metrics.push(re);
        }

        let mut routes = Vec::with_capacity(cfg.routes.len());
        for route in &cfg.routes {
            let mut matchers = Vec::with_capacity(route.match_labels.len());
            for (k, v) in &route.match_labels {
                let m = LabelMatcher::parse_shorthand(k, v).and_then(|lm| lm.compile()).map_err(|err| BackfeedError::Misconfigured(err.to_string()))?;
                matchers.push((k.clone(), m));
            }
            routes.push(CompiledBackfeedRoute { matchers, receive_url: route.receive_url.clone(), tenant: route.tenant.clone() });
        }

        let coalesce_cache = match cfg.dedup_mode {
            BackfeedDedupMode::Coalesce => {
                let ttl_ms = cfg.coalesce_window.as_millis().max(1_000);
                Some(Cache::builder().max_capacity(200_000).time_to_live(Duration::from_millis(ttl_ms)).build())
            }
            BackfeedDedupMode::ReplicaStamp => None,
        };

        let alerts_for_state_cache = if cfg.synthesize_alerts_for_state {
            let ttl_ms = cfg.effective_alerts_for_state_ttl().as_millis().max(1_000);
            Some(Cache::builder().max_capacity(200_000).time_to_live(Duration::from_millis(ttl_ms)).build())
        } else {
            None
        };

        Ok(Self { cfg, allowed_metrics, routes, coalesce_cache, alerts_for_state_cache })
    }

    /// Validate, sanitize, deduplicate, and partition `req` into per-tenant Thanos Receive batches.
    pub fn process(&self, req: WriteRequest, replica_hint: Option<&str>) -> Result<PartitionedBatches, BackfeedError> {
        let mut batches: BTreeMap<BatchTarget, WriteRequest> = BTreeMap::new();
        let mut series_accepted = 0u64;
        let mut samples_accepted = 0u64;
        let mut samples_deduplicated = 0u64;

        let window_ms = (self.cfg.coalesce_window.as_millis() as i64).max(1);

        for mut ts in req.timeseries {
            // 1. Hygiene: drop empty label values and enforce cardinality/value limits.
            ts.labels.retain(|l| !l.value.is_empty());
            if ts.labels.len() > self.cfg.max_labels_per_series {
                return Err(BackfeedError::InvalidSeries(format!(
                    "series has {} labels, exceeding max_labels_per_series ({})",
                    ts.labels.len(),
                    self.cfg.max_labels_per_series
                )));
            }

            let mut label_map: BTreeMap<String, String> = BTreeMap::new();
            for label in &ts.labels {
                if label.name.is_empty() {
                    return Err(BackfeedError::InvalidSeries("series contains empty label name".to_owned()));
                }
                if label.value.len() > self.cfg.max_label_value_len {
                    return Err(BackfeedError::InvalidSeries(format!(
                        "label '{}' value length {} exceeds max_label_value_len ({})",
                        label.name,
                        label.value.len(),
                        self.cfg.max_label_value_len
                    )));
                }
                if let Some(prev) = label_map.insert(label.name.clone(), label.value.clone())
                    && prev != label.value
                {
                    return Err(BackfeedError::InvalidSeries(format!("duplicate conflicting label '{}'", label.name)));
                }
            }

            // 2. Enforce metric name allowlist (fail-closed).
            let metric_name = label_map
                .get("__name__")
                .map(String::as_str)
                .ok_or_else(|| BackfeedError::InvalidSeries("series missing required __name__ label".to_owned()))?;
            if !self.allowed_metrics.iter().any(|re| re.is_match(metric_name)) {
                return Err(BackfeedError::MetricDenied(metric_name.to_owned()));
            }

            // 3. Route selection before stamping replica label so routing matches original labels.
            let target = self.select_target(&label_map)?;

            // 4. HA deduplication strategy.
            match self.cfg.dedup_mode {
                BackfeedDedupMode::ReplicaStamp => {
                    if !self.cfg.replica_label.is_empty() && !label_map.contains_key(&self.cfg.replica_label) {
                        let replica_val = replica_hint.filter(|s| !s.trim().is_empty()).unwrap_or("default");
                        label_map.insert(self.cfg.replica_label.clone(), replica_val.to_owned());
                    }
                }
                BackfeedDedupMode::Coalesce => {
                    if let Some(cache) = &self.coalesce_cache {
                        let fp = series_fingerprint(&label_map);
                        let mut kept_samples = Vec::with_capacity(ts.samples.len());
                        for sample in ts.samples {
                            let quantized = sample.timestamp.div_euclid(window_ms);
                            let stale_flag = is_stale_nan(sample.value);
                            let key = (fp, quantized, stale_flag);
                            if cache.get(&key).is_some() {
                                samples_deduplicated += 1;
                            } else {
                                cache.insert(key, ());
                                kept_samples.push(sample);
                            }
                        }
                        ts.samples = kept_samples;
                    }
                }
            }

            if ts.samples.is_empty() && ts.histograms.is_empty() && ts.exemplars.is_empty() {
                continue;
            }

            // 5. Optional synthetic `ALERTS_FOR_STATE` derivation for `GRAFANA_ALERTS` / `ALERTS`.
            let synthetic_for_state = self.synthesize_alerts_for_state_series(&label_map, &ts.samples);

            // 6. Canonical sorted labels (required by Prometheus/Thanos Receive).
            ts.labels = label_map.into_iter().map(|(name, value)| Label { name, value }).collect();

            series_accepted += 1;
            samples_accepted += ts.samples.len() as u64;

            let batch = batches.entry(target).or_default();
            batch.timeseries.push(ts);

            if let Some(synth_ts) = synthetic_for_state {
                series_accepted += 1;
                samples_accepted += synth_ts.samples.len() as u64;
                batch.timeseries.push(synth_ts);
            }
        }

        // Propagate permitted MetricMetadata to all targeted batches (or first configured route if metadata-only).
        if !req.metadata.is_empty() {
            let allowed_meta: Vec<_> = req.metadata.into_iter().filter(|m| self.allowed_metrics.iter().any(|re| re.is_match(&m.metric_family_name))).collect();
            if !allowed_meta.is_empty() {
                for batch in batches.values_mut() {
                    batch.metadata.extend(allowed_meta.iter().cloned());
                }
            }
        }

        Ok(PartitionedBatches { batches, series_accepted, samples_accepted, samples_deduplicated })
    }

    fn select_target(&self, labels: &BTreeMap<String, String>) -> Result<BatchTarget, BackfeedError> {
        for route in &self.routes {
            let matched = route.matchers.iter().all(|(name, m)| {
                let val = labels.get(name).map(String::as_str).unwrap_or("");
                m.matches(val)
            });
            if matched {
                return Ok(BatchTarget { receive_url: route.receive_url.clone(), tenant: route.tenant.clone() });
            }
        }
        if let (Some(default_tenant), Some(first_route)) = (&self.cfg.default_tenant, self.routes.first()) {
            return Ok(BatchTarget { receive_url: first_route.receive_url.clone(), tenant: default_tenant.clone() });
        }
        Err(BackfeedError::UnroutableSeries(labels.get("__name__").cloned().unwrap_or_default()))
    }

    fn synthesize_alerts_for_state_series(&self, label_map: &BTreeMap<String, String>, samples: &[Sample]) -> Option<TimeSeries> {
        let state_cache = self.alerts_for_state_cache.as_ref()?;
        let metric_name = label_map.get("__name__").map(String::as_str)?;
        if !matches!(metric_name, "GRAFANA_ALERTS" | "ALERTS") || samples.is_empty() {
            return None;
        }

        let alert_state = label_map.get("alertstate").or_else(|| label_map.get("grafana_alertstate")).map(String::as_str);
        let is_normal_state = alert_state.is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "normal" | "ok" | "resolved"));

        let alert_fp = normalized_alert_fingerprint(label_map);
        let mut synth_samples = Vec::with_capacity(samples.len());
        for sample in samples {
            if is_stale_nan(sample.value) {
                state_cache.invalidate(&alert_fp);
                synth_samples.push(Sample { value: stale_nan(), timestamp: sample.timestamp });
            } else if !is_normal_state {
                let ts_sec = (sample.timestamp / 1000) as f64;
                let first_seen = state_cache.get_with(alert_fp, || ts_sec);
                synth_samples.push(Sample { value: first_seen, timestamp: sample.timestamp });
            }
        }

        if synth_samples.is_empty() {
            return None;
        }

        let mut synth_labels = label_map.clone();
        synth_labels.remove("alertstate");
        synth_labels.remove("grafana_alertstate");
        synth_labels.insert("__name__".to_owned(), "ALERTS_FOR_STATE".to_owned());

        Some(TimeSeries {
            labels: synth_labels.into_iter().map(|(name, value)| Label { name, value }).collect(),
            samples: synth_samples,
            exemplars: Vec::new(),
            histograms: Vec::new(),
        })
    }
}

fn normalized_alert_fingerprint(labels: &BTreeMap<String, String>) -> u64 {
    let mut hasher = Sha256::new();
    for (k, v) in labels {
        if matches!(k.as_str(), "__name__" | "alertstate" | "grafana_alertstate") {
            continue;
        }
        hasher.update(k.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(v.as_bytes());
        hasher.update(b"\x1e");
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 has >= 8 bytes"))
}

fn series_fingerprint(labels: &BTreeMap<String, String>) -> u64 {
    let mut hasher = Sha256::new();
    for (k, v) in labels {
        hasher.update(k.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(v.as_bytes());
        hasher.update(b"\x1e");
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("sha256 has >= 8 bytes"))
}
