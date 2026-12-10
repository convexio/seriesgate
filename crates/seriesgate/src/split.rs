//! Cross-tier `/api/v1/query_range` step-aligned splitting and Prometheus matrix JSON stitching.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use seriesgate_core::{CallerClass, Config, EndpointKind};
use seriesgate_promql::EffectiveWindow;

/// Concrete step-aligned cold/hot split plan for a single `/api/v1/query_range` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SplitPlan {
    pub cold_pool: String,
    pub cold_start_ms: i64,
    pub cold_end_ms: i64,
    pub hot_pool: String,
    pub hot_start_ms: i64,
    pub hot_end_ms: i64,
    pub step_ms: u64,
}

/// Decide whether a `/api/v1/query_range` request should be split across `cold_pool` and `hot_pool`.
///
/// Safety invariants:
/// - Only splits interactive `query_range` queries (`FromAlert` stays pinned to alerting SLO pool).
/// - Never splits if `window.max_range_ms` exceeds `boundary_age` (hot pool wouldn't hold full lookback).
/// - Snaps the split point to the exact `[start + k * step]` evaluation grid so neither tier
///   duplicates nor skips any grid timestamp.
pub fn plan_range_split(
    cfg: &Config,
    caller: CallerClass,
    endpoint: EndpointKind,
    q_start_ms: i64,
    q_end_ms: i64,
    step_ms: u64,
    now_ms: i64,
    window: &EffectiveWindow,
) -> Option<SplitPlan> {
    let split = cfg.split.as_ref()?;
    if !split.enabled || caller != CallerClass::Interactive || endpoint != EndpointKind::QueryRange || step_ms == 0 {
        return None;
    }
    let span_ms = q_end_ms.checked_sub(q_start_ms)?;
    if span_ms < split.min_split_span.as_millis() as i64 {
        return None;
    }
    let boundary_age_ms = split.boundary_age.as_millis();
    // Ensure the hot tier has enough retention before the split boundary to evaluate the query's range vectors.
    if window.max_range_ms >= boundary_age_ms {
        return None;
    }
    // Leave margin of `max_range_ms` inside the hot tier so `rate(...[R])` at `hot_start_ms` has full data.
    let effective_boundary_age_ms = boundary_age_ms.saturating_sub(window.max_range_ms);
    let boundary_ms = now_ms.saturating_sub(effective_boundary_age_ms as i64);

    if q_start_ms >= boundary_ms || q_end_ms <= boundary_ms {
        return None;
    }

    let delta_ms = (boundary_ms - q_start_ms) as u64;
    let hot_step_idx = delta_ms.div_ceil(step_ms);
    let hot_start_ms = q_start_ms.checked_add((hot_step_idx.checked_mul(step_ms)?) as i64)?;
    let cold_end_ms = hot_start_ms.checked_sub(step_ms as i64)?;

    if cold_end_ms < q_start_ms || hot_start_ms > q_end_ms {
        return None;
    }

    Some(SplitPlan {
        cold_pool: split.cold_pool.clone(),
        cold_start_ms: q_start_ms,
        cold_end_ms,
        hot_pool: split.hot_pool.clone(),
        hot_start_ms,
        hot_end_ms: q_end_ms,
        step_ms,
    })
}

/// Format a millisecond timestamp as a Prometheus query parameter (seconds with optional fractional ms).
pub fn format_prom_ts_ms(ms: i64) -> String {
    if ms % 1000 == 0 { format!("{}", ms / 1000) } else { format!("{:.3}", (ms as f64) / 1000.0) }
}

#[derive(Debug, Deserialize)]
struct PromMatrixEnvelope {
    status: String,
    #[serde(default)]
    data: Option<PromMatrixData>,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default)]
    infos: Vec<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PromMatrixData {
    #[serde(rename = "resultType")]
    result_type: String,
    #[serde(default)]
    result: Vec<PromMatrixSeries>,
}

#[derive(Debug, Deserialize)]
struct PromMatrixSeries {
    #[serde(default)]
    metric: BTreeMap<String, String>,
    #[serde(default)]
    values: Vec<(Value, String)>,
}

#[derive(Debug, Serialize)]
struct OutMatrixEnvelope {
    status: &'static str,
    data: OutMatrixData,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    infos: Vec<String>,
}

#[derive(Debug, Serialize)]
struct OutMatrixData {
    #[serde(rename = "resultType")]
    result_type: &'static str,
    result: Vec<OutMatrixSeries>,
}

#[derive(Debug, Serialize)]
struct OutMatrixSeries {
    metric: BTreeMap<String, String>,
    values: Vec<(Value, String)>,
}

/// Stitch two Prometheus `/api/v1/query_range` matrix JSON responses (cold + hot) into a single
/// strictly ascending, deduplicated matrix response (preferring hot samples on timestamp collision).
pub fn stitch_matrix_responses(cold_body: &[u8], hot_body: &[u8]) -> Result<Vec<u8>, String> {
    let cold: PromMatrixEnvelope = serde_json::from_slice(cold_body).map_err(|e| format!("failed to parse cold matrix JSON: {e}"))?;
    let hot: PromMatrixEnvelope = serde_json::from_slice(hot_body).map_err(|e| format!("failed to parse hot matrix JSON: {e}"))?;

    if cold.status != "success" {
        return Err(format!("cold pool returned status '{}': {}", cold.status, cold.error.unwrap_or_default()));
    }
    if hot.status != "success" {
        return Err(format!("hot pool returned status '{}': {}", hot.status, hot.error.unwrap_or_default()));
    }

    let cold_data = cold.data.ok_or_else(|| "cold pool response missing data".to_owned())?;
    let hot_data = hot.data.ok_or_else(|| "hot pool response missing data".to_owned())?;

    if cold_data.result_type != "matrix" || hot_data.result_type != "matrix" {
        return Err(format!("expected matrix resultType from both pools (got '{}' and '{}')", cold_data.result_type, hot_data.result_type));
    }

    // Key: canonical label set -> (timestamp_ms_key -> (original_ts_json, sample_value_str))
    let mut series_map: BTreeMap<BTreeMap<String, String>, BTreeMap<i64, (Value, String)>> = BTreeMap::new();

    // Insert cold samples first, then hot samples so hot wins on any overlapping timestamp.
    for s in cold_data.result {
        let entry = series_map.entry(s.metric).or_default();
        for (ts_val, sample) in s.values {
            if let Some(ts_ms) = json_ts_to_ms(&ts_val) {
                entry.insert(ts_ms, (ts_val, sample));
            }
        }
    }
    for s in hot_data.result {
        let entry = series_map.entry(s.metric).or_default();
        for (ts_val, sample) in s.values {
            if let Some(ts_ms) = json_ts_to_ms(&ts_val) {
                entry.insert(ts_ms, (ts_val, sample));
            }
        }
    }

    let result: Vec<OutMatrixSeries> =
        series_map.into_iter().map(|(metric, points)| OutMatrixSeries { metric, values: points.into_values().collect() }).collect();

    let warnings: Vec<String> = cold.warnings.into_iter().chain(hot.warnings).collect::<BTreeSet<_>>().into_iter().collect();
    let infos: Vec<String> = cold.infos.into_iter().chain(hot.infos).collect::<BTreeSet<_>>().into_iter().collect();

    let out = OutMatrixEnvelope { status: "success", data: OutMatrixData { result_type: "matrix", result }, warnings, infos };
    serde_json::to_vec(&out).map_err(|e| format!("failed to serialize stitched matrix JSON: {e}"))
}

fn json_ts_to_ms(v: &Value) -> Option<i64> {
    v.as_f64().map(|sec| (sec * 1000.0).round() as i64)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn test_cfg() -> Config {
        Config::from_toml_str(
            r#"
[pools.operational]
url = "http://ops:9090"

[pools.analytical]
url = "http://ana:9090"

[split]
enabled = true
boundary_age = "24h"
hot_pool = "operational"
cold_pool = "analytical"
min_split_span = "1h"
"#,
        )
        .unwrap()
    }

    #[test]
    fn computes_step_aligned_non_overlapping_split_plan() {
        let cfg = test_cfg();
        let now_ms = 1_700_100_000_000i64;
        let q_start_ms = now_ms - 48 * 3_600_000; // 48h ago
        let q_end_ms = now_ms;
        let step_ms = 60_000u64;
        let win = EffectiveWindow {
            min_time_ms: q_start_ms - 300_000,
            max_time_ms: q_end_ms,
            max_range_ms: 300_000,
            selector_count: 1,
            has_unbounded_metric_regex: false,
        };

        let plan = plan_range_split(&cfg, CallerClass::Interactive, EndpointKind::QueryRange, q_start_ms, q_end_ms, step_ms, now_ms, &win)
            .expect("should split across 24h boundary");
        assert_eq!(plan.cold_pool, "analytical");
        assert_eq!(plan.hot_pool, "operational");
        assert_eq!(plan.cold_start_ms, q_start_ms);
        assert_eq!(plan.hot_end_ms, q_end_ms);
        assert_eq!(plan.hot_start_ms - plan.cold_end_ms, step_ms as i64);
        assert_eq!((plan.hot_start_ms - q_start_ms) as u64 % step_ms, 0);

        // Alerting queries must never split
        assert!(plan_range_split(&cfg, CallerClass::Alerting, EndpointKind::QueryRange, q_start_ms, q_end_ms, step_ms, now_ms, &win).is_none());
    }

    #[test]
    fn stitches_matrices_preserving_order_and_preferring_hot_on_overlap() {
        let cold = json!({
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [
                    { "metric": { "app": "billing", "env": "prod" }, "values": [[1000, "1"], [1060, "2"], [1120, "cold-overlap"]] },
                    { "metric": { "app": "legacy", "env": "prod" }, "values": [[1000, "9"]] }
                ]
            },
            "warnings": ["downsampled"]
        });
        let hot = json!({
            "status": "success",
            "data": {
                "resultType": "matrix",
                "result": [
                    { "metric": { "env": "prod", "app": "billing" }, "values": [[1120, "hot-raw"], [1180, "4"]] }
                ]
            },
            "warnings": ["downsampled", "partial"]
        });

        let stitched_bytes = stitch_matrix_responses(&serde_json::to_vec(&cold).unwrap(), &serde_json::to_vec(&hot).unwrap()).unwrap();
        let stitched: Value = serde_json::from_slice(&stitched_bytes).unwrap();
        assert_eq!(stitched["status"], "success");
        assert_eq!(stitched["data"]["resultType"], "matrix");
        let results = stitched["data"]["result"].as_array().unwrap();
        assert_eq!(results.len(), 2);

        let billing = results.iter().find(|r| r["metric"]["app"] == "billing").unwrap();
        let vals = billing["values"].as_array().unwrap();
        assert_eq!(vals.len(), 4);
        assert_eq!(vals[2][1], "hot-raw");
        assert_eq!(vals[3][0], 1180);
        assert_eq!(stitched["warnings"].as_array().unwrap().len(), 2);
    }
}
