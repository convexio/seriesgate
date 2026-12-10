//! Grafana Remote Write alert & recording-rule backfeed bridge to Thanos Receive.

pub mod codec;
pub mod processor;
pub mod proto;

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, StatusCode, header};
use seriesgate_core::{BackfeedConfig, BackfeedDedupMode};
use seriesgate_identity::tls::build_reqwest_client;
use seriesgate_identity::{CallerIdentity, CallerKind};
use thiserror::Error;
use tokio::task::JoinSet;
use tracing::info;

use crate::codec::{ContentEncoding, decode_write_request, encode_snappy_write_request};
use crate::processor::BackfeedProcessor;

/// Error returned while decoding, validating, or forwarding a Remote Write batch.
#[derive(Debug, Error)]
pub enum BackfeedError {
    #[error("unsupported Content-Encoding '{0}' (expected snappy or zstd)")]
    UnsupportedEncoding(String),

    #[error("remote-write payload exceeds max_body_bytes ({limit})")]
    PayloadTooLarge { limit: usize },

    #[error("failed to decompress remote-write payload: {0}")]
    Decompress(String),

    #[error("failed to decode prompb.WriteRequest: {0}")]
    ProtobufDecode(String),

    #[error("invalid series in remote-write batch: {0}")]
    InvalidSeries(String),

    #[error("metric '{0}' is not allowed by backfeed.allowed_metrics")]
    MetricDenied(String),

    #[error("series '{0}' matched no backfeed route and no default_tenant is configured")]
    UnroutableSeries(String),

    #[error("backfeed misconfigured: {0}")]
    Misconfigured(String),

    #[error("upstream Thanos Receive rejected batch (HTTP {status}): {body}")]
    UpstreamRejected { status: u16, body: String },

    #[error("upstream Thanos Receive transport error: {0}")]
    UpstreamTransport(String),
}

impl BackfeedError {
    /// Map the error to an HTTP status code preserving Grafana Remote Write retry semantics
    /// (`4xx` non-retryable, `5xx` retryable).
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::UnsupportedEncoding(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Decompress(_) | Self::ProtobufDecode(_) | Self::InvalidSeries(_) | Self::UnroutableSeries(_) => StatusCode::BAD_REQUEST,
            Self::MetricDenied(_) => StatusCode::FORBIDDEN,
            Self::Misconfigured(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::UpstreamRejected { status, .. } => {
                if *status >= 500 {
                    StatusCode::BAD_GATEWAY
                } else {
                    StatusCode::BAD_REQUEST
                }
            }
            Self::UpstreamTransport(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Summary of a successfully processed Remote Write request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackfeedOutcome {
    pub series_accepted: u64,
    pub samples_accepted: u64,
    pub duplicates_suppressed: u64,
    pub batches_dispatched: usize,
    pub conflict_suppressed: u64,
}

/// End-to-end Grafana Remote Write -> Thanos Receive bridge.
pub struct BackfeedBridge {
    cfg: BackfeedConfig,
    processor: Arc<BackfeedProcessor>,
    client: reqwest::Client,
}

impl BackfeedBridge {
    /// Construct a [`BackfeedBridge`] from a validated [`BackfeedConfig`].
    pub fn new(cfg: BackfeedConfig) -> Result<Self, BackfeedError> {
        let processor = Arc::new(BackfeedProcessor::new(cfg.clone())?);
        let client = build_reqwest_client(None, 30).map_err(|err| BackfeedError::Misconfigured(err.to_string()))?;
        Ok(Self { cfg, processor, client })
    }

    /// Access the underlying backfeed configuration.
    pub const fn config(&self) -> &BackfeedConfig {
        &self.cfg
    }

    /// Decode, validate, deduplicate, partition, and concurrently fan out a Remote Write batch.
    pub async fn ingest(&self, headers: &HeaderMap, body: Bytes, caller: &CallerIdentity) -> Result<BackfeedOutcome, BackfeedError> {
        let encoding = ContentEncoding::from_header(headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()))?;
        let req = decode_write_request(&body, encoding, self.cfg.max_body_bytes)?;

        let replica_hint = match &caller.kind {
            CallerKind::WriteClient { replica_hint } => replica_hint.as_deref(),
            _ => None,
        };

        let partitioned = self.processor.process(req, replica_hint)?;
        let batches_dispatched = partitioned.batches.len();

        let mut join_set = JoinSet::new();
        let tenant_header = self.cfg.tenant_header.clone();
        let coalesce_mode = self.cfg.dedup_mode == BackfeedDedupMode::Coalesce;
        let traceparent = headers.get("traceparent").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);
        let tracestate = headers.get("tracestate").and_then(|v| v.to_str().ok()).map(ToOwned::to_owned);

        for (target, batch_req) in partitioned.batches {
            let encoded = encode_snappy_write_request(&batch_req)?;
            let client = self.client.clone();
            let tenant_header = tenant_header.clone();
            let traceparent = traceparent.clone();
            let tracestate = tracestate.clone();

            join_set.spawn(async move {
                let mut req_builder = client
                    .post(&target.receive_url)
                    .header(header::CONTENT_TYPE, "application/x-protobuf")
                    .header(header::CONTENT_ENCODING, "snappy")
                    .header("X-Prometheus-Remote-Write-Version", "0.1.0")
                    .header(&tenant_header, &target.tenant);
                if let Some(tp) = &traceparent {
                    req_builder = req_builder.header("traceparent", tp);
                }
                if let Some(ts) = &tracestate {
                    req_builder = req_builder.header("tracestate", ts);
                }
                let resp = req_builder.body(encoded).send().await.map_err(|err| BackfeedError::UpstreamTransport(err.to_string()))?;

                let status = resp.status();
                if status.is_success() {
                    Ok(0u64)
                } else if status == reqwest::StatusCode::CONFLICT && coalesce_mode {
                    // Idempotent HA duplicate accepted by Thanos Receive.
                    Ok(1u64)
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    Err(BackfeedError::UpstreamRejected { status: status.as_u16(), body })
                }
            });
        }

        let mut conflict_suppressed = 0u64;
        while let Some(res) = join_set.join_next().await {
            let batch_conflicts = res.map_err(|err| BackfeedError::UpstreamTransport(err.to_string()))??;
            conflict_suppressed += batch_conflicts;
        }

        info!(
            principal = %caller.principal,
            series_accepted = partitioned.series_accepted,
            samples_accepted = partitioned.samples_accepted,
            duplicates_suppressed = partitioned.samples_deduplicated,
            conflict_suppressed,
            batches_dispatched,
            "seriesgate_backfeed_ingest"
        );

        Ok(BackfeedOutcome {
            series_accepted: partitioned.series_accepted,
            samples_accepted: partitioned.samples_accepted,
            duplicates_suppressed: partitioned.samples_deduplicated,
            batches_dispatched,
            conflict_suppressed,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use seriesgate_core::{BackfeedRoute, PromDuration};

    use super::*;
    use crate::proto::{Label, Sample, TimeSeries, WriteRequest, is_stale_nan, stale_nan};

    fn test_config(dedup_mode: BackfeedDedupMode) -> BackfeedConfig {
        BackfeedConfig {
            enabled: true,
            allowed_metrics: vec!["GRAFANA_ALERTS".to_owned(), "ALERTS".to_owned(), "rec:.*".to_owned()],
            dedup_mode,
            coalesce_window: PromDuration::from_secs(15),
            routes: vec![
                BackfeedRoute {
                    match_labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
                    receive_url: "http://receive-prod.example.internal:19291/api/v1/receive".to_owned(),
                    tenant: "prod-alerts".to_owned(),
                },
                BackfeedRoute {
                    match_labels: BTreeMap::new(),
                    receive_url: "http://receive-default.example.internal:19291/api/v1/receive".to_owned(),
                    tenant: "default-alerts".to_owned(),
                },
            ],
            ..BackfeedConfig::default()
        }
    }

    #[test]
    fn preserves_bit_exact_stale_nan_across_snappy_and_zstd() {
        let req = WriteRequest {
            timeseries: vec![TimeSeries {
                labels: vec![
                    Label { name: "env".to_owned(), value: "prod".to_owned() },
                    Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() },
                    Label { name: "empty".to_owned(), value: String::new() },
                ],
                samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }, Sample { value: stale_nan(), timestamp: 1_700_000_060_000 }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            }],
            metadata: Vec::new(),
        };

        let snappy = encode_snappy_write_request(&req).unwrap();
        let decoded = decode_write_request(&snappy, ContentEncoding::Snappy, 1024 * 1024).unwrap();
        assert!(is_stale_nan(decoded.timeseries[0].samples[1].value));
        assert_eq!(decoded.timeseries[0].samples[1].value.to_bits(), proto::STALE_NAN_BITS);

        // Verify zstd decode path too.
        let mut proto_buf = Vec::new();
        prost::Message::encode(&req, &mut proto_buf).unwrap();
        let zstd_bytes = zstd::bulk::compress(&proto_buf, 1).unwrap();
        let decoded_zstd = decode_write_request(&zstd_bytes, ContentEncoding::Zstd, 1024 * 1024).unwrap();
        assert_eq!(decoded_zstd.timeseries[0].samples[1].value.to_bits(), proto::STALE_NAN_BITS);
    }

    #[test]
    fn enforces_allowlist_hygiene_replica_stamp_and_tenant_partitioning() {
        let proc = BackfeedProcessor::new(test_config(BackfeedDedupMode::ReplicaStamp)).unwrap();
        let req = WriteRequest {
            timeseries: vec![
                TimeSeries {
                    labels: vec![
                        Label { name: "env".to_owned(), value: "prod".to_owned() },
                        Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() },
                        Label { name: "blank".to_owned(), value: String::new() },
                    ],
                    samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }],
                    exemplars: Vec::new(),
                    histograms: Vec::new(),
                },
                TimeSeries {
                    labels: vec![
                        Label { name: "env".to_owned(), value: "dev".to_owned() },
                        Label { name: "__name__".to_owned(), value: "rec:error_rate".to_owned() },
                    ],
                    samples: vec![Sample { value: 0.05, timestamp: 1_700_000_000_000 }],
                    exemplars: Vec::new(),
                    histograms: Vec::new(),
                },
            ],
            metadata: Vec::new(),
        };

        let out = proc.process(req, Some("grafana-0")).unwrap();
        assert_eq!(out.batches.len(), 2);
        assert_eq!(out.series_accepted, 2);

        let prod_batch = out.batches.values().find(|b| b.timeseries[0].labels.iter().any(|l| l.name == "env" && l.value == "prod")).unwrap();
        let labels = &prod_batch.timeseries[0].labels;
        // Empty label dropped, replica_label stamped, sorted alphabetically!
        assert!(!labels.iter().any(|l| l.name == "blank"));
        assert!(labels.iter().any(|l| l.name == "rule_replica" && l.value == "grafana-0"));
        assert_eq!(labels[0].name, "__name__");

        // Unauthorized metric name rejected
        let bad_req = WriteRequest {
            timeseries: vec![TimeSeries {
                labels: vec![Label { name: "__name__".to_owned(), value: "node_cpu_seconds_total".to_owned() }],
                samples: vec![Sample { value: 1.0, timestamp: 1_700_000_000_000 }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            }],
            metadata: Vec::new(),
        };
        assert!(matches!(proc.process(bad_req, None), Err(BackfeedError::MetricDenied(_))));
    }

    #[test]
    fn coalesce_mode_suppresses_duplicates_without_dropping_stale_nan() {
        let proc = BackfeedProcessor::new(test_config(BackfeedDedupMode::Coalesce)).unwrap();
        let make_batch = |val: f64| WriteRequest {
            timeseries: vec![TimeSeries {
                labels: vec![
                    Label { name: "__name__".to_owned(), value: "GRAFANA_ALERTS".to_owned() },
                    Label { name: "env".to_owned(), value: "prod".to_owned() },
                ],
                samples: vec![Sample { value: val, timestamp: 1_700_000_001_000 }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            }],
            metadata: Vec::new(),
        };

        // First HA replica sends firing sample -> accepted
        let r1 = proc.process(make_batch(1.0), Some("grafana-0")).unwrap();
        assert_eq!(r1.samples_accepted, 1);
        assert_eq!(r1.samples_deduplicated, 0);

        // Second HA replica sends same firing sample inside 15s window -> suppressed!
        let r2 = proc.process(make_batch(1.0), Some("grafana-1")).unwrap();
        assert_eq!(r2.samples_accepted, 0);
        assert_eq!(r2.samples_deduplicated, 1);
        assert!(r2.batches.is_empty());

        // StaleNaN marker in same window is NOT suppressed because stale_flag differs!
        let r3 = proc.process(make_batch(stale_nan()), Some("grafana-0")).unwrap();
        assert_eq!(r3.samples_accepted, 1);
        assert!(is_stale_nan(r3.batches.values().next().unwrap().timeseries[0].samples[0].value));
    }

    #[test]
    fn synthesizes_alerts_for_state_monotonic_hold_stale_reset_and_refire() {
        let mut cfg = test_config(BackfeedDedupMode::ReplicaStamp);
        cfg.synthesize_alerts_for_state = true;
        cfg.alerts_for_state_ttl = Some(PromDuration::from_secs(3_600));
        let proc = BackfeedProcessor::new(cfg).unwrap();

        let make_alert = |metric: &str, state: &str, value: f64, ts_ms: i64| WriteRequest {
            timeseries: vec![TimeSeries {
                labels: vec![
                    Label { name: "__name__".to_owned(), value: metric.to_owned() },
                    Label { name: "alertname".to_owned(), value: "HighErrorRate".to_owned() },
                    Label { name: "alertstate".to_owned(), value: state.to_owned() },
                    Label { name: "grafana_alertstate".to_owned(), value: state.to_owned() },
                    Label { name: "env".to_owned(), value: "prod".to_owned() },
                ],
                samples: vec![Sample { value, timestamp: ts_ms }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            }],
            metadata: Vec::new(),
        };

        // 1. First firing tick records ts_sec and emits ALERTS_FOR_STATE in the same tenant batch.
        let t1_ms = 1_700_000_100_000i64;
        let out1 = proc.process(make_alert("GRAFANA_ALERTS", "pending", 1.0, t1_ms), Some("grafana-0")).unwrap();
        assert_eq!(out1.batches.len(), 1);
        assert_eq!(out1.series_accepted, 2);
        let (target1, batch1) = out1.batches.iter().next().unwrap();
        assert_eq!(target1.tenant, "prod-alerts");
        assert_eq!(batch1.timeseries.len(), 2);
        let synth1 = batch1.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "__name__" && l.value == "ALERTS_FOR_STATE")).unwrap();
        assert!(!synth1.labels.iter().any(|l| l.name == "alertstate" || l.name == "grafana_alertstate"));
        assert!(synth1.labels.iter().any(|l| l.name == "alertname" && l.value == "HighErrorRate"));
        assert!(synth1.labels.iter().any(|l| l.name == "rule_replica" && l.value == "grafana-0"));
        assert_eq!(synth1.samples.len(), 1);
        assert_eq!(synth1.samples[0].timestamp, t1_ms);
        assert_eq!(synth1.samples[0].value, 1_700_000_100.0);

        // 2. Subsequent firing tick (state changed pending -> firing) preserves original first-seen ts_sec.
        let t2_ms = 1_700_000_160_000i64;
        let out2 = proc.process(make_alert("GRAFANA_ALERTS", "firing", 1.0, t2_ms), Some("grafana-0")).unwrap();
        let batch2 = out2.batches.values().next().unwrap();
        let synth2 = batch2.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "__name__" && l.value == "ALERTS_FOR_STATE")).unwrap();
        assert_eq!(synth2.samples[0].timestamp, t2_ms);
        assert_eq!(synth2.samples[0].value, 1_700_000_100.0, "must preserve original first-seen timestamp");

        // 3. StaleNaN emits StaleNaN for ALERTS_FOR_STATE and invalidates cached state.
        let t3_ms = 1_700_000_220_000i64;
        let out3 = proc.process(make_alert("GRAFANA_ALERTS", "firing", stale_nan(), t3_ms), Some("grafana-0")).unwrap();
        let batch3 = out3.batches.values().next().unwrap();
        let synth3 = batch3.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "__name__" && l.value == "ALERTS_FOR_STATE")).unwrap();
        assert_eq!(synth3.samples[0].timestamp, t3_ms);
        assert!(is_stale_nan(synth3.samples[0].value), "StaleNaN transition must emit bit-exact StaleNaN");

        // 4. Re-firing after StaleNaN records the new first-seen timestamp.
        let t4_ms = 1_700_000_500_000i64;
        let out4 = proc.process(make_alert("ALERTS", "firing", 1.0, t4_ms), Some("grafana-0")).unwrap();
        let batch4 = out4.batches.values().next().unwrap();
        let synth4 = batch4.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "__name__" && l.value == "ALERTS_FOR_STATE")).unwrap();
        assert_eq!(synth4.samples[0].timestamp, t4_ms);
        assert_eq!(synth4.samples[0].value, 1_700_000_500.0, "re-fire after StaleNaN must record new timestamp");

        // 5. Normal state and non-alert recording rules do not emit ALERTS_FOR_STATE.
        let out_normal = proc.process(make_alert("GRAFANA_ALERTS", "Normal", 0.0, t4_ms + 60_000), Some("grafana-0")).unwrap();
        assert_eq!(out_normal.series_accepted, 1);
        let rec_req = WriteRequest {
            timeseries: vec![TimeSeries {
                labels: vec![
                    Label { name: "__name__".to_owned(), value: "rec:error_rate".to_owned() },
                    Label { name: "env".to_owned(), value: "prod".to_owned() },
                ],
                samples: vec![Sample { value: 0.01, timestamp: t4_ms }],
                exemplars: Vec::new(),
                histograms: Vec::new(),
            }],
            metadata: Vec::new(),
        };
        let out_rec = proc.process(rec_req, Some("grafana-0")).unwrap();
        assert_eq!(out_rec.series_accepted, 1);
    }
}
