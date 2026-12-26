//! Lightweight Rust Prometheus Remote Write adaptive aggregation engine.
//!
//! Receives Snappy/zstd `prompb.WriteRequest` batches, applies hot-reloadable
//! adaptive rules (`keep`, `drop`, `quarantine`, `aggregate`) with instant
//! `boosted_metrics` bypass, performs Prometheus-native stateful aggregation
//! (monotonic counter/histogram delta accumulation + gauge rollups), tracks
//! live per-metric cardinality and label supply telemetry, and flushes
//! Snappy-compressed remote-write batches to Thanos Receive.
//!
//! Hot-path design:
//! - Zero-copy streaming protobuf wire scanning (`wire.rs`) avoids `prost`
//!   per-series `String`/`Vec` allocations on ingest.
//! - Raw wire-byte passthrough & sorted-label quarantine splicing eliminate
//!   protobuf re-encoding on forwarded series.
//! - 64-shard `EngineShard` state keyed by `hash(metric_name)` with lock-free
//!   Phase-1 classification and `O(1)` exact-metric rule dispatch.
//! - Fast 64-bit mixing hash + `IdentityHasher` on pre-hashed `u64` maps.
//! - Label-cardinality tracking runs only when a previously unseen `src_fp`
//!   enters a metric's active set.

mod wire;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, StatusCode, header};
use regex::Regex;
use seriesgate_backfeed::codec::{ContentEncoding, compress_snappy_bytes, decompress_write_request_into};
use seriesgate_backfeed::proto::{Label, Sample, TimeSeries, WriteRequest, is_stale_nan};
use seriesgate_core::matcher::compile_anchored_regex;
use seriesgate_core::{AggregateAction, AggregationOp, AggregatorConfig, CompiledMatcher, LabelMatcher, MetricType};
use seriesgate_identity::tls::build_reqwest_client;
use seriesgate_remote::MetricSupplyDelta;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, warn};

use crate::wire::{
    FastBuildHasher, FastHasher, FastMap, ParsedTimeSeries, U64Map, U64Set, WireSample, append_encoded_timeseries, append_quarantined_timeseries,
    append_raw_timeseries, fast_hash_str, scan_write_request,
};

const MAX_TRACKED_LABEL_VALUES: usize = 4096;
const MAX_TRACKED_METRICS_SUPPLY: usize = 10_000;
const NUM_SHARDS: usize = 64;
const MAX_TLS_SCRATCH_CAP: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct TlsScratch {
    raw_wire: Vec<u8>,
    pass_wire: Vec<u8>,
    quar_wire: Vec<u8>,
}

impl TlsScratch {
    fn trim_if_huge(&mut self) {
        if self.raw_wire.capacity() > MAX_TLS_SCRATCH_CAP {
            self.raw_wire = Vec::new();
        }
        if self.pass_wire.capacity() > MAX_TLS_SCRATCH_CAP {
            self.pass_wire = Vec::new();
        }
        if self.quar_wire.capacity() > MAX_TLS_SCRATCH_CAP {
            self.quar_wire = Vec::new();
        }
    }
}

thread_local! {
    static INGEST_SCRATCH: RefCell<TlsScratch> = RefCell::new(TlsScratch::default());
}

/// Errors returned by [`AggregateEngine`].
#[derive(Debug, Error)]
pub enum AggregateError {
    #[error("unauthorized aggregator write request")]
    Unauthorized,

    #[error("unsupported or malformed remote-write payload: {0}")]
    BadPayload(String),

    #[error("aggregator misconfigured: {0}")]
    Misconfigured(String),

    #[error("upstream Thanos Receive error: {0}")]
    Upstream(String),
}

impl AggregateError {
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::BadPayload(_) => StatusCode::BAD_REQUEST,
            Self::Misconfigured(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Summary counters returned for a single remote-write ingest call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestOutcome {
    pub samples_in: u64,
    pub samples_kept: u64,
    pub samples_dropped: u64,
    pub samples_quarantined: u64,
    pub samples_aggregated: u64,
    pub samples_boosted: u64,
}

/// Summary returned by a periodic flush of aggregated series.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushOutcome {
    pub series_emitted: u64,
    pub samples_emitted: u64,
    pub stale_series_evicted: u64,
}

#[derive(Clone)]
struct CompiledRule {
    name: String,
    metric_re: Regex,
    action: AggregateAction,
    metric_type: Option<MetricType>,
    /// Pre-sorted keep_labels excluding `__name__`.
    keep_labels: Vec<String>,
    aggregations: Vec<AggregationOp>,
    matchers: Vec<(String, CompiledMatcher)>,
}

struct CompiledConfig {
    cfg: AggregatorConfig,
    rules: Vec<CompiledRule>,
    /// O(1) index for exact-literal metric name rules (values are sorted indices into `rules`).
    exact_rules: FastMap<String, Vec<usize>>,
    /// Fallback indices into `rules` for rules whose `metric` contains regex metacharacters.
    regex_rules: Vec<usize>,
    boosted: HashSet<String, FastBuildHasher>,
    /// Precomputed SHA-256 digests of configured bearer tokens for constant-time auth without re-hashing secrets.
    bearer_token_digests: Vec<[u8; 32]>,
    replica_value: String,
}

fn is_exact_metric_name(pattern: &str) -> bool {
    !pattern.is_empty() && pattern.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

impl CompiledConfig {
    fn compile(cfg: AggregatorConfig, default_replica: &str) -> Result<Self, AggregateError> {
        let mut rules = Vec::with_capacity(cfg.rules.len());
        let mut exact_rules: FastMap<String, Vec<usize>> = FastMap::with_capacity_and_hasher(cfg.rules.len(), FastBuildHasher);
        let mut regex_rules: Vec<usize> = Vec::new();

        for (idx, rule) in cfg.rules.iter().enumerate() {
            let metric_re = compile_anchored_regex("aggregator.rules.metric", &rule.metric).map_err(|e| AggregateError::Misconfigured(e.to_string()))?;
            let mut matchers = Vec::with_capacity(rule.match_labels.len());
            for (k, v) in &rule.match_labels {
                let cm = LabelMatcher::parse_shorthand(k, v).and_then(|lm| lm.compile()).map_err(|e| AggregateError::Misconfigured(e.to_string()))?;
                matchers.push((k.clone(), cm));
            }
            let mut keep_labels: Vec<String> = rule.keep_labels.iter().filter(|k| k.as_str() != "__name__").cloned().collect();
            keep_labels.sort();
            keep_labels.dedup();

            if is_exact_metric_name(&rule.metric) {
                exact_rules.entry(rule.metric.clone()).or_default().push(idx);
            } else {
                regex_rules.push(idx);
            }
            rules.push(CompiledRule {
                name: rule.name.clone(),
                metric_re,
                action: rule.action,
                metric_type: rule.metric_type,
                keep_labels,
                aggregations: rule.aggregations.clone(),
                matchers,
            });
        }
        let mut boosted: HashSet<String, FastBuildHasher> = HashSet::with_capacity_and_hasher(cfg.boosted_metrics.len(), FastBuildHasher);
        boosted.extend(cfg.boosted_metrics.iter().cloned());

        let bearer_token_digests = cfg
            .bearer_tokens
            .iter()
            .map(|t| {
                let d = Sha256::digest(t.as_bytes());
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&d);
                arr
            })
            .collect();
        let replica_value = cfg.replica_value.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| default_replica.to_owned());
        Ok(Self { cfg, rules, exact_rules, regex_rules, boosted, bearer_token_digests, replica_value })
    }

    /// Match the first applicable rule index (strictly preserving config order) using O(1) exact dispatch.
    #[inline]
    fn match_rule_idx_pairs(&self, metric_name: &str, labels: &[(&str, &str)]) -> Option<usize> {
        let mut best_idx: Option<usize> = None;

        if let Some(exact_indices) = self.exact_rules.get(metric_name) {
            for &idx in exact_indices {
                let r = &self.rules[idx];
                if r.matchers.is_empty() || matchers_hold_pairs(&r.matchers, labels) {
                    best_idx = Some(idx);
                    break;
                }
            }
        }

        for &idx in &self.regex_rules {
            if let Some(best) = best_idx
                && idx >= best
            {
                break;
            }
            let r = &self.rules[idx];
            if r.metric_re.is_match(metric_name) && (r.matchers.is_empty() || matchers_hold_pairs(&r.matchers, labels)) {
                best_idx = Some(idx);
                break;
            }
        }

        best_idx
    }
}

#[inline]
fn matchers_hold_pairs(matchers: &[(String, CompiledMatcher)], labels: &[(&str, &str)]) -> bool {
    matchers.iter().all(|(k, m)| m.matches(find_pair_sorted(labels, k).unwrap_or("")))
}

/// Per-source-series state for counter delta tracking.
#[derive(Debug, Clone, Copy)]
struct CounterSourceState {
    last_value: f64,
    last_ts_ms: i64,
}

/// Aggregated state for a cumulative counter or histogram bucket group.
#[derive(Debug, Clone)]
struct CounterGroupState {
    metric: String,
    labels: Vec<(String, String)>,
    cumulative: f64,
    last_ts_ms: i64,
    dirty: bool,
    sources: U64Map<CounterSourceState>,
}

/// Per-source-series state for gauge rollups.
#[derive(Debug, Clone, Copy)]
struct GaugeSourceState {
    last_value: f64,
    last_ts_ms: i64,
}

/// Aggregated state for a gauge group.
#[derive(Debug, Clone)]
struct GaugeGroupState {
    metric: String,
    labels: Vec<(String, String)>,
    ops: Vec<AggregationOp>,
    sources: U64Map<GaugeSourceState>,
}

#[derive(Debug, Default)]
struct MetricSupplyTracker {
    source_series: U64Map<i64>,
    output_series: U64Map<i64>,
    samples_in: u64,
    samples_out: u64,
    samples_dropped: u64,
    samples_quarantined: u64,
    samples_aggregated: u64,
    samples_boosted: u64,
    label_values: FastMap<String, U64Set>,
}

impl MetricSupplyTracker {
    fn project_delta(&self, metric: &str, scope: &str, cutoff_ms: i64) -> Option<MetricSupplyDelta> {
        let active_series_in = self.source_series.values().filter(|&&ts| ts >= cutoff_ms).count() as u64;
        let active_series_out = self.output_series.values().filter(|&&ts| ts >= cutoff_ms).count() as u64;
        self.project_delta_with_counts(metric, scope, active_series_in, active_series_out)
    }

    fn project_delta_with_counts(&self, metric: &str, scope: &str, active_series_in: u64, active_series_out: u64) -> Option<MetricSupplyDelta> {
        if active_series_in == 0 && self.samples_in == 0 {
            return None;
        }
        let label_cardinality: BTreeMap<String, u64> = self.label_values.iter().map(|(k, set)| (k.clone(), set.len() as u64)).collect();
        Some(MetricSupplyDelta {
            metric: metric.to_owned(),
            scope: scope.to_owned(),
            active_series_in,
            active_series_out,
            samples_in: self.samples_in,
            samples_out: self.samples_out,
            samples_dropped: self.samples_dropped,
            samples_quarantined: self.samples_quarantined,
            samples_aggregated: self.samples_aggregated,
            samples_boosted: self.samples_boosted,
            label_cardinality,
        })
    }

    fn reset_window_counters(&mut self) {
        self.samples_in = 0;
        self.samples_out = 0;
        self.samples_dropped = 0;
        self.samples_quarantined = 0;
        self.samples_aggregated = 0;
        self.samples_boosted = 0;
    }
}

#[derive(Debug, Default)]
struct EngineShard {
    counters: U64Map<CounterGroupState>,
    gauges: U64Map<GaugeGroupState>,
    supply: FastMap<String, MetricSupplyTracker>,
}

#[derive(Clone, Copy)]
enum SupplyDisposition {
    Boosted,
    Keep,
    Drop,
    Quarantine,
    AggregateCounter { group_fp: u64, rule_idx: usize, is_histogram: bool },
    AggregateGauge { group_fp: u64, rule_idx: usize },
}

/// Compact `Copy` record referencing borrowed slices in the batch-wide flat buffers (zero per-series heap allocs!).
#[derive(Clone, Copy)]
struct WireShardItem<'a> {
    metric_name: &'a str,
    src_fp: u64,
    latest_ts: i64,
    sample_count: u64,
    labels_start: u32,
    labels_end: u32,
    samples_start: u32,
    samples_end: u32,
    disposition: SupplyDisposition,
}

/// Stateful, sharded, zero-copy-ingest, hot-reloadable Prometheus Remote Write adaptive aggregation engine.
pub struct AggregateEngine {
    compiled: RwLock<Arc<CompiledConfig>>,
    shards: Vec<Mutex<EngineShard>>,
    total_source_series: AtomicUsize,
    total_tracked_metrics: AtomicUsize,
    client: reqwest::Client,
    default_replica: String,
}

impl AggregateEngine {
    /// Construct a new [`AggregateEngine`] from a validated [`AggregatorConfig`].
    pub fn new(cfg: AggregatorConfig, instance_id: impl Into<String>) -> Result<Self, AggregateError> {
        let default_replica = instance_id.into();
        let compiled = Arc::new(CompiledConfig::compile(cfg, &default_replica)?);
        let client = build_reqwest_client(None, 30).map_err(|e| AggregateError::Misconfigured(e.to_string()))?;
        let shards = (0..NUM_SHARDS).map(|_| Mutex::new(EngineShard::default())).collect();
        Ok(Self {
            compiled: RwLock::new(compiled),
            shards,
            total_source_series: AtomicUsize::new(0),
            total_tracked_metrics: AtomicUsize::new(0),
            client,
            default_replica,
        })
    }

    /// Hot-reload aggregator rules, targets, and boosted metrics WITHOUT resetting existing cumulative counter state.
    pub fn update_config(&self, cfg: AggregatorConfig) -> Result<(), AggregateError> {
        let next = Arc::new(CompiledConfig::compile(cfg, &self.default_replica)?);
        let mut guard = self.compiled.write().expect("aggregator config lock poisoned");
        *guard = next;
        Ok(())
    }

    /// Read a snapshot of the active [`AggregatorConfig`].
    pub fn config(&self) -> AggregatorConfig {
        self.compiled.read().expect("aggregator config lock poisoned").cfg.clone()
    }

    /// Authenticate, zero-copy scan, classify, aggregate, and forward immediate pass-through/quarantine batches.
    pub async fn ingest(&self, headers: &HeaderMap, body: Bytes) -> Result<IngestOutcome, AggregateError> {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        if !compiled.cfg.enabled {
            return Err(AggregateError::Misconfigured("aggregator is disabled".to_owned()));
        }
        verify_bearer(headers, &compiled.bearer_token_digests)?;

        let encoding = ContentEncoding::from_header(headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()))
            .map_err(|e| AggregateError::BadPayload(e.to_string()))?;

        let now_ms = now_unix_ms();
        let (outcome, pass_snappy, quar_snappy) = self.process_compressed_wire(&compiled, &body, encoding, now_ms)?;

        // Forward immediate pass-through (keep + boosted) and quarantined batches to Thanos Receive concurrently.
        match (pass_snappy.is_empty(), quar_snappy.is_empty()) {
            (true, true) => {}
            (false, true) => {
                self.send_snappy_remote_write(&compiled.cfg.default_receive_url, &compiled.cfg.tenant_header, &compiled.cfg.default_tenant, pass_snappy)
                    .await?;
            }
            (true, false) => {
                let q_url = compiled.cfg.quarantine_receive_url.as_deref().unwrap_or(&compiled.cfg.default_receive_url);
                let q_tenant = compiled.cfg.quarantine_tenant.as_deref().unwrap_or(&compiled.cfg.default_tenant);
                self.send_snappy_remote_write(q_url, &compiled.cfg.tenant_header, q_tenant, quar_snappy).await?;
            }
            (false, false) => {
                let q_url = compiled.cfg.quarantine_receive_url.as_deref().unwrap_or(&compiled.cfg.default_receive_url);
                let q_tenant = compiled.cfg.quarantine_tenant.as_deref().unwrap_or(&compiled.cfg.default_tenant);
                let pass_fut =
                    self.send_snappy_remote_write(&compiled.cfg.default_receive_url, &compiled.cfg.tenant_header, &compiled.cfg.default_tenant, pass_snappy);
                let quar_fut = self.send_snappy_remote_write(q_url, &compiled.cfg.tenant_header, q_tenant, quar_snappy);
                tokio::try_join!(pass_fut, quar_fut)?;
            }
        }

        Ok(outcome)
    }

    /// Process a Snappy/zstd-compressed `prompb.WriteRequest` directly on the zero-copy wire path,
    /// returning `(outcome, snappy_passthrough, snappy_quarantined)` without HTTP I/O.
    pub fn process_snappy_wire(&self, compressed: &[u8], encoding: ContentEncoding, now_ms: i64) -> Result<(IngestOutcome, Vec<u8>, Vec<u8>), AggregateError> {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        self.process_compressed_wire(&compiled, compressed, encoding, now_ms)
    }

    fn process_compressed_wire(
        &self,
        compiled: &CompiledConfig,
        compressed: &[u8],
        encoding: ContentEncoding,
        now_ms: i64,
    ) -> Result<(IngestOutcome, Vec<u8>, Vec<u8>), AggregateError> {
        INGEST_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            decompress_write_request_into(compressed, encoding, compiled.cfg.max_body_bytes, &mut scratch.raw_wire)
                .map_err(|e| AggregateError::BadPayload(e.to_string()))?;

            let TlsScratch { raw_wire, pass_wire, quar_wire } = &mut *scratch;
            pass_wire.clear();
            quar_wire.clear();

            let outcome = self.process_raw_wire_bytes(compiled, raw_wire.as_slice(), now_ms, pass_wire, quar_wire)?;

            let pass_snappy =
                if pass_wire.is_empty() { Vec::new() } else { compress_snappy_bytes(pass_wire).map_err(|e| AggregateError::BadPayload(e.to_string()))? };
            let quar_snappy =
                if quar_wire.is_empty() { Vec::new() } else { compress_snappy_bytes(quar_wire).map_err(|e| AggregateError::BadPayload(e.to_string()))? };

            scratch.trim_if_huge();
            Ok((outcome, pass_snappy, quar_snappy))
        })
    }

    /// Process raw decompressed protobuf `WriteRequest` bytes with zero per-series heap allocations.
    pub fn process_raw_wire(&self, raw_proto: &[u8], now_ms: i64) -> Result<(IngestOutcome, Vec<u8>, Vec<u8>), AggregateError> {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        let mut pass_wire = Vec::new();
        let mut quar_wire = Vec::new();
        let outcome = self.process_raw_wire_bytes(&compiled, raw_proto, now_ms, &mut pass_wire, &mut quar_wire)?;
        Ok((outcome, pass_wire, quar_wire))
    }

    fn process_raw_wire_bytes(
        &self,
        compiled: &CompiledConfig,
        raw: &[u8],
        now_ms: i64,
        pass_wire: &mut Vec<u8>,
        quar_wire: &mut Vec<u8>,
    ) -> Result<IngestOutcome, AggregateError> {
        let mut outcome = IngestOutcome::default();
        let max_source = compiled.cfg.max_source_series;

        // Batch-wide flat scratch vectors: 2 allocations total per entire batch (0 per series).
        let est_series = (raw.len() / 128).clamp(16, 4096);
        let mut labels_buf: Vec<(&str, &str)> = Vec::with_capacity(est_series * 8);
        let mut samples_buf: Vec<WireSample> = Vec::with_capacity(est_series);

        let mut per_shard: Vec<(usize, Vec<WireShardItem<'_>>)> = Vec::with_capacity(16);
        let mut shard_slot: [u8; NUM_SHARDS] = [u8::MAX; NUM_SHARDS];

        // Phase 1 (completely lock-free): stream wire bytes, classify, splice raw passthrough/quarantine outputs,
        // and bucket compact Copy items per shard.
        scan_write_request(raw, &mut labels_buf, &mut samples_buf, |parsed: ParsedTimeSeries<'_>, lbls: &mut Vec<(&str, &str)>, samps: &[WireSample]| {
            let mut lbl_end = parsed.labels_end;
            if !parsed.labels_sorted {
                let slice = &mut lbls[parsed.labels_start..lbl_end];
                slice.sort_unstable_by(|a, b| a.0.cmp(b.0));
                // Deduplicate identical label names (last wins, matching Prometheus/BTreeMap semantics).
                let mut write_i = 0usize;
                for read_i in 0..slice.len() {
                    if write_i > 0 && slice[write_i - 1].0 == slice[read_i].0 {
                        slice[write_i - 1].1 = slice[read_i].1;
                    } else {
                        slice[write_i] = slice[read_i];
                        write_i += 1;
                    }
                }
                lbl_end = parsed.labels_start + write_i;
                lbls.truncate(lbl_end);
            }

            let label_slice = &lbls[parsed.labels_start..lbl_end];
            let sample_slice = &samps[parsed.samples_start..parsed.samples_end];
            let sample_count = sample_slice.len() as u64;
            outcome.samples_in += sample_count;

            let src_fp = pairs_fingerprint(label_slice);
            let latest_ts = if sample_slice.len() == 1 { sample_slice[0].timestamp } else { sample_slice.iter().map(|s| s.timestamp).max().unwrap_or(now_ms) };
            let metric_name = parsed.metric_name;
            let shard_idx = (fast_hash_str(metric_name) as usize) & (NUM_SHARDS - 1);

            let disposition = if !compiled.boosted.is_empty() && compiled.boosted.contains(metric_name) {
                outcome.samples_boosted += sample_count;
                outcome.samples_kept += sample_count;
                append_raw_timeseries(pass_wire, parsed.raw_bytes);
                SupplyDisposition::Boosted
            } else {
                let matched_idx = compiled.match_rule_idx_pairs(metric_name, label_slice);
                let action = matched_idx.map_or(compiled.cfg.default_action, |i| compiled.rules[i].action);
                match action {
                    AggregateAction::Keep => {
                        outcome.samples_kept += sample_count;
                        append_raw_timeseries(pass_wire, parsed.raw_bytes);
                        SupplyDisposition::Keep
                    }
                    AggregateAction::Drop => {
                        outcome.samples_dropped += sample_count;
                        SupplyDisposition::Drop
                    }
                    AggregateAction::Quarantine => {
                        outcome.samples_quarantined += sample_count;
                        append_quarantined_timeseries(quar_wire, parsed.raw_bytes, parsed.has_sp_disposition, parsed.sp_disp_insert_pos);
                        SupplyDisposition::Quarantine
                    }
                    AggregateAction::Aggregate => {
                        let rule_idx = matched_idx.expect("Aggregate action requires a matching rule");
                        let rule = &compiled.rules[rule_idx];
                        let mtype = rule.metric_type.unwrap_or_else(|| infer_metric_type(metric_name));
                        let is_hist = mtype == MetricType::Histogram;
                        let group_fp = group_fingerprint_pairs(metric_name, label_slice, &rule.keep_labels, is_hist);
                        outcome.samples_aggregated += sample_count;
                        debug!(rule = %rule.name, metric = %metric_name, "aggregated sample batch");
                        match mtype {
                            MetricType::Counter | MetricType::Histogram => SupplyDisposition::AggregateCounter { group_fp, rule_idx, is_histogram: is_hist },
                            MetricType::Gauge => SupplyDisposition::AggregateGauge { group_fp, rule_idx },
                        }
                    }
                }
            };

            let slot = shard_slot[shard_idx];
            let bucket = if slot == u8::MAX {
                let idx = per_shard.len();
                shard_slot[shard_idx] = idx as u8;
                per_shard.push((shard_idx, Vec::with_capacity(16)));
                &mut per_shard[idx].1
            } else {
                &mut per_shard[slot as usize].1
            };
            bucket.push(WireShardItem {
                metric_name,
                src_fp,
                latest_ts,
                sample_count,
                labels_start: parsed.labels_start as u32,
                labels_end: lbl_end as u32,
                samples_start: parsed.samples_start as u32,
                samples_end: parsed.samples_end as u32,
                disposition,
            });
        })?;

        // Phase 2: apply updates per touched shard (short, independent shard locks, fast-path O(1) U64Map probes).
        for (shard_idx, items) in per_shard {
            let mut shard = self.shards[shard_idx].lock().expect("aggregator shard lock poisoned");
            let EngineShard { counters, gauges, supply } = &mut *shard;

            for item in items {
                let item_labels = &labels_buf[item.labels_start as usize..item.labels_end as usize];
                let item_samples = &samples_buf[item.samples_start as usize..item.samples_end as usize];

                // Update live supply; skip label_values hashing on steady-state already-known src_fp!
                let sup = if let Some(existing) = supply.get_mut(item.metric_name) {
                    Some(existing)
                } else if self.total_tracked_metrics.load(Ordering::Relaxed) < MAX_TRACKED_METRICS_SUPPLY {
                    self.total_tracked_metrics.fetch_add(1, Ordering::Relaxed);
                    Some(supply.entry(item.metric_name.to_owned()).or_default())
                } else {
                    None
                };

                if let Some(sup) = sup {
                    sup.samples_in += item.sample_count;
                    let is_new_src = match sup.source_series.get_mut(&item.src_fp) {
                        Some(ts) => {
                            *ts = item.latest_ts;
                            false
                        }
                        None => {
                            if sup.source_series.len() < max_source {
                                sup.source_series.insert(item.src_fp, item.latest_ts);
                            }
                            true
                        }
                    };
                    if is_new_src {
                        for &(k, v) in item_labels {
                            if k == "__name__" || k == "sp_disposition" {
                                continue;
                            }
                            if let Some(set) = sup.label_values.get_mut(k) {
                                if set.len() < MAX_TRACKED_LABEL_VALUES {
                                    set.insert(fast_hash_str(v));
                                }
                            } else {
                                let mut set = U64Set::with_capacity_and_hasher(8, Default::default());
                                set.insert(fast_hash_str(v));
                                sup.label_values.insert(k.to_owned(), set);
                            }
                        }
                    }

                    match item.disposition {
                        SupplyDisposition::Boosted => {
                            sup.samples_boosted += item.sample_count;
                            sup.samples_out += item.sample_count;
                            sup.output_series.insert(item.src_fp, item.latest_ts);
                        }
                        SupplyDisposition::Keep => {
                            sup.samples_out += item.sample_count;
                            sup.output_series.insert(item.src_fp, item.latest_ts);
                        }
                        SupplyDisposition::Drop => {
                            sup.samples_dropped += item.sample_count;
                        }
                        SupplyDisposition::Quarantine => {
                            sup.samples_quarantined += item.sample_count;
                        }
                        SupplyDisposition::AggregateCounter { .. } | SupplyDisposition::AggregateGauge { .. } => {
                            sup.samples_aggregated += item.sample_count;
                        }
                    }
                }

                match item.disposition {
                    SupplyDisposition::AggregateCounter { group_fp, rule_idx, is_histogram } => {
                        // Fast steady-state path: existing group + existing source -> 2 IdentityHash lookups, 0 allocs!
                        if let Some(group) = counters.get_mut(&group_fp) {
                            apply_counter_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        } else if self.total_source_series.load(Ordering::Relaxed) < max_source {
                            let rule = &compiled.rules[rule_idx];
                            let group = counters.entry(group_fp).or_insert_with(|| CounterGroupState {
                                metric: item.metric_name.to_owned(),
                                labels: extract_kept_pairs(item_labels, &rule.keep_labels, is_histogram),
                                cumulative: 0.0,
                                last_ts_ms: item.latest_ts,
                                dirty: true,
                                sources: U64Map::default(),
                            });
                            apply_counter_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        }
                    }
                    SupplyDisposition::AggregateGauge { group_fp, rule_idx } => {
                        let rule = &compiled.rules[rule_idx];
                        let want_ops = if rule.aggregations.is_empty() { &[AggregationOp::Avg][..] } else { &rule.aggregations[..] };
                        if let Some(group) = gauges.get_mut(&group_fp) {
                            if group.ops.as_slice() != want_ops {
                                group.ops.clear();
                                group.ops.extend_from_slice(want_ops);
                            }
                            apply_gauge_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        } else if self.total_source_series.load(Ordering::Relaxed) < max_source {
                            let group = gauges.entry(group_fp).or_insert_with(|| GaugeGroupState {
                                metric: item.metric_name.to_owned(),
                                labels: extract_kept_pairs(item_labels, &rule.keep_labels, false),
                                ops: want_ops.to_vec(),
                                sources: U64Map::default(),
                            });
                            apply_gauge_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(outcome)
    }

    /// Process a decoded [`WriteRequest`] synchronously against in-memory state.
    ///
    /// Separated from HTTP I/O so unit tests can assert exact aggregation/quarantine/boost semantics deterministically.
    pub fn process_write_request(&self, req: WriteRequest, now_ms: i64) -> (IngestOutcome, WriteRequest, WriteRequest) {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        self.process_decoded_batch(&compiled, req, now_ms)
    }

    fn process_decoded_batch(&self, compiled: &CompiledConfig, req: WriteRequest, now_ms: i64) -> (IngestOutcome, WriteRequest, WriteRequest) {
        let mut outcome = IngestOutcome::default();
        let mut passthrough = WriteRequest::default();
        let mut quarantined = WriteRequest::default();
        let max_source = compiled.cfg.max_source_series;

        // Build borrowed label & sample slices cleanly from `req` without allocating per-series maps.
        let mut stored_ts: Vec<TimeSeries> = req.timeseries;
        let mut labels_buf: Vec<(&str, &str)> = Vec::with_capacity(stored_ts.len() * 8);
        let mut samples_buf: Vec<WireSample> = Vec::with_capacity(stored_ts.len());

        // Normalize in-place first so slices can borrow cleanly across the loop.
        for ts in &mut stored_ts {
            if ts.samples.is_empty() {
                continue;
            }
            if ts.labels.iter().any(|l| l.name.is_empty() || l.value.is_empty()) {
                ts.labels.retain(|l| !l.name.is_empty() && !l.value.is_empty());
            }
            if !ts.labels.is_sorted_by(|a, b| a.name < b.name) {
                ts.labels.sort_by(|a, b| a.name.cmp(&b.name));
                ts.labels.dedup_by(|b, a| {
                    if a.name == b.name {
                        a.value = std::mem::take(&mut b.value);
                        true
                    } else {
                        false
                    }
                });
            }
        }

        let mut actions: Vec<(usize, u8)> = Vec::with_capacity(stored_ts.len()); // (ts_idx, 0=none, 1=pass, 2=quar)
        let mut per_shard: Vec<(usize, Vec<WireShardItem<'_>>)> = Vec::with_capacity(16);
        let mut shard_slot: [u8; NUM_SHARDS] = [u8::MAX; NUM_SHARDS];

        for (ts_idx, ts) in stored_ts.iter().enumerate() {
            if ts.samples.is_empty() {
                continue;
            }
            let labels_start = labels_buf.len();
            let mut metric_name = "";
            for l in &ts.labels {
                if l.name == "__name__" {
                    metric_name = l.value.as_str();
                }
                labels_buf.push((l.name.as_str(), l.value.as_str()));
            }
            if metric_name.is_empty() {
                labels_buf.truncate(labels_start);
                continue;
            }
            let labels_end = labels_buf.len();
            let samples_start = samples_buf.len();
            for s in &ts.samples {
                samples_buf.push(WireSample { value: s.value, timestamp: s.timestamp });
            }
            let samples_end = samples_buf.len();

            let label_slice = &labels_buf[labels_start..labels_end];
            let sample_slice = &samples_buf[samples_start..samples_end];
            let sample_count = sample_slice.len() as u64;
            outcome.samples_in += sample_count;

            let src_fp = pairs_fingerprint(label_slice);
            let latest_ts = sample_slice.iter().map(|s| s.timestamp).max().unwrap_or(now_ms);
            let shard_idx = (fast_hash_str(metric_name) as usize) & (NUM_SHARDS - 1);

            let (disposition, route_kind) = if !compiled.boosted.is_empty() && compiled.boosted.contains(metric_name) {
                outcome.samples_boosted += sample_count;
                outcome.samples_kept += sample_count;
                (SupplyDisposition::Boosted, 1u8)
            } else {
                let matched_idx = compiled.match_rule_idx_pairs(metric_name, label_slice);
                let action = matched_idx.map_or(compiled.cfg.default_action, |i| compiled.rules[i].action);
                match action {
                    AggregateAction::Keep => {
                        outcome.samples_kept += sample_count;
                        (SupplyDisposition::Keep, 1u8)
                    }
                    AggregateAction::Drop => {
                        outcome.samples_dropped += sample_count;
                        (SupplyDisposition::Drop, 0u8)
                    }
                    AggregateAction::Quarantine => {
                        outcome.samples_quarantined += sample_count;
                        (SupplyDisposition::Quarantine, 2u8)
                    }
                    AggregateAction::Aggregate => {
                        let rule_idx = matched_idx.expect("Aggregate action requires a matching rule");
                        let rule = &compiled.rules[rule_idx];
                        let mtype = rule.metric_type.unwrap_or_else(|| infer_metric_type(metric_name));
                        let is_hist = mtype == MetricType::Histogram;
                        let group_fp = group_fingerprint_pairs(metric_name, label_slice, &rule.keep_labels, is_hist);
                        outcome.samples_aggregated += sample_count;
                        let disp = match mtype {
                            MetricType::Counter | MetricType::Histogram => SupplyDisposition::AggregateCounter { group_fp, rule_idx, is_histogram: is_hist },
                            MetricType::Gauge => SupplyDisposition::AggregateGauge { group_fp, rule_idx },
                        };
                        (disp, 0u8)
                    }
                }
            };
            if route_kind != 0 {
                actions.push((ts_idx, route_kind));
            }

            let slot = shard_slot[shard_idx];
            let bucket = if slot == u8::MAX {
                let idx = per_shard.len();
                shard_slot[shard_idx] = idx as u8;
                per_shard.push((shard_idx, Vec::with_capacity(16)));
                &mut per_shard[idx].1
            } else {
                &mut per_shard[slot as usize].1
            };
            bucket.push(WireShardItem {
                metric_name,
                src_fp,
                latest_ts,
                sample_count,
                labels_start: labels_start as u32,
                labels_end: labels_end as u32,
                samples_start: samples_start as u32,
                samples_end: samples_end as u32,
                disposition,
            });
        }

        // Phase 2: apply updates per touched shard.
        for (shard_idx, items) in per_shard {
            let mut shard = self.shards[shard_idx].lock().expect("aggregator shard lock poisoned");
            let EngineShard { counters, gauges, supply } = &mut *shard;

            for item in items {
                let item_labels = &labels_buf[item.labels_start as usize..item.labels_end as usize];
                let item_samples = &samples_buf[item.samples_start as usize..item.samples_end as usize];

                let sup = if let Some(existing) = supply.get_mut(item.metric_name) {
                    Some(existing)
                } else if self.total_tracked_metrics.load(Ordering::Relaxed) < MAX_TRACKED_METRICS_SUPPLY {
                    self.total_tracked_metrics.fetch_add(1, Ordering::Relaxed);
                    Some(supply.entry(item.metric_name.to_owned()).or_default())
                } else {
                    None
                };

                if let Some(sup) = sup {
                    sup.samples_in += item.sample_count;
                    let is_new_src = match sup.source_series.get_mut(&item.src_fp) {
                        Some(ts) => {
                            *ts = item.latest_ts;
                            false
                        }
                        None => {
                            if sup.source_series.len() < max_source {
                                sup.source_series.insert(item.src_fp, item.latest_ts);
                            }
                            true
                        }
                    };
                    if is_new_src {
                        for &(k, v) in item_labels {
                            if k == "__name__" || k == "sp_disposition" {
                                continue;
                            }
                            if let Some(set) = sup.label_values.get_mut(k) {
                                if set.len() < MAX_TRACKED_LABEL_VALUES {
                                    set.insert(fast_hash_str(v));
                                }
                            } else {
                                let mut set = U64Set::with_capacity_and_hasher(8, Default::default());
                                set.insert(fast_hash_str(v));
                                sup.label_values.insert(k.to_owned(), set);
                            }
                        }
                    }

                    match item.disposition {
                        SupplyDisposition::Boosted => {
                            sup.samples_boosted += item.sample_count;
                            sup.samples_out += item.sample_count;
                            sup.output_series.insert(item.src_fp, item.latest_ts);
                        }
                        SupplyDisposition::Keep => {
                            sup.samples_out += item.sample_count;
                            sup.output_series.insert(item.src_fp, item.latest_ts);
                        }
                        SupplyDisposition::Drop => {
                            sup.samples_dropped += item.sample_count;
                        }
                        SupplyDisposition::Quarantine => {
                            sup.samples_quarantined += item.sample_count;
                        }
                        SupplyDisposition::AggregateCounter { .. } | SupplyDisposition::AggregateGauge { .. } => {
                            sup.samples_aggregated += item.sample_count;
                        }
                    }
                }

                match item.disposition {
                    SupplyDisposition::AggregateCounter { group_fp, rule_idx, is_histogram } => {
                        if let Some(group) = counters.get_mut(&group_fp) {
                            apply_counter_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        } else if self.total_source_series.load(Ordering::Relaxed) < max_source {
                            let rule = &compiled.rules[rule_idx];
                            let group = counters.entry(group_fp).or_insert_with(|| CounterGroupState {
                                metric: item.metric_name.to_owned(),
                                labels: extract_kept_pairs(item_labels, &rule.keep_labels, is_histogram),
                                cumulative: 0.0,
                                last_ts_ms: item.latest_ts,
                                dirty: true,
                                sources: U64Map::default(),
                            });
                            apply_counter_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        }
                    }
                    SupplyDisposition::AggregateGauge { group_fp, rule_idx } => {
                        let rule = &compiled.rules[rule_idx];
                        let want_ops = if rule.aggregations.is_empty() { &[AggregationOp::Avg][..] } else { &rule.aggregations[..] };
                        if let Some(group) = gauges.get_mut(&group_fp) {
                            if group.ops.as_slice() != want_ops {
                                group.ops.clear();
                                group.ops.extend_from_slice(want_ops);
                            }
                            apply_gauge_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        } else if self.total_source_series.load(Ordering::Relaxed) < max_source {
                            let group = gauges.entry(group_fp).or_insert_with(|| GaugeGroupState {
                                metric: item.metric_name.to_owned(),
                                labels: extract_kept_pairs(item_labels, &rule.keep_labels, false),
                                ops: want_ops.to_vec(),
                                sources: U64Map::default(),
                            });
                            apply_gauge_samples(group, item.src_fp, item_samples, max_source, &self.total_source_series);
                        }
                    }
                    _ => {}
                }
            }
        }

        // Release borrows into `stored_ts` before moving forwarded series out.
        drop(labels_buf);
        for (ts_idx, kind) in actions {
            let mut ts = std::mem::take(&mut stored_ts[ts_idx]);
            if kind == 1 {
                passthrough.timeseries.push(ts);
            } else {
                if ts.labels.binary_search_by(|l| l.name.as_str().cmp("sp_disposition")).is_err() {
                    let pos = ts.labels.binary_search_by(|l| l.name.as_str().cmp("sp_disposition")).unwrap_or_else(|p| p);
                    ts.labels.insert(pos, Label { name: "sp_disposition".to_owned(), value: "quarantine".to_owned() });
                }
                quarantined.timeseries.push(ts);
            }
        }

        (outcome, passthrough, quarantined)
    }

    /// Materialize all currently active aggregated counter and gauge series into a [`WriteRequest`],
    /// evicting stale source series older than `staleness_window`.
    pub fn build_flush_batch(&self, now_ms: i64) -> (WriteRequest, FlushOutcome) {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        let staleness_ms = compiled.cfg.staleness_window.as_millis() as i64;
        let cutoff_ms = now_ms.saturating_sub(staleness_ms);
        let replica_label = compiled.cfg.replica_label.clone();
        let replica_value = compiled.replica_value.clone();

        let mut req = WriteRequest::default();
        let mut out = FlushOutcome::default();

        for shard_lock in &self.shards {
            let mut shard = shard_lock.lock().expect("aggregator shard lock poisoned");
            let EngineShard { counters, gauges, supply } = &mut *shard;

            let mut empty_counters = Vec::new();
            for (&group_fp, group) in counters.iter_mut() {
                let before = group.sources.len();
                group.sources.retain(|_, s| s.last_ts_ms >= cutoff_ms);
                let evicted = before.saturating_sub(group.sources.len());
                if evicted > 0 {
                    out.stale_series_evicted += evicted as u64;
                    self.total_source_series.fetch_sub(evicted, Ordering::Relaxed);
                }

                if group.sources.is_empty() {
                    empty_counters.push(group_fp);
                    continue;
                }
                if !group.dirty && group.last_ts_ms < cutoff_ms {
                    continue;
                }
                let emit_ts = now_ms.max(group.last_ts_ms);
                let labels = build_output_labels(&group.metric, &group.labels, &replica_label, &replica_value);
                let out_fp = labels_fingerprint(&labels);
                req.timeseries.push(TimeSeries { labels, samples: vec![Sample { value: group.cumulative, timestamp: emit_ts }], ..Default::default() });
                group.dirty = false;
                out.series_emitted += 1;
                out.samples_emitted += 1;

                if let Some(sup) = supply.get_mut(&group.metric) {
                    sup.samples_out += 1;
                    sup.output_series.insert(out_fp, emit_ts);
                }
            }
            for k in empty_counters {
                counters.remove(&k);
            }

            let mut empty_gauges = Vec::new();
            for (&group_fp, group) in gauges.iter_mut() {
                let before = group.sources.len();
                group.sources.retain(|_, s| s.last_ts_ms >= cutoff_ms);
                let evicted = before.saturating_sub(group.sources.len());
                if evicted > 0 {
                    out.stale_series_evicted += evicted as u64;
                    self.total_source_series.fetch_sub(evicted, Ordering::Relaxed);
                }

                if group.sources.is_empty() {
                    empty_gauges.push(group_fp);
                    continue;
                }

                let count = group.sources.len() as f64;
                let mut sum = 0.0f64;
                let mut min = f64::INFINITY;
                let mut max = f64::NEG_INFINITY;
                let mut latest_ts = now_ms;
                for s in group.sources.values() {
                    sum += s.last_value;
                    if s.last_value < min {
                        min = s.last_value;
                    }
                    if s.last_value > max {
                        max = s.last_value;
                    }
                    latest_ts = latest_ts.max(s.last_ts_ms);
                }
                let emit_ts = now_ms.max(latest_ts);
                let multi_op = group.ops.len() > 1;
                for &op in &group.ops {
                    let val = match op {
                        AggregationOp::Sum => sum,
                        AggregationOp::Min => min,
                        AggregationOp::Max => max,
                        AggregationOp::Count => count,
                        AggregationOp::Avg => sum / count,
                    };
                    let out_name = if multi_op { format!("{}:{}", group.metric, op_suffix(op)) } else { group.metric.clone() };
                    let labels = build_output_labels(&out_name, &group.labels, &replica_label, &replica_value);
                    let out_fp = labels_fingerprint(&labels);
                    req.timeseries.push(TimeSeries { labels, samples: vec![Sample { value: val, timestamp: emit_ts }], ..Default::default() });
                    out.series_emitted += 1;
                    out.samples_emitted += 1;

                    if let Some(sup) = supply.get_mut(&group.metric) {
                        sup.samples_out += 1;
                        sup.output_series.insert(out_fp, emit_ts);
                    }
                }
            }
            for k in empty_gauges {
                gauges.remove(&k);
            }
        }

        (req, out)
    }

    /// Directly serialize all currently active aggregated counter and gauge series into raw protobuf wire bytes
    /// without constructing intermediate `prost::TimeSeries` structs.
    pub fn build_flush_wire_batch(&self, now_ms: i64) -> (Vec<u8>, FlushOutcome) {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        let staleness_ms = compiled.cfg.staleness_window.as_millis() as i64;
        let cutoff_ms = now_ms.saturating_sub(staleness_ms);
        let replica_label = compiled.cfg.replica_label.as_str();
        let replica_value = compiled.replica_value.as_str();

        let mut wire_out = Vec::with_capacity(8192);
        let mut ts_scratch = Vec::with_capacity(256);
        let mut out = FlushOutcome::default();

        for shard_lock in &self.shards {
            let mut shard = shard_lock.lock().expect("aggregator shard lock poisoned");
            let EngineShard { counters, gauges, supply } = &mut *shard;

            let mut empty_counters = Vec::new();
            for (&group_fp, group) in counters.iter_mut() {
                let before = group.sources.len();
                group.sources.retain(|_, s| s.last_ts_ms >= cutoff_ms);
                let evicted = before.saturating_sub(group.sources.len());
                if evicted > 0 {
                    out.stale_series_evicted += evicted as u64;
                    self.total_source_series.fetch_sub(evicted, Ordering::Relaxed);
                }
                if group.sources.is_empty() {
                    empty_counters.push(group_fp);
                    continue;
                }
                if !group.dirty && group.last_ts_ms < cutoff_ms {
                    continue;
                }
                let emit_ts = now_ms.max(group.last_ts_ms);
                append_encoded_timeseries(
                    &mut wire_out,
                    &group.metric,
                    &group.labels,
                    replica_label,
                    replica_value,
                    group.cumulative,
                    emit_ts,
                    &mut ts_scratch,
                );
                let out_fp = output_group_fingerprint(&group.metric, &group.labels, replica_label, replica_value);
                group.dirty = false;
                out.series_emitted += 1;
                out.samples_emitted += 1;

                if let Some(sup) = supply.get_mut(&group.metric) {
                    sup.samples_out += 1;
                    sup.output_series.insert(out_fp, emit_ts);
                }
            }
            for k in empty_counters {
                counters.remove(&k);
            }

            let mut empty_gauges = Vec::new();
            for (&group_fp, group) in gauges.iter_mut() {
                let before = group.sources.len();
                group.sources.retain(|_, s| s.last_ts_ms >= cutoff_ms);
                let evicted = before.saturating_sub(group.sources.len());
                if evicted > 0 {
                    out.stale_series_evicted += evicted as u64;
                    self.total_source_series.fetch_sub(evicted, Ordering::Relaxed);
                }
                if group.sources.is_empty() {
                    empty_gauges.push(group_fp);
                    continue;
                }

                let count = group.sources.len() as f64;
                let mut sum = 0.0f64;
                let mut min = f64::INFINITY;
                let mut max = f64::NEG_INFINITY;
                let mut latest_ts = now_ms;
                for s in group.sources.values() {
                    sum += s.last_value;
                    if s.last_value < min {
                        min = s.last_value;
                    }
                    if s.last_value > max {
                        max = s.last_value;
                    }
                    latest_ts = latest_ts.max(s.last_ts_ms);
                }
                let emit_ts = now_ms.max(latest_ts);
                let multi_op = group.ops.len() > 1;
                for &op in &group.ops {
                    let val = match op {
                        AggregationOp::Sum => sum,
                        AggregationOp::Min => min,
                        AggregationOp::Max => max,
                        AggregationOp::Count => count,
                        AggregationOp::Avg => sum / count,
                    };
                    let out_name_owned;
                    let out_name: &str = if multi_op {
                        out_name_owned = format!("{}:{}", group.metric, op_suffix(op));
                        &out_name_owned
                    } else {
                        &group.metric
                    };
                    append_encoded_timeseries(&mut wire_out, out_name, &group.labels, replica_label, replica_value, val, emit_ts, &mut ts_scratch);
                    let out_fp = output_group_fingerprint(out_name, &group.labels, replica_label, replica_value);
                    out.series_emitted += 1;
                    out.samples_emitted += 1;

                    if let Some(sup) = supply.get_mut(&group.metric) {
                        sup.samples_out += 1;
                        sup.output_series.insert(out_fp, emit_ts);
                    }
                }
            }
            for k in empty_gauges {
                gauges.remove(&k);
            }
        }

        (wire_out, out)
    }

    /// Flush all aggregated series to the configured primary Thanos Receive endpoint.
    pub async fn flush_once(&self) -> Result<FlushOutcome, AggregateError> {
        let compiled = Arc::clone(&self.compiled.read().expect("aggregator config lock poisoned"));
        if !compiled.cfg.enabled {
            return Ok(FlushOutcome::default());
        }
        let (wire_batch, outcome) = self.build_flush_wire_batch(now_unix_ms());
        if !wire_batch.is_empty() {
            let encoded = compress_snappy_bytes(&wire_batch).map_err(|e| AggregateError::BadPayload(e.to_string()))?;
            self.send_snappy_remote_write(&compiled.cfg.default_receive_url, &compiled.cfg.tenant_header, &compiled.cfg.default_tenant, encoded).await?;
        }
        Ok(outcome)
    }

    fn staleness_cutoff_ms(&self, now_ms: i64) -> i64 {
        let staleness_ms = self.compiled.read().expect("aggregator config lock poisoned").cfg.staleness_window.as_millis() as i64;
        now_ms.saturating_sub(staleness_ms)
    }

    /// Snapshot pending per-window sample counters and active series estimates without resetting or pruning state.
    pub fn peek_supply_deltas(&self, scope: &str) -> Vec<MetricSupplyDelta> {
        self.peek_supply_deltas_at(scope, now_unix_ms())
    }

    /// Deterministic variant of [`Self::peek_supply_deltas`] accepting an explicit wall clock (ms).
    pub fn peek_supply_deltas_at(&self, scope: &str, now_ms: i64) -> Vec<MetricSupplyDelta> {
        let cutoff_ms = self.staleness_cutoff_ms(now_ms);
        let mut out = Vec::new();

        for shard_lock in &self.shards {
            let shard = shard_lock.lock().expect("aggregator shard lock poisoned");
            for (metric, sup) in &shard.supply {
                if let Some(delta) = sup.project_delta(metric, scope, cutoff_ms) {
                    out.push(delta);
                }
            }
        }
        out.sort_by(|a, b| a.metric.cmp(&b.metric));
        out
    }

    /// Snapshot and reset per-window sample counters while retaining active series & cardinality estimates.
    pub fn drain_supply_deltas(&self, scope: &str) -> Vec<MetricSupplyDelta> {
        self.drain_supply_deltas_at(scope, now_unix_ms())
    }

    /// Deterministic variant of [`Self::drain_supply_deltas`] accepting an explicit wall clock (ms).
    pub fn drain_supply_deltas_at(&self, scope: &str, now_ms: i64) -> Vec<MetricSupplyDelta> {
        let cutoff_ms = self.staleness_cutoff_ms(now_ms);
        let mut out = Vec::new();

        for shard_lock in &self.shards {
            let mut shard = shard_lock.lock().expect("aggregator shard lock poisoned");
            let mut empty_metrics = Vec::new();

            for (metric, sup) in &mut shard.supply {
                sup.source_series.retain(|_, ts| *ts >= cutoff_ms);
                sup.output_series.retain(|_, ts| *ts >= cutoff_ms);

                match sup.project_delta_with_counts(metric, scope, sup.source_series.len() as u64, sup.output_series.len() as u64) {
                    Some(delta) => {
                        sup.reset_window_counters();
                        out.push(delta);
                    }
                    None => {
                        empty_metrics.push(metric.clone());
                    }
                }
            }
            for m in empty_metrics {
                if shard.supply.remove(&m).is_some() {
                    self.total_tracked_metrics.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        out.sort_by(|a, b| a.metric.cmp(&b.metric));
        out
    }

    async fn send_snappy_remote_write(&self, url: &str, tenant_header: &str, tenant: &str, encoded: Vec<u8>) -> Result<(), AggregateError> {
        let resp = self
            .client
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .header(header::CONTENT_ENCODING, "snappy")
            .header("X-Prometheus-Remote-Write-Version", "0.1.0")
            .header(tenant_header, tenant)
            .body(encoded)
            .send()
            .await
            .map_err(|e| AggregateError::Upstream(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            // Treat 409 Conflict (duplicate sample on identical ts) idempotently on flush retries.
            if status == StatusCode::CONFLICT {
                warn!(tenant = %tenant, "Thanos Receive returned 409 Conflict for aggregator batch; ignoring duplicate timestamp");
                return Ok(());
            }
            return Err(AggregateError::Upstream(format!("HTTP {status}: {body}")));
        }
        Ok(())
    }
}

#[inline]
fn apply_counter_samples(group: &mut CounterGroupState, src_fp: u64, samples: &[WireSample], max_source: usize, total_source_series: &AtomicUsize) {
    for sample in samples {
        if is_stale_nan(sample.value) {
            if group.sources.remove(&src_fp).is_some() {
                total_source_series.fetch_sub(1, Ordering::Relaxed);
            }
            continue;
        }
        if !sample.value.is_finite() {
            continue;
        }
        match group.sources.get_mut(&src_fp) {
            Some(prev) => {
                if sample.timestamp <= prev.last_ts_ms {
                    continue;
                }
                let delta = if sample.value >= prev.last_value { sample.value - prev.last_value } else { sample.value.max(0.0) };
                group.cumulative += delta;
                group.last_ts_ms = group.last_ts_ms.max(sample.timestamp);
                group.dirty = true;
                prev.last_value = sample.value;
                prev.last_ts_ms = sample.timestamp;
            }
            None => {
                if total_source_series.load(Ordering::Relaxed) >= max_source {
                    continue;
                }
                group.sources.insert(src_fp, CounterSourceState { last_value: sample.value, last_ts_ms: sample.timestamp });
                group.last_ts_ms = group.last_ts_ms.max(sample.timestamp);
                group.dirty = true;
                total_source_series.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[inline]
fn apply_gauge_samples(group: &mut GaugeGroupState, src_fp: u64, samples: &[WireSample], max_source: usize, total_source_series: &AtomicUsize) {
    for sample in samples {
        if is_stale_nan(sample.value) {
            if group.sources.remove(&src_fp).is_some() {
                total_source_series.fetch_sub(1, Ordering::Relaxed);
            }
            continue;
        }
        if !sample.value.is_finite() {
            continue;
        }
        match group.sources.get_mut(&src_fp) {
            Some(prev) => {
                if sample.timestamp >= prev.last_ts_ms {
                    prev.last_value = sample.value;
                    prev.last_ts_ms = sample.timestamp;
                }
            }
            None => {
                if total_source_series.load(Ordering::Relaxed) >= max_source {
                    continue;
                }
                group.sources.insert(src_fp, GaugeSourceState { last_value: sample.value, last_ts_ms: sample.timestamp });
                total_source_series.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[inline]
const fn op_suffix(op: AggregationOp) -> &'static str {
    match op {
        AggregationOp::Sum => "sum",
        AggregationOp::Min => "min",
        AggregationOp::Max => "max",
        AggregationOp::Count => "count",
        AggregationOp::Avg => "avg",
    }
}

#[inline]
fn infer_metric_type(name: &str) -> MetricType {
    if name.ends_with("_bucket") {
        MetricType::Histogram
    } else if name.ends_with("_total") || name.ends_with("_count") || name.ends_with("_sum") {
        MetricType::Counter
    } else {
        MetricType::Gauge
    }
}

fn build_output_labels(metric_name: &str, kept: &[(String, String)], replica_label: &str, replica_value: &str) -> Vec<Label> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    map.insert("__name__", metric_name);
    for (k, v) in kept {
        map.insert(k.as_str(), v.as_str());
    }
    if !replica_label.is_empty() && !replica_value.is_empty() {
        map.insert(replica_label, replica_value);
    }
    map.into_iter().map(|(name, value)| Label { name: name.to_owned(), value: value.to_owned() }).collect()
}

fn verify_bearer(headers: &HeaderMap, token_digests: &[[u8; 32]]) -> Result<(), AggregateError> {
    if token_digests.is_empty() {
        return Ok(());
    }
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(AggregateError::Unauthorized);
    };
    let Some(candidate) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")).map(str::trim) else {
        return Err(AggregateError::Unauthorized);
    };
    let cand_digest = Sha256::digest(candidate.as_bytes());
    let mut matched = false;
    for sec_digest in token_digests {
        let mut diff = 0u8;
        for (a, b) in cand_digest.iter().zip(sec_digest.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            matched = true;
        }
    }
    if matched { Ok(()) } else { Err(AggregateError::Unauthorized) }
}

#[inline]
fn find_pair_sorted<'a>(labels: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    // Small slices (typical 4-12 Prometheus labels): linear scan beats binary search on branch prediction & L1 cache!
    if labels.len() <= 16 {
        for &(k, v) in labels {
            match k.cmp(key) {
                std::cmp::Ordering::Equal => return Some(v),
                std::cmp::Ordering::Greater => return None,
                std::cmp::Ordering::Less => {}
            }
        }
        None
    } else {
        labels.binary_search_by(|(k, _)| (*k).cmp(key)).ok().map(|i| labels[i].1)
    }
}

#[inline]
fn group_fingerprint_pairs(metric_name: &str, labels: &[(&str, &str)], sorted_keep_labels: &[String], preserve_le: bool) -> u64 {
    let mut h = FastHasher::new();
    h.write_bytes(metric_name.as_bytes());
    h.write_word(0xff);
    let mut le_hashed = false;
    for k in sorted_keep_labels {
        if preserve_le && !le_hashed && k.as_str() >= "le" {
            if k.as_str() > "le"
                && let Some(le_val) = find_pair_sorted(labels, "le")
            {
                h.write_bytes(b"le");
                h.write_word(0);
                h.write_bytes(le_val.as_bytes());
                h.write_word(1);
            }
            le_hashed = true;
        }
        if let Some(v) = find_pair_sorted(labels, k) {
            h.write_bytes(k.as_bytes());
            h.write_word(0);
            h.write_bytes(v.as_bytes());
            h.write_word(1);
        }
    }
    if preserve_le
        && !le_hashed
        && let Some(le_val) = find_pair_sorted(labels, "le")
    {
        h.write_bytes(b"le");
        h.write_word(0);
        h.write_bytes(le_val.as_bytes());
        h.write_word(1);
    }
    h.finish_hash()
}

fn extract_kept_pairs(labels: &[(&str, &str)], sorted_keep_labels: &[String], preserve_le: bool) -> Vec<(String, String)> {
    let mut kept = Vec::with_capacity(sorted_keep_labels.len() + usize::from(preserve_le));
    let mut le_added = false;
    for k in sorted_keep_labels {
        if preserve_le && !le_added && k.as_str() >= "le" {
            if k.as_str() > "le"
                && let Some(le_val) = find_pair_sorted(labels, "le")
            {
                kept.push(("le".to_owned(), le_val.to_owned()));
            }
            le_added = true;
        }
        if let Some(v) = find_pair_sorted(labels, k) {
            kept.push((k.clone(), v.to_owned()));
        }
    }
    if preserve_le
        && !le_added
        && let Some(le_val) = find_pair_sorted(labels, "le")
    {
        kept.push(("le".to_owned(), le_val.to_owned()));
    }
    kept
}

#[inline]
fn pairs_fingerprint(labels: &[(&str, &str)]) -> u64 {
    let mut h = FastHasher::new();
    for &(k, v) in labels {
        h.write_bytes(k.as_bytes());
        h.write_word(0);
        h.write_bytes(v.as_bytes());
        h.write_word(1);
    }
    h.finish_hash()
}

#[inline]
fn labels_fingerprint(labels: &[Label]) -> u64 {
    let mut h = FastHasher::new();
    for l in labels {
        h.write_bytes(l.name.as_bytes());
        h.write_word(0);
        h.write_bytes(l.value.as_bytes());
        h.write_word(1);
    }
    h.finish_hash()
}

#[inline]
fn output_group_fingerprint(metric_name: &str, kept: &[(String, String)], replica_label: &str, replica_value: &str) -> u64 {
    let mut h = FastHasher::new();
    h.write_bytes(b"__name__");
    h.write_word(0);
    h.write_bytes(metric_name.as_bytes());
    h.write_word(1);
    for (k, v) in kept {
        h.write_bytes(k.as_bytes());
        h.write_word(0);
        h.write_bytes(v.as_bytes());
        h.write_word(1);
    }
    if !replica_label.is_empty() && !replica_value.is_empty() {
        h.write_bytes(replica_label.as_bytes());
        h.write_word(0);
        h.write_bytes(replica_value.as_bytes());
        h.write_word(1);
    }
    h.finish_hash()
}

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use seriesgate_backfeed::codec::{decode_write_request, encode_snappy_write_request};
    use seriesgate_core::{AggregateRule, PromDuration};

    use super::*;

    fn mk_series(name: &str, labels: &[(&str, &str)], value: f64, ts_ms: i64) -> TimeSeries {
        let mut lbls = vec![Label { name: "__name__".into(), value: name.into() }];
        for (k, v) in labels {
            lbls.push(Label { name: (*k).into(), value: (*v).into() });
        }
        lbls.sort_by(|a, b| a.name.cmp(&b.name));
        TimeSeries { labels: lbls, samples: vec![Sample { value, timestamp: ts_ms }], ..Default::default() }
    }

    fn base_cfg() -> AggregatorConfig {
        AggregatorConfig {
            enabled: true,
            default_receive_url: "http://thanos-receive:19291/api/v1/receive".into(),
            default_tenant: "prod".into(),
            quarantine_tenant: Some("quarantine".into()),
            flush_interval: PromDuration::from_secs(15),
            staleness_window: PromDuration::from_secs(300),
            rules: vec![
                AggregateRule {
                    name: "agg-http".into(),
                    metric: "http_requests_total".into(),
                    action: AggregateAction::Aggregate,
                    metric_type: Some(MetricType::Counter),
                    keep_labels: vec!["service".into()],
                    aggregations: vec![AggregationOp::Sum],
                    match_labels: BTreeMap::new(),
                },
                AggregateRule {
                    name: "agg-gauge".into(),
                    metric: "queue_depth".into(),
                    action: AggregateAction::Aggregate,
                    metric_type: Some(MetricType::Gauge),
                    keep_labels: vec!["service".into()],
                    aggregations: vec![AggregationOp::Avg],
                    match_labels: BTreeMap::new(),
                },
                AggregateRule {
                    name: "quarantine-debug".into(),
                    metric: "debug_.*".into(),
                    action: AggregateAction::Quarantine,
                    metric_type: None,
                    keep_labels: vec![],
                    aggregations: vec![],
                    match_labels: BTreeMap::new(),
                },
            ],
            ..AggregatorConfig::default()
        }
    }

    #[test]
    fn aggregates_counters_with_pod_restarts_and_preserves_state_across_hot_reload() {
        let engine = AggregateEngine::new(base_cfg(), "agg-0").unwrap();
        let t0 = 1_700_000_000_000i64;

        let mut req0 = WriteRequest::default();
        for svc in ["checkout", "billing"] {
            for pod in 0..10 {
                req0.timeseries.push(mk_series("http_requests_total", &[("service", svc), ("pod", &format!("p{pod}"))], 100.0, t0));
            }
        }
        let (o0, pass0, quar0) = engine.process_write_request(req0, t0);
        assert_eq!(o0.samples_aggregated, 20);
        assert!(pass0.timeseries.is_empty());
        assert!(quar0.timeseries.is_empty());

        let (f0, fo0) = engine.build_flush_batch(t0 + 1_000);
        assert_eq!(fo0.series_emitted, 2);
        assert!(f0.timeseries.iter().all(|ts| ts.samples[0].value == 0.0));
        assert!(f0.timeseries.iter().all(|ts| ts.labels.iter().any(|l| l.name == "sp_agg_replica" && l.value == "agg-0")));

        let t1 = t0 + 15_000;
        let mut req1 = WriteRequest::default();
        for pod in 0..10 {
            let val = if pod == 0 { 3.0 } else { 105.0 };
            req1.timeseries.push(mk_series("http_requests_total", &[("service", "checkout"), ("pod", &format!("p{pod}"))], val, t1));
            req1.timeseries.push(mk_series("http_requests_total", &[("service", "billing"), ("pod", &format!("p{pod}"))], 110.0, t1));
        }
        engine.process_write_request(req1, t1);

        let mut updated = base_cfg();
        updated.boosted_metrics = vec!["debug_noise".into()];
        engine.update_config(updated).unwrap();

        let (f1, _) = engine.build_flush_batch(t1 + 1_000);
        assert_eq!(f1.timeseries.len(), 2);
        let checkout = f1.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "service" && l.value == "checkout")).unwrap();
        let billing = f1.timeseries.iter().find(|ts| ts.labels.iter().any(|l| l.name == "service" && l.value == "billing")).unwrap();
        assert_eq!(checkout.samples[0].value, 48.0);
        assert_eq!(billing.samples[0].value, 100.0);

        let supply = engine.drain_supply_deltas_at("prod", t1 + 1_000);
        let http_sup = supply.iter().find(|s| s.metric == "http_requests_total").unwrap();
        assert_eq!(http_sup.active_series_in, 20);
        assert_eq!(http_sup.active_series_out, 2);
        assert_eq!(http_sup.label_cardinality.get("pod"), Some(&10));
        assert_eq!(http_sup.label_cardinality.get("service"), Some(&2));
    }

    #[test]
    fn aggregates_gauges_quarantines_and_auto_boosts() {
        let engine = AggregateEngine::new(base_cfg(), "agg-0").unwrap();
        let t0 = 1_700_000_000_000i64;

        let req = WriteRequest {
            timeseries: vec![
                mk_series("queue_depth", &[("service", "api"), ("pod", "a")], 10.0, t0),
                mk_series("queue_depth", &[("service", "api"), ("pod", "b")], 30.0, t0),
                mk_series("debug_noise", &[("service", "api"), ("pod", "a")], 1.0, t0),
            ],
            ..Default::default()
        };
        let (out, pass, quar) = engine.process_write_request(req, t0);
        assert_eq!(out.samples_aggregated, 2);
        assert_eq!(out.samples_quarantined, 1);
        assert!(pass.timeseries.is_empty());
        assert_eq!(quar.timeseries.len(), 1);
        assert!(quar.timeseries[0].labels.iter().any(|l| l.name == "sp_disposition" && l.value == "quarantine"));

        let (flushed, _) = engine.build_flush_batch(t0 + 1_000);
        assert_eq!(flushed.timeseries.len(), 1);
        assert_eq!(flushed.timeseries[0].samples[0].value, 20.0);

        let mut boosted = base_cfg();
        boosted.boosted_metrics = vec!["debug_noise".into()];
        engine.update_config(boosted).unwrap();

        let req2 = WriteRequest { timeseries: vec![mk_series("debug_noise", &[("service", "api"), ("pod", "a")], 2.0, t0 + 5_000)], ..Default::default() };
        let (out2, pass2, quar2) = engine.process_write_request(req2, t0 + 5_000);
        assert_eq!(out2.samples_boosted, 1);
        assert_eq!(pass2.timeseries.len(), 1);
        assert!(quar2.timeseries.is_empty());
    }

    #[test]
    fn zero_copy_wire_path_matches_prost_roundtrip_and_splices_quarantine_in_sorted_order() {
        let engine = AggregateEngine::new(base_cfg(), "agg-wire").unwrap();
        let t0 = 1_700_000_000_000i64;

        let req = WriteRequest {
            timeseries: vec![
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p0")], 10.0, t0),
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p1")], 20.0, t0),
                mk_series("keep_me", &[("env", "prod"), ("zone", "a")], 42.0, t0),
                mk_series("debug_noise", &[("env", "prod"), ("zone", "a")], 7.0, t0),
            ],
            ..Default::default()
        };
        let compressed = encode_snappy_write_request(&req).unwrap();
        let (out, pass_snappy, quar_snappy) = engine.process_snappy_wire(&compressed, ContentEncoding::Snappy, t0).unwrap();
        assert_eq!(out.samples_aggregated, 2);
        assert_eq!(out.samples_kept, 1);
        assert_eq!(out.samples_quarantined, 1);

        let decoded_pass = decode_write_request(&pass_snappy, ContentEncoding::Snappy, 1024 * 1024).unwrap();
        assert_eq!(decoded_pass.timeseries.len(), 1);
        assert_eq!(decoded_pass.timeseries[0].samples[0].value, 42.0);

        let decoded_quar = decode_write_request(&quar_snappy, ContentEncoding::Snappy, 1024 * 1024).unwrap();
        assert_eq!(decoded_quar.timeseries.len(), 1);
        let q_labels: Vec<(&str, &str)> = decoded_quar.timeseries[0].labels.iter().map(|l| (l.name.as_str(), l.value.as_str())).collect();
        assert_eq!(q_labels, vec![("__name__", "debug_noise"), ("env", "prod"), ("sp_disposition", "quarantine"), ("zone", "a")]);

        // Second scrape (+15s) to verify counter delta & direct wire flush serialization!
        let req2 = WriteRequest {
            timeseries: vec![
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p0")], 15.0, t0 + 15_000),
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p1")], 30.0, t0 + 15_000),
            ],
            ..Default::default()
        };
        let compressed2 = encode_snappy_write_request(&req2).unwrap();
        engine.process_snappy_wire(&compressed2, ContentEncoding::Snappy, t0 + 15_000).unwrap();

        let (wire_flush, fout) = engine.build_flush_wire_batch(t0 + 16_000);
        assert_eq!(fout.series_emitted, 1);
        let decoded_flush = WriteRequest::decode(wire_flush.as_slice()).unwrap();
        assert_eq!(decoded_flush.timeseries.len(), 1);
        assert_eq!(decoded_flush.timeseries[0].samples[0].value, 15.0);
        let f_labels: Vec<(&str, &str)> = decoded_flush.timeseries[0].labels.iter().map(|l| (l.name.as_str(), l.value.as_str())).collect();
        assert_eq!(f_labels, vec![("__name__", "http_requests_total"), ("service", "api"), ("sp_agg_replica", "agg-wire")]);
    }

    #[test]
    fn peek_supply_deltas_is_non_consuming_and_matches_drain_without_pruning() {
        let mut cfg = base_cfg();
        cfg.rules.push(AggregateRule {
            name: "drop-noisy".into(),
            metric: "drop_me".into(),
            action: AggregateAction::Drop,
            metric_type: None,
            keep_labels: vec![],
            aggregations: vec![],
            match_labels: BTreeMap::new(),
        });
        cfg.boosted_metrics = vec!["boosted_metric".into()];

        let engine = AggregateEngine::new(cfg, "agg-peek").unwrap();
        let t0 = 1_700_000_000_000i64;
        let now_ms = t0 + 1_000;

        let req = WriteRequest {
            timeseries: vec![
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p0")], 10.0, t0),
                mk_series("http_requests_total", &[("service", "api"), ("pod", "p1")], 20.0, t0),
                mk_series("debug_noise", &[("service", "api")], 1.0, t0),
                mk_series("drop_me", &[("service", "api")], 2.0, t0),
                mk_series("boosted_metric", &[("service", "api")], 3.0, t0),
            ],
            ..Default::default()
        };
        engine.process_write_request(req, t0);
        // Emit one aggregated series so `samples_out` and `active_series_out` are populated too.
        engine.build_flush_batch(now_ms);

        let peek1 = engine.peek_supply_deltas_at("prod", now_ms);
        let peek2 = engine.peek_supply_deltas_at("prod", now_ms);
        let drain1 = engine.drain_supply_deltas_at("prod", now_ms);

        assert_eq!(peek1, peek2);
        assert_eq!(peek1, drain1);
        assert_eq!(drain1.len(), 4);

        let http = drain1.iter().find(|d| d.metric == "http_requests_total").unwrap();
        assert_eq!(http.active_series_in, 2);
        assert_eq!(http.active_series_out, 1);
        assert_eq!(http.samples_in, 2);
        assert_eq!(http.samples_out, 1);
        assert_eq!(http.samples_aggregated, 2);

        let dropped = drain1.iter().find(|d| d.metric == "drop_me").unwrap();
        assert_eq!(dropped.samples_in, 1);
        assert_eq!(dropped.samples_dropped, 1);

        let quarantined = drain1.iter().find(|d| d.metric == "debug_noise").unwrap();
        assert_eq!(quarantined.samples_in, 1);
        assert_eq!(quarantined.samples_quarantined, 1);

        let boosted = drain1.iter().find(|d| d.metric == "boosted_metric").unwrap();
        assert_eq!(boosted.samples_in, 1);
        assert_eq!(boosted.samples_boosted, 1);
        assert_eq!(boosted.samples_out, 1);

        // Second drain at the same clock reports zero new samples across all six per-window counters.
        let drain2 = engine.drain_supply_deltas_at("prod", now_ms);
        assert_eq!(drain2.len(), 4);
        for d in &drain2 {
            assert_eq!(d.samples_in, 0);
            assert_eq!(d.samples_out, 0);
            assert_eq!(d.samples_dropped, 0);
            assert_eq!(d.samples_quarantined, 0);
            assert_eq!(d.samples_aggregated, 0);
            assert_eq!(d.samples_boosted, 0);
        }

        // Past the 300s staleness window, peek omits stale empty metrics without pruning internal state.
        let stale_ms = t0 + 305_000;
        let tracked_before_stale_peek = engine.total_tracked_metrics.load(Ordering::Relaxed);
        assert_eq!(tracked_before_stale_peek, 4);

        let stale_peek = engine.peek_supply_deltas_at("prod", stale_ms);
        assert!(stale_peek.is_empty());
        assert_eq!(engine.total_tracked_metrics.load(Ordering::Relaxed), tracked_before_stale_peek);
        // Unpruned series are still visible when inspected within the active window.
        let still_present = engine.peek_supply_deltas_at("prod", now_ms);
        assert_eq!(still_present.len(), 4);

        // Drain at the stale timestamp prunes stale series and removes empty metric trackers.
        let stale_drain = engine.drain_supply_deltas_at("prod", stale_ms);
        assert!(stale_drain.is_empty());
        assert_eq!(engine.total_tracked_metrics.load(Ordering::Relaxed), 0);
        assert!(engine.peek_supply_deltas_at("prod", now_ms).is_empty());
    }
}
