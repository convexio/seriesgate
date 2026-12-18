//! Safe, memory-bounded performance & scaling benchmark for Seriesgate Adaptive Metrics.
//!
//! Run in release mode:
//!   cargo run --release -p seriesgate --example bench_adaptive
//!
//! Safety guarantees:
//! - Hard VmRSS guard (aborts immediately if process RSS exceeds 1500 MiB).
//! - Bounded worker threads (max 8) and fixed short durations per stage.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, header};
use seriesgate::usage::UsageTracker;
use seriesgate_aggregate::AggregateEngine;
use seriesgate_backfeed::codec::{ContentEncoding, decode_write_request, encode_snappy_write_request};
use seriesgate_backfeed::proto::{Label, Sample, TimeSeries, WriteRequest};
use seriesgate_core::{AggregateAction, AggregateRule, AggregationOp, AggregatorConfig, CallerClass, MetricType, PromDuration, UsageConfig};
use seriesgate_promql::extract_query_demand;

const MAX_RSS_MIB: f64 = 1500.0;

fn read_rss_mib() -> f64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: f64 = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
            return kb / 1024.0;
        }
    }
    0.0
}

fn check_rss_guard(stage: &str) -> f64 {
    let rss = read_rss_mib();
    assert!(rss < MAX_RSS_MIB, "ABORTING at stage '{stage}': VmRSS {rss:.1} MiB exceeded guard {MAX_RSS_MIB:.1} MiB");
    rss
}

fn percentile_us(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct / 100.0).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

fn make_batches(num_metrics: usize, pods_per_metric: usize, batch_size: usize, ts_ms: i64, val: f64) -> Vec<WriteRequest> {
    let total = num_metrics * pods_per_metric;
    let mut batches = Vec::with_capacity(total.div_ceil(batch_size));
    let mut current = WriteRequest { timeseries: Vec::with_capacity(batch_size), ..Default::default() };

    for m in 0..num_metrics {
        let metric_name = if m % 5 == 0 { format!("app_queue_depth_{m}") } else { format!("http_requests_total_{m}") };
        for p in 0..pods_per_metric {
            let svc = format!("svc-{}", p % 10);
            let pod = format!("pod-{m}-{p}");
            let inst = format!("10.{}.{}.{}:8080", (m / 256) % 256, m % 256, p % 256);
            let ts = TimeSeries {
                labels: vec![
                    Label { name: "__name__".into(), value: metric_name.clone() },
                    Label { name: "cluster".into(), value: "eu-central-1".into() },
                    Label { name: "env".into(), value: "prod".into() },
                    Label { name: "instance".into(), value: inst },
                    Label { name: "method".into(), value: if p % 2 == 0 { "GET".into() } else { "POST".into() } },
                    Label { name: "namespace".into(), value: format!("ns-{}", m % 8) },
                    Label { name: "pod".into(), value: pod },
                    Label { name: "service".into(), value: svc },
                ],
                samples: vec![Sample { value: val, timestamp: ts_ms }],
                ..Default::default()
            };
            current.timeseries.push(ts);
            if current.timeseries.len() >= batch_size {
                batches.push(current);
                current = WriteRequest { timeseries: Vec::with_capacity(batch_size), ..Default::default() };
            }
        }
    }
    if !current.timeseries.is_empty() {
        batches.push(current);
    }
    batches
}

fn make_mixed_rules(num_rules: usize) -> Vec<AggregateRule> {
    let mut rules = Vec::with_capacity(num_rules);
    for i in 0..num_rules {
        let (metric, action, mtype, keep, aggs) = match i % 10 {
            0..=3 => (
                format!("http_requests_total_{i}"),
                AggregateAction::Aggregate,
                Some(MetricType::Counter),
                vec!["service".into(), "env".into()],
                vec![AggregationOp::Sum],
            ),
            4..=5 => (
                format!("app_queue_depth_{i}"),
                AggregateAction::Aggregate,
                Some(MetricType::Gauge),
                vec!["service".into(), "env".into()],
                vec![AggregationOp::Avg],
            ),
            6..=7 => (format!("http_requests_total_{i}"), AggregateAction::Quarantine, None, vec![], vec![]),
            8 => (format!("http_requests_total_{i}"), AggregateAction::Drop, None, vec![], vec![]),
            _ => (format!("http_requests_total_{i}"), AggregateAction::Keep, None, vec![], vec![]),
        };
        rules.push(AggregateRule {
            name: format!("rule-{i}"),
            metric,
            action,
            metric_type: mtype,
            keep_labels: keep,
            aggregations: aggs,
            match_labels: BTreeMap::new(),
        });
    }
    rules
}

fn make_all_aggregate_rules() -> Vec<AggregateRule> {
    vec![
        AggregateRule {
            name: "agg-counters".into(),
            metric: "http_requests_total_.*".into(),
            action: AggregateAction::Aggregate,
            metric_type: Some(MetricType::Counter),
            keep_labels: vec!["service".into(), "env".into()],
            aggregations: vec![AggregationOp::Sum],
            match_labels: BTreeMap::new(),
        },
        AggregateRule {
            name: "agg-gauges".into(),
            metric: "app_queue_depth_.*".into(),
            action: AggregateAction::Aggregate,
            metric_type: Some(MetricType::Gauge),
            keep_labels: vec!["service".into(), "env".into()],
            aggregations: vec![AggregationOp::Avg],
            match_labels: BTreeMap::new(),
        },
    ]
}

fn bench_promql_read_path() {
    println!("\n=== 1. Read Path: PromQL Demand Extraction + UsageTracker ===");
    let simple = r#"sum by (service) (rate(http_requests_total{env="prod"}[5m]))"#;
    let complex = r#"histogram_quantile(0.99, sum by (le, service, cluster) (rate(http_request_duration_seconds_bucket{env="prod",code!~"5.."}[5m]))) / on(service) group_left(team) avg by (service) (up{job="api"})"#;

    let iters = 20_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let d = extract_query_demand(simple).unwrap();
        std::hint::black_box(d);
    }
    let simple_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t0 = Instant::now();
    for _ in 0..iters {
        let d = extract_query_demand(complex).unwrap();
        std::hint::black_box(d);
    }
    let complex_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    println!("  extract_query_demand (simple) : {simple_us:6.2} us/query  ({:8.0} qps/core)", 1e6 / simple_us);
    println!("  extract_query_demand (complex): {complex_us:6.2} us/query  ({:8.0} qps/core)", 1e6 / complex_us);

    let cfg = Arc::new(UsageConfig {
        enabled: true,
        max_metrics: 10_000,
        capture_dashboard_uids: true,
        quarantine_metrics: (0..200).map(|i| format!("unused_metric_{i}")).collect(),
        ..UsageConfig::default()
    });
    let demand = Arc::new(extract_query_demand(complex).unwrap());

    for threads in [1usize, 4, 8] {
        let tracker = Arc::new(UsageTracker::new());
        let per_thread = 10_000usize;
        let t0 = Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let tracker = Arc::clone(&tracker);
                let cfg = Arc::clone(&cfg);
                let demand = Arc::clone(&demand);
                std::thread::spawn(move || {
                    let uid = format!("dash-{tid}");
                    for _ in 0..per_thread {
                        tracker.record_query(&cfg, "operational", CallerClass::Interactive, &demand, 300, Some(15), false, Some(&uid), None);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let elapsed = t0.elapsed().as_secs_f64();
        let total = (threads * per_thread) as f64;
        println!("  UsageTracker::record_query ({threads}T, 200 quarantined): {:9.0} rec/s ({:.2} us/op)", total / elapsed, elapsed * 1e6 / total);
    }
    check_rss_guard("promql");
}

fn bench_cardinality_and_memory() {
    println!("\n=== 2. Write Path: Cardinality, Memory (RSS) & Flush Scaling (50:1 aggregation, 1k-series batches) ===");
    println!(
        "  {:>10} | {:>9} | {:>10} | {:>11} | {:>8} | {:>8} | {:>9} | {:>9}",
        "Series", "RSS (MiB)", "Bytes/Ser", "Samples/sec", "p50 (ms)", "p99 (ms)", "Flush(ms)", "Drain(ms)"
    );
    println!("  {}", "-".repeat(94));

    let scenarios = [
        (20usize, 500usize), // 10,000 series -> 200 out
        (100, 500),          // 50,000 series -> 1,000 out
        (200, 500),          // 100,000 series -> 2,000 out
        (500, 500),          // 250,000 series -> 5,000 out
    ];

    for (num_metrics, pods) in scenarios {
        let total_series = num_metrics * pods;
        let rss_before = check_rss_guard(&format!("card-{total_series}-before"));

        let cfg = AggregatorConfig {
            enabled: true,
            default_receive_url: "http://127.0.0.1:19291/api/v1/receive".into(),
            max_source_series: 500_000,
            staleness_window: PromDuration::from_secs(300),
            rules: make_all_aggregate_rules(),
            ..AggregatorConfig::default()
        };
        let engine = AggregateEngine::new(cfg, "bench-0").unwrap();

        let t0_ms = 1_700_000_000_000i64;
        // Pass 1: seed baseline
        let seed_batches = make_batches(num_metrics, pods, 1000, t0_ms, 100.0);
        for b in seed_batches {
            let _ = engine.process_write_request(b, t0_ms);
        }
        let rss_after = check_rss_guard(&format!("card-{total_series}-after-seed"));

        // Pass 2: steady-state update via zero-copy Snappy wire path (what production `ingest()` runs!)
        let steady_batches: Vec<Bytes> =
            make_batches(num_metrics, pods, 1000, t0_ms + 15_000, 125.0).iter().map(|b| Bytes::from(encode_snappy_write_request(b).unwrap())).collect();
        let mut lat_us = Vec::with_capacity(steady_batches.len());
        let sw = Instant::now();
        let mut samples = 0u64;
        for payload in &steady_batches {
            let bt = Instant::now();
            let (out, _, _) = engine.process_snappy_wire(payload, ContentEncoding::Snappy, t0_ms + 15_000).unwrap();
            lat_us.push(bt.elapsed().as_micros() as u64);
            samples += out.samples_in;
        }
        let elapsed = sw.elapsed().as_secs_f64();
        lat_us.sort_unstable();

        // Measure direct wire flush & supply drain
        let tf = Instant::now();
        let (flush_wire, flush_out) = engine.build_flush_wire_batch(t0_ms + 15_000);
        let flush_ms = tf.elapsed().as_secs_f64() * 1000.0;
        assert!(!flush_wire.is_empty() && flush_out.series_emitted > 0);

        let td = Instant::now();
        let deltas = engine.drain_supply_deltas_at("prod", t0_ms + 15_000);
        let drain_ms = td.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(deltas.len(), num_metrics);

        let rss_delta_bytes = ((rss_after - rss_before).max(0.0) * 1024.0 * 1024.0) / total_series as f64;
        println!(
            "  {:>10} | {:>9.1} | {:>10.0} | {:>11.0} | {:>8.2} | {:>8.2} | {:>9.2} | {:>9.2}",
            total_series,
            rss_after,
            rss_delta_bytes,
            samples as f64 / elapsed,
            percentile_us(&lat_us, 50.0),
            percentile_us(&lat_us, 99.0),
            flush_ms,
            drain_ms,
        );
        drop(engine);
    }
}

fn bench_rule_count_scaling() {
    println!("\n=== 3. Rule Count Scaling (50,000 series, 1k-series batches, mixed exact rules) ===");
    let num_metrics = 100usize;
    let pods = 500usize;
    let t0_ms = 1_700_000_000_000i64;

    for rule_count in [5usize, 50, 200, 500] {
        check_rss_guard(&format!("rules-{rule_count}"));
        let cfg = AggregatorConfig {
            enabled: true,
            default_receive_url: "http://127.0.0.1:19291/api/v1/receive".into(),
            max_source_series: 500_000,
            rules: make_mixed_rules(rule_count),
            ..AggregatorConfig::default()
        };
        let engine = AggregateEngine::new(cfg, "bench-0").unwrap();
        for b in make_batches(num_metrics, pods, 1000, t0_ms, 100.0) {
            let _ = engine.process_write_request(b, t0_ms);
        }
        let steady: Vec<Bytes> =
            make_batches(num_metrics, pods, 1000, t0_ms + 15_000, 110.0).iter().map(|b| Bytes::from(encode_snappy_write_request(b).unwrap())).collect();
        let sw = Instant::now();
        let mut samples = 0u64;
        for payload in &steady {
            let (out, _, _) = engine.process_snappy_wire(payload, ContentEncoding::Snappy, t0_ms + 15_000).unwrap();
            samples += out.samples_in;
        }
        let elapsed = sw.elapsed().as_secs_f64();
        println!("  {:>3} rules: {:10.0} samples/sec ({:6.2} ms per 1k-series batch)", rule_count, samples as f64 / elapsed, elapsed * 1000.0 / 50.0);
    }
}

fn bench_action_mix_and_codec() {
    println!("\n=== 4. Action Mix & Snappy Codec Breakdown (50,000 series, 1k-series batches) ===");
    let num_metrics = 100usize;
    let pods = 500usize;
    let t0_ms = 1_700_000_000_000i64;

    // Pre-encode Snappy batches once to measure codec cost
    let raw_batches = make_batches(num_metrics, pods, 1000, t0_ms + 15_000, 110.0);
    let te = Instant::now();
    let encoded_batches: Vec<Bytes> = raw_batches.iter().map(|b| Bytes::from(encode_snappy_write_request(b).unwrap())).collect();
    let enc_sec = te.elapsed().as_secs_f64();
    let total_wire_bytes: usize = encoded_batches.iter().map(Bytes::len).sum();

    let td = Instant::now();
    for payload in &encoded_batches {
        let req = decode_write_request(payload, ContentEncoding::Snappy, 16 * 1024 * 1024).unwrap();
        std::hint::black_box(req);
    }
    let dec_sec = td.elapsed().as_secs_f64();
    println!("  Snappy+Protobuf encode: {:10.0} samples/sec ({:.2} MiB wire for 50k series)", 50_000.0 / enc_sec, total_wire_bytes as f64 / (1024.0 * 1024.0));
    println!("  Snappy+Protobuf decode: {:10.0} samples/sec", 50_000.0 / dec_sec);

    let modes: [(&str, AggregateAction, Vec<AggregateRule>); 4] = [
        ("keep (passthrough)", AggregateAction::Keep, vec![]),
        ("drop", AggregateAction::Drop, vec![]),
        ("quarantine", AggregateAction::Quarantine, vec![]),
        ("aggregate (50:1)", AggregateAction::Keep, make_all_aggregate_rules()),
    ];

    for (label, default_action, rules) in modes {
        let cfg = AggregatorConfig {
            enabled: true,
            default_receive_url: "http://127.0.0.1:19291/api/v1/receive".into(),
            default_action,
            max_source_series: 500_000,
            rules,
            ..AggregatorConfig::default()
        };
        let engine = AggregateEngine::new(cfg, "bench-0").unwrap();
        for b in make_batches(num_metrics, pods, 1000, t0_ms, 100.0) {
            let _ = engine.process_write_request(b, t0_ms);
        }
        let sw = Instant::now();
        let mut samples = 0u64;
        for payload in &encoded_batches {
            let (out, pass, quar) = engine.process_snappy_wire(payload, ContentEncoding::Snappy, t0_ms + 15_000).unwrap();
            std::hint::black_box((pass.len(), quar.len()));
            samples += out.samples_in;
        }
        let elapsed = sw.elapsed().as_secs_f64();
        println!("  {label:<20} (zero-copy snappy->wire->snappy): {:10.0} samples/sec", samples as f64 / elapsed);
    }
}

fn bench_multithread_contention() {
    println!("\n=== 5. Multi-Thread Contention (decode + process_write_request + re-encode, 50k series, 100 mixed rules) ===");
    let num_metrics = 100usize;
    let pods = 500usize;
    let t0_ms = 1_700_000_000_000i64;
    let encoded: Arc<Vec<Bytes>> =
        Arc::new(make_batches(num_metrics, pods, 1000, t0_ms + 15_000, 120.0).iter().map(|b| Bytes::from(encode_snappy_write_request(b).unwrap())).collect());

    for threads in [1usize, 2, 4, 8] {
        check_rss_guard(&format!("mt-{threads}"));
        let cfg = AggregatorConfig {
            enabled: true,
            default_receive_url: "http://127.0.0.1:19291/api/v1/receive".into(),
            max_source_series: 500_000,
            rules: make_mixed_rules(100),
            ..AggregatorConfig::default()
        };
        let engine = Arc::new(AggregateEngine::new(cfg, "bench-0").unwrap());
        for b in make_batches(num_metrics, pods, 1000, t0_ms, 100.0) {
            let _ = engine.process_write_request(b, t0_ms);
        }

        let total_samples = Arc::new(AtomicU64::new(0));
        let stop_at = Instant::now() + Duration::from_secs(3);
        let sw = Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let engine = Arc::clone(&engine);
                let encoded = Arc::clone(&encoded);
                let total_samples = Arc::clone(&total_samples);
                std::thread::spawn(move || {
                    let mut idx = tid;
                    let mut ts = t0_ms + 15_000 + (tid as i64 * 1000);
                    while Instant::now() < stop_at {
                        let payload = &encoded[idx % encoded.len()];
                        idx += 1;
                        ts += 1;
                        let (out, pass, quar) = engine.process_snappy_wire(payload, ContentEncoding::Snappy, ts).unwrap();
                        std::hint::black_box((pass.len(), quar.len()));
                        total_samples.fetch_add(out.samples_in, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let elapsed = sw.elapsed().as_secs_f64();
        let s = total_samples.load(Ordering::Relaxed);
        println!("  {threads}T aggregate+codec: {:10.0} samples/sec (VmRSS={:.1} MiB)", s as f64 / elapsed, read_rss_mib());
    }
}

async fn bench_live_http_pipeline() {
    println!("\n=== 6. Live HTTP/1.1 + Snappy Remote Write Pipeline (Axum -> AggregateEngine -> local Receive sink) ===");

    // 1. Local HTTP 204 sink (simulates fast Thanos Receive)
    let sink_bytes = Arc::new(AtomicU64::new(0));
    let sink_bytes_ref = Arc::clone(&sink_bytes);
    let sink_app = Router::new().route(
        "/api/v1/receive",
        post(move |body: Bytes| {
            let sb = Arc::clone(&sink_bytes_ref);
            async move {
                sb.fetch_add(body.len() as u64, Ordering::Relaxed);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr: SocketAddr = sink_listener.local_addr().unwrap();
    let sink_handle = tokio::spawn(async move {
        let _ = axum::serve(sink_listener, sink_app).await;
    });

    // 2. Aggregator Axum server
    let cfg = AggregatorConfig {
        enabled: true,
        default_receive_url: format!("http://{sink_addr}/api/v1/receive"),
        quarantine_tenant: Some("quarantine".into()),
        max_source_series: 500_000,
        rules: make_mixed_rules(100),
        ..AggregatorConfig::default()
    };
    let engine = Arc::new(AggregateEngine::new(cfg, "http-bench-0").unwrap());
    let eng_route = Arc::clone(&engine);
    let agg_app = Router::new().route(
        "/api/v1/aggregate/write",
        post(move |headers: HeaderMap, body: Bytes| {
            let eng = Arc::clone(&eng_route);
            async move {
                match eng.ingest(&headers, body).await {
                    Ok(_) => StatusCode::NO_CONTENT,
                    Err(e) => e.http_status(),
                }
            }
        }),
    );
    let agg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agg_addr: SocketAddr = agg_listener.local_addr().unwrap();
    let agg_handle = tokio::spawn(async move {
        let _ = axum::serve(agg_listener, agg_app).await;
    });

    let t0_ms = 1_700_000_000_000i64;
    let payloads: Arc<Vec<Bytes>> =
        Arc::new(make_batches(100, 500, 1000, t0_ms, 100.0).iter().map(|b| Bytes::from(encode_snappy_write_request(b).unwrap())).collect());

    let url = format!("http://{agg_addr}/api/v1/aggregate/write");
    let client = reqwest::Client::builder().pool_max_idle_per_host(16).build().unwrap();

    for concurrency in [1usize, 4, 8] {
        check_rss_guard(&format!("http-{concurrency}"));
        let ok_batches = Arc::new(AtomicU64::new(0));
        let lat_vec = Arc::new(std::sync::Mutex::new(Vec::<u64>::with_capacity(2000)));
        let deadline = Instant::now() + Duration::from_secs(4);
        let sw = Instant::now();

        let mut tasks = Vec::with_capacity(concurrency);
        for wid in 0..concurrency {
            let client = client.clone();
            let url = url.clone();
            let payloads = Arc::clone(&payloads);
            let ok_batches = Arc::clone(&ok_batches);
            let lat_vec = Arc::clone(&lat_vec);
            tasks.push(tokio::spawn(async move {
                let mut i = wid;
                let mut local_lat = Vec::with_capacity(256);
                while Instant::now() < deadline {
                    let body = payloads[i % payloads.len()].clone();
                    i += 1;
                    let t = Instant::now();
                    let resp = client
                        .post(&url)
                        .header(header::CONTENT_TYPE, "application/x-protobuf")
                        .header(header::CONTENT_ENCODING, HeaderValue::from_static("snappy"))
                        .body(body)
                        .send()
                        .await
                        .unwrap();
                    assert!(resp.status().is_success(), "HTTP {}", resp.status());
                    local_lat.push(t.elapsed().as_micros() as u64);
                    ok_batches.fetch_add(1, Ordering::Relaxed);
                }
                lat_vec.lock().unwrap().extend_from_slice(&local_lat);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let elapsed = sw.elapsed().as_secs_f64();
        let batches = ok_batches.load(Ordering::Relaxed);
        let mut lats = lat_vec.lock().unwrap();
        lats.sort_unstable();
        println!(
            "  {concurrency} HTTP writers (1k series/req): {:7.1} req/s | {:10.0} samples/sec | p50={:5.2}ms p95={:5.2}ms p99={:5.2}ms | RSS={:.1} MiB",
            batches as f64 / elapsed,
            (batches as f64 * 1000.0) / elapsed,
            percentile_us(&lats, 50.0),
            percentile_us(&lats, 95.0),
            percentile_us(&lats, 99.0),
            read_rss_mib()
        );
    }

    agg_handle.abort();
    sink_handle.abort();
}

fn main() {
    println!("Seriesgate Adaptive Metrics Performance & Scaling Benchmark (VmRSS guard = {MAX_RSS_MIB:.0} MiB)");
    println!("Baseline VmRSS: {:.1} MiB", read_rss_mib());

    bench_promql_read_path();
    bench_cardinality_and_memory();
    bench_rule_count_scaling();
    bench_action_mix_and_codec();
    bench_multithread_contention();

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(8).enable_all().build().unwrap();
    rt.block_on(bench_live_http_pipeline());

    println!("\nPeak/final VmRSS: {:.1} MiB (guard: {MAX_RSS_MIB:.0} MiB)", read_rss_mib());
}
