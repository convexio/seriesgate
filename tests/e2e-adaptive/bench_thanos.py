#!/usr/bin/env python3
"""Bounded real-Thanos Receive + Seriesgate (--release) comparison benchmark.

Compares 50,000 active series (100 metrics x 500 pods) over 5 scrape rounds (250,000 samples):
  A) Passthrough (no aggregation): all 50,000 series land in Thanos Receive.
  B) Adaptive 50:1 Aggregation: 50,000 source series collapse into 1,000 series in Thanos Receive.

Safety:
  - Thanos containers run with hard `--memory=2g --cpus=4` Docker limits.
  - Seriesgate runs with `max_source_series = 200000` and bounded 4 writers.
  - Always cleans up containers and temp directories in `finally`.
"""

import concurrent.futures
import http.client
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SG_BIN = ROOT / "target" / "release" / "seriesgate"

RECV_NAME = "bench-thanos-receive"
QUERY_NAME = "bench-thanos-query"
RECV_HTTP_PORT = 29295
RECV_GRPC_PORT = 21911
RECV_ADMIN_PORT = 21912
QUERY_HTTP_PORT = 29098
QUERY_GRPC_PORT = 21913
SG_PROXY_PORT = 29195
SG_METRICS_PORT = 29196


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _ld(field_num: int, payload: bytes) -> bytes:
    return _varint((field_num << 3) | 2) + _varint(len(payload)) + payload


def encode_write_request(series_list) -> bytes:
    buf = bytearray()
    for labels, val, ts_ms in series_list:
        ts_buf = bytearray()
        for k, v in labels:
            lbl = _ld(1, k.encode()) + _ld(2, v.encode())
            ts_buf.extend(_ld(1, lbl))
        s_buf = bytes([(1 << 3) | 1]) + struct.pack("<d", float(val)) + _varint((2 << 3) | 0) + _varint(int(ts_ms))
        ts_buf.extend(_ld(2, s_buf))
        buf.extend(_ld(1, bytes(ts_buf)))
    return bytes(buf)


def snappy_compress_raw(data: bytes) -> bytes:
    out = bytearray(_varint(len(data)))
    i = 0
    n = len(data)
    while i < n:
        chunk = data[i : i + 65536]
        clen = len(chunk)
        if clen <= 60:
            out.append(((clen - 1) << 2) | 0x00)
        elif clen <= 256:
            out.append((60 << 2) | 0x00)
            out.append(clen - 1)
        else:
            out.append((61 << 2) | 0x00)
            out.extend(struct.pack("<H", clen - 1))
        out.extend(chunk)
        i += clen
    return bytes(out)


def build_round_payloads(num_metrics: int, pods: int, batch_size: int, ts_ms: int, val: float):
    payloads = []
    batch = []
    for m in range(num_metrics):
        mname = f"http_requests_total_{m}"
        for p in range(pods):
            labels = (
                ("__name__", mname),
                ("cluster", "eu-central-1"),
                ("env", "prod"),
                ("instance", f"10.0.{m}.{p % 250}:8080"),
                ("pod", f"pod-{m}-{p}"),
                ("service", f"svc-{p % 10}"),
            )
            batch.append((labels, val, ts_ms))
            if len(batch) >= batch_size:
                payloads.append(snappy_compress_raw(encode_write_request(batch)))
                batch = []
    if batch:
        payloads.append(snappy_compress_raw(encode_write_request(batch)))
    return payloads


def wait_http(url: str, timeout: int = 30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if 200 <= r.status < 400:
                    return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Timed out waiting for {url}")


def read_proc_rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return float(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0


def docker_mem_mib(container: str) -> str:
    res = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container],
        capture_output=True,
        text=True,
    )
    return res.stdout.strip() or "n/a"


def thanos_query(expr: str):
    qs = urllib.parse.urlencode({"query": expr})
    t0 = time.perf_counter()
    with urllib.request.urlopen(f"http://127.0.0.1:{QUERY_HTTP_PORT}/api/v1/query?{qs}", timeout=15) as r:
        data = json.loads(r.read())
    return (time.perf_counter() - t0) * 1000.0, data["data"]["result"]


def push_all(payloads, workers: int = 4):
    lat_ms = []

    def send_chunk(chunk):
        conn = http.client.HTTPConnection("127.0.0.1", SG_PROXY_PORT, timeout=30)
        hdrs = {
            "Content-Type": "application/x-protobuf",
            "Content-Encoding": "snappy",
            "X-Prometheus-Remote-Write-Version": "0.1.0",
        }
        local = []
        for body in chunk:
            for attempt in range(5):
                t0 = time.perf_counter()
                conn.request("POST", "/api/v1/aggregate/write", body=body, headers=hdrs)
                resp = conn.getresponse()
                resp_body = resp.read()
                dt = (time.perf_counter() - t0) * 1000.0
                if resp.status in (200, 204):
                    local.append(dt)
                    break
                if b"TSDB not ready" in resp_body and attempt < 4:
                    time.sleep(1.0)
                    continue
                raise RuntimeError(f"HTTP {resp.status}: {resp_body.decode(errors='replace')}")
        conn.close()
        return local

    slices = [payloads[i::workers] for i in range(workers)]
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(send_chunk, slices):
            lat_ms.extend(res)
    elapsed = time.perf_counter() - t0
    lat_ms.sort()
    return elapsed, lat_ms


def run_mode(mode: str, num_metrics: int = 100, pods: int = 500, rounds: int = 4):
    assert SG_BIN.is_file(), f"Missing release seriesgate binary: {SG_BIN}"
    workdir = Path(tempfile.mkdtemp(prefix=f"bench-thanos-{mode}-"))
    sg_proc = None
    try:
        subprocess.run(["docker", "rm", "-f", RECV_NAME, QUERY_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        subprocess.run(
            [
                "docker", "run", "-d", "--name", RECV_NAME,
                "--network", "host", "--memory", "2g", "--cpus", "4",
                "quay.io/thanos/thanos:v0.39.2",
                "receive",
                "--tsdb.path=/tmp/thanos-bench",
                f"--grpc-address=127.0.0.1:{RECV_GRPC_PORT}",
                f"--http-address=127.0.0.1:{RECV_ADMIN_PORT}",
                f"--remote-write.address=127.0.0.1:{RECV_HTTP_PORT}",
                f"--receive.local-endpoint=127.0.0.1:{RECV_GRPC_PORT}",
                "--receive.tenant-header=X-Scope-OrgID",
                '--label=receive_replica="0"',
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "docker", "run", "-d", "--name", QUERY_NAME,
                "--network", "host", "--memory", "1g", "--cpus", "2",
                "quay.io/thanos/thanos:v0.39.2",
                "query",
                f"--http-address=127.0.0.1:{QUERY_HTTP_PORT}",
                f"--grpc-address=127.0.0.1:{QUERY_GRPC_PORT}",
                "--query.replica-label=receive_replica",
                f"--endpoint=127.0.0.1:{RECV_GRPC_PORT}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        wait_http(f"http://127.0.0.1:{RECV_ADMIN_PORT}/-/ready")
        wait_http(f"http://127.0.0.1:{QUERY_HTTP_PORT}/-/ready")

        rule_block = ""
        if mode == "aggregate":
            rule_block = """
[[aggregator.rules]]
name = "agg-all-http"
metric = "http_requests_total_.*"
action = "aggregate"
metric_type = "counter"
keep_labels = ["service", "env"]
aggregations = ["sum"]
"""
        cfg_path = workdir / "seriesgate.toml"
        cfg_path.write_text(
            f"""listen = "127.0.0.1:{SG_PROXY_PORT}"
metrics_listen = "127.0.0.1:{SG_METRICS_PORT}"

[auth]
mode = "trusted_header"
[auth.trusted_header]
bearer_tokens = ["bench-token"]

[pools.main]
url = "http://127.0.0.1:{QUERY_HTTP_PORT}"

[[routes]]
name = "default"
pool = "main"

[[policies]]
name = "admin"
groups = ["admins"]
allow = [{{}}]

[aggregator]
enabled = true
default_receive_url = "http://127.0.0.1:{RECV_HTTP_PORT}/api/v1/receive"
default_tenant = "prod"
flush_interval = "2s"
staleness_window = "5m"
max_source_series = 200000
replica_label = "sp_agg_replica"
default_action = "keep"
{rule_block}
"""
        )

        sg_log = open(workdir / "sg.log", "wb")
        sg_proc = subprocess.Popen([str(SG_BIN), "serve", "--config", str(cfg_path)], stdout=sg_log, stderr=subprocess.STDOUT)
        wait_http(f"http://127.0.0.1:{SG_METRICS_PORT}/readyz")

        # Pre-generate payloads for `rounds` scrapes spaced 15s apart (in the past up to now so Thanos accepts cleanly)
        base_ts_ms = int(time.time() * 1000) - (rounds * 15_000)
        print(f"\n--- Mode: {mode} ({num_metrics} metrics x {pods} pods = {num_metrics * pods:,} active series, {rounds} scrape rounds) ---")
        total_elapsed = 0.0
        all_lats = []
        for r in range(rounds):
            ts_ms = base_ts_ms + (r + 1) * 15_000
            payloads = build_round_payloads(num_metrics, pods, batch_size=1000, ts_ms=ts_ms, val=100.0 + r * 25.0)
            dt, lats = push_all(payloads, workers=4)
            total_elapsed += dt
            all_lats.extend(lats)

        if mode == "aggregate":
            # Wait for one flush cycle so aggregated series land in Thanos Receive
            time.sleep(2.5)

        all_lats.sort()
        total_samples = num_metrics * pods * rounds
        p50 = all_lats[len(all_lats) // 2]
        p99 = all_lats[int(len(all_lats) * 0.99)]

        sg_rss = read_proc_rss_mib(sg_proc.pid)
        thanos_mem = docker_mem_mib(RECV_NAME)

        # Query Thanos: total active series stored in prod + realistic dashboard rate query latency
        _, cnt_res = thanos_query('count({__name__=~"http_requests_total_.*", tenant_id="prod"})')
        stored_series = int(float(cnt_res[0]["value"][1])) if cnt_res else 0

        q_lat_ms, rate_res = thanos_query('sum by (service) (rate(http_requests_total_0{tenant_id="prod"}[5m]))')

        print(f"  Ingest throughput : {total_samples / total_elapsed:10,.0f} samples/sec (4 writers, 1k-series Snappy batches)")
        print(f"  Ingest batch lat  : p50={p50:6.2f} ms | p99={p99:6.2f} ms")
        print(f"  Series in Thanos  : {stored_series:,} (input was {num_metrics * pods:,} -> {(1.0 - stored_series / (num_metrics * pods)) * 100:.1f}% reduction)")
        print(f"  Seriesgate VmRSS  : {sg_rss:6.1f} MiB")
        print(f"  Thanos Receive Mem: {thanos_mem}")
        print(f"  Thanos rate() lat : {q_lat_ms:6.2f} ms ({len(rate_res)} result series)")
    finally:
        if sg_proc is not None:
            sg_proc.terminate()
            try:
                sg_proc.wait(timeout=5)
            except Exception:
                sg_proc.kill()
        subprocess.run(["docker", "rm", "-f", RECV_NAME, QUERY_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    print("Real Thanos Receive v0.39.2 (--memory=2g --cpus=4) + Seriesgate (--release) Scaling Benchmark")
    run_mode("passthrough", num_metrics=100, pods=500, rounds=4)
    run_mode("aggregate", num_metrics=100, pods=500, rounds=4)


if __name__ == "__main__":
    main()
