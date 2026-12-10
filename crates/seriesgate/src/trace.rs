//! W3C Trace Context (`traceparent` / `tracestate`) extraction, child-span creation, and propagation.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};

static SPAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parsed or freshly generated W3C Trace Context for a single request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    /// 32-character lowercase hexadecimal W3C `trace-id`.
    pub trace_id: String,
    /// Outbound `traceparent` header value (`00-<trace_id>-<child_span_id>-<flags>`).
    pub traceparent: String,
    /// Optional W3C `tracestate` header propagated verbatim.
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// Extract a valid W3C `traceparent` from incoming headers and mint a child span ID,
    /// or start a new trace when absent or malformed.
    pub fn from_headers_or_new(headers: &HeaderMap) -> Self {
        let tracestate = headers.get("tracestate").and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);

        if let Some(raw) = headers.get("traceparent").and_then(|v| v.to_str().ok())
            && let Some((trace_id, flags)) = parse_traceparent(raw)
        {
            let span_id = new_span_id();
            return Self { traceparent: format!("00-{trace_id}-{span_id}-{flags}"), trace_id, tracestate };
        }

        let (trace_id, span_id) = new_trace_and_span_id();
        Self { traceparent: format!("00-{trace_id}-{span_id}-01"), trace_id, tracestate }
    }
}

/// Validate a W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`) and return `(trace_id, flags)`.
pub fn parse_traceparent(raw: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() < 4 {
        return None;
    }
    let version = parts[0];
    let trace_id = parts[1];
    let parent_id = parts[2];
    let flags = parts[3];

    if version.len() != 2 || version == "ff" || !is_lower_hex(version) {
        return None;
    }
    if version == "00" && parts.len() != 4 {
        return None;
    }
    if trace_id.len() != 32 || !is_lower_hex(trace_id) || trace_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if parent_id.len() != 16 || !is_lower_hex(parent_id) || parent_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if flags.len() != 2 || !is_lower_hex(flags) {
        return None;
    }
    Some((trace_id.to_owned(), flags.to_owned()))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn next_entropy() -> [u8; 32] {
    let seq = SPAN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_nanos());
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.finalize().into()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn new_span_id() -> String {
    let mut digest = next_entropy();
    if digest[..8].iter().all(|&b| b == 0) {
        digest[7] = 1;
    }
    encode_hex(&digest[..8])
}

fn new_trace_and_span_id() -> (String, String) {
    let mut digest = next_entropy();
    if digest[..16].iter().all(|&b| b == 0) {
        digest[15] = 1;
    }
    if digest[16..24].iter().all(|&b| b == 0) {
        digest[23] = 1;
    }
    (encode_hex(&digest[..16]), encode_hex(&digest[16..24]))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn propagates_valid_traceparent_with_fresh_child_span_and_tracestate() {
        let mut headers = HeaderMap::new();
        let incoming_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let incoming_span = "00f067aa0ba902b7";
        headers.insert("traceparent", HeaderValue::from_str(&format!("00-{incoming_tid}-{incoming_span}-01")).unwrap());
        headers.insert("tracestate", HeaderValue::from_static("vendor=foo"));

        let ctx = TraceContext::from_headers_or_new(&headers);
        assert_eq!(ctx.trace_id, incoming_tid);
        assert!(ctx.traceparent.starts_with(&format!("00-{incoming_tid}-")));
        assert!(ctx.traceparent.ends_with("-01"));
        assert!(!ctx.traceparent.contains(incoming_span));
        assert_eq!(ctx.tracestate.as_deref(), Some("vendor=foo"));
    }

    #[test]
    fn generates_valid_w3c_traceparent_when_missing_or_malformed() {
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", HeaderValue::from_static("00-00000000000000000000000000000000-00f067aa0ba902b7-01"));

        let ctx = TraceContext::from_headers_or_new(&headers);
        assert_eq!(ctx.trace_id.len(), 32);
        assert!(parse_traceparent(&ctx.traceparent).is_some());
    }
}
