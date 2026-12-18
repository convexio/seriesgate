//! Zero-copy `prompb.WriteRequest` wire scanner, raw passthrough/quarantine emitter,
//! and fast non-cryptographic hashers for the adaptive aggregation hot path.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

use crate::AggregateError;

/// Pre-encoded `TimeSeries` field 1 (`Label { name: "sp_disposition", value: "quarantine" }`).
///
/// Layout:
/// - `0x0a, 28`: field 1 (len-delimited), 28 bytes
/// - `0x0a, 14, "sp_disposition"`: label.name (16 bytes)
/// - `0x12, 10, "quarantine"`: label.value (12 bytes)
const QUARANTINE_LABEL_FIELD: &[u8] = b"\x0a\x1c\x0a\x0esp_disposition\x12\x0aquarantine";

/// Fast non-cryptographic 64-bit hasher with full bit-avalanche finalization
/// (ensures high-entropy top 7 bits for SwissTable `HashMap`/`HashSet`).
#[derive(Clone, Copy)]
pub(crate) struct FastHasher(u64);

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

impl FastHasher {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self(0x9e37_79b9_7f4a_7c15)
    }

    #[inline]
    pub(crate) fn write_word(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(FX_K);
    }

    #[inline]
    pub(crate) fn write_bytes(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let w = u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]);
            self.write_word(w);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            self.write_word(w);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let w = u16::from_le_bytes([bytes[0], bytes[1]]) as u64;
            self.write_word(w);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.write_word(b as u64);
        }
    }

    #[inline]
    pub(crate) fn finish_hash(self) -> u64 {
        // SplitMix64 / Murmur3 finalizer for strong avalanche across all 64 bits.
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        h ^ (h >> 33)
    }
}

impl Default for FastHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.finish_hash()
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.write_bytes(bytes);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.write_word(i);
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct FastBuildHasher;

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher::new()
    }
}

/// Zero-cost identity hasher for maps/sets keyed by already-finalized 64-bit hashes (`src_fp`, `group_fp`).
#[derive(Default)]
pub(crate) struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = FastHasher::new();
        h.write_bytes(bytes);
        self.0 = h.finish_hash();
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct IdentityBuildHasher;

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(crate) type U64Map<V> = HashMap<u64, V, IdentityBuildHasher>;
pub(crate) type U64Set = HashSet<u64, IdentityBuildHasher>;

#[inline]
pub(crate) fn fast_hash_str(s: &str) -> u64 {
    let mut h = FastHasher::new();
    h.write_bytes(s.as_bytes());
    h.finish_hash()
}

/// Borrowed sample decoded directly from protobuf wire bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WireSample {
    pub(crate) value: f64,
    pub(crate) timestamp: i64,
}

/// Zero-copy view of one `prompb.TimeSeries` parsed into caller-owned reusable scratch vectors.
pub(crate) struct ParsedTimeSeries<'a> {
    pub(crate) raw_bytes: &'a [u8],
    pub(crate) labels_start: usize,
    pub(crate) labels_end: usize,
    pub(crate) samples_start: usize,
    pub(crate) samples_end: usize,
    pub(crate) metric_name: &'a str,
    pub(crate) has_sp_disposition: bool,
    /// Byte offset inside `raw_bytes` where `sp_disposition="quarantine"` can be inserted in sorted label order.
    pub(crate) sp_disp_insert_pos: usize,
    pub(crate) labels_sorted: bool,
}

#[inline]
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, AggregateError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if b < 0x80 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(AggregateError::BadPayload("protobuf varint overflow".to_owned()));
        }
    }
    Err(AggregateError::BadPayload("unexpected EOF reading protobuf varint".to_owned()))
}

#[inline]
fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], AggregateError> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos.checked_add(len).ok_or_else(|| AggregateError::BadPayload("protobuf length overflow".to_owned()))?;
    if end > buf.len() {
        return Err(AggregateError::BadPayload("protobuf length exceeds buffer".to_owned()));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

#[inline]
fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), AggregateError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos.checked_add(8).ok_or_else(|| AggregateError::BadPayload("protobuf fixed64 overflow".to_owned()))?;
            if end > buf.len() {
                return Err(AggregateError::BadPayload("unexpected EOF reading fixed64".to_owned()));
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos.checked_add(4).ok_or_else(|| AggregateError::BadPayload("protobuf fixed32 overflow".to_owned()))?;
            if end > buf.len() {
                return Err(AggregateError::BadPayload("unexpected EOF reading fixed32".to_owned()));
            }
            *pos = end;
            Ok(())
        }
        other => Err(AggregateError::BadPayload(format!("unsupported protobuf wire type {other}"))),
    }
}

#[inline]
fn parse_label<'a>(buf: &'a [u8]) -> Result<(&'a str, &'a str), AggregateError> {
    let mut pos = 0usize;
    let mut name: &'a str = "";
    let mut value: &'a str = "";
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 0x7;
        match (field, wt) {
            (1, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                name = std::str::from_utf8(raw).map_err(|e| AggregateError::BadPayload(format!("invalid UTF-8 label name: {e}")))?;
            }
            (2, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                value = std::str::from_utf8(raw).map_err(|e| AggregateError::BadPayload(format!("invalid UTF-8 label value: {e}")))?;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok((name, value))
}

#[inline]
fn parse_sample(buf: &[u8]) -> Result<WireSample, AggregateError> {
    let mut pos = 0usize;
    let mut value = 0.0f64;
    let mut timestamp = 0i64;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 0x7;
        match (field, wt) {
            (1, 1) => {
                let end = pos + 8;
                if end > buf.len() {
                    return Err(AggregateError::BadPayload("unexpected EOF reading sample value".to_owned()));
                }
                let arr: [u8; 8] = buf[pos..end].try_into().expect("8-byte slice");
                value = f64::from_le_bytes(arr);
                pos = end;
            }
            (2, 0) => {
                timestamp = read_varint(buf, &mut pos)? as i64;
            }
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(WireSample { value, timestamp })
}

/// Scan all `TimeSeries` entries in a decompressed `prompb.WriteRequest` wire buffer without allocating
/// per-series `String`s or `Vec`s.
pub(crate) fn scan_write_request<'a>(
    raw: &'a [u8],
    labels_buf: &mut Vec<(&'a str, &'a str)>,
    samples_buf: &mut Vec<WireSample>,
    mut on_series: impl FnMut(ParsedTimeSeries<'a>, &mut Vec<(&'a str, &'a str)>, &[WireSample]),
) -> Result<(), AggregateError> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let tag = read_varint(raw, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 0x7;
        if field == 1 && wt == 2 {
            let ts_bytes = read_len_delimited(raw, &mut pos)?;
            let labels_start = labels_buf.len();
            let samples_start = samples_buf.len();

            let mut ts_pos = 0usize;
            let mut metric_name: &'a str = "";
            let mut has_sp_disposition = false;
            let mut sp_disp_insert_pos: Option<usize> = None;
            let mut last_label_end = 0usize;
            let mut prev_name: Option<&'a str> = None;
            let mut labels_sorted = true;

            while ts_pos < ts_bytes.len() {
                let field_start = ts_pos;
                let ftag = read_varint(ts_bytes, &mut ts_pos)?;
                let fnum = ftag >> 3;
                let fwt = ftag & 0x7;
                match (fnum, fwt) {
                    (1, 2) => {
                        let lbl_bytes = read_len_delimited(ts_bytes, &mut ts_pos)?;
                        let (k, v) = parse_label(lbl_bytes)?;
                        if !k.is_empty() && !v.is_empty() {
                            if let Some(prev) = prev_name
                                && k <= prev
                            {
                                labels_sorted = false;
                            }
                            prev_name = Some(k);
                            if k == "__name__" {
                                metric_name = v;
                            } else if k == "sp_disposition" {
                                has_sp_disposition = true;
                            }
                            if sp_disp_insert_pos.is_none() && k > "sp_disposition" {
                                sp_disp_insert_pos = Some(field_start);
                            }
                            labels_buf.push((k, v));
                        }
                        last_label_end = ts_pos;
                    }
                    (2, 2) => {
                        let s_bytes = read_len_delimited(ts_bytes, &mut ts_pos)?;
                        samples_buf.push(parse_sample(s_bytes)?);
                    }
                    _ => skip_field(ts_bytes, &mut ts_pos, fwt)?,
                }
            }

            let labels_end = labels_buf.len();
            let samples_end = samples_buf.len();
            if metric_name.is_empty() || samples_end == samples_start {
                labels_buf.truncate(labels_start);
                samples_buf.truncate(samples_start);
                continue;
            }

            let parsed = ParsedTimeSeries {
                raw_bytes: ts_bytes,
                labels_start,
                labels_end,
                samples_start,
                samples_end,
                metric_name,
                has_sp_disposition,
                sp_disp_insert_pos: sp_disp_insert_pos.unwrap_or(last_label_end),
                labels_sorted,
            };
            on_series(parsed, labels_buf, samples_buf);
        } else {
            skip_field(raw, &mut pos, wt)?;
        }
    }
    Ok(())
}

#[inline]
pub(crate) fn write_varint(out: &mut Vec<u8>, mut val: usize) {
    while val >= 0x80 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Append a `TimeSeries` raw protobuf payload into a `WriteRequest` wire buffer (`field 1`, length-delimited).
#[inline]
pub(crate) fn append_raw_timeseries(out: &mut Vec<u8>, raw_ts: &[u8]) {
    out.push(0x0a);
    write_varint(out, raw_ts.len());
    out.extend_from_slice(raw_ts);
}

/// Append a `TimeSeries` raw protobuf payload into a quarantine `WriteRequest` wire buffer,
/// splicing `sp_disposition="quarantine"` in sorted label position without re-encoding labels or samples.
#[inline]
pub(crate) fn append_quarantined_timeseries(out: &mut Vec<u8>, raw_ts: &[u8], has_sp_disposition: bool, insert_pos: usize) {
    if has_sp_disposition {
        append_raw_timeseries(out, raw_ts);
        return;
    }
    out.push(0x0a);
    write_varint(out, raw_ts.len() + QUARANTINE_LABEL_FIELD.len());
    out.extend_from_slice(&raw_ts[..insert_pos]);
    out.extend_from_slice(QUARANTINE_LABEL_FIELD);
    out.extend_from_slice(&raw_ts[insert_pos..]);
}

#[inline]
pub(crate) fn write_len_delimited_str(out: &mut Vec<u8>, tag_byte: u8, s: &str) {
    out.push(tag_byte);
    write_varint(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

#[inline]
pub(crate) fn write_varint_u64(out: &mut Vec<u8>, mut val: u64) {
    while val >= 0x80 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Encode one flushed aggregated `TimeSeries` directly into a raw `WriteRequest` wire buffer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_encoded_timeseries(
    out: &mut Vec<u8>,
    metric_name: &str,
    kept: &[(String, String)],
    replica_label: &str,
    replica_value: &str,
    value: f64,
    timestamp: i64,
    scratch: &mut Vec<u8>,
) {
    scratch.clear();
    // Labels must be emitted in sorted name order: `__name__`, `kept` (already sorted), and `replica_label` (if non-empty).
    let emit_replica = !replica_label.is_empty() && !replica_value.is_empty();
    let mut name_emitted = false;
    let mut replica_emitted = !emit_replica;

    let emit_label = |dst: &mut Vec<u8>, k: &str, v: &str| {
        // Inner Label len = 1 + varint(k.len()) + k.len() + 1 + varint(v.len()) + v.len()
        let inner_len = 2 + varint_len(k.len()) + k.len() + varint_len(v.len()) + v.len();
        dst.push(0x0a);
        write_varint(dst, inner_len);
        write_len_delimited_str(dst, 0x0a, k);
        write_len_delimited_str(dst, 0x12, v);
    };

    for (k, v) in kept {
        if !name_emitted && "__name__" < k.as_str() {
            emit_label(scratch, "__name__", metric_name);
            name_emitted = true;
        }
        if !replica_emitted && replica_label <= k.as_str() {
            if replica_label != k.as_str() {
                emit_label(scratch, replica_label, replica_value);
            }
            replica_emitted = true;
        }
        if k.as_str() == "__name__" {
            emit_label(scratch, "__name__", metric_name);
            name_emitted = true;
        } else {
            emit_label(scratch, k, v);
        }
    }
    if !name_emitted {
        emit_label(scratch, "__name__", metric_name);
    }
    if !replica_emitted {
        emit_label(scratch, replica_label, replica_value);
    }

    // Sample field 2 (`0x12`): tag 1 fixed64 value (`0x09` + 8 bytes) + tag 2 varint timestamp (`0x10` + varint)
    let ts_u64 = timestamp as u64;
    let sample_len = 1 + 8 + 1 + varint_u64_len(ts_u64);
    scratch.push(0x12);
    write_varint(scratch, sample_len);
    scratch.push(0x09);
    scratch.extend_from_slice(&value.to_le_bytes());
    scratch.push(0x10);
    write_varint_u64(scratch, ts_u64);

    append_raw_timeseries(out, scratch);
}

#[inline]
const fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

#[inline]
const fn varint_u64_len(mut n: u64) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}
