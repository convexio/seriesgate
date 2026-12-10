//! Bounded Snappy (raw block) and zstd compression/decompression for Remote Write payloads.

use std::io::Read;

use prost::Message;

use crate::BackfeedError;
use crate::proto::WriteRequest;

/// Supported incoming `Content-Encoding` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Snappy,
    Zstd,
}

impl ContentEncoding {
    /// Parse the HTTP `Content-Encoding` header (defaults to `snappy` per Remote Write 1.0).
    pub fn from_header(value: Option<&str>) -> Result<Self, BackfeedError> {
        let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Snappy);
        };
        if raw.eq_ignore_ascii_case("snappy") {
            Ok(Self::Snappy)
        } else if raw.eq_ignore_ascii_case("zstd") {
            Ok(Self::Zstd)
        } else {
            Err(BackfeedError::UnsupportedEncoding(raw.to_owned()))
        }
    }
}

/// Decompress and decode a `prompb.WriteRequest` while strictly bounding decompressed memory.
pub fn decode_write_request(compressed: &[u8], encoding: ContentEncoding, max_body_bytes: usize) -> Result<WriteRequest, BackfeedError> {
    if compressed.len() > max_body_bytes {
        return Err(BackfeedError::PayloadTooLarge { limit: max_body_bytes });
    }

    let raw = match encoding {
        ContentEncoding::Snappy => {
            let expected_len = snap::raw::decompress_len(compressed).map_err(|err| BackfeedError::Decompress(err.to_string()))?;
            if expected_len > max_body_bytes {
                return Err(BackfeedError::PayloadTooLarge { limit: max_body_bytes });
            }
            snap::raw::Decoder::new().decompress_vec(compressed).map_err(|err| BackfeedError::Decompress(err.to_string()))?
        }
        ContentEncoding::Zstd => {
            let decoder = zstd::stream::read::Decoder::new(compressed).map_err(|err| BackfeedError::Decompress(err.to_string()))?;
            let mut limited = decoder.take((max_body_bytes as u64).saturating_add(1));
            let mut out = Vec::new();
            limited.read_to_end(&mut out).map_err(|err| BackfeedError::Decompress(err.to_string()))?;
            if out.len() > max_body_bytes {
                return Err(BackfeedError::PayloadTooLarge { limit: max_body_bytes });
            }
            out
        }
    };

    WriteRequest::decode(raw.as_slice()).map_err(|err| BackfeedError::ProtobufDecode(err.to_string()))
}

/// Encode and Snappy-compress a `prompb.WriteRequest` for Thanos Receive.
pub fn encode_snappy_write_request(req: &WriteRequest) -> Result<Vec<u8>, BackfeedError> {
    let mut proto_bytes = Vec::with_capacity(req.encoded_len());
    req.encode(&mut proto_bytes).map_err(|err| BackfeedError::ProtobufDecode(err.to_string()))?;
    snap::raw::Encoder::new().compress_vec(&proto_bytes).map_err(|err| BackfeedError::Decompress(err.to_string()))
}
