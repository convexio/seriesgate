//! Minimal gRPC length-prefixed framing (`[compressed: u8][length: u32be][payload]`) over HTTP/2.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::Message;

/// Maximum single gRPC message frame size (64 MiB).
pub const MAX_GRPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Encode a `prost::Message` into an uncompressed gRPC 5-byte length-prefixed frame.
pub fn encode_grpc_frame<M: Message>(msg: &M) -> Bytes {
    let payload_len = msg.encoded_len();
    let mut buf = BytesMut::with_capacity(5 + payload_len);
    buf.put_u8(0); // compressed = false
    buf.put_u32(payload_len as u32);
    msg.encode(&mut buf).expect("BytesMut has sufficient capacity");
    buf.freeze()
}

/// Incremental gRPC frame splitter handling arbitrary HTTP/2 DATA chunk boundaries.
#[derive(Debug, Default)]
pub struct GrpcFrameBuffer {
    buf: BytesMut,
}

impl GrpcFrameBuffer {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Extract the next complete uncompressed gRPC message payload, if available.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, String> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let compressed = self.buf[0];
        if compressed != 0 {
            return Err("compressed gRPC frames are not supported by seriesgate-storeapi; send identity encoding".to_owned());
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > MAX_GRPC_FRAME_BYTES {
            return Err(format!("gRPC frame length {len} exceeds maximum {MAX_GRPC_FRAME_BYTES}"));
        }
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        self.buf.advance(5);
        Ok(Some(self.buf.split_to(len).freeze()))
    }

    pub fn has_trailing_bytes(&self) -> bool {
        !self.buf.is_empty()
    }
}

/// Decode a single unary gRPC request/response body into `M`.
pub fn decode_unary_grpc<M: Message + Default>(body: &[u8]) -> Result<M, String> {
    let mut fb = GrpcFrameBuffer::default();
    fb.push(body);
    let payload = fb.next_frame()?.ok_or_else(|| "empty or truncated gRPC unary frame".to_owned())?;
    M::decode(payload).map_err(|e| format!("failed to decode protobuf payload: {e}"))
}
