//! Wire-compatible `prost` definitions for Thanos `thanos.Store` gRPC messages.
//!
//! Chunk bytes (`Series.chunks`) and `google.protobuf.Any` (`hints`) are preserved
//! verbatim as opaque length-delimited `bytes` fields (wire type 2), matching the exact
//! protobuf wire encoding of upstream `thanos-io/thanos/pkg/store/storepb/*.proto`.

use prost::Message;

/// `thanos.Label` (`store/labelpb/types.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Label {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `thanos.LabelMatcher` (`store/storepb/types.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LabelMatcher {
    /// `0 = EQ (=)`, `1 = NEQ (!=)`, `2 = RE (=~)`, `3 = NRE (!~)`.
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub value: String,
}

impl LabelMatcher {
    pub const EQ: i32 = 0;
    pub const NEQ: i32 = 1;
    pub const RE: i32 = 2;
    pub const NRE: i32 = 3;
}

/// `thanos.Series` (`store/storepb/types.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Series {
    #[prost(message, repeated, tag = "1")]
    pub labels: Vec<Label>,
    /// Opaque `AggrChunk` submessages preserved bit-for-bit untouched.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub chunks: Vec<Vec<u8>>,
}

/// `thanos.SeriesBatch` (`store/storepb/types.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SeriesBatch {
    #[prost(message, repeated, tag = "1")]
    pub series: Vec<Series>,
}

/// `thanos.SeriesResponse` (`store/storepb/rpc.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SeriesResponse {
    #[prost(oneof = "series_response::Result", tags = "1, 2, 3, 4")]
    pub result: Option<series_response::Result>,
}

pub mod series_response {
    use prost::Oneof;

    use super::{Series, SeriesBatch};

    #[derive(Clone, PartialEq, Eq, Oneof)]
    pub enum Result {
        #[prost(message, tag = "1")]
        Series(Series),
        #[prost(string, tag = "2")]
        Warning(String),
        /// Opaque `google.protobuf.Any` hints preserved verbatim.
        #[prost(bytes, tag = "3")]
        Hints(Vec<u8>),
        #[prost(message, tag = "4")]
        Batch(SeriesBatch),
    }
}

/// `thanos.LabelNamesRequest` (`store/storepb/rpc.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LabelNamesRequest {
    #[prost(bool, tag = "1")]
    pub partial_response_disabled: bool,
    #[prost(int32, tag = "2")]
    pub partial_response_strategy: i32,
    #[prost(int64, tag = "3")]
    pub start: i64,
    #[prost(int64, tag = "4")]
    pub end: i64,
    #[prost(bytes = "vec", optional, tag = "5")]
    pub hints: Option<Vec<u8>>,
    #[prost(message, repeated, tag = "6")]
    pub matchers: Vec<LabelMatcher>,
    #[prost(string, repeated, tag = "7")]
    pub without_replica_labels: Vec<String>,
    #[prost(int64, tag = "8")]
    pub limit: i64,
}

/// `thanos.LabelNamesResponse` (`store/storepb/rpc.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LabelNamesResponse {
    #[prost(string, repeated, tag = "1")]
    pub names: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub warnings: Vec<String>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub hints: Option<Vec<u8>>,
}

/// `thanos.LabelValuesRequest` (`store/storepb/rpc.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LabelValuesRequest {
    #[prost(string, tag = "1")]
    pub label: String,
    #[prost(bool, tag = "2")]
    pub partial_response_disabled: bool,
    #[prost(int32, tag = "3")]
    pub partial_response_strategy: i32,
    #[prost(int64, tag = "4")]
    pub start: i64,
    #[prost(int64, tag = "5")]
    pub end: i64,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub hints: Option<Vec<u8>>,
    #[prost(message, repeated, tag = "7")]
    pub matchers: Vec<LabelMatcher>,
    #[prost(string, repeated, tag = "8")]
    pub without_replica_labels: Vec<String>,
    #[prost(int64, tag = "9")]
    pub limit: i64,
}

/// `thanos.LabelValuesResponse` (`store/storepb/rpc.proto`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LabelValuesResponse {
    #[prost(string, repeated, tag = "1")]
    pub values: Vec<String>,
    #[prost(string, repeated, tag = "2")]
    pub warnings: Vec<String>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub hints: Option<Vec<u8>>,
}
