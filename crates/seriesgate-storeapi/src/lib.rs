//! Optional Thanos StoreAPI gRPC LBAC filter (`thanos.Store` over HTTP/2 gRPC).
//!
//! Enforces arbitrary multi-dimensional DNF LBAC policies directly on Thanos `Series`,
//! `LabelNames`, and `LabelValues` streams without requiring a Thanos fork.

pub mod filter;
pub mod grpc;
pub mod proto;
pub mod server;

pub use filter::{dnf_clause_to_store_matchers, filter_series_response, merge_label_names, merge_label_values};
pub use server::{StoreConnector, StoreFilterError, StoreIo, serve_store_filter, serve_store_filter_with_reload};
