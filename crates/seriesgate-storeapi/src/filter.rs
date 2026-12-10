//! Exact multi-dimensional DNF LBAC filtering over Thanos StoreAPI messages.

use std::collections::{BTreeMap, BTreeSet};

use seriesgate_core::{ConjunctiveClause, DnfPolicy, MatchOp, MatcherError};

use crate::proto::{self, LabelMatcher, LabelNamesResponse, LabelValuesResponse, Series, SeriesBatch, SeriesResponse, series_response};

fn series_matches_dnf(series: &Series, dnf: &DnfPolicy) -> Result<bool, MatcherError> {
    if dnf.is_unrestricted() {
        return Ok(true);
    }
    if dnf.is_deny_all() {
        return Ok(false);
    }
    let labels: BTreeMap<String, String> = series.labels.iter().map(|l| (l.name.clone(), l.value.clone())).collect();
    dnf.matches_labels(&labels)
}

/// Filter a single `thanos.SeriesResponse` frame against an arbitrary multi-dimensional [`DnfPolicy`].
///
/// - `Series`: returned only if `dnf.matches_labels(&labels)` is true.
/// - `Batch`: filters each series in the batch; returns `None` if all series were denied.
/// - `Warning` & `Hints`: passed through transparently.
pub fn filter_series_response(resp: SeriesResponse, dnf: &DnfPolicy) -> Result<Option<SeriesResponse>, MatcherError> {
    let Some(result) = resp.result else {
        return Ok(None);
    };

    match result {
        series_response::Result::Series(s) => {
            if series_matches_dnf(&s, dnf)? {
                Ok(Some(SeriesResponse { result: Some(series_response::Result::Series(s)) }))
            } else {
                Ok(None)
            }
        }
        series_response::Result::Batch(batch) => {
            let mut kept = Vec::with_capacity(batch.series.len());
            for s in batch.series {
                if series_matches_dnf(&s, dnf)? {
                    kept.push(s);
                }
            }
            if kept.is_empty() { Ok(None) } else { Ok(Some(SeriesResponse { result: Some(series_response::Result::Batch(SeriesBatch { series: kept })) })) }
        }
        other @ (series_response::Result::Warning(_) | series_response::Result::Hints(_)) => Ok(Some(SeriesResponse { result: Some(other) })),
    }
}

/// Convert a single Seriesgate [`ConjunctiveClause`] into Thanos StoreAPI [`LabelMatcher`]s.
pub fn dnf_clause_to_store_matchers(clause: &ConjunctiveClause) -> Vec<LabelMatcher> {
    clause
        .matchers()
        .iter()
        .map(|m| LabelMatcher {
            r#type: match m.op {
                MatchOp::Eq => proto::LabelMatcher::EQ,
                MatchOp::Neq => proto::LabelMatcher::NEQ,
                MatchOp::Re => proto::LabelMatcher::RE,
                MatchOp::Nre => proto::LabelMatcher::NRE,
            },
            name: m.name.clone(),
            value: m.value.clone(),
        })
        .collect()
}

/// Merge multiple `LabelNamesResponse`s from per-clause DNF fan-out into a sorted deduplicated union.
pub fn merge_label_names(responses: Vec<LabelNamesResponse>, limit: i64) -> LabelNamesResponse {
    let mut names = BTreeSet::new();
    let mut warnings = BTreeSet::new();
    let mut hints = None;
    for r in responses {
        names.extend(r.names);
        warnings.extend(r.warnings);
        if hints.is_none() {
            hints = r.hints;
        }
    }
    let mut out_names: Vec<String> = names.into_iter().collect();
    if limit > 0 {
        out_names.truncate(limit as usize);
    }
    LabelNamesResponse { names: out_names, warnings: warnings.into_iter().collect(), hints }
}

/// Merge multiple `LabelValuesResponse`s from per-clause DNF fan-out into a sorted deduplicated union.
pub fn merge_label_values(responses: Vec<LabelValuesResponse>, limit: i64) -> LabelValuesResponse {
    let mut values = BTreeSet::new();
    let mut warnings = BTreeSet::new();
    let mut hints = None;
    for r in responses {
        values.extend(r.values);
        warnings.extend(r.warnings);
        if hints.is_none() {
            hints = r.hints;
        }
    }
    let mut out_values: Vec<String> = values.into_iter().collect();
    if limit > 0 {
        out_values.truncate(limit as usize);
    }
    LabelValuesResponse { values: out_values, warnings: warnings.into_iter().collect(), hints }
}
