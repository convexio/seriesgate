//! Disjunctive Normal Form (DNF) LBAC policy algebra.
//!
//! A caller's effective access rights across zero or more matched policies form a
//! union (OR) of conjunctive label-matcher clauses (AND). This module performs
//! mathematically exact simplification, deterministic hashing for Thanos Query
//! Frontend cache isolation, and static query-selector pruning with zero over-granting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::matcher::{CompiledMatcher, LabelMatcher, MatchOp, MatcherError};

/// A conjunction (AND) of label matchers.
///
/// An empty clause matches every series.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct ConjunctiveClause {
    matchers: Vec<LabelMatcher>,
}

impl ConjunctiveClause {
    /// Create a canonical (sorted, deduplicated) conjunctive clause.
    pub fn new(mut matchers: Vec<LabelMatcher>) -> Result<Self, MatcherError> {
        for m in &matchers {
            m.validate()?;
        }
        sort_and_dedup(&mut matchers);
        Ok(Self { matchers })
    }

    /// Access the canonical sorted matchers.
    pub fn matchers(&self) -> &[LabelMatcher] {
        &self.matchers
    }

    /// Return true when the clause contains no matchers (matches everything).
    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    /// Compile all matchers in this clause.
    pub fn compile(&self) -> Result<Vec<CompiledMatcher>, MatcherError> {
        self.matchers.iter().map(LabelMatcher::compile).collect()
    }

    /// Return true if two matchers inside this clause contradict each other.
    pub fn is_contradictory(&self) -> Result<bool, MatcherError> {
        let compiled = self.compile()?;
        for (i, a) in compiled.iter().enumerate() {
            for b in &compiled[i + 1..] {
                if a.contradicts(b) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Return true when `self` matches every label set that `other` matches (`other => self`).
    ///
    /// Conservative and sound: never returns `true` unless `other` logically implies `self`.
    pub fn subsumes(&self, other: &Self) -> Result<bool, MatcherError> {
        if self.matchers.is_empty() {
            return Ok(true);
        }
        let other_eqs: BTreeMap<&str, &str> = other.matchers.iter().filter(|m| m.op == MatchOp::Eq).map(|m| (m.name.as_str(), m.value.as_str())).collect();

        for m_self in &self.matchers {
            if other.matchers.contains(m_self) {
                continue;
            }
            if let Some(eq_val) = other_eqs.get(m_self.name.as_str()) {
                let compiled = m_self.compile()?;
                if compiled.matches(eq_val) {
                    continue;
                }
            }
            return Ok(false);
        }
        Ok(true)
    }

    /// Intersect `self` with additional matchers; returns `Ok(None)` if contradictory.
    pub fn intersect(&self, extra: &[LabelMatcher]) -> Result<Option<Self>, MatcherError> {
        let mut combined = Vec::with_capacity(self.matchers.len() + extra.len());
        combined.extend(self.matchers.iter().cloned());
        combined.extend(extra.iter().cloned());
        let clause = Self::new(combined)?;
        if clause.is_contradictory()? { Ok(None) } else { Ok(Some(clause)) }
    }

    /// Evaluate whether `labels` satisfies every matcher in this clause.
    ///
    /// Follows Prometheus semantics: missing labels are treated as `""`.
    pub fn matches_labels(&self, labels: &BTreeMap<String, String>) -> Result<bool, MatcherError> {
        for m in &self.matchers {
            let compiled = m.compile()?;
            let val = labels.get(&m.name).map(String::as_str).unwrap_or("");
            if !compiled.matches(val) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Evaluate whether `metric_name` is permitted by this clause's `__name__` matchers.
    pub fn matches_metric_name(&self, metric_name: &str) -> Result<bool, MatcherError> {
        for m in &self.matchers {
            if m.name == "__name__" {
                let compiled = m.compile()?;
                if !compiled.matches(metric_name) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Format as a PromQL selector (`{a="1", b="2"}`).
    pub fn to_promql_selector(&self) -> String {
        let parts: Vec<String> = self.matchers.iter().map(LabelMatcher::to_promql).collect();
        format!("{{{}}}", parts.join(", "))
    }
}

impl fmt::Display for ConjunctiveClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_promql_selector())
    }
}

/// Result of statically pruning a [`DnfPolicy`] against a PromQL selector's matchers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PruneOutcome {
    /// Policy grants unrestricted access; no matchers need injection.
    Unrestricted,
    /// No policy clause can match the selector (deny / empty result).
    Empty,
    /// Exactly one conjunctive policy clause survives; inject its matchers directly.
    Single(ConjunctiveClause),
    /// Multiple incompatible clauses survive; caller must narrow by `distinguishing_labels`
    /// (or use opt-in `or` rewriting / StoreAPI filtering).
    Disjunctive { clauses: Vec<ConjunctiveClause>, distinguishing_labels: Vec<String> },
}

/// Effective access policy in Disjunctive Normal Form (OR of AND clauses).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnfPolicy {
    unrestricted: bool,
    clauses: Vec<ConjunctiveClause>,
}

impl DnfPolicy {
    /// Construct a deny-all policy (matches zero series).
    pub const fn deny_all() -> Self {
        Self { unrestricted: false, clauses: Vec::new() }
    }

    /// Construct an unrestricted policy (matches all series).
    pub const fn unrestricted() -> Self {
        Self { unrestricted: true, clauses: Vec::new() }
    }

    /// Build and simplify a DNF policy from raw conjunctive clauses.
    pub fn from_clauses(clauses: Vec<ConjunctiveClause>) -> Result<Self, MatcherError> {
        let mut valid = Vec::with_capacity(clauses.len());
        for clause in clauses {
            if clause.is_contradictory()? {
                continue;
            }
            if clause.is_empty() {
                return Ok(Self::unrestricted());
            }
            valid.push(clause);
        }
        if valid.is_empty() {
            return Ok(Self::deny_all());
        }
        Self { unrestricted: false, clauses: valid }.simplify()
    }

    /// Return true if access is completely unrestricted.
    pub const fn is_unrestricted(&self) -> bool {
        self.unrestricted
    }

    /// Return true if access is completely denied (zero clauses and not unrestricted).
    pub fn is_deny_all(&self) -> bool {
        !self.unrestricted && self.clauses.is_empty()
    }

    /// Access the simplified conjunctive clauses (empty when unrestricted or deny-all).
    pub fn clauses(&self) -> &[ConjunctiveClause] {
        &self.clauses
    }

    /// Perform exact algebraic simplification:
    /// 1. Drop contradictory clauses.
    /// 2. Absorb subsumed clauses.
    /// 3. Merge clauses differing on only one equality label into an exact escaped regex alternation.
    /// 4. Sort deterministically.
    pub fn simplify(self) -> Result<Self, MatcherError> {
        if self.unrestricted {
            return Ok(Self::unrestricted());
        }
        if self.clauses.is_empty() {
            return Ok(Self::deny_all());
        }

        // Step 1: exact single-dimension literal merging (fixed-point).
        let merged = merge_single_dimension_literals(self.clauses)?;

        // Step 2: drop contradictory clauses & detect unrestricted empty clause.
        let mut non_contra = Vec::with_capacity(merged.len());
        for c in merged {
            if c.is_contradictory()? {
                continue;
            }
            if c.is_empty() {
                return Ok(Self::unrestricted());
            }
            non_contra.push(c);
        }
        if non_contra.is_empty() {
            return Ok(Self::deny_all());
        }

        // Step 3: deduplicate and absorb subsumed clauses (prefer shorter canonical clauses on equivalence).
        non_contra.sort_by(|a, b| a.matchers.len().cmp(&b.matchers.len()).then_with(|| a.cmp(b)));
        non_contra.dedup();
        let mut kept: Vec<ConjunctiveClause> = Vec::with_capacity(non_contra.len());
        for candidate in non_contra {
            let mut covered = false;
            for existing in &kept {
                if existing.subsumes(&candidate)? {
                    covered = true;
                    break;
                }
            }
            if covered {
                continue;
            }
            let mut next_kept = Vec::with_capacity(kept.len() + 1);
            for existing in kept {
                if !candidate.subsumes(&existing)? {
                    next_kept.push(existing);
                }
            }
            next_kept.push(candidate);
            kept = next_kept;
        }
        kept.sort();
        kept.dedup();

        Ok(Self { unrestricted: false, clauses: kept })
    }

    /// Deterministic cache-isolation key sent in `THANOS-TENANT` to shared Thanos Query Frontends.
    pub fn canonical_hash(&self) -> String {
        if self.unrestricted {
            return "lbac-unrestricted".to_owned();
        }
        if self.clauses.is_empty() {
            return "lbac-denyall".to_owned();
        }
        let mut hasher = Sha256::new();
        for (idx, clause) in self.clauses.iter().enumerate() {
            if idx > 0 {
                hasher.update(b"\x1e");
            }
            for (m_idx, m) in clause.matchers().iter().enumerate() {
                if m_idx > 0 {
                    hasher.update(b"\x1f");
                }
                hasher.update(m.name.as_bytes());
                hasher.update([m.op.sort_rank()]);
                hasher.update(m.value.as_bytes());
            }
        }
        let digest = hasher.finalize();
        format!("lbac-{}", hex::encode(&digest[..8]))
    }

    /// Evaluate whether `labels` satisfies at least one clause of this DNF policy.
    pub fn matches_labels(&self, labels: &BTreeMap<String, String>) -> Result<bool, MatcherError> {
        if self.unrestricted {
            return Ok(true);
        }
        for clause in &self.clauses {
            if clause.matches_labels(labels)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Evaluate whether `metric_name` is permitted by at least one clause (for `/api/v1/metadata`).
    pub fn matches_metric_name(&self, metric_name: &str) -> Result<bool, MatcherError> {
        if self.unrestricted {
            return Ok(true);
        }
        for clause in &self.clauses {
            if clause.matches_metric_name(metric_name)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Statically prune clauses against a PromQL selector's user-supplied matchers.
    pub fn prune_for_selector(&self, user_matchers: &[LabelMatcher]) -> Result<PruneOutcome, MatcherError> {
        if self.unrestricted {
            return Ok(PruneOutcome::Unrestricted);
        }
        if self.clauses.is_empty() {
            return Ok(PruneOutcome::Empty);
        }

        let mut surviving = Vec::new();
        for clause in &self.clauses {
            if clause.intersect(user_matchers)?.is_some() {
                surviving.push(clause.clone());
            }
        }
        if surviving.is_empty() {
            return Ok(PruneOutcome::Empty);
        }

        let simplified = Self::from_clauses(surviving)?;
        if simplified.unrestricted {
            return Ok(PruneOutcome::Unrestricted);
        }
        match simplified.clauses.len() {
            0 => Ok(PruneOutcome::Empty),
            1 => Ok(PruneOutcome::Single(simplified.clauses.into_iter().next().expect("checked len == 1"))),
            _ => {
                let distinguishing_labels = compute_distinguishing_labels(&simplified.clauses);
                Ok(PruneOutcome::Disjunctive { clauses: simplified.clauses, distinguishing_labels })
            }
        }
    }
}

/// Internal representation for exact single-dimension literal-set merging.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MergeableClause {
    /// Labels constrained solely by an equality or literal-set alternation.
    eq_sets: BTreeMap<String, BTreeSet<String>>,
    /// All other matchers (Neq, arbitrary Re, Nre, or labels with multiple matchers).
    other: Vec<LabelMatcher>,
}

impl MergeableClause {
    fn from_clause(clause: ConjunctiveClause) -> Self {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for m in clause.matchers() {
            *counts.entry(m.name.clone()).or_insert(0) += 1;
        }
        let mut eq_sets = BTreeMap::new();
        let mut other = Vec::new();
        for m in clause.matchers {
            if m.op == MatchOp::Eq && counts.get(&m.name).copied().unwrap_or(0) == 1 {
                let mut set = BTreeSet::new();
                set.insert(m.value);
                eq_sets.insert(m.name, set);
            } else {
                other.push(m);
            }
        }
        sort_and_dedup(&mut other);
        Self { eq_sets, other }
    }

    /// Return the single differing label name if `self` and `other` are identical
    /// on `other` matchers and on all `eq_sets` keys except at most one.
    fn single_diff_key(&self, rhs: &Self) -> Option<Option<String>> {
        if self.other != rhs.other || self.eq_sets.len() != rhs.eq_sets.len() {
            return None;
        }
        let mut diff_key: Option<String> = None;
        for (k, v_left) in &self.eq_sets {
            let v_right = rhs.eq_sets.get(k)?;
            if v_left != v_right {
                if diff_key.is_some() {
                    return None;
                }
                diff_key = Some(k.clone());
            }
        }
        Some(diff_key)
    }

    fn into_clause(self) -> Result<ConjunctiveClause, MatcherError> {
        let mut matchers = self.other;
        for (name, values) in self.eq_sets {
            if values.len() == 1 {
                let val = values.into_iter().next().expect("checked len == 1");
                matchers.push(LabelMatcher::eq(name, val));
            } else {
                let pattern = values.iter().map(|v| regex::escape(v)).collect::<Vec<_>>().join("|");
                matchers.push(LabelMatcher::re(name, pattern));
            }
        }
        ConjunctiveClause::new(matchers)
    }
}

fn merge_single_dimension_literals(clauses: Vec<ConjunctiveClause>) -> Result<Vec<ConjunctiveClause>, MatcherError> {
    let mut items: Vec<MergeableClause> = clauses.into_iter().map(MergeableClause::from_clause).collect();

    loop {
        let mut changed = false;
        let mut i = 0usize;
        while i < items.len() {
            let mut j = i + 1;
            while j < items.len() {
                if let Some(diff_opt) = items[i].single_diff_key(&items[j]) {
                    let removed = items.remove(j);
                    if let Some(diff_key) = diff_opt
                        && let Some(target_set) = items[i].eq_sets.get_mut(&diff_key)
                        && let Some(rhs_set) = removed.eq_sets.get(&diff_key)
                    {
                        target_set.extend(rhs_set.iter().cloned());
                    }
                    changed = true;
                } else {
                    j += 1;
                }
            }
            i += 1;
        }
        if !changed {
            break;
        }
    }

    items.into_iter().map(MergeableClause::into_clause).collect()
}

fn compute_distinguishing_labels(clauses: &[ConjunctiveClause]) -> Vec<String> {
    let mut all_labels: BTreeSet<&str> = BTreeSet::new();
    for c in clauses {
        for m in c.matchers() {
            all_labels.insert(m.name.as_str());
        }
    }

    let mut distinguishing = Vec::new();
    for label in all_labels {
        let first: Vec<&LabelMatcher> = clauses[0].matchers().iter().filter(|m| m.name == label).collect();
        let differs = clauses[1..].iter().any(|c| c.matchers().iter().filter(|m| m.name == label).collect::<Vec<_>>() != first);
        if differs {
            distinguishing.push(label.to_owned());
        }
    }
    distinguishing
}

fn sort_and_dedup(matchers: &mut Vec<LabelMatcher>) {
    matchers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.op.sort_rank().cmp(&b.op.sort_rank())).then_with(|| a.value.cmp(&b.value)));
    matchers.dedup();
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn merges_single_dimension_clauses_into_exact_regex() {
        let c1 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap();
        let c2 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "payments")]).unwrap();
        let dnf = DnfPolicy::from_clauses(vec![c1, c2]).unwrap();

        assert_eq!(dnf.clauses().len(), 1);
        assert_eq!(dnf.clauses()[0].to_promql_selector(), r#"{app=~"billing|payments", env="prod"}"#);
    }

    #[test]
    fn never_overgrants_multi_dimensional_clauses() {
        let c1 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap();
        let c2 = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "dev"), LabelMatcher::eq("app", "payments")]).unwrap();
        let dnf = DnfPolicy::from_clauses(vec![c1, c2]).unwrap();

        // Must stay 2 separate clauses — never collapsed to {env=~"prod|dev", app=~"billing|payments"}!
        assert_eq!(dnf.clauses().len(), 2);

        let forbidden = BTreeMap::from([("env".to_owned(), "prod".to_owned()), ("app".to_owned(), "payments".to_owned())]);
        assert!(!dnf.matches_labels(&forbidden).unwrap());

        // Static pruning with user's `env="prod"` narrows cleanly to a single clause.
        let outcome = dnf.prune_for_selector(&[LabelMatcher::eq("env", "prod")]).unwrap();
        match outcome {
            PruneOutcome::Single(clause) => {
                assert_eq!(clause.to_promql_selector(), r#"{app="billing", env="prod"}"#);
            }
            other => panic!("expected Single clause after pruning, got {other:?}"),
        }

        // Unfiltered selector must fail-closed as Disjunctive with distinguishing labels.
        let unfiltered = dnf.prune_for_selector(&[]).unwrap();
        match unfiltered {
            PruneOutcome::Disjunctive { clauses, distinguishing_labels } => {
                assert_eq!(clauses.len(), 2);
                assert_eq!(distinguishing_labels, vec!["app".to_owned(), "env".to_owned()]);
            }
            other => panic!("expected Disjunctive outcome, got {other:?}"),
        }
    }

    #[test]
    fn absorbs_subsumed_clauses() {
        let broad = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod")]).unwrap();
        let narrow = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "billing")]).unwrap();
        let dnf = DnfPolicy::from_clauses(vec![narrow, broad]).unwrap();

        assert_eq!(dnf.clauses().len(), 1);
        assert_eq!(dnf.clauses()[0].to_promql_selector(), r#"{env="prod"}"#);
    }

    #[test]
    fn canonical_hash_is_order_independent() {
        let a = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "prod"), LabelMatcher::eq("app", "a")]).unwrap();
        let b = ConjunctiveClause::new(vec![LabelMatcher::eq("env", "dev"), LabelMatcher::eq("app", "b")]).unwrap();
        let h1 = DnfPolicy::from_clauses(vec![a.clone(), b.clone()]).unwrap().canonical_hash();
        let h2 = DnfPolicy::from_clauses(vec![b, a]).unwrap().canonical_hash();
        assert_eq!(h1, h2);
        assert!(h1.starts_with("lbac-"));
        assert_eq!(h1.len(), 5 + 16);
    }

    fn arb_label_name() -> impl Strategy<Value = String> {
        prop_oneof![Just("env".to_owned()), Just("app".to_owned()), Just("tenant_id".to_owned()), Just("region".to_owned()),]
    }

    fn arb_label_value() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("prod".to_owned()),
            Just("dev".to_owned()),
            Just("billing.v1".to_owned()),
            Just("pay+core".to_owned()),
            Just("eu-1".to_owned()),
            Just("".to_owned()),
        ]
    }

    fn arb_matcher() -> impl Strategy<Value = LabelMatcher> {
        (arb_label_name(), prop_oneof![Just(MatchOp::Eq), Just(MatchOp::Neq)], arb_label_value()).prop_map(|(name, op, value)| LabelMatcher { name, op, value })
    }

    fn arb_clause() -> impl Strategy<Value = ConjunctiveClause> {
        prop::collection::vec(arb_matcher(), 1..=4).prop_map(|ms| ConjunctiveClause::new(ms).unwrap())
    }

    fn arb_labels() -> impl Strategy<Value = BTreeMap<String, String>> {
        prop::collection::btree_map(arb_label_name(), arb_label_value(), 0..=4)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn simplification_preserves_exact_semantics(
            raw_clauses in prop::collection::vec(arb_clause(), 0..=6),
            sample_labels in prop::collection::vec(arb_labels(), 1..=10),
        ) {
            let simplified = DnfPolicy::from_clauses(raw_clauses.clone()).unwrap();
            for labels in &sample_labels {
                let expected = raw_clauses.iter().any(|c| c.matches_labels(labels).unwrap());
                let actual = simplified.matches_labels(labels).unwrap();
                prop_assert_eq!(
                    actual,
                    expected,
                    "semantic drift on labels={:?} raw={:?} simplified={:?}",
                    labels,
                    raw_clauses,
                    simplified
                );
            }
        }
    }
}
