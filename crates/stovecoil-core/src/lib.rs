#![forbid(unsafe_code)]
//! Shared policy, scope and evidence types for Stovecoil.

mod asset_intel;
pub use asset_intel::*;

mod cve_intel;
pub use cve_intel::*;

mod cyber_centre;
pub use cyber_centre::*;

mod cyber_centre_sync;
pub use cyber_centre_sync::*;

mod network_policy;
pub use network_policy::*;

mod intelligence_store;
pub use intelligence_store::*;

use std::collections::BTreeSet;

/// Stable identifier for an explicitly registered assessment target.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TargetId(String);

impl TargetId {
    /// Construct a target identifier. Empty or whitespace-containing IDs are rejected.
    pub fn new(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        if value.is_empty() || value.chars().any(char::is_whitespace) {
            return Err(PolicyError::InvalidTargetId);
        }
        Ok(Self(value))
    }

    /// Return the stable identifier.
    pub fn as_str(&self) -> &str { &self.0 }
}

/// Assessment mode. The initial release intentionally supports simulation only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssessmentMode {
    /// Run deterministic tests against built-in synthetic fixtures.
    SimulationOnly,
}

/// A finite authorization scope. Targets must be registered by the operator.
#[derive(Clone, Debug)]
pub struct AuthorizationScope {
    targets: BTreeSet<TargetId>,
    pub(crate) max_probes: usize,
}

impl AuthorizationScope {
    /// Build a scope from explicit target IDs and a finite probe budget.
    pub fn new(targets: impl IntoIterator<Item = TargetId>, max_probes: usize) -> Result<Self, PolicyError> {
        if max_probes == 0 || max_probes > 10_000 {
            return Err(PolicyError::InvalidProbeBudget);
        }
        let targets: BTreeSet<_> = targets.into_iter().collect();
        if targets.is_empty() {
            return Err(PolicyError::EmptyScope);
        }
        Ok(Self { targets, max_probes })
    }

    /// Check whether a target belongs to this scope.
    pub fn contains(&self, target: &TargetId) -> bool { self.targets.contains(target) }

    /// Return the finite probe budget assigned to this scope.
    pub fn max_probes(&self) -> usize { self.max_probes }
}

/// A finding emitted by a test. Findings are observations, not proof of exploitability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    /// Target identifier.
    pub target: TargetId,
    /// Stable test identifier.
    pub test_id: String,
    /// Human-readable observation.
    pub observation: String,
    /// Confidence from 0 to 100.
    pub confidence: u8,
}

/// Policy validation failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// Target ID is malformed.
    InvalidTargetId,
    /// Scope contains no targets.
    EmptyScope,
    /// Probe budget is outside the permitted finite range.
    InvalidProbeBudget,
    /// Target is not in the declared scope.
    OutOfScope,
    /// Requested number of tests exceeds the scope budget.
    BudgetExceeded,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_scope_and_unbounded_budget() {
        assert_eq!(AuthorizationScope::new([], 1).err(), Some(PolicyError::EmptyScope));
        let id = TargetId::new("fixture-a").unwrap();
        assert_eq!(AuthorizationScope::new([id], 10_001).err(), Some(PolicyError::InvalidProbeBudget));
    }
}
