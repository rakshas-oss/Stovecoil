//! Bounded, provenance-preserving platform capability observations.
//!
//! This is an evidence intake contract, not a capability registry or scheduler.
//! It records platform adapter reports; consumers must revalidate live constraints.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PLATFORM_CAPABILITY_SCHEMA_VERSION: u16 = 1;
pub const MAX_PLATFORM_CAPABILITIES: usize = 64;
pub const MAX_PLATFORM_CAPABILITY_BYTES: usize = 32 * 1024;
const MAX_ID_BYTES: usize = 128;
const MAX_DETAIL_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformCapabilityClass {
    Cpu, Numa, Accelerator, WasmRuntime, Sandbox, ProcessIsolation, Network,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport { Supported, Unsupported, Unknown }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStability { Stable, Volatile }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityEvidenceState { Observed, Derived, Unknown }

/// Normalized platform identity reported by a local platform adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformIdentity {
    /// Operating-system family, e.g. linux, windows, macos, or wasi.
    pub os: String,
    /// CPU architecture, e.g. x86_64, aarch64, or riscv64.
    pub architecture: String,
    /// ABI or execution environment, e.g. gnu, msvc, darwin, or wasi-preview2.
    pub abi: String,
}

/// One capability fact. The identifier is normalized, not a hardware serial number
/// or a security attestation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformCapabilityFact {
    /// Stable normalized identifier, e.g. cpu.avx2, numa.topology, gpu.cuda, wasm.wasmtime.
    pub capability_id: String,
    /// Capability family.
    pub class: PlatformCapabilityClass,
    /// Support status at observation time.
    pub support: CapabilitySupport,
    /// Stable configuration fact or volatile runtime availability.
    pub stability: CapabilityStability,
    /// Evidence quality; unknown must not be treated as unsupported.
    pub evidence_state: CapabilityEvidenceState,
    /// Optional reference into the adapter's source evidence.
    pub evidence_ref: Option<String>,
    /// Optional short detail such as a runtime version or device class.
    pub detail: Option<String>,
}

/// A bounded capability snapshot emitted by a platform-specific Stovecoil adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformCapabilityObservation {
    /// Schema version.
    pub schema_version: u16,
    /// Stable identity of the emitting node, assigned by the deployment.
    pub node_id: String,
    /// Stable ID of the platform adapter.
    pub adapter_id: String,
    /// Adapter implementation version.
    pub adapter_version: String,
    /// Stable ID for this particular snapshot.
    pub snapshot_id: String,
    /// Observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// Normalized OS/architecture/ABI identity.
    pub platform: PlatformIdentity,
    /// Bounded capability facts.
    pub capabilities: Vec<PlatformCapabilityFact>,
}

/// Validation failures for platform capability observations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlatformCapabilityError {
    /// Unsupported schema version.
    UnsupportedSchema,
    /// Missing, malformed, duplicate, or oversized identifier/field.
    InvalidField,
    /// Capability list exceeds the fixed bound.
    TooManyCapabilities,
    /// Serialized observation exceeds the wire bound.
    PayloadTooLarge,
}
impl std::fmt::Display for PlatformCapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PlatformCapabilityError {}

impl PlatformCapabilityObservation {
    /// Validate identifiers, uniqueness, field bounds, and the serialized envelope bound.
    pub fn validate(&self) -> Result<(), PlatformCapabilityError> {
        if self.schema_version != PLATFORM_CAPABILITY_SCHEMA_VERSION {
            return Err(PlatformCapabilityError::UnsupportedSchema);
        }
        for value in [
            self.node_id.as_str(),
            self.adapter_id.as_str(),
            self.adapter_version.as_str(),
            self.snapshot_id.as_str(),
            self.platform.os.as_str(),
            self.platform.architecture.as_str(),
            self.platform.abi.as_str(),
        ] {
            if value.is_empty() || value.len() > MAX_ID_BYTES {
                return Err(PlatformCapabilityError::InvalidField);
            }
        }
        if self.observed_at_unix_ms == 0 {
            return Err(PlatformCapabilityError::InvalidField);
        }
        if self.capabilities.len() > MAX_PLATFORM_CAPABILITIES {
            return Err(PlatformCapabilityError::TooManyCapabilities);
        }
        let mut identifiers = BTreeSet::new();
        for fact in &self.capabilities {
            if fact.capability_id.is_empty()
                || fact.capability_id.len() > MAX_ID_BYTES
                || !identifiers.insert(&fact.capability_id)
                || fact.evidence_ref.as_ref().is_some_and(|value| value.len() > MAX_ID_BYTES * 2)
                || fact.detail.as_ref().is_some_and(|value| value.len() > MAX_DETAIL_BYTES)
            {
                return Err(PlatformCapabilityError::InvalidField);
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|_| PlatformCapabilityError::InvalidField)?;
        if encoded.len() > MAX_PLATFORM_CAPABILITY_BYTES {
            return Err(PlatformCapabilityError::PayloadTooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PlatformCapabilityObservation {
        PlatformCapabilityObservation {
            schema_version: PLATFORM_CAPABILITY_SCHEMA_VERSION,
            node_id: "worker-01".into(),
            adapter_id: "stovecoil.platform.linux".into(),
            adapter_version: "1.0.0".into(),
            snapshot_id: "snapshot-0001".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            platform: PlatformIdentity { os: "linux".into(), architecture: "x86_64".into(), abi: "gnu".into() },
            capabilities: vec![
                PlatformCapabilityFact {
                    capability_id: "cpu.avx2".into(),
                    class: PlatformCapabilityClass::Cpu,
                    support: CapabilitySupport::Supported,
                    stability: CapabilityStability::Stable,
                    evidence_state: CapabilityEvidenceState::Observed,
                    evidence_ref: Some("cpu.features.avx2".into()),
                    detail: None,
                },
                PlatformCapabilityFact {
                    capability_id: "gpu.cuda".into(),
                    class: PlatformCapabilityClass::Accelerator,
                    support: CapabilitySupport::Unknown,
                    stability: CapabilityStability::Volatile,
                    evidence_state: CapabilityEvidenceState::Unknown,
                    evidence_ref: None,
                    detail: Some("driver readiness not checked".into()),
                },
            ],
        }
    }

    #[test]
    fn accepts_valid_cross_platform_snapshot() { assert!(sample().validate().is_ok()); }

    #[test]
    fn rejects_unknown_schema_and_duplicate_capability_ids() {
        let mut value = sample();
        value.schema_version = 2;
        assert_eq!(value.validate(), Err(PlatformCapabilityError::UnsupportedSchema));
        let mut value = sample();
        value.capabilities.push(value.capabilities[0].clone());
        assert_eq!(value.validate(), Err(PlatformCapabilityError::InvalidField));
    }

    #[test]
    fn enforces_capability_count_and_field_bounds() {
        let mut value = sample();
        value.capabilities = (0..=MAX_PLATFORM_CAPABILITIES).map(|index| PlatformCapabilityFact {
            capability_id: format!("cpu.feature.{index}"),
            class: PlatformCapabilityClass::Cpu,
            support: CapabilitySupport::Unknown,
            stability: CapabilityStability::Stable,
            evidence_state: CapabilityEvidenceState::Unknown,
            evidence_ref: None,
            detail: None,
        }).collect();
        assert_eq!(value.validate(), Err(PlatformCapabilityError::TooManyCapabilities));
        let mut value = sample();
        value.capabilities[0].detail = Some("x".repeat(MAX_DETAIL_BYTES + 1));
        assert_eq!(value.validate(), Err(PlatformCapabilityError::InvalidField));
    }

    #[test]
    fn unknown_and_volatile_are_not_collapsed_into_stable_absence() {
        let value = sample();
        let gpu = &value.capabilities[1];
        assert_eq!(gpu.support, CapabilitySupport::Unknown);
        assert_eq!(gpu.stability, CapabilityStability::Volatile);
        assert_eq!(gpu.evidence_state, CapabilityEvidenceState::Unknown);
    }

    #[test]
    fn repository_fixture_deserializes_and_validates() {
        let fixture: PlatformCapabilityObservation = serde_json::from_str(include_str!(
            "../tests/fixtures/platform/platform-capability-linux-v1.json"
        )).unwrap();
        assert!(fixture.validate().is_ok());
        assert_eq!(fixture.platform.os, "linux");
        assert_eq!(fixture.capabilities.len(), 4);
    }

    #[test]
    fn serde_round_trip_preserves_platform_and_evidence_semantics() {
        let value = sample();
        let encoded = serde_json::to_vec(&value).unwrap();
        let decoded: PlatformCapabilityObservation = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert!(decoded.validate().is_ok());
    }
}
