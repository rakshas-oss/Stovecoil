//! Bounded, provenance-preserving intake for the three independent crawler systems.
//!
//! This module accepts observations only. It never resolves targets, constructs probe
//! requests, grants authorization, or dispatches assessment work.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CRAWLER_OBSERVATION_SCHEMA_VERSION: u16 = 1;
pub const MAX_CRAWLER_OBSERVATIONS: usize = 10_000;
pub const MAX_CRAWLER_OBSERVATION_BYTES: usize = 16 * 1024;
const MAX_SOURCE_INSTANCE_BYTES: usize = 128;
const MAX_OBSERVATION_ID_BYTES: usize = 256;
const MAX_TARGET_BYTES: usize = 2_048;
const MAX_SUMMARY_BYTES: usize = 2_048;
const MAX_METADATA_ENTRIES: usize = 32;
const MAX_METADATA_KEY_BYTES: usize = 128;
const MAX_METADATA_VALUE_BYTES: usize = 1_024;

/// One of the three independently operated crawler systems.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerSource {
    /// Production network asset and WASM HTTP crawler.
    ProductionHttp,
    /// NUMA-aware distributed collection crawler.
    NumaAware,
    /// Controlled Chaos Crawler and adversarial fixture system.
    Chaos,
}

/// Meaning of a crawler observation. Kinds are deliberately not executable commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerObservationKind {
    /// A discovered host or network asset candidate.
    AssetCandidate,
    /// A discovered service candidate.
    ServiceCandidate,
    /// A discovered HTTP endpoint candidate.
    EndpointCandidate,
    /// A distributed collection result or shard summary.
    CollectionResult,
    /// A NUMA placement or placement-verification observation.
    PlacementTelemetry,
    /// A crawler health, saturation, or collection-quality observation.
    CollectionHealth,
    /// An adversarial behavior observed in a controlled chaos run.
    AdversarialSignal,
    /// A reproducible synthetic scenario or fixture result.
    SyntheticScenario,
}

/// Versioned, bounded observation envelope emitted by a crawler adapter.
///
/// `target` and `endpoint` are descriptive candidate identifiers, not authorization.
/// Metadata is string-only and must not contain credentials or response bodies.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlerObservation {
    /// Envelope schema version.
    pub schema_version: u16,
    /// Source crawler identity.
    pub source: CrawlerSource,
    /// Stable identity of the emitting crawler deployment or instance.
    pub source_instance: String,
    /// Stable observation identity within the source instance.
    pub observation_id: String,
    /// Observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// Observation classification.
    pub kind: CrawlerObservationKind,
    /// Candidate asset/service identifier; never an authorization grant.
    pub target: String,
    /// Optional endpoint or resource locator, retained as descriptive data only.
    pub endpoint: Option<String>,
    /// Short operator-readable summary.
    pub summary: String,
    /// Bounded source-specific metadata, such as shard, node, protocol, or run ID.
    pub metadata: BTreeMap<String, String>,
}

/// Result of accepting an observation into the bounded in-memory intake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrawlerIngestOutcome {
    /// New observation accepted and assigned a local monotonic sequence.
    Accepted { sequence: u64 },
    /// Same source, instance, and observation ID was already accepted.
    Duplicate,
}

/// Intake validation and capacity failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrawlerIngestError {
    /// Schema version is not supported.
    UnsupportedSchema,
    /// Source does not match the adapter used.
    SourceMismatch,
    /// Observation kind is not valid for the selected crawler.
    KindMismatch,
    /// Identity, timestamp, or required text is malformed or over its limit.
    InvalidField,
    /// Metadata or serialized envelope exceeds its bound.
    PayloadTooLarge,
    /// The bounded intake is full; no observation was evicted.
    CapacityExceeded,
    /// Local sequence counter is exhausted.
    SequenceExhausted,
}
impl std::fmt::Display for CrawlerIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CrawlerIngestError {}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ObservationKey {
    source: CrawlerSource,
    source_instance: String,
    observation_id: String,
}

/// Accepted observation paired with its local intake sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredCrawlerObservation {
    /// Monotonic sequence assigned by this intake instance.
    pub sequence: u64,
    /// Original validated envelope.
    pub observation: CrawlerObservation,
}

/// Shared bounded intake. It is intentionally in-memory and single-process.
#[derive(Default)]
pub struct CrawlerIntake {
    next_sequence: u64,
    observations: BTreeMap<ObservationKey, StoredCrawlerObservation>,
}
impl CrawlerIntake {
    /// Create an empty intake.
    pub fn new() -> Self {
        Self { next_sequence: 1, observations: BTreeMap::new() }
    }

    /// Accept an observation from the production asset/WASM HTTP crawler.
    pub fn ingest_production_http(
        &mut self,
        observation: CrawlerObservation,
    ) -> Result<CrawlerIngestOutcome, CrawlerIngestError> {
        self.ingest_expected(
            observation,
            CrawlerSource::ProductionHttp,
            &[CrawlerObservationKind::AssetCandidate, CrawlerObservationKind::ServiceCandidate,
              CrawlerObservationKind::EndpointCandidate],
        )
    }

    /// Accept collection, placement, or health telemetry from the NUMA-aware crawler.
    pub fn ingest_numa_aware(
        &mut self,
        observation: CrawlerObservation,
    ) -> Result<CrawlerIngestOutcome, CrawlerIngestError> {
        self.ingest_expected(
            observation,
            CrawlerSource::NumaAware,
            &[CrawlerObservationKind::CollectionResult, CrawlerObservationKind::PlacementTelemetry,
              CrawlerObservationKind::CollectionHealth],
        )
    }

    /// Accept controlled adversarial findings and reproducible scenarios from Chaos Crawler.
    pub fn ingest_chaos(
        &mut self,
        observation: CrawlerObservation,
    ) -> Result<CrawlerIngestOutcome, CrawlerIngestError> {
        self.ingest_expected(
            observation,
            CrawlerSource::Chaos,
            &[CrawlerObservationKind::AdversarialSignal, CrawlerObservationKind::SyntheticScenario],
        )
    }

    /// Return accepted observations in deterministic source/identity order.
    pub fn observations(&self) -> Vec<StoredCrawlerObservation> {
        self.observations.values().cloned().collect()
    }

    /// Number of retained observations.
    pub fn len(&self) -> usize { self.observations.len() }

    /// Whether the intake is empty.
    pub fn is_empty(&self) -> bool { self.observations.is_empty() }

    fn ingest_expected(
        &mut self,
        observation: CrawlerObservation,
        expected_source: CrawlerSource,
        allowed_kinds: &[CrawlerObservationKind],
    ) -> Result<CrawlerIngestOutcome, CrawlerIngestError> {
        validate_observation(&observation)?;
        if observation.source != expected_source {
            return Err(CrawlerIngestError::SourceMismatch);
        }
        if !allowed_kinds.contains(&observation.kind) {
            return Err(CrawlerIngestError::KindMismatch);
        }
        let key = ObservationKey {
            source: observation.source,
            source_instance: observation.source_instance.clone(),
            observation_id: observation.observation_id.clone(),
        };
        if self.observations.contains_key(&key) {
            return Ok(CrawlerIngestOutcome::Duplicate);
        }
        if self.observations.len() >= MAX_CRAWLER_OBSERVATIONS {
            return Err(CrawlerIngestError::CapacityExceeded);
        }
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(CrawlerIngestError::SequenceExhausted)?;
        self.observations.insert(key, StoredCrawlerObservation { sequence, observation });
        self.next_sequence = next_sequence;
        Ok(CrawlerIngestOutcome::Accepted { sequence })
    }
}

fn validate_observation(observation: &CrawlerObservation) -> Result<(), CrawlerIngestError> {
    if observation.schema_version != CRAWLER_OBSERVATION_SCHEMA_VERSION {
        return Err(CrawlerIngestError::UnsupportedSchema);
    }
    if observation.source_instance.is_empty()
        || observation.source_instance.len() > MAX_SOURCE_INSTANCE_BYTES
        || observation.observation_id.is_empty()
        || observation.observation_id.len() > MAX_OBSERVATION_ID_BYTES
        || observation.observed_at_unix_ms == 0
        || observation.target.is_empty()
        || observation.target.len() > MAX_TARGET_BYTES
        || observation.summary.is_empty()
        || observation.summary.len() > MAX_SUMMARY_BYTES
        || observation.endpoint.as_ref().is_some_and(|value| value.len() > MAX_TARGET_BYTES)
        || observation.metadata.len() > MAX_METADATA_ENTRIES
        || observation.metadata.iter().any(|(key, value)| key.is_empty()
            || key.len() > MAX_METADATA_KEY_BYTES || value.len() > MAX_METADATA_VALUE_BYTES) {
        return Err(CrawlerIngestError::InvalidField);
    }
    let encoded = serde_json::to_vec(observation).map_err(|_| CrawlerIngestError::InvalidField)?;
    if encoded.len() > MAX_CRAWLER_OBSERVATION_BYTES {
        return Err(CrawlerIngestError::PayloadTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(source: CrawlerSource, kind: CrawlerObservationKind, id: &str) -> CrawlerObservation {
        CrawlerObservation {
            schema_version: CRAWLER_OBSERVATION_SCHEMA_VERSION,
            source,
            source_instance: "crawler-node-a".into(),
            observation_id: id.into(),
            observed_at_unix_ms: 1_800_000_000_000,
            kind,
            target: "https://candidate.invalid/".into(),
            endpoint: None,
            summary: "candidate observation; not authorized".into(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn accepts_each_crawler_through_its_own_adapter() {
        let mut intake = CrawlerIntake::new();
        assert_eq!(intake.ingest_production_http(observation(CrawlerSource::ProductionHttp,
            CrawlerObservationKind::AssetCandidate, "http-1")), Ok(CrawlerIngestOutcome::Accepted { sequence: 1 }));
        assert_eq!(intake.ingest_numa_aware(observation(CrawlerSource::NumaAware,
            CrawlerObservationKind::PlacementTelemetry, "numa-1")), Ok(CrawlerIngestOutcome::Accepted { sequence: 2 }));
        assert_eq!(intake.ingest_chaos(observation(CrawlerSource::Chaos,
            CrawlerObservationKind::AdversarialSignal, "chaos-1")), Ok(CrawlerIngestOutcome::Accepted { sequence: 3 }));
        assert_eq!(intake.len(), 3);
    }

    #[test]
    fn rejects_cross_source_and_cross_kind_submission() {
        let mut intake = CrawlerIntake::new();
        assert_eq!(intake.ingest_chaos(observation(CrawlerSource::ProductionHttp,
            CrawlerObservationKind::AssetCandidate, "wrong-source")), Err(CrawlerIngestError::SourceMismatch));
        assert_eq!(intake.ingest_production_http(observation(CrawlerSource::ProductionHttp,
            CrawlerObservationKind::AdversarialSignal, "wrong-kind")), Err(CrawlerIngestError::KindMismatch));
        assert!(intake.is_empty());
    }

    #[test]
    fn deduplicates_only_within_source_instance_identity() {
        let mut intake = CrawlerIntake::new();
        let item = observation(CrawlerSource::Chaos, CrawlerObservationKind::SyntheticScenario, "same-id");
        assert!(matches!(intake.ingest_chaos(item.clone()), Ok(CrawlerIngestOutcome::Accepted { .. })));
        assert_eq!(intake.ingest_chaos(item), Ok(CrawlerIngestOutcome::Duplicate));
        assert_eq!(intake.len(), 1);
    }

    #[test]
    fn crawler_json_fixtures_conform_to_the_versioned_wire_contract() {
        let production: CrawlerObservation = serde_json::from_str(include_str!(
            "../tests/fixtures/crawler/production_http.json"
        )).unwrap();
        let numa: CrawlerObservation = serde_json::from_str(include_str!(
            "../tests/fixtures/crawler/numa_aware.json"
        )).unwrap();
        let chaos: CrawlerObservation = serde_json::from_str(include_str!(
            "../tests/fixtures/crawler/chaos.json"
        )).unwrap();

        let mut intake = CrawlerIntake::new();
        assert!(matches!(intake.ingest_production_http(production), Ok(CrawlerIngestOutcome::Accepted { .. })));
        assert!(matches!(intake.ingest_numa_aware(numa), Ok(CrawlerIngestOutcome::Accepted { .. })));
        assert!(matches!(intake.ingest_chaos(chaos), Ok(CrawlerIngestOutcome::Accepted { .. })));
        assert_eq!(intake.len(), 3);
    }

    #[test]
    fn rejects_unknown_wire_fields_instead_of_silently_ignoring_them() {
        let json = r#"{
            "schema_version": 1,
            "source": "chaos",
            "source_instance": "chaos-lab",
            "observation_id": "strict-1",
            "observed_at_unix_ms": 1800000000000,
            "kind": "synthetic_scenario",
            "target": "fixture:strict",
            "endpoint": null,
            "summary": "strict schema test",
            "metadata": {},
            "authorization": true
        }"#;
        assert!(serde_json::from_str::<CrawlerObservation>(json).is_err());
    }

    #[test]
    fn serialized_enums_use_stable_snake_case_names() {
        let source = serde_json::to_string(&CrawlerSource::ProductionHttp).unwrap();
        let kind = serde_json::to_string(&CrawlerObservationKind::PlacementTelemetry).unwrap();
        assert!(source.contains("production_http"));
        assert!(!source.contains("ProductionHttp"));
        assert!(kind.contains("placement_telemetry"));
        assert!(!kind.contains("PlacementTelemetry"));
    }

    #[test]
    fn rejects_unsupported_schema_and_oversized_envelopes() {
        let mut intake = CrawlerIntake::new();
        let mut wrong_version = observation(CrawlerSource::NumaAware, CrawlerObservationKind::CollectionHealth, "v2");
        wrong_version.schema_version = 2;
        assert_eq!(intake.ingest_numa_aware(wrong_version), Err(CrawlerIngestError::UnsupportedSchema));
        let mut invalid_field = observation(CrawlerSource::Chaos, CrawlerObservationKind::SyntheticScenario, "invalid");
        invalid_field.summary = "x".repeat(MAX_SUMMARY_BYTES + 1);
        assert_eq!(intake.ingest_chaos(invalid_field), Err(CrawlerIngestError::InvalidField));

        let mut oversized = observation(CrawlerSource::Chaos, CrawlerObservationKind::SyntheticScenario, "oversized");
        for index in 0..MAX_METADATA_ENTRIES {
            oversized.metadata.insert(format!("field-{index}"), "x".repeat(MAX_METADATA_VALUE_BYTES));
        }
        assert_eq!(intake.ingest_chaos(oversized), Err(CrawlerIngestError::PayloadTooLarge));
        assert!(intake.is_empty());
    }
}
