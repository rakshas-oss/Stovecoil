//! Opt-in v2 crawler evidence intake and source-side encoding contract.
//!
//! No conversion to v1, scheduling, inventory promotion, or authorization is provided.

use crate::{
    CrawlerIngestOutcome, CrawlerObservationKind, CrawlerSource, MAX_CRAWLER_OBSERVATION_BYTES,
    MAX_CRAWLER_OBSERVATIONS,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, io};

/// The recursive execution observation wire version.
pub const CRAWLER_OBSERVATION_SCHEMA_VERSION_V2: u16 = 2;
/// Maximum number of execution stages.
pub const MAX_EXECUTION_STAGES: usize = 16;
/// Maximum attributes per stage or children per attribute.
pub const MAX_EXECUTION_ATTRIBUTES: usize = 16;
/// Maximum attribute depth, with stage-root attributes at depth one.
pub const MAX_EXECUTION_DEPTH: usize = 4;
/// Maximum total attribute nodes, including roots, across all stages.
pub const MAX_EXECUTION_NODES: usize = 64;

/// Evidence status of an individual attribute (not an attestation).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvidenceState {
    /// Directly measured or reported by the execution source.
    Observed,
    /// Computed from identified source evidence.
    Derived,
    /// Unavailable or unverified.
    Unknown,
}

/// A scalar JSON evidence value. Objects and arrays are not values; use children.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExecutionAttributeValue {
    /// Text evidence.
    Text(String),
    /// Finite JSON number (including integers).
    Number(serde_json::Number),
    /// Boolean evidence.
    Boolean(bool),
    /// Missing or unverified value.
    Null,
}

/// Stage classification, describing an actual execution rather than a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStage {
    /// Encoder.
    Encoder,
    /// Processing.
    Processing,
    /// Transport.
    Transport,
    /// Placement.
    Placement,
    /// Runtime.
    Runtime,
    /// Other execution stage.
    Other,
}

/// Source-reported execution outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    /// Execution completed.
    Completed,
    /// Execution failed.
    Failed,
    /// Execution used a fallback.
    Fallback,
    /// Execution was rejected.
    Rejected,
    /// Outcome is unavailable.
    Unknown,
}

// Optional properties in the v2 schema are absent or non-null, except endpoint.
fn optional_non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// An evidence attribute with optional subordinate evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAttribute {
    /// Attribute name.
    pub name: String,
    /// Required scalar value; unknown values must be null.
    pub value: ExecutionAttributeValue,
    /// Optional measurement unit.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Evidence quality, preserved independently for each node.
    pub evidence_state: ExecutionEvidenceState,
    /// Reference into source evidence; required for derived values.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    /// Measurement time in Unix milliseconds.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at_unix_ms: Option<u64>,
    /// Subordinate evidence; each child is counted against both budgets.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<ExecutionAttribute>>,
}

/// Bounded attributes reported for one execution stage.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageObservation {
    /// Stage classification.
    pub stage: ExecutionStage,
    /// Root attributes.
    pub attributes: Vec<ExecutionAttribute>,
}

/// Hierarchical evidence about an execution that occurred.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionObservation {
    /// Stable execution profile identifier.
    pub profile_id: String,
    /// Profile observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// Source-reported outcome, if available.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ExecutionOutcome>,
    /// Source-reported stages.
    pub stages: Vec<StageObservation>,
}

/// Separate v2 wire type; existing v1 records are not upgraded or projected.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlerObservationV2 {
    /// Exactly version two.
    pub schema_version: u16,
    /// Emitting crawler identity.
    pub source: CrawlerSource,
    /// Stable identity of the emitting instance.
    pub source_instance: String,
    /// Retry-stable observation identifier.
    pub observation_id: String,
    /// Envelope observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// Source-permitted observation classification.
    pub kind: CrawlerObservationKind,
    /// Descriptive candidate identifier, never authorization.
    pub target: String,
    /// Optional descriptive endpoint.
    pub endpoint: Option<String>,
    /// Operator-readable description.
    pub summary: String,
    /// Bounded, string-only source metadata.
    pub metadata: BTreeMap<String, String>,
    /// Optional execution evidence, never a scheduling command or capability grant.
    #[serde(default, deserialize_with = "optional_non_null")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_observation: Option<ExecutionObservation>,
}

/// Rejection reasons for v2 only. Existing v1 error variants are unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrawlerIngestV2Error {
    /// Malformed JSON, unexpected field, or unsupported field value.
    InvalidJson,
    /// The envelope is not version two.
    UnsupportedSchema,
    /// The source does not match the selected interface.
    SourceMismatch,
    /// Kind is not allowed for the selected crawler.
    KindMismatch,
    /// Missing, empty, or oversized field, or invalid timestamp.
    InvalidField,
    /// Stage limit exceeded.
    StageLimitExceeded,
    /// Attribute/child list limit exceeded.
    AttributeLimitExceeded,
    /// Attribute nesting limit exceeded.
    DepthExceeded,
    /// Total attribute node limit exceeded.
    NodeLimitExceeded,
    /// Value, reference, or timestamp contradicts the declared evidence state.
    InvalidEvidenceState,
    /// Raw or serialized envelope exceeds 16 KiB.
    PayloadTooLarge,
    /// Retained record capacity exhausted.
    CapacityExceeded,
    /// Local sequence counter exhausted.
    SequenceExhausted,
}

impl std::fmt::Display for CrawlerIngestV2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CrawlerIngestV2Error {}

use CrawlerIngestV2Error as Error;

impl CrawlerObservationV2 {
    /// Source-emitter interface: validate and encode an envelope for the selected
    /// crawler. Does not send, schedule, authorize, or mutate the observation.
    ///
    /// # Errors
    /// Rejects mismatched source/kind, malformed evidence, or exceeded limits.
    pub fn encode_for_source(&self, source: CrawlerSource) -> Result<Vec<u8>, Error> {
        self.validate(source)?;
        let mut writer = BoundedEnvelope(Vec::new());
        serde_json::to_writer(&mut writer, self).map_err(|err| {
            if err.is_io() {
                Error::PayloadTooLarge
            } else {
                Error::InvalidJson
            }
        })?;
        Ok(writer.0)
    }

    /// Consumer interface: reject oversized wire input before parsing, then
    /// validate the full decoded envelope against the same emitter contract.
    ///
    /// # Errors
    /// Rejects malformed JSON, unsupported versions, and validation failures.
    pub fn decode_for_source(bytes: &[u8], source: CrawlerSource) -> Result<Self, Error> {
        if bytes.len() > MAX_CRAWLER_OBSERVATION_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        // Keep serde_json's default recursion limit enabled.
        let observation: Self = serde_json::from_slice(bytes).map_err(|_| Error::InvalidJson)?;
        // Also enforce the serialized bound (including escaped characters).
        observation.encode_for_source(source)?;
        Ok(observation)
    }

    fn validate(&self, source: CrawlerSource) -> Result<(), Error> {
        if self.schema_version != CRAWLER_OBSERVATION_SCHEMA_VERSION_V2 {
            return Err(Error::UnsupportedSchema);
        }
        if self.source != source {
            return Err(Error::SourceMismatch);
        }
        if !kind_allowed(source, self.kind) {
            return Err(Error::KindMismatch);
        }

        // These are the same UTF-8 byte bounds as the existing v1 contract.
        if !required_text(&self.source_instance, 128)
            || !required_text(&self.observation_id, 256)
            || self.observed_at_unix_ms == 0
            || !required_text(&self.target, 2_048)
            || !required_text(&self.summary, 2_048)
            || self.endpoint.as_ref().is_some_and(|s| s.len() > 2_048)
            || self.metadata.len() > 32
            || self
                .metadata
                .iter()
                .any(|(key, value)| !required_text(key, 128) || value.len() > 1_024)
        {
            return Err(Error::InvalidField);
        }

        if let Some(profile) = &self.execution_observation {
            profile.validate()?;
        }
        Ok(())
    }
}

fn required_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max
}

fn kind_allowed(source: CrawlerSource, kind: CrawlerObservationKind) -> bool {
    use CrawlerObservationKind as Kind;
    matches!(
        (source, kind),
        (
            CrawlerSource::ProductionHttp,
            Kind::AssetCandidate | Kind::ServiceCandidate | Kind::EndpointCandidate
        ) | (
            CrawlerSource::NumaAware,
            Kind::CollectionResult | Kind::PlacementTelemetry | Kind::CollectionHealth
        ) | (
            CrawlerSource::Chaos,
            Kind::AdversarialSignal | Kind::SyntheticScenario
        )
    )
}

impl ExecutionObservation {
    fn validate(&self) -> Result<(), Error> {
        if !required_text(&self.profile_id, 128) || self.observed_at_unix_ms == 0 {
            return Err(Error::InvalidField);
        }
        if self.stages.len() > MAX_EXECUTION_STAGES {
            return Err(Error::StageLimitExceeded);
        }
        let mut nodes = 0;
        for stage in &self.stages {
            validate_attributes(&stage.attributes, 1, &mut nodes)?;
        }
        Ok(())
    }
}

// Check the budget before descending, including for programmatically built emitters.
fn validate_attributes(
    attributes: &[ExecutionAttribute],
    depth: usize,
    nodes: &mut usize,
) -> Result<(), Error> {
    if attributes.len() > MAX_EXECUTION_ATTRIBUTES {
        return Err(Error::AttributeLimitExceeded);
    }
    if !attributes.is_empty() && depth > MAX_EXECUTION_DEPTH {
        return Err(Error::DepthExceeded);
    }
    for attribute in attributes {
        *nodes += 1;
        if *nodes > MAX_EXECUTION_NODES {
            return Err(Error::NodeLimitExceeded);
        }
        if !required_text(&attribute.name, 128)
            || attribute.unit.as_ref().is_some_and(|s| s.len() > 32)
            || attribute
                .evidence_ref
                .as_ref()
                .is_some_and(|s| s.len() > 256)
            || attribute.observed_at_unix_ms == Some(0)
        {
            return Err(Error::InvalidField);
        }
        let is_null = attribute.value == ExecutionAttributeValue::Null;
        match attribute.evidence_state {
            ExecutionEvidenceState::Unknown if !is_null => {
                return Err(Error::InvalidEvidenceState);
            }
            ExecutionEvidenceState::Observed
                if is_null || attribute.observed_at_unix_ms.is_none() =>
            {
                return Err(Error::InvalidEvidenceState);
            }
            ExecutionEvidenceState::Derived
                if is_null
                    || attribute
                        .evidence_ref
                        .as_ref()
                        .is_none_or(|reference| reference.trim().is_empty()) =>
            {
                return Err(Error::InvalidEvidenceState);
            }
            _ => {}
        }
        if let Some(children) = &attribute.children {
            validate_attributes(children, depth + 1, nodes)?;
        }
    }
    Ok(())
}

// Avoid building an unbounded serialized buffer even for a locally constructed value.
struct BoundedEnvelope(Vec<u8>);

impl io::Write for BoundedEnvelope {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_CRAWLER_OBSERVATION_BYTES - self.0.len() {
            return Err(io::Error::other("crawler envelope too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type ObservationKey = (CrawlerSource, String, String);

/// Accepted v2 evidence, paired with a local monotonic intake sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredCrawlerObservationV2 {
    /// Local sequence.
    pub sequence: u64,
    /// Original validated v2 observation.
    pub observation: CrawlerObservationV2,
}

/// Opt-in, in-memory v2 intake, independent of the v1 durable promotion queue.
pub struct CrawlerIntakeV2 {
    next_sequence: u64,
    observations: BTreeMap<ObservationKey, StoredCrawlerObservationV2>,
}

impl Default for CrawlerIntakeV2 {
    fn default() -> Self {
        Self::new()
    }
}

impl CrawlerIntakeV2 {
    /// Create an empty evidence intake.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_sequence: 1,
            observations: BTreeMap::new(),
        }
    }

    /// Accept production HTTP evidence only.
    ///
    /// # Errors
    /// Rejects invalid, mismatched, or over-limit evidence and capacity exhaustion.
    pub fn ingest_production_http(&mut self, bytes: &[u8]) -> Result<CrawlerIngestOutcome, Error> {
        self.ingest(bytes, CrawlerSource::ProductionHttp)
    }

    /// Accept NUMA-aware evidence only.
    ///
    /// # Errors
    /// Rejects invalid, mismatched, or over-limit evidence and capacity exhaustion.
    pub fn ingest_numa_aware(&mut self, bytes: &[u8]) -> Result<CrawlerIngestOutcome, Error> {
        self.ingest(bytes, CrawlerSource::NumaAware)
    }

    /// Accept Chaos evidence only.
    ///
    /// # Errors
    /// Rejects invalid, mismatched, or over-limit evidence and capacity exhaustion.
    pub fn ingest_chaos(&mut self, bytes: &[u8]) -> Result<CrawlerIngestOutcome, Error> {
        self.ingest(bytes, CrawlerSource::Chaos)
    }

    /// Return accepted observations in deterministic identity order.
    pub fn observations(&self) -> impl Iterator<Item = &StoredCrawlerObservationV2> {
        self.observations.values()
    }

    /// Number of retained records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.observations.len()
    }

    /// Whether no records are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }

    fn ingest(
        &mut self,
        bytes: &[u8],
        source: CrawlerSource,
    ) -> Result<CrawlerIngestOutcome, Error> {
        let observation = CrawlerObservationV2::decode_for_source(bytes, source)?;
        let key = (
            observation.source,
            observation.source_instance.clone(),
            observation.observation_id.clone(),
        );
        if self.observations.contains_key(&key) {
            return Ok(CrawlerIngestOutcome::Duplicate);
        }
        if self.len() >= MAX_CRAWLER_OBSERVATIONS {
            return Err(Error::CapacityExceeded);
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(Error::SequenceExhausted)?;
        self.observations.insert(
            key,
            StoredCrawlerObservationV2 {
                sequence,
                observation,
            },
        );
        Ok(CrawlerIngestOutcome::Accepted { sequence })
    }
}
