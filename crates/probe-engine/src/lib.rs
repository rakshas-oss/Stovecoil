#![forbid(unsafe_code)]
//! Synthetic and explicitly authorized live network probe execution.

mod cve_feed;
pub use cve_feed::{CisaKevCatalog, CisaKevFetchResult, CveFeedError, CveIntelligenceClient, NvdModifiedWindow};
mod cyber_centre_feed;
pub use cyber_centre_feed::{CyberCentreClientError, CyberCentreFetchResult, CyberCentreFeedClient};
mod live_http;
pub use live_http::{execute_live_probe, LiveProbeEvidence, LiveTransportError};
mod probe_admission;
pub use probe_admission::{AssessmentProbeScheduler, ProbeAdmissionConfigError, ProbeAdmissionError};
mod assessment_receipt;
pub use assessment_receipt::{LiveAssessmentReceipt, ReceiptValidationError};
mod assessment_store;
pub use assessment_store::{AssessmentAuditEvent, AssessmentAuditKind, AssessmentRecord, AssessmentStatus, AssessmentStore, AssessmentStoreError, ProbeAttemptOutcome, ProbeAttemptRecord};
mod assessment_coordinator;
pub use assessment_coordinator::{AssessmentControl, AssessmentCoordinatorError, LiveAssessmentCoordinator};
mod assessment_api;
pub use assessment_api::{
    AssessmentBatchReport, AssessmentExecutionApi, AssessmentExecutionError,
    AssessmentExecutionProgress, AssessmentProbeJob, MAX_ASSESSMENT_BATCH_SIZE,
};
mod crawler_queue;
pub use crawler_queue::{AssetReview, AssetReviewDecision, CrawlerQueueError, DurableCrawlerQueue, PromotedAsset, QueuedCrawlerObservation};
mod asset_inventory;
pub use asset_inventory::{AssetInventoryError, AssetInventoryProvenance, AssetInventoryRecord, AssetInventoryStore, AssetLifecycleAction, AssetLifecycleEvent, AssetLifecycleStatus, InventoryImportOutcome};
mod crawler_ingest;
pub use crawler_ingest::{
    CrawlerIngestError, CrawlerIngestOutcome, CrawlerIntake, CrawlerObservation,
    CrawlerObservationKind, CrawlerSource, StoredCrawlerObservation,
    CRAWLER_OBSERVATION_SCHEMA_VERSION, MAX_CRAWLER_OBSERVATION_BYTES,
    MAX_CRAWLER_OBSERVATIONS,
};
mod crawler_ingest_v2;
pub use crawler_ingest_v2::{
    CrawlerIngestV2Error, CrawlerIntakeV2, CrawlerObservationV2, ExecutionAttribute,
    ExecutionAttributeValue, ExecutionEvidenceState, ExecutionObservation, ExecutionOutcome,
    ExecutionStage, StageObservation, StoredCrawlerObservationV2,
    CRAWLER_OBSERVATION_SCHEMA_VERSION_V2, MAX_EXECUTION_ATTRIBUTES, MAX_EXECUTION_DEPTH,
    MAX_EXECUTION_NODES, MAX_EXECUTION_STAGES,
};
mod native_capability_mask;
pub use native_capability_mask::{
    translate_native_mask, CanonicalCapability, CapabilityMask, CapabilityView,
    NativeCapabilityMapping,
};
mod platform_capability;
pub use platform_capability::{
    CapabilityEvidenceState, CapabilityStability, CapabilitySupport, PlatformCapabilityClass,
    PlatformCapabilityError, PlatformCapabilityFact, PlatformCapabilityObservation,
    PlatformIdentity, MAX_PLATFORM_CAPABILITIES, MAX_PLATFORM_CAPABILITY_BYTES,
    PLATFORM_CAPABILITY_SCHEMA_VERSION,
};
mod intelligence_sync;
pub use intelligence_sync::{reconcile_and_commit, IntelligenceCommitSummary, IntelligenceFeedUpdates, IntelligenceSyncError};
mod intelligence_scheduler;
pub use intelligence_scheduler::{run_intelligence_sync_once, FeedRunOutcome, IntelligenceSyncReport};
mod epss;
pub use epss::{epss_review_order_score, parse_epss_csv, EpssError, EpssFreshness, EpssRecord, EpssRiskSignals, EpssSnapshot, EpssStore};

use stovecoil_core::{AuthorizationScope, Evidence, PolicyError, TargetId};

/// A deterministic test that can run only against an in-process synthetic fixture.
#[derive(Clone, Debug)]
pub struct SyntheticTest {
    /// Stable test identifier.
    pub id: String,
    /// Synthetic target identifier.
    pub target: TargetId,
    /// Observation returned by the fixture.
    pub observation: String,
    /// Confidence from 0 to 100.
    pub confidence: u8,
}

/// Execute a finite set of synthetic tests after validating scope and budget.
pub fn run_simulation(scope: &AuthorizationScope, tests: &[SyntheticTest]) -> Result<Vec<Evidence>, PolicyError> {
    if tests.len() > scope.max_probes() { return Err(PolicyError::BudgetExceeded); }
    let mut evidence = Vec::with_capacity(tests.len());
    for test in tests {
        if !scope.contains(&test.target) { return Err(PolicyError::OutOfScope); }
        evidence.push(Evidence {
            target: test.target.clone(),
            test_id: test.id.clone(),
            observation: test.observation.clone(),
            confidence: test.confidence.min(100),
        });
    }
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_runs_tests_for_registered_synthetic_targets() {
        let allowed = TargetId::new("fixture:demo").unwrap();
        let denied = TargetId::new("fixture:other").unwrap();
        let scope = AuthorizationScope::new([allowed.clone()], 2).unwrap();
        let test = SyntheticTest { id: "protocol-shape-001".into(), target: allowed,
            observation: "Synthetic fixture returned an unexpected protocol shape".into(), confidence: 70 };
        assert_eq!(run_simulation(&scope, &[test]).unwrap().len(), 1);
        let denied_test = SyntheticTest { id: "out-of-scope".into(), target: denied,
            observation: "must not run".into(), confidence: 1 };
        assert_eq!(run_simulation(&scope, &[denied_test]).err(), Some(PolicyError::OutOfScope));
    }
    #[test]
    fn enforces_finite_probe_budget() {
        let target = TargetId::new("fixture:demo").unwrap();
        let scope = AuthorizationScope::new([target.clone()], 1).unwrap();
        let test = SyntheticTest { id: "t".into(), target, observation: "ok".into(), confidence: 10 };
        assert_eq!(run_simulation(&scope, &[test.clone(), test]).err(), Some(PolicyError::BudgetExceeded));
    }
}
