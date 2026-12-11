//! Coordinates authorized live probes with durable lifecycle and attempt journaling.
use crate::{
    AssessmentStatus, AssessmentStore, AssessmentStoreError, LiveAssessmentReceipt,
    ProbeAdmissionError, ProbeAttemptOutcome, ProbeAttemptRecord, AssessmentProbeScheduler,
    LiveProbeEvidence, LiveTransportError,
};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, path::PathBuf, time::{SystemTime, UNIX_EPOCH}};
use stovecoil_core::{LiveProbeRequest, NetworkAuthorization, NetworkPolicyError};

/// Cloneable cancellation handle for an active assessment coordinator.
#[derive(Clone)]
pub struct AssessmentControl { scheduler: AssessmentProbeScheduler }
impl AssessmentControl {
    /// Request cancellation of waiting and in-flight probes.
    /// The coordinator persists terminal state when the executing call observes cancellation.
    pub fn cancel(&self) { self.scheduler.cancel(); }
}

/// Errors from coordinating durable assessment execution.
#[derive(Debug)]
pub enum AssessmentCoordinatorError {
    /// Durable assessment store rejected the operation.
    Store(AssessmentStoreError),
    /// Authorization cannot be used to construct aggregate admission controls.
    AdmissionConfiguration,
    /// System clock could not be read.
    ClockUnavailable,
    /// Assessment does not exist.
    NotFound,
    /// Assessment is not in the required lifecycle state.
    InvalidState,
    /// Authorization differs from the immutable snapshot bound at creation.
    AuthorizationMismatch,
    /// Probe execution ended without a successful validated receipt.
    ProbeFailed { outcome: ProbeAttemptOutcome, detail: String },
}
impl std::fmt::Display for AssessmentCoordinatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for AssessmentCoordinatorError {}
impl From<AssessmentStoreError> for AssessmentCoordinatorError {
    fn from(error: AssessmentStoreError) -> Self { Self::Store(error) }
}

/// Single-process coordinator joining immutable authorization, aggregate admission,
/// durable attempt records, validated receipts and assessment lifecycle transitions.
pub struct LiveAssessmentCoordinator {
    assessment_id: String,
    authorization: NetworkAuthorization,
    scheduler: AssessmentProbeScheduler,
    store: AssessmentStore,
}

impl LiveAssessmentCoordinator {
    /// Create a new durable assessment and bind its scheduler to the same authorization.
    pub fn create(
        store_path: impl Into<PathBuf>,
        assessment_id: impl Into<String>,
        authorization: NetworkAuthorization,
    ) -> Result<Self, AssessmentCoordinatorError> {
        let scheduler = AssessmentProbeScheduler::new(&authorization)
            .map_err(|_| AssessmentCoordinatorError::AdmissionConfiguration)?;
        let mut store = AssessmentStore::open(store_path)?;
        let assessment_id = assessment_id.into();
        store.create_assessment(&assessment_id, &authorization, now_unix_ms()?)?;
        Ok(Self { assessment_id, authorization, scheduler, store })
    }

    /// Reopen an assessment. Running work is failed closed and interrupted markers are retained.
    pub fn resume(
        store_path: impl Into<PathBuf>,
        assessment_id: impl Into<String>,
        authorization: NetworkAuthorization,
    ) -> Result<Self, AssessmentCoordinatorError> {
        let scheduler = AssessmentProbeScheduler::new(&authorization)
            .map_err(|_| AssessmentCoordinatorError::AdmissionConfiguration)?;
        let mut store = AssessmentStore::open(store_path)?;
        let assessment_id = assessment_id.into();
        let record = store.assessments().get(&assessment_id)
            .ok_or(AssessmentCoordinatorError::NotFound)?;
        let encoded = serde_json::to_vec(&authorization)
            .map_err(|_| AssessmentCoordinatorError::AuthorizationMismatch)?;
        let digest = Sha256::digest(encoded);
        let fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if record.authorization_sha256 != fingerprint {
            return Err(AssessmentCoordinatorError::AuthorizationMismatch);
        }
        if record.status == AssessmentStatus::Running {
            store.recover_interrupted(&assessment_id, now_unix_ms()?)?;
        }
        Ok(Self { assessment_id, authorization, scheduler, store })
    }

    /// Clone a handle that can request cancellation while execute_probe is awaiting I/O.
    pub fn control(&self) -> AssessmentControl {
        AssessmentControl { scheduler: self.scheduler.clone() }
    }

    /// Current durable assessment status.
    pub fn status(&self) -> Result<AssessmentStatus, AssessmentCoordinatorError> {
        self.store.assessments().get(&self.assessment_id)
            .map(|record| record.status).ok_or(AssessmentCoordinatorError::NotFound)
    }

    /// Stable assessment identifier.
    pub fn assessment_id(&self) -> &str { &self.assessment_id }

    /// Immutable authorization snapshot bound to this assessment.
    pub fn authorization(&self) -> &NetworkAuthorization { &self.authorization }

    /// Number of aggregate request slots already reserved by the scheduler.
    pub fn reserved_requests(&self) -> u32 { self.scheduler.reserved_requests() }

    /// Read-only view of durable attempt records.
    pub fn attempts(&self) -> &[ProbeAttemptRecord] {
        &self.store.assessments()[&self.assessment_id].attempts
    }

    /// Retrieve one durable attempt by its stable attempt identifier.
    pub fn attempt(&self, attempt_id: &str) -> Option<&ProbeAttemptRecord> {
        self.store.assessments().get(&self.assessment_id)?
            .attempts.iter().find(|attempt| attempt.attempt_id == attempt_id)
    }

    /// Begin execution. This transition is committed before any probe is admitted.
    pub fn start(&mut self) -> Result<(), AssessmentCoordinatorError> {
        if self.status()? != AssessmentStatus::Created {
            return Err(AssessmentCoordinatorError::InvalidState);
        }
        self.store.transition(&self.assessment_id, AssessmentStatus::Running, now_unix_ms()?)?;
        Ok(())
    }

    /// Execute one caller-supplied request and durably retain its terminal outcome.
    /// The attempt-start marker is committed before admission, so restart recovery
    /// never silently assumes that an interrupted request completed.
    pub async fn execute_probe(
        &mut self,
        attempt_id: impl Into<String>,
        request: &LiveProbeRequest,
        pinned_addresses: &[IpAddr],
    ) -> Result<LiveProbeEvidence, AssessmentCoordinatorError> {
        if self.status()? != AssessmentStatus::Running {
            return Err(AssessmentCoordinatorError::InvalidState);
        }
        let attempt_id = attempt_id.into();
        let began_at = now_unix_ms()?;
        self.store.begin_attempt(
            &self.assessment_id, &self.authorization, attempt_id.clone(),
            request.job_id.clone(), began_at,
        )?;

        match self.scheduler.execute(request, pinned_addresses).await {
            Ok(evidence) => {
                let receipt = LiveAssessmentReceipt::from_evidence(
                    self.assessment_id.clone(), &self.authorization, &evidence,
                );
                match receipt {
                    Ok(receipt) => {
                        let attempt = ProbeAttemptRecord {
                            attempt_id,
                            job_id: evidence.job_id.clone(),
                            outcome: ProbeAttemptOutcome::Completed,
                            started_at_unix_ms: evidence.started_at_unix_ms,
                            completed_at_unix_ms: evidence.completed_at_unix_ms,
                            detail: None,
                            receipt: Some(receipt),
                        };
                        self.store.record_attempt(&self.assessment_id, &self.authorization, attempt)?;
                        Ok(evidence)
                    }
                    Err(error) => {
                        let completed_at = now_unix_ms()?.max(began_at);
                        self.store.record_attempt(&self.assessment_id, &self.authorization, ProbeAttemptRecord {
                            attempt_id,
                            job_id: evidence.job_id,
                            outcome: ProbeAttemptOutcome::Failed,
                            started_at_unix_ms: began_at,
                            completed_at_unix_ms: completed_at,
                            detail: Some(bounded_detail(&format!("receipt validation failed: {error}"))),
                            receipt: None,
                        })?;
                        Err(AssessmentCoordinatorError::ProbeFailed { outcome: ProbeAttemptOutcome::Failed, detail: bounded_detail(&format!("receipt validation failed: {error}")) })
                    }
                }
            }
            Err(error) => {
                let (outcome, detail, cancelled) = classify_error(&error);
                let completed_at = now_unix_ms()?.max(began_at);
                self.store.record_attempt(&self.assessment_id, &self.authorization, ProbeAttemptRecord {
                    attempt_id,
                    job_id: request.job_id.clone(),
                    outcome,
                    started_at_unix_ms: began_at,
                    completed_at_unix_ms: completed_at,
                    detail: Some(bounded_detail(&detail)),
                    receipt: None,
                })?;
                if cancelled {
                    self.store.transition(&self.assessment_id, AssessmentStatus::Cancelled, completed_at)?;
                }
                Err(AssessmentCoordinatorError::ProbeFailed { outcome, detail: bounded_detail(&detail) })
            }
        }
    }

    /// Mark a running assessment complete after the caller has finished submitting work.
    pub fn complete(&mut self) -> Result<(), AssessmentCoordinatorError> {
        let record = self.store.assessments().get(&self.assessment_id)
            .ok_or(AssessmentCoordinatorError::NotFound)?;
        if record.status != AssessmentStatus::Running
            || record.attempts.iter().any(|attempt| attempt.outcome == ProbeAttemptOutcome::Started) {
            return Err(AssessmentCoordinatorError::InvalidState);
        }
        self.store.transition(&self.assessment_id, AssessmentStatus::Completed, now_unix_ms()?)?;
        Ok(())
    }

    /// Cancel an idle assessment. For active I/O, use control().cancel() and let
    /// the executing call persist its cancelled attempt and terminal state.
    pub fn cancel_idle(&mut self) -> Result<(), AssessmentCoordinatorError> {
        if self.status()? != AssessmentStatus::Created && self.status()? != AssessmentStatus::Running {
            return Err(AssessmentCoordinatorError::InvalidState);
        }
        if self.store.assessments()[&self.assessment_id].attempts
            .iter().any(|attempt| attempt.outcome == ProbeAttemptOutcome::Started) {
            return Err(AssessmentCoordinatorError::InvalidState);
        }
        self.scheduler.cancel();
        self.store.transition(&self.assessment_id, AssessmentStatus::Cancelled, now_unix_ms()?)?;
        Ok(())
    }
}

fn now_unix_ms() -> Result<u64, AssessmentCoordinatorError> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| AssessmentCoordinatorError::ClockUnavailable)?.as_millis();
    u64::try_from(millis).map_err(|_| AssessmentCoordinatorError::ClockUnavailable)
}

fn bounded_detail(value: &str) -> String {
    let mut result = String::new();
    for character in value.chars() {
        if result.len() + character.len_utf8() > 2_048 { break; }
        result.push(character);
    }
    result
}

fn classify_error(error: &ProbeAdmissionError) -> (ProbeAttemptOutcome, String, bool) {
    match error {
        ProbeAdmissionError::Cancelled => (ProbeAttemptOutcome::Cancelled, error.to_string(), true),
        ProbeAdmissionError::Transport(LiveTransportError::Policy(
            NetworkPolicyError::AuthorizationExpired
            | NetworkPolicyError::MethodNotAuthorized
            | NetworkPolicyError::AuthorityNotAuthorized
            | NetworkPolicyError::PathNotAuthorized
            | NetworkPolicyError::ResolvedAddressNotAuthorized
        )) => (ProbeAttemptOutcome::Rejected, error.to_string(), false),
        _ => (ProbeAttemptOutcome::Failed, error.to_string(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stovecoil_core::ProbeMethod;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn path() -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("stovecoil-coordinator-{}-{nonce}.json", std::process::id()))
    }

    fn authorization() -> NetworkAuthorization {
        NetworkAuthorization {
            principal: "operator:test".into(),
            allowed_authorities: vec!["probe.test:8080".into()],
            allowed_paths: vec!["/probe".into()],
            approved_addresses: vec!["127.0.0.1".into()],
            permitted_methods: vec![ProbeMethod::Head],
            expires_at_unix: u64::MAX,
            audit_id: "audit-coordinator".into(),
            max_requests: 2,
            max_concurrency: 1,
            requests_per_second: 10,
            timeout_ms: 1_000,
            max_response_bytes: 64,
            max_redirects: 0,
        }
    }

    #[tokio::test]
    async fn cancellation_is_journaled_and_fails_closed() {
        let path = path();
        let mut coordinator = LiveAssessmentCoordinator::create(&path, "assessment-cancel", authorization()).unwrap();
        coordinator.start().unwrap();
        coordinator.control().cancel();
        let request = LiveProbeRequest {
            job_id: "job-cancel".into(),
            url: "http://probe.test:8080/probe".into(),
            method: ProbeMethod::Head,
        };
        assert!(coordinator.execute_probe("attempt-cancel", &request, &["127.0.0.1".parse().unwrap()]).await.is_err());
        assert_eq!(coordinator.status().unwrap(), AssessmentStatus::Cancelled);
        let record = &coordinator.store.assessments()["assessment-cancel"];
        assert_eq!(record.attempts[0].outcome, ProbeAttemptOutcome::Cancelled);
        drop(coordinator);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }

    #[test]
    fn resume_marks_in_flight_work_failed() {
        let path = path();
        let auth = authorization();
        {
            let mut coordinator = LiveAssessmentCoordinator::create(&path, "assessment-recover", auth.clone()).unwrap();
            coordinator.start().unwrap();
            coordinator.store.begin_attempt("assessment-recover", &auth, "attempt-interrupted", "job-interrupted", now_unix_ms().unwrap()).unwrap();
        }
        let coordinator = LiveAssessmentCoordinator::resume(&path, "assessment-recover", auth).unwrap();
        assert_eq!(coordinator.status().unwrap(), AssessmentStatus::Failed);
        let attempt = &coordinator.store.assessments()["assessment-recover"].attempts[0];
        assert_eq!(attempt.outcome, ProbeAttemptOutcome::Failed);
        assert!(attempt.detail.as_deref().unwrap().contains("interrupted"));
        drop(coordinator);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }

    #[test]
    fn refuses_resume_with_changed_authorization() {
        let path = path();
        let auth = authorization();
        let coordinator = LiveAssessmentCoordinator::create(&path, "assessment-auth", auth.clone()).unwrap();
        drop(coordinator);
        let mut changed = auth;
        changed.allowed_paths.push("/other".into());
        assert!(matches!(
            LiveAssessmentCoordinator::resume(&path, "assessment-auth", changed),
            Err(AssessmentCoordinatorError::AuthorizationMismatch)
        ));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }
}
