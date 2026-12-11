//! Bounded, authorization-first batch execution API for live assessments.
use crate::{
    AssessmentCoordinatorError, AssessmentStatus, LiveAssessmentCoordinator,
    ProbeAttemptOutcome, ProbeAttemptRecord,
};
use std::{collections::BTreeSet, net::IpAddr, time::{SystemTime, UNIX_EPOCH}};
use stovecoil_core::{
    validate_live_probe, validate_resolved_addresses, LiveProbeRequest, NetworkPolicyError,
};

/// Hard ceiling for one submitted batch, independent of caller configuration.
pub const MAX_ASSESSMENT_BATCH_SIZE: usize = 1_000;

/// One caller-supplied, explicitly authorized job in a batch.
#[derive(Clone, Debug)]
pub struct AssessmentProbeJob {
    /// Stable identifier for this attempt; unique within the assessment.
    pub attempt_id: String,
    /// Stable job identity and exact HTTP request.
    pub request: LiveProbeRequest,
    /// Operator-pinned candidate addresses. No DNS discovery is performed here.
    pub pinned_addresses: Vec<IpAddr>,
}

/// Aggregate progress for one submitted batch.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AssessmentExecutionProgress {
    /// Assessment owning the batch.
    pub assessment_id: String,
    /// Number of jobs accepted after complete preflight validation.
    pub total: usize,
    /// Jobs not yet started, including those left pending after cancellation.
    pub pending: usize,
    /// Jobs currently executing. This API executes one job at a time.
    pub running: usize,
    /// Jobs with validated receipts.
    pub completed: usize,
    /// Jobs ending in execution failure.
    pub failed: usize,
    /// Jobs rejected by authorization or policy.
    pub rejected: usize,
    /// Jobs cancelled by the operator.
    pub cancelled: usize,
}

/// Final batch snapshot. Each attempt is also durably retrievable by attempt ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssessmentBatchReport {
    /// Final aggregate progress.
    pub progress: AssessmentExecutionProgress,
    /// Durable attempt records produced by this batch, in submission order.
    pub attempts: Vec<ProbeAttemptRecord>,
}

/// Errors returned by the batch execution boundary.
#[derive(Debug)]
pub enum AssessmentExecutionError {
    /// The coordinator rejected a lifecycle or persistence operation.
    Coordinator(AssessmentCoordinatorError),
    /// The submitted batch is empty, too large, or exceeds the remaining request budget.
    InvalidBatch,
    /// A job or attempt identifier is malformed or duplicated within the batch.
    InvalidIdentity,
    /// At least one job failed preflight; no job in the batch was started.
    PreflightRejected { job_id: String, reason: NetworkPolicyError },
    /// The system clock is unavailable.
    ClockUnavailable,
}
impl std::fmt::Display for AssessmentExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AssessmentExecutionError {}
impl From<AssessmentCoordinatorError> for AssessmentExecutionError {
    fn from(error: AssessmentCoordinatorError) -> Self { Self::Coordinator(error) }
}

/// Operator-facing execution API over the existing durable coordinator and scheduler.
///
/// The API does not create another execution engine, discover targets, resolve DNS,
/// expand authorization, or run jobs in the background. A batch is fully preflighted
/// before its first request and then dispatched sequentially through the coordinator.
pub struct AssessmentExecutionApi {
    coordinator: LiveAssessmentCoordinator,
}
impl AssessmentExecutionApi {
    /// Wrap an already-created or resumed durable coordinator.
    pub fn new(coordinator: LiveAssessmentCoordinator) -> Self { Self { coordinator } }

    /// Begin the assessment lifecycle.
    pub fn start(&mut self) -> Result<(), AssessmentExecutionError> {
        self.coordinator.start().map_err(Into::into)
    }

    /// Request cancellation of waiting or in-flight work.
    pub fn cancel(&self) { self.coordinator.control().cancel(); }

    /// Complete the assessment after all submitted work has reached a terminal outcome.
    pub fn complete(&mut self) -> Result<(), AssessmentExecutionError> {
        self.coordinator.complete().map_err(Into::into)
    }

    /// Return the current durable assessment status.
    pub fn status(&self) -> Result<AssessmentStatus, AssessmentExecutionError> {
        self.coordinator.status().map_err(Into::into)
    }

    /// Retrieve one durable attempt, including its receipt or terminal diagnostic.
    pub fn get_attempt(&self, attempt_id: &str) -> Option<ProbeAttemptRecord> {
        self.coordinator.attempt(attempt_id).cloned()
    }

    /// Retrieve all durable attempts in insertion order.
    pub fn attempts(&self) -> Vec<ProbeAttemptRecord> {
        self.coordinator.attempts().to_vec()
    }

    /// Execute a bounded batch after validating every request and pinned address.
    ///
    /// The callback receives an updated aggregate snapshot after each terminal attempt.
    /// The callback is synchronous and should remain lightweight. A cancellation stops
    /// dispatch immediately; unstarted jobs remain pending in the returned report.
    pub async fn execute_batch<F>(
        &mut self,
        jobs: &[AssessmentProbeJob],
        mut on_progress: F,
    ) -> Result<AssessmentBatchReport, AssessmentExecutionError>
    where
        F: FnMut(&AssessmentExecutionProgress),
    {
        if self.coordinator.status()? != AssessmentStatus::Running {
            return Err(AssessmentCoordinatorError::InvalidState.into());
        }
        let authorization = self.coordinator.authorization().clone();
        let remaining = authorization.max_requests.saturating_sub(self.coordinator.reserved_requests()) as usize;
        if jobs.is_empty() || jobs.len() > MAX_ASSESSMENT_BATCH_SIZE
            || jobs.len() > authorization.max_requests as usize || jobs.len() > remaining {
            return Err(AssessmentExecutionError::InvalidBatch);
        }

        let mut job_ids = BTreeSet::new();
        let mut attempt_ids = BTreeSet::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|_| AssessmentExecutionError::ClockUnavailable)?.as_secs();
        for job in jobs {
            if job.attempt_id.is_empty() || job.attempt_id.len() > 256
                || job.request.job_id.is_empty() || job.request.job_id.len() > 256
                || !job_ids.insert(job.request.job_id.as_str())
                || !attempt_ids.insert(job.attempt_id.as_str()) {
                return Err(AssessmentExecutionError::InvalidIdentity);
            }
            validate_live_probe(&job.request, &authorization, now)
                .map_err(|reason| AssessmentExecutionError::PreflightRejected {
                    job_id: job.request.job_id.clone(), reason,
                })?;
            validate_resolved_addresses(&authorization, &job.pinned_addresses)
                .map_err(|reason| AssessmentExecutionError::PreflightRejected {
                    job_id: job.request.job_id.clone(), reason,
                })?;
        }

        let mut progress = AssessmentExecutionProgress {
            assessment_id: self.coordinator.assessment_id().to_owned(),
            total: jobs.len(),
            pending: jobs.len(),
            ..AssessmentExecutionProgress::default()
        };
        let mut attempts = Vec::with_capacity(jobs.len());
        for job in jobs {
            progress.pending -= 1;
            progress.running = 1;
            on_progress(&progress);

            let execution = self.coordinator.execute_probe(
                job.attempt_id.clone(), &job.request, &job.pinned_addresses,
            ).await;
            progress.running = 0;

            match execution {
                Ok(_) => progress.completed += 1,
                Err(AssessmentCoordinatorError::ProbeFailed { .. }) => {
                    let record = self.coordinator.attempt(&job.attempt_id)
                        .ok_or(AssessmentCoordinatorError::InvalidState)?;
                    match record.outcome {
                        ProbeAttemptOutcome::Completed => progress.completed += 1,
                        ProbeAttemptOutcome::Failed => progress.failed += 1,
                        ProbeAttemptOutcome::Rejected => progress.rejected += 1,
                        ProbeAttemptOutcome::Cancelled => progress.cancelled += 1,
                        ProbeAttemptOutcome::Started => return Err(AssessmentCoordinatorError::InvalidState.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            }

            let record = self.coordinator.attempt(&job.attempt_id)
                .ok_or(AssessmentCoordinatorError::InvalidState)?.clone();
            let was_cancelled = record.outcome == ProbeAttemptOutcome::Cancelled;
            attempts.push(record);
            on_progress(&progress);
            if was_cancelled { break; }
        }

        Ok(AssessmentBatchReport { progress, attempts })
    }
}
